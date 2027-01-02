//! The keys of servers: which ones OpenSSH remembers, and what to do when it does
//! not accept one.

use super::{Context, Exit};
use crate::activity::record;
use crate::messages::printable;
use crate::ssh_keys::word;
use anyhow::{Result, bail};
use km_ssh::known_hosts::{KnownHost, KnownKey, Meaning};
use km_ssh::session::{Client, HostKeyIssue, TestReport};
use serde::Serialize;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// A line that OpenSSH remembers about a server.
#[derive(Serialize)]
pub struct KnownRow<'a> {
    fingerprint: &'a str,
    algorithm: &'a str,
    /// `host-key`, `authority` for certificates that this key signed, or `revoked`.
    meaning: &'static str,
    file: &'a Path,
    line: usize,
}

impl<'a> From<&'a KnownKey> for KnownRow<'a> {
    fn from(key: &'a KnownKey) -> Self {
        Self {
            fingerprint: &key.fingerprint,
            algorithm: &key.kind,
            meaning: match key.meaning {
                Meaning::Key => "host-key",
                Meaning::Authority => "authority",
                Meaning::Revoked => "revoked",
            },
            file: &key.file,
            line: key.line,
        }
    }
}

pub fn rows(keys: &[KnownKey]) -> Vec<KnownRow<'_>> {
    keys.iter().map(KnownRow::from).collect()
}

fn describe(key: &KnownKey) -> String {
    let meaning = match key.meaning {
        Meaning::Key => "",
        Meaning::Authority => ", signs certificates of servers",
        Meaning::Revoked => ", revoked",
    };
    format!(
        "{} {}{meaning}\n  {}, line {}\n",
        printable(&key.kind),
        key.fingerprint,
        printable(&key.file.display().to_string()),
        key.line
    )
}

/// What to do when OpenSSH does not accept the key of a server. `known` are the keys
/// that it remembers. Nothing here suggests to forget them before the user has the
/// right fingerprint from somebody who knows it.
pub fn explain(host: &str, report: &TestReport, known: &[KnownKey]) -> Option<String> {
    let issue = report.host_key_issue?;
    let command = word(host);
    let shown = printable(host);
    let new = report.host_key.as_deref().unwrap_or("unknown");
    Some(match issue {
        HostKeyIssue::New => format!(
            "OpenSSH does not know {shown} yet. Its key has the fingerprint\n  {new}\nCompare it \
             with the one that the administrator of the server gives you. If it is the same, \
             connect once with `keymanager ssh host connect {command}` and accept it."
        ),
        HostKeyIssue::Changed => {
            let old: String = known.iter().filter(|key| key.meaning == Meaning::Key).fold(
                String::new(),
                |mut list, key| {
                    // Writing to a string cannot fail.
                    let _ = writeln!(list, "  {} ({})", key.fingerprint, printable(&key.kind));
                    list
                },
            );
            let old = if old.is_empty() { "  unknown\n" } else { &old };
            format!(
                "WARNING: {shown} has another key than before. Somebody may be between you and \
                 the server, or it was set up again.\nBefore:\n{old}Now:\n  {new}\nAsk the \
                 administrator for the fingerprint, for example by phone. Only if it is the new \
                 one, forget the old one with `keymanager ssh host forget-key {command}`, and \
                 connect again."
            )
        }
        HostKeyIssue::Revoked => format!(
            "WARNING: the key of {shown} was revoked, so somebody else may have it. Do not log in \
             there. Ask the administrator of the server.\nIts fingerprint is\n  {new}"
        ),
        HostKeyIssue::OnTheWay => format!(
            "OpenSSH does not accept the key of a server on the way to {shown}. Connect with \
             `keymanager ssh host connect {command}` to see which one."
        ),
    })
}

/// The keys that OpenSSH remembers, so far as they matter for an explanation.
pub fn known(client: &Client, host: &str, report: &TestReport) -> Vec<KnownKey> {
    let is_changed = report.host_key_issue == Some(HostKeyIssue::Changed);
    is_changed
        // The explanation is useful without them too.
        .then(|| client.known_host(host).and_then(|known| known.keys()).ok())
        .flatten()
        .unwrap_or_default()
}

/// Shows the keys that OpenSSH remembers for a server.
pub fn show(client: &Client, host: &str, cx: &Context) -> Result<Exit> {
    let known = client.known_host(host)?;
    let keys = known.keys()?;
    cx.out
        .print(rows(&keys), &keys.iter().map(describe).collect::<String>())?;
    if keys.is_empty() {
        cx.message(&nothing(&known));
    }
    Ok(Exit::Success)
}

fn nothing(known: &KnownHost) -> String {
    format!("OpenSSH remembers no key of {}.", printable(&known.name))
}

/// What was forgotten.
#[derive(Serialize)]
struct ForgottenRow<'a> {
    host: &'a str,
    removed: Vec<KnownRow<'a>>,
    /// Lines that stay: those of the system, and those about authorities and
    /// revoked keys.
    left: Vec<KnownRow<'a>>,
    /// Copies of the files as they were.
    backups: &'a [PathBuf],
}

/// Makes OpenSSH forget the keys of a server, after the user agreed.
pub fn forget(client: &Client, host: &str, cx: &Context) -> Result<Exit> {
    let known = client.known_host(host)?;
    let keys = known.keys()?;
    if keys.is_empty() {
        bail!(nothing(&known));
    }
    let can_go = |key: &&KnownKey| key.meaning == Meaning::Key && known.files.contains(&key.file);
    let list: String = keys.iter().filter(can_go).map(describe).collect();
    if list.is_empty() {
        let list: String = keys.iter().map(describe).collect();
        bail!(
            "these lines are not changed here, since they belong to the system or to an \
               authority:\n{list}"
        );
    }
    cx.message(list.trim_end());
    let name = printable(&known.name);
    cx.confirm(&format!(
        "Forget the key of {name}? Do this only if you know why it changed, and have the new \
         fingerprint from the administrator."
    ))?;
    let forgotten = known.forget()?;
    record(&cx.paths, "Forgot the key of a server", &known.name);
    let row = ForgottenRow {
        host: &known.name,
        removed: rows(&forgotten.removed),
        left: rows(&forgotten.left),
        backups: &forgotten.backups,
    };
    let mut text = format!("Forgot {name}. OpenSSH shows the next key and asks about it.\n");
    for backup in &forgotten.backups {
        // Writing to a string cannot fail.
        let _ = writeln!(text, "Backup: {}", printable(&backup.display().to_string()));
    }
    if !forgotten.left.is_empty() {
        text += "These lines stay:\n";
        text.extend(forgotten.left.iter().map(describe));
    }
    cx.out.print(row, &text)?;
    Ok(Exit::Success)
}
