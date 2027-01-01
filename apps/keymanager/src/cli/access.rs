//! Shows and removes the keys that can log in to a host, and those of the host that can
//! log in here.

use super::{Context, answer, ask, keys};
use crate::host_access::{Found, KeyOfHost, KeyThere, Removal, find, find_here};
use crate::messages::printable;
use anyhow::{Result, bail};
use clap::Args;
use km_ssh::login::Login;
use km_ssh::session::Client;
use serde::Serialize;
use std::fmt::Write as _;

/// Which keys to remove.
#[derive(Debug, Args)]
pub struct Choice {
    /// Name of the key on this computer, or the fingerprint of any key. Can be repeated
    #[arg(long = "key", value_name = "KEY")]
    keys: Vec<String>,
    /// Stop the host from logging in to this computer with its own key
    #[arg(long)]
    both_ways: bool,
    /// Also delete that key on the host. This cannot be undone
    ///
    /// The host may use it for other servers too.
    #[arg(long, requires = "both_ways")]
    delete_remote: bool,
}

#[derive(Serialize)]
struct ThereRow<'a> {
    fingerprint: &'a str,
    algorithm: &'a str,
    comment: &'a str,
    /// Its name here, or nothing if it is not from this computer.
    name: Option<&'a str>,
    options: &'a str,
    /// Whether it only signs certificates that can log in.
    authority: bool,
    /// Whether this computer logged in with it just now.
    in_use: bool,
}

impl<'a> From<&'a KeyThere> for ThereRow<'a> {
    fn from(key: &'a KeyThere) -> Self {
        Self {
            fingerprint: &key.key.fingerprint,
            algorithm: &key.key.algorithm,
            comment: &key.key.comment,
            name: key.name.as_deref(),
            options: &key.key.options,
            authority: key.key.is_authority,
            in_use: key.is_in_use,
        }
    }
}

#[derive(Serialize)]
struct HostRow<'a> {
    fingerprint: &'a str,
    comment: &'a str,
    /// Its file in ~/.ssh on the host, if that is known.
    file: Option<&'a str>,
}

impl<'a> From<&'a KeyOfHost> for HostRow<'a> {
    fn from(key: &'a KeyOfHost) -> Self {
        Self {
            fingerprint: &key.fingerprint,
            comment: &key.comment,
            file: key.on_host.as_ref().map(|key| key.name.as_str()),
        }
    }
}

#[derive(Serialize)]
struct KeysRow<'a> {
    host: &'a str,
    /// Keys that can log in to the host.
    there: Vec<ThereRow<'a>>,
    /// Lines of the list there that are not understood.
    unclear_lines: usize,
    /// Keys of the host that can log in to this computer.
    here: Vec<HostRow<'a>>,
}

#[derive(Serialize)]
struct RemovedRow<'a> {
    host: &'a str,
    /// The lines that were removed on the host, to add them again if needed.
    lines: Vec<&'a str>,
    /// Fingerprints of the keys of the host that can no longer log in here.
    here: Vec<&'a str>,
    /// Files of keys that were deleted on the host.
    deleted: Vec<&'a str>,
}

fn describe_there(key: &KeyThere) -> String {
    let origin = if key.name.is_some() {
        "key of this computer"
    } else {
        "not from this computer"
    };
    let mut notes = vec![key.key.algorithm.as_str(), origin];
    if key.is_in_use {
        notes.push("used for this login");
    }
    if key.key.is_authority {
        notes.push("signs certificates that can log in");
    }
    if !key.key.options.is_empty() && !key.key.is_authority {
        notes.push("restricted");
    }
    format!(
        "{}\n    {}\n    {}\n",
        key.title(),
        key.key.fingerprint,
        printable(&notes.join(", "))
    )
}

fn describe_of_host(key: &KeyOfHost) -> String {
    let file = key.on_host.as_ref().map(|key| key.name.as_str());
    let title = file.unwrap_or(&key.comment);
    let title = if title.is_empty() { "No name" } else { title };
    format!("{}\n    {}\n", printable(title), key.fingerprint)
}

fn log_in(client: &Client, host: &str, cx: &Context) -> Result<Login> {
    cx.message(&format!("Connecting to {}…", printable(host)));
    let login = Login::open(client, host)?;
    if !keys::may_run_commands(&login, host, cx)? {
        bail!("the keys on {} cannot be read", printable(host));
    }
    Ok(login)
}

fn tell_unclear(found: &Found, cx: &Context) {
    if found.unclear > 0 {
        cx.message(&format!(
            "Lines of the list there that are not understood, and never changed: {}",
            found.unclear
        ));
    }
}

/// Shows the keys.
pub fn show(client: &Client, host: &str, cx: &Context) -> Result<()> {
    let login = log_in(client, host, cx)?;
    let found = find(&login, host, &cx.paths)?;
    let name = printable(host);
    let mut text = String::new();
    if !found.there.is_empty() {
        // Writing to a string cannot fail.
        let _ = writeln!(text, "Can log in to {name}:");
        text.extend(found.there.iter().map(describe_there));
    }
    if !found.of_host.is_empty() {
        let _ = writeln!(text, "Keys of {name} that can log in to this computer:");
        text.extend(found.of_host.iter().map(describe_of_host));
    }
    let row = KeysRow {
        host,
        there: found.there.iter().map(ThereRow::from).collect(),
        unclear_lines: found.unclear,
        here: found.of_host.iter().map(HostRow::from).collect(),
    };
    cx.out.print(row, &text)?;
    if found.there.is_empty() {
        cx.message(&format!("No key is in ~/.ssh/authorized_keys on {name}."));
    }
    tell_unclear(&found, cx);
    if let Some(obstacle) = &found.obstacle {
        cx.message(&format!(
            "This list cannot be changed from here, or has no effect. {obstacle}"
        ));
    }
    Ok(())
}

/// Finds the keys with these names or fingerprints.
fn choose(found: &Found, wanted: &[String], host: &str) -> Result<Vec<KeyThere>> {
    let mut chosen: Vec<KeyThere> = Vec::new();
    for text in wanted {
        let is_meant = |key: &&KeyThere| {
            key.key.fingerprint == *text || key.name.as_ref().is_some_and(|name| name == text)
        };
        let matches: Vec<_> = found.there.iter().filter(is_meant).collect();
        let (shown, host) = (printable(text), printable(host));
        let Some(key) = matches.iter().find(|key| !key.key.is_authority) else {
            if matches.is_empty() {
                bail!(
                    "{shown} is not in the list of keys on {host}; `keymanager ssh host keys` \
                     shows the names and fingerprints"
                );
            }
            bail!("{shown} signs certificates on {host}, which is not changed here");
        };
        if chosen.iter().all(|other| other.key != key.key) {
            chosen.push((*key).clone());
        }
    }
    Ok(chosen)
}

/// Understands the numbers that the user typed. `None` stands for a typing error.
fn numbers(text: &str, count: usize) -> Option<Vec<usize>> {
    let words = text.split([' ', ',', '\t', '\r', '\n']);
    let mut numbers: Vec<_> = words
        .filter(|word| !word.is_empty())
        .map(|word| word.parse().ok().filter(|n| (1..=count).contains(n)))
        .collect::<Option<_>>()?;
    numbers.sort_unstable();
    numbers.dedup();
    Some(numbers)
}

/// Lets the user choose from a list in the terminal.
fn ask_which(found: &Found, host: &str, cx: &Context) -> Result<Removal> {
    let can_go = |key: &&KeyThere| !key.key.is_authority && found.obstacle.is_none();
    let there: Vec<_> = found.there.iter().filter(can_go).collect();
    if let Some(obstacle) = &found.obstacle {
        cx.message(&format!(
            "Keys cannot be removed there from here. {obstacle}"
        ));
    }
    let count = there.len() + found.of_host.len();
    if count == 0 {
        bail!("there is no key to remove");
    }
    let name = printable(host);
    let mut lines = there
        .iter()
        .map(|key| describe_there(key))
        .chain(found.of_host.iter().map(describe_of_host))
        .enumerate()
        .map(|(at, text)| format!("{:>2}  {}", at + 1, text.trim_end()));
    if !there.is_empty() {
        cx.message(&format!("\nCan log in to {name}:"));
        lines
            .by_ref()
            .take(there.len())
            .for_each(|l| cx.message(&l));
    }
    if !found.of_host.is_empty() {
        cx.message(&format!(
            "\nKeys of {name} that can log in to this computer:"
        ));
        lines.for_each(|line| cx.message(&line));
    }
    let chosen = loop {
        let answer = answer("\nNumbers of the keys to remove, such as 1 3: ")?;
        match numbers(&answer, count) {
            Some(numbers) if numbers.is_empty() => bail!("cancelled"),
            Some(numbers) => break numbers,
            None => cx.message(&format!("Type numbers from 1 to {count}.")),
        }
    };
    let mut removal = Removal {
        host: host.to_owned(),
        ..Removal::default()
    };
    for at in chosen {
        match there.get(at - 1) {
            Some(key) => removal.there.push((*key).clone()),
            None => removal
                .of_host
                .extend(found.of_host.get(at - 1 - there.len()).cloned()),
        }
    }
    if removal.of_host.iter().any(|key| key.on_host.is_some()) {
        removal.delete_files = ask(&format!(
            "Also delete this key on {name}? That cannot be undone, and {name} may use it for \
             other servers."
        ))?;
    }
    Ok(removal)
}

/// Asks before anything is removed.
fn confirm(removal: &Removal, found: Option<&Found>, cx: &Context) -> Result<()> {
    let host = printable(&removal.host);
    let mut text = String::new();
    if !removal.there.is_empty() {
        // Writing to a string cannot fail.
        let _ = writeln!(text, "These keys can then no longer log in to {host}:");
        text.extend(removal.there.iter().map(describe_there));
    }
    if !removal.of_host.is_empty() {
        let _ = writeln!(text, "{host} can then no longer log in here with:");
        text.extend(removal.of_host.iter().map(describe_of_host));
        if removal.delete_files {
            let _ = writeln!(
                text,
                "The files of this key on {host} are deleted for good."
            );
        }
    }
    let chosen: Vec<_> = removal.there.iter().collect();
    for warning in found.iter().flat_map(|found| found.warnings(&chosen)) {
        let _ = writeln!(text, "Warning: {warning}");
    }
    cx.message(text.trim_end());
    cx.confirm("Remove?")
}

/// Removes keys. Returns whether none of them can log in any more.
pub fn remove(client: &Client, host: &str, choice: &Choice, cx: &Context) -> Result<bool> {
    let is_chosen = !choice.keys.is_empty() || choice.both_ways;
    if !is_chosen && !keys::is_interactive(cx) {
        bail!("name the key with --key, or use --both-ways for the key of the host");
    }
    let mut login = match log_in(client, host, cx) {
        Ok(login) => Some(login),
        // The host may be gone for good, and must lose its access here all the same.
        Err(error) if choice.both_ways && choice.keys.is_empty() && !choice.delete_remote => {
            cx.message(&format!("{error:#}"));
            cx.message("Only keys that this program let in are looked for.");
            None
        }
        Err(error) => return Err(error),
    };
    let found = login
        .as_ref()
        .map(|login| find(login, host, &cx.paths))
        .transpose()?;
    let removal = match &found {
        Some(found) if !is_chosen => ask_which(found, host, cx)?,
        found => {
            let of_host = match found {
                _ if !choice.both_ways => Vec::new(),
                Some(found) => found.of_host.clone(),
                None => find_here(host, &cx.paths)?,
            };
            let there = match found {
                Some(found) => choose(found, &choice.keys, host)?,
                None => Vec::new(),
            };
            if choice.both_ways && of_host.is_empty() {
                bail!("no key of {} can log in here", printable(host));
            }
            Removal {
                host: host.to_owned(),
                there,
                of_host,
                delete_files: choice.delete_remote,
            }
        }
    };
    if let Some(obstacle) = found.as_ref().and_then(|found| found.obstacle.as_ref())
        && !removal.there.is_empty()
    {
        bail!("nothing was removed. {obstacle}");
    }
    confirm(&removal, found.as_ref(), cx)?;
    let log_in_again = || login.take().map_or_else(|| log_in(client, host, cx), Ok);
    let done = removal.run(log_in_again, &cx.paths)?;
    done.messages.iter().for_each(|text| cx.message(text));
    let lines = removal.there.iter().flat_map(|key| key.key.lines());
    let lines: Vec<_> = lines.map(String::as_str).collect();
    let text = if lines.is_empty() {
        String::new()
    } else {
        format!("Removed lines:\n{}\n", lines.join("\n"))
    };
    let files = removal.of_host.iter().filter_map(|k| k.on_host.as_ref());
    let row = RemovedRow {
        host,
        lines,
        here: removal
            .of_host
            .iter()
            .map(|key| key.fingerprint.as_str())
            .collect(),
        deleted: files
            .filter(|_| removal.delete_files)
            .map(|key| key.name.as_str())
            .collect(),
    };
    cx.out.print(row, &text)?;
    Ok(!done.is_incomplete)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_checked() {
        assert_eq!(numbers("3, 1 3\n", 3), Some(vec![1, 3]));
        assert_eq!(numbers("\n", 3), Some(vec![]));
        for text in ["0", "4", "a", "1-2", "-1"] {
            assert_eq!(numbers(text, 3), None, "{text}");
        }
    }
}
