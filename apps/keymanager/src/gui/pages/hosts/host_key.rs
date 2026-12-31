//! What is wrong with the key of a server, and forgetting the old one.

use crate::activity::record;
use crate::cli::ssh::client;
use crate::gui::dialogs::{Action, Dialogs};
use crate::gui::pages::Shared;
use crate::gui::pages::parts::identifier;
use crate::gui::theme::Tone;
use crate::gui::widgets::{callout, delete_buttons, description, item_title, loaded};
use crate::gui::worker::Task;
use crate::messages::printable;
use egui::Ui;
use egui_phosphor::regular as icon;
use km_platform::paths::Paths;
use km_ssh::known_hosts::{KnownHost, KnownKey, Meaning};
use km_ssh::session::{HostKeyIssue, TestReport};

/// Says why OpenSSH does not accept the key of a server. Returns whether the user wants to
/// forget the old one.
pub(super) fn problem(ui: &mut Ui, report: &TestReport) -> bool {
    let (tone, text) = match report.host_key_issue {
        Some(HostKeyIssue::Changed) => (
            Tone::Error,
            "The server has another key than before. Either it got a new one, or this is another \
             server. Compare the fingerprint with the owner of the server before you go on.",
        ),
        Some(HostKeyIssue::Revoked) => (
            Tone::Error,
            "The key of this server was revoked, so nobody should use it any more. Do not \
             connect, and ask the owner of the server.",
        ),
        Some(HostKeyIssue::OnTheWay) => (
            Tone::Warning,
            "The key of a server on the way to this one is unknown or has changed. Test that \
             server first.",
        ),
        Some(HostKeyIssue::New) | None => (
            Tone::Warning,
            "You have not connected to this server yet. Connect once, and accept its key only if \
             the fingerprint is right.",
        ),
    };
    callout(ui, tone, text);
    if let Some(key) = &report.host_key {
        let of = if report.host_key_issue == Some(HostKeyIssue::OnTheWay) {
            "Key of that server"
        } else {
            "Key of the server now"
        };
        description(ui, of);
        identifier(ui, printable(key));
    }
    report.host_key_issue == Some(HostKeyIssue::Changed)
        && ui
            .button(format!("{}  Forget the old key", icon::TRASH))
            .clicked()
}

/// The question whether OpenSSH should forget the key of a server.
pub(super) struct Forget {
    host: String,
    /// The key that the server has now.
    now: Option<String>,
    /// What OpenSSH remembers.
    known: Task<Result<(KnownHost, Vec<KnownKey>), String>>,
}

impl Forget {
    pub(super) fn new(ui: &Ui, host: &str, now: Option<String>, paths: &Paths) -> Self {
        let (client, name) = (client(paths), host.to_owned());
        let find = move || {
            let known = client.known_host(&name)?;
            let keys = known.keys()?;
            Ok((known, keys))
        };
        Self {
            host: host.to_owned(),
            now,
            known: Task::spawn(ui.ctx(), move || {
                find().map_err(|error: km_ssh::known_hosts::KnownHostsError| error.to_string())
            }),
        }
    }
}

/// Where a line about a server is.
fn place(key: &KnownKey) -> String {
    format!("{}, line {}", key.file.display(), key.line)
}

pub(super) fn dialog(ui: &Ui, dialogs: &mut Dialogs<Forget>, shared: &Shared) {
    dialogs.show(ui.ctx(), "forget-host-key", 480.0, |ui, forget| {
        ui.heading(format!(
            "Forget the old key of {}?",
            printable(&forget.host)
        ));
        ui.label(
            "Do this only if you know why the key has changed, for example because the server was \
             installed again. The next connection then asks you to accept the new key.",
        );
        if let Some(now) = &forget.now {
            item_title(ui, "Key of the server now");
            identifier(ui, printable(now));
        }
        let known = loaded(ui, &mut forget.known, "The old keys could not be read.");
        let mut removable = None;
        if let Some((known, keys)) = known {
            let (old, left): (Vec<_>, Vec<_>) = keys
                .iter()
                .partition(|key| key.meaning == Meaning::Key && known.files.contains(&key.file));
            if old.is_empty() {
                ui.label("None of your own files has a key of this server.");
            } else {
                item_title(ui, "Remembered keys");
                removable = Some(known.clone());
            }
            for key in old {
                identifier(ui, printable(&key.fingerprint));
                description(ui, format!("{}, {}", key.kind, place(key)));
            }
            for key in left {
                let text = format!("This line stays: {}", place(key));
                description(ui, text);
            }
        }
        match (
            delete_buttons(ui, "Forget the key", removable.is_some()),
            removable,
        ) {
            ((true, _), _) => Action::Close,
            ((_, true), Some(known)) => {
                let (host, paths) = (forget.host.clone(), shared.paths.clone());
                Action::Run(Task::action(ui.ctx(), move || {
                    known.forget().map_err(|error| error.to_string())?;
                    record(&paths, "Forgot the key of a server", &host);
                    Ok(format!(
                        "Forgot the old key of {host}. The files were copied to the folder \
                         backups first."
                    ))
                }))
            }
            _ => Action::None,
        }
    });
}
