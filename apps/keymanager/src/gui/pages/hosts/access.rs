//! The keys that can log in to a host, and those of the host that can log in here.

use super::in_terminal;
use crate::cli::ssh::client;
use crate::gui::dialogs::{Action, Dialogs};
use crate::gui::pages::Shared;
use crate::gui::pages::parts::identifier;
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    callout, delete_buttons, description, follow_focus, item_title, loaded, section_gap, working,
};
use crate::gui::worker::Task;
use crate::host_access::{Found, KeyOfHost, KeyThere, Removal, find, find_here};
use crate::messages::{printable, printable_lines};
use egui::{ScrollArea, Ui};
use egui_phosphor::regular as icon;
use km_platform::paths::Paths;
use km_ssh::login::Login;
use std::collections::BTreeSet;

/// What we could find out.
#[derive(Clone)]
enum Seen {
    All(Found),
    /// Logging in did not work without questions, for this reason. These keys of the host
    /// are known anyway.
    OnlyHere(String, Vec<KeyOfHost>),
}

impl Seen {
    fn of_host(&self) -> &[KeyOfHost] {
        match self {
            Self::All(found) => &found.of_host,
            Self::OnlyHere(_, keys) => keys,
        }
    }
}

fn look(host: &str, paths: &Paths) -> Result<Seen, String> {
    let login = match Login::quiet(&client(paths), host) {
        Ok(login) => login,
        Err(error) => {
            let keys = find_here(host, paths).map_err(|error| format!("{error:#}"))?;
            return Ok(Seen::OnlyHere(error.to_string(), keys));
        }
    };
    let found = find(&login, host, paths).map_err(|error| format!("{error:#}"))?;
    Ok(Seen::All(found))
}

/// The dialog about the keys of a host.
pub(super) struct Manage {
    host: String,
    seen: Task<Result<Seen, String>>,
    /// Positions of the chosen keys in the two lists.
    there: BTreeSet<usize>,
    of_host: BTreeSet<usize>,
    delete_files: bool,
}

impl Manage {
    pub(super) fn new(ui: &Ui, host: &str, paths: &Paths) -> Self {
        let (name, paths) = (host.to_owned(), paths.clone());
        Self::with(host, Task::spawn(ui.ctx(), move || look(&name, &paths)))
    }

    fn with(host: &str, seen: Task<Result<Seen, String>>) -> Self {
        Self {
            host: host.to_owned(),
            seen,
            there: BTreeSet::new(),
            of_host: BTreeSet::new(),
            delete_files: false,
        }
    }
}

/// A checkbox for one key of a list.
fn choice(ui: &mut Ui, chosen: &mut BTreeSet<usize>, at: usize, can_choose: bool, title: &str) {
    let mut is_chosen = chosen.contains(&at);
    let changed = ui
        .add_enabled(can_choose, egui::Checkbox::new(&mut is_chosen, title))
        .changed();
    if changed && is_chosen {
        chosen.insert(at);
    } else if changed {
        chosen.remove(&at);
    }
}

fn notes(key: &KeyThere) -> String {
    let mut notes = vec![if key.name.is_some() {
        "Key of this computer"
    } else {
        "Not from this computer"
    }];
    if key.is_in_use {
        notes.push("used to log in now");
    }
    if key.key.is_authority {
        notes.push("signs certificates, and is not changed here");
    } else if !key.key.options.is_empty() {
        notes.push("restricted");
    }
    printable(&format!("{}, {}", notes.join(", "), key.key.algorithm))
}

fn keys_there(ui: &mut Ui, found: &Found, chosen: &mut BTreeSet<usize>) {
    item_title(ui, "Can log in there");
    if found.there.is_empty() {
        description(ui, "No key is in the list on this host.");
    }
    for (at, key) in found.there.iter().enumerate() {
        let can_choose = found.obstacle.is_none() && !key.key.is_authority;
        choice(ui, chosen, at, can_choose, &key.title());
        ui.indent(("key there", at), |ui| {
            identifier(ui, &key.key.fingerprint);
            description(ui, notes(key));
        });
    }
    if found.unclear > 0 {
        let text = format!(
            "Lines that are not understood, and stay as they are: {}",
            found.unclear
        );
        description(ui, text);
    }
    if let Some(obstacle) = &found.obstacle {
        let text = format!("Keys cannot be removed there from here. {obstacle}");
        callout(ui, Tone::Warning, &printable(&text));
    }
}

fn keys_of_host(ui: &mut Ui, manage: &mut Manage, keys: &[KeyOfHost]) {
    if keys.is_empty() {
        return;
    }
    section_gap(ui);
    item_title(ui, "The host's own keys, which can log in here");
    for (at, key) in keys.iter().enumerate() {
        let name = key.on_host.as_ref().map_or(&key.comment, |key| &key.name);
        let title = if name.is_empty() { "No name" } else { name };
        choice(ui, &mut manage.of_host, at, true, &printable(title));
        ui.indent(("key of host", at), |ui| {
            identifier(ui, &key.fingerprint);
        });
    }
    let can_delete = manage
        .of_host
        .iter()
        .filter_map(|at| keys.get(*at))
        .any(|key| key.on_host.is_some());
    manage.delete_files &= can_delete;
    if can_delete {
        ui.checkbox(
            &mut manage.delete_files,
            "Also delete the chosen key on the host",
        );
    }
}

/// Collects what the user chose, and warns about it.
fn removal(ui: &mut Ui, manage: &Manage, seen: &Seen) -> Removal {
    let mut there = Vec::new();
    if let Seen::All(found) = seen {
        let chosen = manage.there.iter().filter_map(|at| found.there.get(*at));
        let chosen: Vec<_> = chosen.collect();
        for warning in found.warnings(&chosen) {
            callout(ui, Tone::Warning, warning);
        }
        there = chosen.into_iter().cloned().collect();
    }
    // Beside the buttons, since the list above can be longer than the window.
    if manage.delete_files {
        callout(
            ui,
            Tone::Warning,
            "Deleting the key on the host cannot be undone. The host may use it for other \
             servers too.",
        );
    }
    let of_host = manage.of_host.iter();
    Removal {
        host: manage.host.clone(),
        there,
        of_host: of_host
            .filter_map(|at| seen.of_host().get(*at).cloned())
            .collect(),
        delete_files: manage.delete_files,
    }
}

pub(super) fn dialog(ui: &Ui, dialogs: &mut Dialogs<Manage>, shared: &mut Shared) {
    dialogs.show(ui.ctx(), "manage-host-keys", 560.0, |ui, manage| {
        ui.heading(format!("Keys of {}", printable(&manage.host)));
        let mut wants_terminal = false;
        manage.seen.poll();
        let seen = if matches!(manage.seen, Task::Running(_)) {
            working(ui, "Logging in to read the keys");
            None
        } else {
            loaded(ui, &mut manage.seen, "The keys could not be read.").cloned()
        };
        let mut plan = None;
        if let Some(seen) = &seen {
            ui.label("Choose the keys that shall no longer log in.");
            // Leaves space for the warnings and the buttons.
            let height = (ui.ctx().content_rect().height() - 380.0).max(120.0);
            ScrollArea::vertical().max_height(height).show(ui, |ui| {
                match seen {
                    Seen::All(found) => keys_there(ui, found, &mut manage.there),
                    Seen::OnlyHere(reason, _) => {
                        let text = format!(
                            "The keys on the host could not be read without a question. {reason}"
                        );
                        callout(ui, Tone::Warning, &printable_lines(&text));
                        description(
                            ui,
                            "The terminal can ask for a passphrase or password, and then shows \
                             the same list.",
                        );
                        wants_terminal = ui
                            .button(format!("{}  Use the terminal", icon::TERMINAL_WINDOW))
                            .clicked();
                    }
                }
                keys_of_host(ui, manage, seen.of_host());
                follow_focus(ui);
            });
            plan = Some(removal(ui, manage, seen))
                .filter(|plan| !plan.there.is_empty() || !plan.of_host.is_empty());
        }
        if wants_terminal {
            let arguments = ["ssh", "host", "remove-key", "--wait", &manage.host];
            in_terminal(shared, &arguments);
            return Action::Close;
        }
        match (delete_buttons(ui, "Remove keys", plan.is_some()), plan) {
            ((true, _), _) => Action::Close,
            ((_, true), Some(plan)) => {
                let paths = shared.paths.clone();
                Action::Run(Task::action(ui.ctx(), move || {
                    let login = || Ok(Login::quiet(&client(&paths), &plan.host)?);
                    let done = plan
                        .run(login, &paths)
                        .map_err(|error| format!("{error:#}"))?;
                    let text = done.messages.join(" ");
                    if done.is_incomplete {
                        Err(text)
                    } else {
                        Ok(text)
                    }
                }))
            }
            _ => Action::None,
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::activity::{LET_HOST_IN, record};
    use crate::gui::pages::testing::{open, wait};
    use crate::gui::pages::{Page, Pages};
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use km_core::algorithm::SshAlgorithm;
    use km_ssh::access::KeyList;

    fn shows(harness: &Harness<'_, Pages>, text: &str) -> bool {
        harness.query_all_by_label_contains(text).next().is_some()
    }

    fn public_key(comment: &str) -> String {
        let key = km_ssh::key::generate(SshAlgorithm::Ed25519, comment, None).unwrap();
        key.public_key().to_openssh().unwrap()
    }

    /// A page with the host `web`, which cannot be reached.
    fn page() -> (tempfile::TempDir, Paths, Harness<'static, Pages>) {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        std::fs::create_dir(paths.ssh()).unwrap();
        let config = "Host web\n  ProxyCommand false\n";
        std::fs::write(paths.ssh_config(), config).unwrap();
        let mut harness = open(Page::Hosts, paths.clone());
        harness.state_mut().shared.tailscale = None;
        wait(&mut harness, |h| shows(h, "web"));
        (dir, paths, harness)
    }

    #[test]
    fn host_that_cannot_be_reached_loses_its_access_here() {
        if !km_testkit::have_tools(&["ssh"]) {
            return;
        }
        let (_dir, paths, mut harness) = page();
        let (back, friend) = (public_key("back"), public_key("friend"));
        let list = paths.ssh_authorized_keys();
        std::fs::write(&list, format!("{back}\n{friend}\n")).unwrap();
        let fingerprint = &KeyList::read(&list).unwrap().keys[0].fingerprint;
        record(&paths, LET_HOST_IN, &format!("web ({fingerprint})"));

        harness.get_by_label_contains("Manage keys").click();
        wait(&mut harness, |h| shows(h, "Use the terminal"));
        assert!(!shows(&harness, "friend"));
        // Its files are out of reach.
        harness.get_by_label("back").click();
        harness.run_steps(3);
        assert!(!shows(&harness, "Also delete"));
        harness.get_by_label("Remove keys").click();
        wait(&mut harness, |h| shows(h, "can no longer log in to this"));
        let left = std::fs::read_to_string(&list).unwrap();
        assert_eq!(left, format!("{friend}\n"));
    }

    #[test]
    fn keys_of_a_host_are_told_apart_and_warned_about() {
        let (_dir, _paths, mut harness) = page();
        let (ours, other) = (public_key("me@home"), public_key("old laptop"));
        let text = format!("{ours}\nno-pty {other}\ncert-authority {other}");
        let keys = KeyList::parse(text.lines()).keys.into_iter();
        let there = keys.enumerate().map(|(at, key)| KeyThere {
            key,
            name: (at == 0).then(|| "id".to_owned()),
            is_in_use: at == 0,
        });
        let found = Found {
            there: there.collect(),
            unclear: 1,
            obstacle: None,
            of_host: Vec::new(),
        };
        let manage = Manage::with("web", Task::Done(Ok(Seen::All(found))));
        harness.state_mut().hosts.access.open(manage);
        harness.run_steps(3);
        assert!(shows(&harness, "Key of this computer, used to log in now"));
        assert!(shows(&harness, "Not from this computer, restricted"));
        assert!(shows(&harness, "stay as they are: 1"));

        // The authority has the same name, and cannot be chosen.
        harness.get_by_label("id").click();
        harness.run_steps(3);
        assert!(shows(&harness, "logs in with one of these keys"));
        let all: Vec<_> = harness.query_all_by_label("old laptop").collect();
        assert_eq!(all.len(), 2);
        for choice in all {
            choice.click();
        }
        harness.run_steps(3);
        let state = harness.state_mut().hosts.access.current().unwrap();
        assert_eq!(state.there, BTreeSet::from([0, 1]));
        assert!(shows(&harness, "No key will be left"));
        assert!(shows(&harness, "cannot be installed again"));
    }
}
