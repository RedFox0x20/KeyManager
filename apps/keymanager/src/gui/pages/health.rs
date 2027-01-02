//! The state of all keys, and replacing old SSH keys.

use super::hosts::in_terminal;
use super::{Page, Shared};
use crate::activity::record;
use crate::gui::commands::Intent;
use crate::gui::dialogs::{Action, Dialogs};
use crate::gui::theme::{Tone, tone_colors};
use crate::gui::widgets::{
    NewPassphrase, algorithm_badges, algorithm_label, algorithm_warning, buttons, callout,
    came_back, card, description, field_width, item_title, labelled, loaded, page_header,
    primary_button, section_gap, text_field, working,
};
use crate::gui::worker::{Latest, Task, Work};
use crate::health::{ALL_GOOD, Area, Finding, Severity, check};
use crate::messages::printable;
use crate::new_keys;
use crate::rotation::{Successor, describe_step, free_name, start, usage};
use egui::{ComboBox, RichText, Role, Ui, WidgetInfo};
use egui_phosphor::regular as icon;
use km_core::algorithm::SshAlgorithm;
use km_platform::paths::Paths;
use km_ssh::config::check_host_name;
use km_ssh::rotation::{Rotation, Rotations, Step};
use km_ssh::store::{KeyEntry, KeyStore, PrivatePart, check_new_name};
use std::collections::{BTreeMap, BTreeSet};

/// Everything that the page shows, read together.
struct State {
    findings: Vec<Finding>,
    rotations: Vec<Rotation>,
    /// For each old key, the parts of the configuration that may use it for
    /// hosts that we do not know.
    unresolved: BTreeMap<String, Vec<String>>,
    /// SSH keys that can be replaced or take the place of another one.
    keys: Vec<KeyEntry>,
}

struct Form {
    old: String,
    /// The successor, unless it is a new key.
    existing: Option<String>,
    name: String,
    algorithm: SshAlgorithm,
    passphrase: NewPassphrase,
}

#[derive(Default)]
pub struct Health {
    state: Latest<Result<State, String>>,
    dialogs: Dialogs<Form>,
    /// A host to add, for each old key.
    hosts: BTreeMap<String, String>,
    /// Old keys that no server accepts, as the user says.
    used_nowhere: BTreeSet<String>,
    /// The unresolved parts that the user has checked, for each old key.
    checked: BTreeMap<String, Vec<String>>,
    /// Whether to ask which key to replace, once the keys are loaded.
    replaces: bool,
}

fn load(paths: &Paths) -> anyhow::Result<State> {
    let mut keys = KeyStore::new(paths.ssh()).list()?;
    keys.retain(|key| key.private != PrivatePart::Missing);
    let rotations = Rotations::new(paths.ssh_rotations()).list()?;
    let mut unresolved = BTreeMap::new();
    for rotation in &rotations {
        if let Some(key) = keys.iter().find(|key| key.name == rotation.old) {
            unresolved.insert(key.name.clone(), usage(paths, key)?.unresolved);
        }
    }
    Ok(State {
        findings: check(paths)?,
        rotations,
        unresolved,
        keys,
    })
}

const fn page_of(area: Area) -> Page {
    match area {
        Area::Ssh => Page::SshKeys,
        Area::SshAuthority => Page::SshCa,
        Area::Openpgp => Page::OpenPgp,
        Area::Certificate => Page::Certificates,
        Area::Age => Page::Encryption,
        Area::Minisign => Page::Files,
        Area::Backup | Area::File => Page::Backup,
    }
}

const GROUPS: [(Severity, &str); 3] = [
    (Severity::Serious, "Serious"),
    (Severity::Warning, "Should be improved"),
    (Severity::Notice, "Good to know"),
];

/// From this width on, the buttons are beside a finding and not below it.
const BESIDE: f32 = 620.0;
/// Space for these buttons.
const ACTIONS: f32 = 215.0;

impl Health {
    /// Reads everything again the next time the page is visible.
    pub const fn refresh(&mut self) {
        self.state.refresh();
    }

    /// Takes the results of work that has ended.
    pub fn collect(&mut self, shared: &mut Shared) {
        if self.dialogs.collect(&mut shared.notices) {
            self.state.refresh();
        }
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(
            ui,
            "Key health",
            "Finds weak, unprotected and expiring keys, and helps to replace them.",
        );
        let request = shared.take_request(Page::Health);
        self.replaces |= request.is_some_and(|request| request.intent == Intent::ReplaceSshKey);
        // The user comes back from the terminal, where steps were done.
        if came_back(ui) {
            self.state.refresh();
        }
        // Taken out, so that the parts below can change the rest.
        let mut latest = std::mem::take(&mut self.state);
        let (task, is_fresh) = latest.get(|| {
            let paths = shared.paths.clone();
            Task::spawn(ui.ctx(), move || {
                load(&paths).map_err(|error| format!("{error:#}"))
            })
        });
        let mut reload = false;
        if let Some(state) = loaded(ui, task, "The keys could not be checked.") {
            ui.horizontal_wrapped(|ui| {
                let button = format!("{}  Check again", icon::ARROWS_CLOCKWISE);
                reload = ui.button(button).clicked();
                if !is_fresh {
                    working(ui, "Checking your keys");
                }
            });
            self.findings(ui, state, shared);
            card(ui, "Replace an SSH key", |ui| {
                self.rotations(ui, state, is_fresh, shared);
            });
            self.dialog(ui, state, shared);
        }
        self.state = latest;
        if reload {
            self.state.refresh();
        }
    }

    fn findings(&mut self, ui: &mut Ui, state: &State, shared: &mut Shared) {
        if state.findings.is_empty() {
            card(ui, "Nothing to improve", |ui| {
                callout(ui, Tone::Good, ALL_GOOD);
            });
            section_gap(ui);
        }
        for (severity, title) in GROUPS {
            let group = state.findings.iter().filter(|f| f.severity == severity);
            let group: Vec<_> = group.collect();
            if group.is_empty() {
                continue;
            }
            let title = format!("{title} ({})", group.len());
            card(ui, &title, |ui| {
                for (number, finding) in group.into_iter().enumerate() {
                    if number > 0 {
                        ui.separator();
                    }
                    self.finding(ui, finding, state, shared);
                }
            });
            section_gap(ui);
        }
    }

    fn finding(&mut self, ui: &mut Ui, finding: &Finding, state: &State, shared: &mut Shared) {
        if ui.available_width() < BESIDE {
            describe(ui, finding);
            ui.horizontal_wrapped(|ui| self.actions(ui, finding, state, shared));
            return;
        }
        ui.horizontal_top(|ui| {
            let width = ui.available_width() - ACTIONS - ui.spacing().item_spacing.x;
            ui.vertical(|ui| {
                ui.set_width(width);
                describe(ui, finding);
            });
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y /= 2.0;
                self.actions(ui, finding, state, shared);
            });
        });
    }

    /// The buttons that help with a finding.
    fn actions(&mut self, ui: &mut Ui, finding: &Finding, state: &State, shared: &mut Shared) {
        if let Some(fix) = &finding.fix {
            let button = egui::Button::new(format!("{}  {}", icon::WRENCH, fix.label()));
            if ui.add_enabled(!self.dialogs.is_working(), button).clicked() {
                let (fix, paths) = (fix.clone(), shared.paths.clone());
                self.dialogs.run(Task::action(ui.ctx(), move || {
                    fix.apply(&paths)
                        .map(|()| "Done.".to_owned())
                        .map_err(|error| format!("{error:#}"))
                }));
            }
        }
        let is_replaceable = finding.area == Area::Ssh
            && matches!(finding.check, "not-post-quantum" | "weak-algorithm")
            && state.rotations.iter().all(|r| r.old != finding.subject);
        if is_replaceable {
            let button = format!("{}  Replace key", icon::ARROWS_LEFT_RIGHT);
            if ui.button(button).clicked() {
                self.dialogs
                    .open(Form::new(&finding.subject, state, shared));
            }
        }
        let page = page_of(finding.area);
        let button = format!("{}  Open {}", icon::ARROW_RIGHT, page.title());
        if ui.button(button).clicked() {
            if finding.area == Area::Age {
                shared.start(Intent::AgeKeys, None);
            } else {
                shared.requested = Some(page);
            }
        }
    }

    fn rotations(&mut self, ui: &mut Ui, state: &State, is_fresh: bool, shared: &mut Shared) {
        description(
            ui,
            "Creates a new key, installs it on your servers and tests it. The old key is removed \
             only after that, and nothing happens without a question.",
        );
        for rotation in &state.rotations {
            ui.separator();
            let unresolved = state.unresolved.get(&rotation.old);
            let unresolved = unresolved.map_or(&[][..], Vec::as_slice);
            self.rotation(ui, rotation, unresolved, shared);
        }
        let free = |key: &&KeyEntry| {
            let mut rotations = state.rotations.iter();
            rotations.all(|r| r.old != key.name && r.new != key.name)
        };
        let first = state.keys.iter().find(free);
        if !state.rotations.is_empty() {
            ui.separator();
        }
        // Not with an old list, which could suggest a name that is taken.
        let requested = is_fresh && std::mem::take(&mut self.replaces);
        if state.keys.is_empty() {
            description(ui, "You have no SSH key that could be replaced.");
        } else if let Some(first) = first {
            let button = format!("{}  Replace a key", icon::ARROWS_LEFT_RIGHT);
            let ready = !self.dialogs.is_working();
            if primary_button(ui, button, ready) || (requested && ready) {
                self.dialogs.open(Form::new(&first.name, state, shared));
            }
        }
        if self.dialogs.is_working() {
            working(ui, "Working");
        }
    }

    fn rotation(
        &mut self,
        ui: &mut Ui,
        rotation: &Rotation,
        unresolved: &[String],
        shared: &mut Shared,
    ) {
        let title = format!("{}  {}  {}", rotation.old, icon::ARROW_RIGHT, rotation.new);
        item_title(ui, title);
        step(ui, true, &format!("The new key {} exists.", rotation.new));
        if rotation.hosts.is_empty() {
            let text = "No host in your configuration is known to use the old key. Add the \
                        servers that accept it.";
            step(ui, false, text);
        }
        for host in &rotation.hosts {
            let text = format!("{}: {}", host.name, describe_step(host.step));
            step(ui, host.step == Step::Finished, &text);
        }
        step(ui, false, "Move the old key to the folder \"retired\".");
        let mut unused = false;
        if rotation.hosts.is_empty() {
            let text = format!("No server accepts {}, so it can be retired", rotation.old);
            unused = remembered(ui, &mut self.used_nowhere, &rotation.old, text);
        }
        let mut checked = false;
        if !unresolved.is_empty() {
            let text = format!(
                "{} stays until you have checked these parts of the SSH configuration, which may \
                 use it for other hosts:",
                rotation.old
            );
            callout(ui, Tone::Warning, &text);
            for part in unresolved {
                ui.label(format!("{}  {}", icon::DOT_OUTLINE, printable(part)));
            }
            let text = format!("I checked them: no other server needs {}", rotation.old);
            checked = all_checked(ui, &mut self.checked, &rotation.old, unresolved, text);
        }
        ui.horizontal_wrapped(|ui| {
            let button = format!("{}  Continue in a terminal", icon::TERMINAL_WINDOW);
            let hint = "Asks before each step, and connects to a server only after that";
            let has_work = unused || !rotation.hosts.is_empty();
            let ready = !self.dialogs.is_working() && has_work && shared.may_open_windows;
            let button = egui::Button::new(button);
            if ui.add_enabled(ready, button).on_hover_text(hint).clicked() {
                let mut arguments = vec!["keys", "rotate", "--wait"];
                if unused {
                    arguments.push("--no-hosts");
                }
                if checked {
                    arguments.push("--accept-unresolved");
                }
                arguments.extend(["--", &rotation.old]);
                in_terminal(shared, &arguments);
            }
            let hint = "Both keys stay as they are, here and on the servers";
            let button = ui.button(format!("{}  Stop", icon::X)).on_hover_text(hint);
            if button.clicked() {
                self.used_nowhere.remove(&rotation.old);
                self.checked.remove(&rotation.old);
                self.change(ui, shared, rotation, None);
            }
        });
        let caption = "Another host that accepts the old key";
        let entry = self.hosts.entry(rotation.old.clone()).or_default();
        text_field(ui, caption, entry, "me@server.example.org");
        let host = entry.trim().to_owned();
        let ready = check_host_name(&host).is_ok() && !self.dialogs.is_working();
        if ui
            .add_enabled(ready, egui::Button::new("Add host"))
            .clicked()
        {
            self.hosts.remove(&rotation.old);
            self.change(ui, shared, rotation, Some(host));
        }
    }

    /// Adds a host, or stops without one.
    fn change(&mut self, ui: &Ui, shared: &Shared, rotation: &Rotation, host: Option<String>) {
        let paths = shared.paths.clone();
        let old = rotation.old.clone();
        self.dialogs.run(Task::action(ui.ctx(), move || {
            let rotations = Rotations::new(paths.ssh_rotations());
            let result = if let Some(host) = host {
                rotations
                    .update(&old, |rotation| rotation.add_host(&host))
                    .map(|_| format!("Added {host}."))
            } else {
                rotations.forget(&old).map(|()| {
                    record(&paths, "Stopped replacing an SSH key", &old);
                    "Stopped. Both keys stay, here and on the servers.".to_owned()
                })
            };
            result.map_err(|e| e.to_string())
        }));
    }

    fn dialog(&mut self, ui: &Ui, state: &State, shared: &Shared) {
        self.dialogs
            .show(ui.ctx(), "rotate-key", 440.0, |ui, form| {
                form.show(ui, state);
                let problem = form.problem();
                if let Some(problem) = &problem
                    && ui.is_enabled()
                {
                    description(ui, problem);
                }
                match buttons(ui, "Start", problem.is_none()) {
                    (true, _) => Action::Close,
                    (_, true) => Action::Run(form.start(ui, &shared.paths)),
                    _ => Action::None,
                }
            });
    }
}

/// Says what is wrong, and what to do about it.
fn describe(ui: &mut Ui, finding: &Finding) {
    let (tone, symbol) = match finding.severity {
        Severity::Serious => (Tone::Error, icon::WARNING_OCTAGON),
        Severity::Warning => (Tone::Warning, icon::WARNING),
        Severity::Notice => (Tone::Info, icon::INFO),
    };
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y /= 3.0;
        // No line here has a button that would need the height.
        ui.spacing_mut().interact_size.y = 0.0;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            let (color, _) = tone_colors(tone, ui.visuals());
            ui.label(RichText::new(symbol).color(color));
            let subject = printable(&finding.subject);
            item_title(ui, format!("{} {subject}", finding.area.label()));
        });
        ui.label(&finding.problem);
        description(ui, &finding.solution);
        // Our own commands are for those who are not here.
        let command = finding.command.as_deref();
        if let Some(command) = command.filter(|command| !command.starts_with("keymanager")) {
            ui.label(RichText::new(command).monospace());
        }
    });
}

/// Shows a checkbox for a key and remembers the choice.
fn remembered(ui: &mut Ui, keys: &mut BTreeSet<String>, key: &str, text: String) -> bool {
    let mut chosen = keys.contains(key);
    if ui.checkbox(&mut chosen, text).changed() {
        if chosen {
            keys.insert(key.to_owned());
        } else {
            keys.remove(key);
        }
    }
    chosen
}

/// The same for what the user has checked. The answer does not count for other parts,
/// for example after a change of the configuration.
fn all_checked(
    ui: &mut Ui,
    checked: &mut BTreeMap<String, Vec<String>>,
    key: &str,
    parts: &[String],
    text: String,
) -> bool {
    let mut chosen = checked.get(key).is_some_and(|seen| seen == parts);
    if ui.checkbox(&mut chosen, text).changed() {
        if chosen {
            checked.insert(key.to_owned(), parts.to_vec());
        } else {
            checked.remove(key);
        }
    }
    chosen
}

fn step(ui: &mut Ui, done: bool, text: &str) {
    let (symbol, state) = if done {
        (icon::CHECK_CIRCLE, "Done")
    } else {
        (icon::CIRCLE, "Not done yet")
    };
    let shown = ui.label(format!("{symbol}  {text}"));
    // The symbol alone says nothing to screen readers.
    let text = format!("{state}: {text}");
    shown.widget_info(|| WidgetInfo::labeled(Role::Label, true, text.clone()));
}

impl Form {
    fn new(old: &str, state: &State, shared: &Shared) -> Self {
        let algorithm = new_keys::ssh(&shared.settings.defaults).algorithm;
        Self {
            old: old.to_owned(),
            existing: None,
            name: free_name(algorithm, &state.keys),
            algorithm,
            passphrase: NewPassphrase::default(),
        }
    }

    fn problem(&self) -> Option<String> {
        if self.existing.is_some() {
            return None;
        }
        match check_new_name(&self.name) {
            Err(error) => Some(error.to_string()),
            Ok(()) => self.passphrase.problem().map(str::to_owned),
        }
    }

    fn successor(&mut self) -> Successor {
        match &self.existing {
            Some(name) => Successor::Existing(name.clone()),
            None => Successor::New {
                name: self.name.clone(),
                algorithm: self.algorithm,
                passphrase: self.passphrase.take(),
            },
        }
    }

    /// Creates or takes the new key, and notes which hosts need it.
    fn start(&mut self, ui: &Ui, paths: &Paths) -> Work {
        let (paths, old) = (paths.clone(), self.old.clone());
        let successor = self.successor();
        Task::action(ui.ctx(), move || {
            start(&paths, &old, &successor)
                .map(|rotation| match rotation.hosts.len() {
                    0 => format!("{} is ready.", rotation.new),
                    1 => format!("{} is ready. One host uses {old}.", rotation.new),
                    count => format!("{} is ready. {count} hosts use {old}.", rotation.new),
                })
                .map_err(|error| format!("{error:#}"))
        })
    }

    fn show(&mut self, ui: &mut Ui, state: &State) {
        ui.heading("Replace an SSH key");
        let replaced = |name: &str| state.rotations.iter().any(|r| r.old == name);
        labelled(ui, "Old key", |ui| {
            ComboBox::from_id_salt("rotate-old")
                .selected_text(&self.old)
                .width(field_width(ui))
                .show_ui(ui, |ui| {
                    for key in state.keys.iter().filter(|key| !replaced(&key.name)) {
                        ui.selectable_value(&mut self.old, key.name.clone(), &key.name);
                    }
                })
                .response
        });
        if self.existing.as_ref() == Some(&self.old) {
            self.existing = None;
        }
        labelled(ui, "Replace it by", |ui| {
            ComboBox::from_id_salt("rotate-new")
                .selected_text(self.existing.as_deref().unwrap_or("A new key"))
                .width(field_width(ui))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.existing, None, "A new key");
                    for key in state.keys.iter().filter(|key| key.name != self.old) {
                        ui.selectable_value(&mut self.existing, Some(key.name.clone()), &key.name);
                    }
                })
                .response
        });
        if self.existing.is_some() {
            return;
        }
        text_field(ui, "Name of the new key", &mut self.name, "");
        let before = self.algorithm;
        labelled(ui, "Algorithm", |ui| {
            ComboBox::from_id_salt("rotate-algorithm")
                .selected_text(self.algorithm.label())
                .width(220.0)
                .show_ui(ui, |ui| {
                    for algorithm in SshAlgorithm::ALL {
                        let warning = new_keys::ssh_warning(*algorithm);
                        let label = algorithm_label(algorithm.label(), warning);
                        ui.selectable_value(&mut self.algorithm, *algorithm, label);
                    }
                })
                .response
        });
        // The name follows, unless the user chose another one.
        if before != self.algorithm && self.name == free_name(before, &state.keys) {
            self.name = free_name(self.algorithm, &state.keys);
        }
        let chosen = self.algorithm;
        algorithm_badges(
            ui,
            chosen.strength(),
            chosen.family(),
            chosen.brief(),
            chosen.note(),
        );
        algorithm_warning(ui, new_keys::ssh_warning(self.algorithm));
        self.passphrase.show(ui);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::run_for_test;
    use crate::gui::pages::Pages;
    use crate::gui::pages::testing::{open, wait};
    use egui::accesskit::Toggled;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT, Queryable};

    /// The page with two keys, one of which is being replaced by the other.
    fn page(dir: &tempfile::TempDir) -> Harness<'static, Pages> {
        let paths = Paths::below(dir.path());
        for name in ["id_old", "id_new"] {
            let words = ["ssh", "generate", name, "--algorithm", "ed25519"];
            let words = [&words[..], &["--no-passphrase"]].concat();
            run_for_test(&paths, &words).unwrap();
        }
        let successor = Successor::Existing("id_new".to_owned());
        start(&paths, "id_old", &successor).unwrap();
        let mut harness = open(Page::Health, paths);
        wait(&mut harness, |h| {
            h.query_by_label_contains("Check again").is_some()
        });
        harness
    }

    #[test]
    fn steps_say_in_words_whether_they_are_done() {
        let dir = tempfile::tempdir().unwrap();
        let harness = page(&dir);
        harness.get_by_label("Done: The new key id_new exists.");
        harness.get_by_label("Not done yet: Move the old key to the folder \"retired\".");
    }

    #[test]
    fn checked_parts_do_not_count_after_they_changed() {
        let parts = |text: &str| vec![text.to_owned()];
        let state = (parts("first"), BTreeMap::new());
        let mut harness = Harness::new_ui_state(
            |ui, (parts, checked)| {
                all_checked(ui, checked, "id_old", parts, "Checked".to_owned());
            },
            state,
        );
        harness.get_by_label("Checked").click();
        harness.run();
        let toggled = |h: &Harness<'_, _>| h.get_by_label("Checked").accesskit_node().toggled();
        assert_eq!(toggled(&harness), Some(Toggled::True));
        harness.state_mut().0 = parts("second");
        harness.run();
        assert_eq!(toggled(&harness), Some(Toggled::False));
    }

    #[test]
    fn page_and_dialog_stay_while_the_keys_are_read_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = page(&dir);
        let form = Form {
            old: "id_old".to_owned(),
            existing: None,
            name: "id_typed".to_owned(),
            algorithm: SshAlgorithm::Ed25519,
            passphrase: NewPassphrase::default(),
        };
        harness.state_mut().health.dialogs.open(form);
        harness.run_steps(3);
        for _ in 0..3 {
            harness.event(egui::Event::WindowFocused(true));
            harness.run_steps(1);
            assert!(harness.query_by_label("Name of the new key").is_some());
            assert!(harness.query_by_label_contains("Check again").is_some());
        }
    }
}
