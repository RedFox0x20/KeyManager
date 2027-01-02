//! Hosts from the configuration: connect, test and install keys.

mod access;
mod connect;
mod host_key;
mod install;
mod remove;
mod setup;
mod tailnet;

use self::install::Direction;
use super::ssh_keys::SshKeys;
use super::{Page, Shared};
use crate::cli::ssh::{client, explain};
use crate::gui::browser::{Badge, Browser, Entry, Group, Place, card_actions, line, view_switch};
use crate::gui::commands::Intent;
use crate::gui::dialogs::Dialogs;
use crate::gui::facts::facts;
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    badge, callout, card, description, description_text, item_title, name_for_screen_readers,
    page_header, primary_button, search_field, section_gap, symbol_button, working,
};
use crate::gui::worker::Task;
use crate::messages::printable;
use crate::prompt::asking_for_test;
use crate::rotation::user_files;
use egui::{Align, Layout, RichText, ScrollArea, TextEdit, Ui};
use egui_phosphor::regular as icon;
use km_platform::paths::Paths;
use km_ssh::config::{Scope, check_host_name};
use km_ssh::session::{Outcome, SessionError, TestReport};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

/// Most hosts that the dashboard shows.
const OVERVIEW: usize = 8;

/// A host from the configuration.
struct HostRow {
    id: String,
    name: String,
    target: String,
    /// What else the configuration says, with a name for it.
    about: Vec<(&'static str, String)>,
    /// Key files that the configuration names and that do not exist any more.
    missing_keys: Vec<PathBuf>,
    /// The file with its section.
    file: PathBuf,
    /// Whether that section can be removed without changing another host.
    can_remove: bool,
}

/// Identifies a host in the list. `earlier` counts those before it that have the
/// same name.
fn host_id(name: &str, earlier: usize) -> String {
    format!("host {earlier} {name}")
}

#[derive(Default)]
pub struct Hosts {
    /// The list that was read last. It stays visible while it is read again.
    rows: Option<Result<Vec<HostRow>, String>>,
    loading: Option<Task<Result<Vec<HostRow>, String>>>,
    /// The entry to select once the list is there.
    wanted: Option<String>,
    /// Whether to read the configuration again.
    is_outdated: bool,
    browser: Browser,
    search: String,
    /// A host to connect to that need not be in the configuration.
    quick: String,
    /// Names of the keys that can be installed, or why they cannot be read.
    keys: Option<Result<Vec<String>, String>>,
    /// Name of the key to install on a host.
    key: String,
    /// Whether the user came with that key, and still has to choose a host.
    wants_host: bool,
    tests: BTreeMap<String, Task<Result<TestReport, String>>>,
    tailnet: tailnet::Tailnet,
    dialogs: Dialogs<host_key::Forget>,
    removals: Dialogs<remove::Remove>,
    sessions: connect::Sessions,
    access: Dialogs<access::Manage>,
    /// The form for a host that is set up for the first time.
    setup: Option<setup::Setup>,
    /// The dialog that installs a key.
    install: Option<install::Install>,
    outcome: Option<install::Outcome>,
}

fn load(paths: &Paths) -> Result<Vec<HostRow>, String> {
    let mut rows: Vec<HostRow> = Vec::new();
    for file in user_files(paths).map_err(|e| e.to_string())? {
        for section in file.document.sections() {
            let Scope::Host(names) = &section.scope else {
                continue;
            };
            if section.scope.is_general() {
                continue;
            }
            let missing_keys = section.missing_keys();
            for name in names {
                let user = section.get("User").map(|u| format!("{u}@"));
                let port = section.get("Port").map(|p| format!(":{p}"));
                let address = section.get("HostName").unwrap_or(name);
                let earlier = rows.iter().filter(|row| row.name == *name).count();
                let about = [("Key", "IdentityFile"), ("Through", "ProxyJump")];
                let about = about.into_iter().filter_map(|(title, option)| {
                    let value = section.get(option)?;
                    Some((title, printable(value)))
                });
                rows.push(HostRow {
                    about: about.collect(),
                    missing_keys: missing_keys.clone(),
                    file: file.path.clone(),
                    can_remove: file.document.host(name).as_ref() == Some(&section),
                    id: host_id(name, earlier),
                    target: [user.as_deref(), Some(address), port.as_deref()]
                        .into_iter()
                        .flatten()
                        .collect(),
                    name: name.clone(),
                });
            }
        }
    }
    Ok(rows)
}

/// Runs one of our own commands in a terminal, where it can ask for passwords.
/// The user hears of it if that fails.
pub(super) fn in_terminal(shared: &mut Shared, arguments: &[&str]) {
    if let Err(error) = open_terminal(shared, arguments) {
        shared.notices.error(error);
    }
}

fn open_terminal(shared: &Shared, arguments: &[impl AsRef<OsStr>]) -> Result<(), String> {
    if !shared.may_open_windows {
        return Err("Opening a terminal is turned off here.".to_owned());
    }
    let program = crate::program::path().map_err(|e| e.to_string())?;
    let mut command = vec![program.as_os_str().to_owned()];
    command.extend(arguments.iter().map(OsString::from));
    km_platform::terminal::open(shared.settings.terminal.as_deref(), &command)
        .map_err(|e| e.to_string())
}

impl Hosts {
    /// Reads the configuration again the next time it is shown.
    pub const fn reread(&mut self) {
        self.is_outdated = true;
    }

    pub fn refresh(&mut self) {
        self.reread();
        self.wants_host = false;
        self.tailnet.refresh();
        self.forget_tests();
    }

    /// Drops the results of tests, because the servers may have changed since.
    fn forget_tests(&mut self) {
        self.tests
            .retain(|_, test| matches!(test, Task::Running(_)));
    }

    /// Takes the results of work that has ended.
    pub fn collect(&mut self, shared: &mut Shared) {
        if self.dialogs.collect(&mut shared.notices) {
            self.forget_tests();
        }
        self.access.collect(&mut shared.notices);
        self.sessions.collect(&mut shared.notices);
        if self.removals.collect(&mut shared.notices) {
            self.is_outdated = true;
        }
    }

    /// Reads the configuration in the background.
    fn load_rows(&mut self, ui: &Ui, shared: &Shared) {
        if std::mem::take(&mut self.is_outdated) || self.rows.is_none() && self.loading.is_none() {
            let paths = shared.paths.clone();
            self.loading = Some(Task::spawn(ui.ctx(), move || load(&paths)));
        }
        let Some(mut task) = self.loading.take() else {
            return;
        };
        task.poll();
        self.rows = Some(match task {
            Task::Running(_) => {
                self.loading = Some(task);
                return;
            }
            Task::Done(rows) => rows,
            Task::Failed => Err("The configuration could not be read.".to_owned()),
        });
        if let Some(id) = self.wanted.take() {
            self.browser.find(id);
        }
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared, keys: &mut SshKeys) {
        page_header(ui, "Hosts", "Sessions open in your terminal.");
        let request = shared.take_request(Page::Hosts);
        let is_requested = request.is_some_and(|request| {
            if request.intent == Intent::AddHost {
                self.setup = Some(setup::Setup::new(None, self.brought_key(), shared));
                return false;
            }
            true
        });
        self.update_keys(ui, shared, keys);
        self.tailnet.poll(ui, shared);
        self.toolbar(ui, shared);
        self.quick_line(ui, shared, is_requested);
        if self.wants_host {
            let text = format!("Choose a host to install {} there, or add one.", self.key);
            callout(ui, Tone::Info, &text);
        }
        self.load_rows(ui, shared);
        self.hosts(ui, shared);
        self.setup(ui, shared, keys);
        self.install_dialog(ui, shared);
        self.outcome_dialog(ui);
        host_key::dialog(ui, &mut self.dialogs, shared);
        remove::dialog(ui, &mut self.removals, shared);
        access::dialog(ui, &mut self.access, shared);
        self.connect_dialog(ui, shared);
    }

    /// The card on the dashboard: the first hosts, each with a button to connect.
    pub fn overview(&mut self, ui: &mut Ui, shared: &mut Shared) {
        self.load_rows(ui, shared);
        let rows = match &self.rows {
            None => {
                working(ui, "Reading the SSH configuration");
                return;
            }
            Some(Err(error)) => {
                callout(ui, Tone::Error, error);
                return;
            }
            Some(Ok(rows)) => rows,
        };
        for row in rows.iter().take(OVERVIEW) {
            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                let button = ui.button("Connect");
                name_for_screen_readers(&button, &format!("Connect to {}", row.name));
                if button.clicked() {
                    self.sessions.ask(ui, &row.name, &shared.paths);
                }
                ui.with_layout(Layout::top_down(Align::Min), |ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.horizontal_wrapped(|ui| {
                        item_title(ui, printable(&row.name));
                        if let Some(text) = missing_key_text(&row.missing_keys) {
                            badge(ui, Tone::Warning, "Key missing").on_hover_text(text);
                        }
                    });
                    description(ui, printable(&row.target));
                });
            });
        }
        if rows.is_empty() {
            description(ui, "You have not added any hosts yet.");
            if ui.button(format!("{}  Add host", icon::PLUS)).clicked() {
                shared.start(Intent::AddHost, None);
            }
        } else if rows.len() > OVERVIEW && ui.button(format!("Show all ({})", rows.len())).clicked()
        {
            shared.requested = Some(Page::Hosts);
        }
    }

    /// The dialog behind *Connect*.
    pub fn connect_dialog(&mut self, ui: &Ui, shared: &Shared) {
        self.sessions.dialog(ui, shared);
    }

    /// The key with which the user came here to install it.
    fn brought_key(&self) -> Option<String> {
        self.wants_host.then(|| self.key.clone())
    }

    /// Finds out which keys there are, and keeps the choice valid.
    fn update_keys(&mut self, ui: &Ui, shared: &mut Shared, keys: &mut SshKeys) {
        if let Some(key) = shared.key_for_host.take() {
            self.key = key;
            self.wants_host = true;
        }
        let names = |keys: &[km_ssh::store::KeyEntry]| -> Vec<_> {
            keys.iter().map(|key| key.name.clone()).collect()
        };
        let listed = keys.listed(ui, shared);
        self.keys = listed.map(|keys| keys.map(names).map_err(str::to_owned));
        // While the list is being read, the choice must not change.
        if let Some(Ok(names)) = &self.keys
            && !names.contains(&self.key)
        {
            self.key = names.first().cloned().unwrap_or_default();
        }
    }

    fn toolbar(&mut self, ui: &mut Ui, shared: &mut Shared) {
        ui.horizontal_wrapped(|ui| {
            if primary_button(ui, format!("{}  Add host", icon::PLUS), true) {
                self.setup = Some(setup::Setup::new(None, self.brought_key(), shared));
            }
            if ui
                .button(format!("{}  Edit hosts", icon::PENCIL_SIMPLE))
                .on_hover_text("Opens your SSH configuration")
                .clicked()
            {
                shared.requested = Some(Page::SshConfig);
            }
            if ui
                .button(format!("{}  Refresh", icon::ARROWS_CLOCKWISE))
                .clicked()
            {
                self.refresh();
            }
            search_field(ui, &mut self.search);
            view_switch(ui, &mut shared.settings.lists.view);
            self.tailnet.toolbar(ui);
        });
    }

    /// Connects to a host that need not be in the configuration.
    fn quick_line(&mut self, ui: &mut Ui, shared: &mut Shared, is_requested: bool) {
        ui.horizontal_wrapped(|ui| {
            // Leaves space for the buttons, so that they stay on the same line.
            let width = (ui.available_width() - 180.0).clamp(120.0, 260.0);
            let field = TextEdit::singleline(&mut self.quick)
                .prefix(icon::TERMINAL_WINDOW)
                .hint_text("Connect to user@host")
                .desired_width(width);
            let field = ui.add(field);
            name_for_screen_readers(&field, "Host or user@host");
            if is_requested {
                field.request_focus();
            }
            let host = self.quick.trim().to_owned();
            let ready = check_host_name(&host).is_ok();
            if ui
                .add_enabled(ready, egui::Button::new("Connect"))
                .clicked()
            {
                self.sessions.ask(ui, &host, &shared.paths);
            }
            if ui.add_enabled(ready, egui::Button::new("Test")).clicked() {
                self.start_test(ui, shared, host);
            }
        });
        let host = self.quick.trim().to_owned();
        self.test_result(ui, &host, Place::Details, shared);
    }

    /// The list, with the details of one host.
    fn hosts(&mut self, ui: &mut Ui, shared: &mut Shared) {
        self.tailnet.problems(ui);
        if let Some(Err(error)) = &self.rows {
            callout(ui, Tone::Error, error);
        }
        let search = self.search.trim().to_lowercase();
        let groups = [
            Group {
                title: "Configured".to_owned(),
                entries: self.configured(&search),
            },
            Group {
                title: "Tailscale".to_owned(),
                entries: self.tailnet.entries(&search),
            },
        ];
        if groups.iter().all(|group| group.entries.is_empty()) {
            if !search.is_empty() {
                description(ui, "No host matches the search.");
            } else if matches!(self.rows, Some(Ok(_))) {
                card(ui, "No hosts yet", |ui| {
                    ui.label("Add a host to set up a server and install a key there.");
                });
            } else if self.rows.is_none() {
                working(ui, "Reading the SSH configuration");
            }
            return;
        }
        let view = shared.settings.lists.view;
        // Taken out, since the buttons change the other parts of the page.
        let mut browser = std::mem::take(&mut self.browser);
        let (rows, listed) = (self.rows.take(), self.tailnet.listed.take());
        let hosts = rows.iter().flatten().flatten();
        let devices = listed.iter().flatten().flat_map(|listed| &listed.rows);
        browser.show(ui, view, &groups, |ui, id, place| {
            let host = hosts.clone().find(|row| row.id == id);
            let device = devices.clone().find(|row| row.id == id);
            match (place, host, device) {
                (Place::Card, Some(row), _) => self.host_card(ui, row, shared),
                (Place::Card, None, Some(row)) => self.device_card(ui, row, shared),
                (Place::Row, Some(row), _) => self.host_row(ui, row, shared),
                (Place::Row, None, Some(row)) => self.device_row(ui, row, shared),
                (Place::Details, Some(row), _) => self.host(ui, row, shared),
                (Place::Details, None, Some(row)) => self.device(ui, row, shared),
                (_, None, None) => {}
            }
        });
        self.browser = browser;
        self.rows = rows;
        self.tailnet.listed = listed;
    }

    /// The hosts from the configuration that match a search.
    fn configured(&self, search: &str) -> Vec<Entry> {
        let rows = self.rows.iter().flatten().flatten();
        rows.filter(|row| {
            [&row.name, &row.target]
                .iter()
                .any(|text| text.to_lowercase().contains(search))
        })
        .map(|row| Entry {
            id: row.id.clone(),
            title: row.name.clone(),
            subtitle: row.target.clone(),
            badges: missing_key_text(&row.missing_keys)
                .map(|text| Badge::new(Tone::Warning, "Key missing", text))
                .into_iter()
                .collect(),
        })
        .collect()
    }

    /// Everything about a host that its title and badges do not tell.
    fn host_row(&mut self, ui: &mut Ui, row: &HostRow, shared: &mut Shared) {
        about_host(ui, row);
        card_actions(ui, |ui| {
            self.connect_buttons(ui, &row.name, true, shared);
            self.key_buttons(ui, &row.name, shared);
            self.manage_button(ui, &row.name, true, shared);
            self.remove_button(ui, row);
        });
        self.test_result(ui, &row.name, Place::Row, shared);
    }

    fn host(&mut self, ui: &mut Ui, row: &HostRow, shared: &mut Shared) {
        description(ui, &row.target);
        about_host(ui, row);
        ui.horizontal_wrapped(|ui| {
            self.connect_buttons(ui, &row.name, true, shared);
            self.manage_button(ui, &row.name, true, shared);
            self.remove_button(ui, row);
        });
        self.test_result(ui, &row.name, Place::Details, shared);
        self.key_section(ui, &row.name, shared);
    }

    fn host_card(&mut self, ui: &mut Ui, row: &HostRow, shared: &mut Shared) {
        for (title, value) in &row.about {
            line(ui, description_text(format!("{title}: {value}")));
        }
        card_actions(ui, |ui| {
            self.connect_buttons(ui, &row.name, true, shared);
            self.key_buttons(ui, &row.name, shared);
            self.manage_button(ui, &row.name, true, shared);
            if !row.missing_keys.is_empty() {
                self.remove_button(ui, row);
            }
        });
        self.test_result(ui, &row.name, Place::Card, shared);
    }

    fn manage_button(&mut self, ui: &mut Ui, host: &str, ready: bool, shared: &Shared) {
        if symbol_button(ui, ready, icon::LIST_CHECKS, "Manage keys")
            .on_hover_text("Shows which keys can log in there, and removes them")
            .clicked()
        {
            self.access
                .open(access::Manage::new(ui, host, &shared.paths));
        }
    }

    fn remove_button(&mut self, ui: &mut Ui, row: &HostRow) {
        let button = egui::Button::new(format!("{}  Remove host", icon::TRASH));
        if ui
            .add_enabled(row.can_remove, button)
            .on_hover_text("Shows first what is removed from your SSH configuration")
            .on_disabled_hover_text(
                "Other hosts have the same section, or the same name. Use Edit hosts instead.",
            )
            .clicked()
        {
            self.removals
                .open(remove::Remove::new(ui, &row.name, &row.file));
        }
    }

    /// Buttons that open the dialog to install a key on a host.
    fn key_buttons(&mut self, ui: &mut Ui, host: &str, shared: &Shared) {
        if !matches!(&self.keys, Some(Ok(names)) if !names.is_empty()) {
            return;
        }
        let install = ui
            .button(format!("{}  Install key", icon::KEY))
            .on_hover_text("Allow one of your keys to log in to this account")
            .clicked();
        let both_ways = ui
            .button(format!("{}  Both ways", icon::ARROWS_LEFT_RIGHT))
            .on_hover_text(
                "Install a key, and let your account there log in to this computer with its own key",
            )
            .clicked();
        if install || both_ways {
            self.wants_host = false;
            let direction = if both_ways {
                Direction::Both
            } else {
                Direction::ToHost
            };
            // The user may have come here with a key.
            self.install = Some(install::Install::new(host, &self.key, direction, shared));
        }
    }

    fn connect_buttons(&mut self, ui: &mut Ui, host: &str, ready: bool, shared: &mut Shared) {
        if primary_button(ui, format!("{}  Connect", icon::TERMINAL_WINDOW), ready) {
            self.sessions.ask(ui, host, &shared.paths);
        }
        let test = egui::Button::new(format!("{}  Test", icon::PULSE));
        if ui
            .add_enabled(ready, test)
            .on_hover_text("Tries to log in with your keys")
            .clicked()
        {
            self.start_test(ui, shared, host.to_owned());
        }
    }

    /// Lets the user choose a key and install it on a host.
    fn key_section(&mut self, ui: &mut Ui, host: &str, shared: &mut Shared) {
        section_gap(ui);
        item_title(ui, "Log in with a key");
        let names = match &self.keys {
            None => {
                working(ui, "Reading your keys");
                return;
            }
            Some(Err(error)) => {
                callout(ui, Tone::Error, error);
                return;
            }
            Some(Ok(names)) => names,
        };
        if names.is_empty() {
            description(ui, "You have no SSH keys yet.");
            if ui.button(format!("{}  New key", icon::PLUS)).clicked() {
                shared.start(Intent::NewSshKey, None);
            }
            return;
        }
        ui.horizontal_wrapped(|ui| self.key_buttons(ui, host, shared));
    }

    fn start_test(&mut self, ui: &Ui, shared: &Shared, host: String) {
        let client = client(&shared.paths);
        let name = host.clone();
        let test = move || {
            let report = client.test(&host)?;
            // A key that is locked needs its passphrase, or else this is no test.
            match asking_for_test(&host).filter(|_| report.outcome == Outcome::NeedsAnswer) {
                Some(place) => client.test_asking(&host, &place),
                None => Ok(report),
            }
        };
        let task = Task::spawn(ui.ctx(), move || {
            test().map_err(|error: SessionError| error.to_string())
        });
        self.tests.insert(name, task);
    }

    fn test_result(&mut self, ui: &mut Ui, host: &str, place: Place, shared: &Shared) {
        let Some(task) = self.tests.get_mut(host) else {
            return;
        };
        task.poll();
        match task {
            Task::Running(_) => {
                working(ui, "Testing the connection");
            }
            Task::Failed => callout(ui, Tone::Error, "The test failed unexpectedly."),
            Task::Done(Err(error)) => callout(ui, Tone::Error, error),
            Task::Done(Ok(report)) => {
                if show_report(ui, report, place) {
                    let key = report.host_key.clone();
                    let forget = host_key::Forget::new(ui, host, key, &shared.paths);
                    self.dialogs.open(forget);
                }
            }
        }
    }
}

fn about_host(ui: &mut Ui, row: &HostRow) {
    facts(ui, row.about.iter().cloned());
    if let Some(text) = missing_key_text(&row.missing_keys) {
        let advice = "Choose another key with Edit hosts, or remove the host.";
        callout(ui, Tone::Warning, &format!("{text} {advice}"));
    }
}

/// Says which key files of a host do not exist any more, if any.
fn missing_key_text(files: &[PathBuf]) -> Option<String> {
    let names: Vec<_> = files
        .iter()
        .map(|file| printable(&file.display().to_string()))
        .collect();
    match names.as_slice() {
        [] => None,
        [name] => Some(format!("The key file {name} no longer exists.")),
        names => Some(format!(
            "These key files no longer exist: {}.",
            names.join(", ")
        )),
    }
}

/// Shows the result of a test. The messages of `ssh` are only in the details. Returns
/// whether the user wants to forget the old key of the server.
fn show_report(ui: &mut Ui, report: &TestReport, place: Place) -> bool {
    let mut forget = false;
    match report.outcome {
        Outcome::Success => callout(ui, Tone::Good, "Logging in works."),
        Outcome::NeedsAnswer => callout(ui, Tone::Info, explain(report.outcome)),
        Outcome::AuthenticationFailed => {
            callout(ui, Tone::Warning, "The server accepts none of your keys.");
        }
        Outcome::Unreachable => callout(ui, Tone::Error, "The server cannot be reached."),
        Outcome::HostKeyProblem => forget = host_key::problem(ui, report),
    }
    if let Some(kex) = &report.key_exchange {
        let kind = if report.is_quantum_safe() == Some(true) {
            "post-quantum"
        } else {
            "not post-quantum"
        };
        description(ui, format!("Key exchange: {kex} ({kind})"));
    }
    let has_messages = report.outcome != Outcome::Success && !report.messages.is_empty();
    if has_messages && place != Place::Card {
        // Long messages must leave space for the list.
        ScrollArea::vertical()
            .id_salt("messages")
            .max_height(120.0)
            .show(ui, |ui| {
                ui.label(RichText::new(&report.messages).monospace());
            });
    }
    forget
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::pages::Pages;
    use crate::gui::pages::testing::{open, wait};
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use km_ssh::session::HostKeyIssue;

    const NEW_KEY: &str = "SHA256:now";

    /// Shows the page with one host, for which a test found this.
    fn page(paths: &Paths, issue: HostKeyIssue) -> Harness<'static, Pages> {
        let mut harness = open(Page::Hosts, paths.clone());
        harness.state_mut().shared.tailscale = None;
        wait(&mut harness, |h| shows(h, "web"));
        let report = TestReport {
            outcome: Outcome::HostKeyProblem,
            key_exchange: None,
            messages: String::new(),
            accepted: km_ssh::session::Accepted::default(),
            host_key_issue: Some(issue),
            host_key: Some(NEW_KEY.to_owned()),
        };
        let hosts = &mut harness.state_mut().hosts;
        hosts.tests.insert("web".to_owned(), Task::Done(Ok(report)));
        harness.run_steps(3);
        harness
    }

    fn shows(harness: &Harness<'_, Pages>, text: &str) -> bool {
        harness.query_all_by_label_contains(text).next().is_some()
    }

    /// A home with the host `web`, whose keys OpenSSH remembers in a file of its own.
    fn home() -> (tempfile::TempDir, Paths, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        std::fs::create_dir(paths.ssh()).unwrap();
        let known = paths.ssh().join("known");
        let config = format!(
            "Host web\n  HostName web.example.org\n  GlobalKnownHostsFile none\n  \
             UserKnownHostsFile {}\n",
            known.display()
        );
        std::fs::write(paths.ssh_config(), config).unwrap();
        (dir, paths, known)
    }

    #[test]
    fn kinds_of_problems_with_the_key_of_a_server_are_told_apart() {
        let (_dir, paths, _) = home();
        for (issue, text, can_forget) in [
            (HostKeyIssue::New, "You have not connected", false),
            (HostKeyIssue::Changed, "another key than before", true),
            (HostKeyIssue::Revoked, "was revoked", false),
            (HostKeyIssue::OnTheWay, "on the way to this one", false),
        ] {
            let harness = page(&paths, issue);
            assert!(shows(&harness, text), "{issue:?}");
            assert!(shows(&harness, NEW_KEY), "{issue:?}");
            assert_eq!(shows(&harness, "Forget the old key"), can_forget);
        }
    }

    #[test]
    fn locked_key_is_not_called_rejected() {
        let (_dir, paths, _) = home();
        let mut harness = page(&paths, HostKeyIssue::New);
        let report = TestReport {
            outcome: Outcome::NeedsAnswer,
            key_exchange: None,
            messages: "Permission denied (publickey).".to_owned(),
            accepted: km_ssh::session::Accepted::default(),
            host_key_issue: None,
            host_key: None,
        };
        let tests = &mut harness.state_mut().hosts.tests;
        tests.insert("web".to_owned(), Task::Done(Ok(report)));
        harness.run_steps(3);
        assert!(shows(&harness, "The server accepts your key"));
        assert!(!shows(&harness, "none of your keys"));
    }

    #[test]
    fn old_key_of_a_server_is_forgotten_after_a_question() {
        if !km_testkit::have_tools(&["ssh", "ssh-keygen"]) {
            return;
        }
        let (_dir, paths, known) = home();
        let algorithm = km_core::algorithm::SshAlgorithm::Ed25519;
        let key = km_ssh::key::generate(algorithm, "", None).unwrap();
        let key = key.public_key().to_openssh().unwrap();
        let line = format!("web.example.org {key}\n");
        std::fs::write(&known, format!("{line}other.example.org {key}\n")).unwrap();
        let mut harness = page(&paths, HostKeyIssue::Changed);
        harness.get_by_label_contains("Forget the old key").click();
        wait(&mut harness, |h| shows(h, "Remembered keys"));
        harness.get_by_label("Forget the key").click();
        wait(&mut harness, |h| shows(h, "Forgot the old key of web"));
        let left = std::fs::read_to_string(&known).unwrap();
        assert_eq!(left, format!("other.example.org {key}\n"));
        // The result of the test was about the old key.
        assert!(!shows(&harness, "another key than before"));
    }

    #[test]
    fn host_whose_key_is_gone_is_marked_and_can_be_removed() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let key = paths.ssh().join("id_web");
        let store = km_ssh::store::KeyStore::new(paths.ssh());
        let algorithm = km_core::algorithm::SshAlgorithm::Ed25519;
        store.generate("id_web", algorithm, "", None).unwrap();
        let other = "Host other\n  User me\n";
        let config = format!(
            "# Old server\nHost web\n  IdentityFile \"{}\"\n\n{other}",
            key.display()
        );
        std::fs::write(paths.ssh_config(), &config).unwrap();
        let mut harness = open(Page::Hosts, paths.clone());
        harness.state_mut().shared.tailscale = None;
        wait(&mut harness, |h| shows(h, "web"));
        assert!(!shows(&harness, "Key missing"));

        // As with `rm`, without this program.
        std::fs::remove_file(&key).unwrap();
        std::fs::remove_file(key.with_extension("pub")).unwrap();
        harness.state_mut().opened(Page::Hosts);
        wait(&mut harness, |h| shows(h, "Key missing"));
        let buttons = harness.query_all_by_label_contains("  Remove host");
        buttons.into_iter().next().unwrap().click();
        wait(&mut harness, |h| shows(h, "# Old server"));
        // Nothing happens before the answer.
        let read = || std::fs::read_to_string(paths.ssh_config()).unwrap();
        assert_eq!(read(), config);
        harness.get_by_label("Remove host").click();
        wait(&mut harness, |h| shows(h, "Removed web."));
        assert_eq!(read(), other);
        wait(&mut harness, |h| !shows(h, "Key missing"));
        assert!(shows(&harness, "other"));
        assert!(paths.ssh().join("backups").is_dir());
    }

    #[test]
    fn host_that_shares_its_section_is_not_removed_alone() {
        let (_dir, paths, _) = home();
        let config = "Host web\nHost a b\nHost web\n  User me\n";
        std::fs::write(paths.ssh_config(), config).unwrap();
        let rows = load(&paths).unwrap();
        let removable: Vec<_> = rows
            .iter()
            .map(|row| (row.name.as_str(), row.can_remove))
            .collect();
        let expected = [("web", true), ("a", false), ("b", false), ("web", false)];
        assert_eq!(removable, expected);
    }

    #[test]
    fn list_is_read_again_without_disappearing_and_old_results_go() {
        let (_dir, paths, _) = home();
        let mut harness = page(&paths, HostKeyIssue::Revoked);
        std::fs::write(paths.ssh_config(), "Host web\nHost new\n").unwrap();
        harness.state_mut().opened(Page::Hosts);
        harness.run_steps(1);
        assert!(shows(&harness, "web"));
        assert!(!shows(&harness, "was revoked"));
        wait(&mut harness, |h| shows(h, "new"));
    }
}
