//! Hosts from the configuration: connect, test and install keys.

mod setup;
mod tailnet;

use super::ssh_keys::SshKeys;
use super::{Page, Shared};
use crate::cli::ssh::{client, explain};
use crate::gui::commands::Intent;
use crate::gui::widgets::{card, page_header, primary_button, text_field};
use crate::gui::worker::Task;
use crate::rotation::user_files;
use egui::{ComboBox, RichText, Ui};
use egui_phosphor::regular as icon;
use km_ssh::config::{Scope, check_host_name};
use km_ssh::session::{Outcome, TestReport};
use std::collections::BTreeMap;
use std::ffi::OsString;

struct HostRow {
    name: String,
    target: String,
}

#[derive(Default)]
pub struct Hosts {
    rows: Option<Result<Vec<HostRow>, String>>,
    /// Whether to read the configuration again.
    is_outdated: bool,
    quick: String,
    /// Name of the key to install on a host.
    key: String,
    /// Whether that key is known to exist.
    key_exists: bool,
    tests: BTreeMap<String, Task<Result<TestReport, String>>>,
    tailnet: tailnet::Tailnet,
    /// The form for a host that is set up for the first time.
    setup: Option<setup::Setup>,
}

fn load(shared: &Shared) -> Result<Vec<HostRow>, String> {
    let mut rows = Vec::new();
    for file in user_files(&shared.paths).map_err(|e| e.to_string())? {
        for section in file.document.sections() {
            let Scope::Host(names) = &section.scope else {
                continue;
            };
            if section.scope.is_general() {
                continue;
            }
            for name in names {
                let user = section.get("User").map(|u| format!("{u}@"));
                let port = section.get("Port").map(|p| format!(":{p}"));
                let address = section.get("HostName").unwrap_or(name);
                rows.push(HostRow {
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
pub(super) fn in_terminal(shared: &mut Shared, arguments: &[&str]) {
    if !shared.may_open_windows {
        shared
            .notices
            .error("Opening a terminal is turned off here.");
        return;
    }
    let result = std::env::current_exe()
        .map_err(|e| e.to_string())
        .and_then(|program| {
            let mut command = vec![program.into_os_string()];
            command.extend(arguments.iter().map(OsString::from));
            km_platform::terminal::open(shared.settings.terminal.as_deref(), &command)
                .map_err(|e| e.to_string())
        });
    if let Err(error) = result {
        shared.notices.error(error);
    }
}

impl Hosts {
    pub const fn refresh(&mut self) {
        self.is_outdated = true;
        self.tailnet.refresh();
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared, keys: &mut SshKeys) {
        page_header(
            ui,
            "Hosts",
            "Sessions open in your terminal and use OpenSSH.",
        );
        let request = shared.take_request(Page::Hosts);
        let is_requested = request.is_some_and(|request| {
            if request.intent == Intent::AddHost {
                self.setup = Some(setup::Setup::new(None, &shared.paths));
                return false;
            }
            true
        });
        self.connect_card(ui, shared, is_requested);
        ui.add_space(4.0);

        let names = self.toolbar(ui, shared, keys);
        if std::mem::take(&mut self.is_outdated) {
            self.rows = None;
        }
        let rows = self.rows.take().unwrap_or_else(|| load(shared));
        match &rows {
            Err(error) => {
                ui.label(error);
            }
            Ok(rows) if rows.is_empty() => {
                card(ui, "No hosts yet", |ui| {
                    ui.label("Choose Add host to set up a server. It does not have to be in your SSH configuration.");
                });
            }
            Ok(rows) => {
                for row in rows {
                    card(ui, &row.name, |ui| self.host(ui, row, shared));
                }
            }
        }
        self.rows = Some(rows);
        self.tailnet(ui, shared);
        self.setup(ui, shared, &names);
    }

    /// Connects to a host that need not be in the configuration.
    fn connect_card(&mut self, ui: &mut Ui, shared: &mut Shared, is_requested: bool) {
        card(ui, "Connect", |ui| {
            let field = text_field(
                ui,
                "Host or user@host",
                &mut self.quick,
                "me@server.example.org",
            );
            if is_requested {
                field.request_focus();
            }
            let ready = check_host_name(self.quick.trim()).is_ok();
            ui.horizontal_wrapped(|ui| {
                if primary_button(ui, format!("{}  Connect", icon::TERMINAL_WINDOW), ready) {
                    connect(shared, self.quick.trim());
                }
                if ui.add_enabled(ready, egui::Button::new("Test")).clicked() {
                    self.start_test(ui, shared, self.quick.trim().to_owned());
                }
                self.key_buttons(ui, self.quick.trim(), ready, shared);
            });
            let host = self.quick.trim().to_owned();
            self.test_result(ui, &host);
        });
    }

    /// Returns the names of the keys that can be installed.
    fn toolbar(&mut self, ui: &mut Ui, shared: &mut Shared, keys: &mut SshKeys) -> Vec<String> {
        let mut names = Vec::new();
        ui.horizontal_wrapped(|ui| {
            if ui
                .button(format!("{}  Add host", icon::PLUS))
                .on_hover_text("Set up a server for the first time")
                .clicked()
            {
                self.setup = Some(setup::Setup::new(None, &shared.paths));
            }
            if ui
                .button(format!("{}  Refresh", icon::ARROWS_CLOCKWISE))
                .clicked()
            {
                self.refresh();
            }
            if ui
                .button(format!("{}  Edit hosts", icon::PENCIL_SIMPLE))
                .clicked()
            {
                shared.requested = Some(Page::SshConfig);
            }
            names = keys
                .loaded(ui, shared)
                .iter()
                .map(|k| k.name.clone())
                .collect();
            if let Some(key) = shared.key_for_host.take() {
                self.key = key;
            }
            // While the list is being read, the choice must not change.
            if !names.is_empty() && !names.contains(&self.key) {
                self.key = names.first().cloned().unwrap_or_default();
            }
            self.key_exists = names.contains(&self.key);
            if !names.is_empty() {
                let caption = ui.label("Key to install");
                ComboBox::from_id_salt("deploy-key")
                    .selected_text(&self.key)
                    .show_ui(ui, |ui| {
                        for name in &names {
                            ui.selectable_value(&mut self.key, name.clone(), name);
                        }
                    })
                    .response
                    .labelled_by(caption.id);
            }
        });
        names
    }

    fn host(&mut self, ui: &mut Ui, row: &HostRow, shared: &mut Shared) {
        ui.label(RichText::new(&row.target).weak());
        ui.horizontal_wrapped(|ui| {
            if ui
                .button(format!("{}  Connect", icon::TERMINAL_WINDOW))
                .clicked()
            {
                connect(shared, &row.name);
            }
            if ui.button(format!("{}  Test", icon::PULSE)).clicked() {
                self.start_test(ui, shared, row.name.clone());
            }
            self.key_buttons(ui, &row.name, true, shared);
        });
        self.test_result(ui, &row.name);
    }

    /// Buttons that install the chosen key on a host.
    fn key_buttons(&self, ui: &mut Ui, host: &str, ready: bool, shared: &mut Shared) {
        let ready = ready && self.key_exists;
        let install = egui::Button::new(format!("{}  Install key", icon::KEY));
        if ui
            .add_enabled(ready, install)
            .on_hover_text(format!("Allow {} to log in to this account", self.key))
            .clicked()
        {
            install_key(shared, &self.key, host, None, false);
        }
        let both_ways = egui::Button::new(format!("{}  Set up both ways", icon::ARROWS_LEFT_RIGHT));
        if ui
            .add_enabled(ready, both_ways)
            .on_hover_text(format!(
                "Install {}, and let your account there log in to this computer",
                self.key
            ))
            .clicked()
        {
            install_key(shared, &self.key, host, None, true);
        }
    }

    fn start_test(&mut self, ui: &Ui, shared: &Shared, host: String) {
        let client = client(&shared.paths);
        let name = host.clone();
        let task = Task::spawn(ui.ctx(), move || {
            client.test(&host).map_err(|e| e.to_string())
        });
        self.tests.insert(name, task);
    }

    fn test_result(&mut self, ui: &mut Ui, host: &str) {
        let Some(task) = self.tests.get_mut(host) else {
            return;
        };
        task.poll();
        match task {
            Task::Running(_) => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Testing the connection");
                });
            }
            Task::Failed => {
                ui.label("The test failed unexpectedly.");
            }
            Task::Done(Err(error)) => {
                ui.label(error.as_str());
            }
            Task::Done(Ok(report)) => {
                ui.label(explain(report.outcome));
                if let Some(kex) = &report.key_exchange {
                    let kind = if report.is_quantum_safe() == Some(true) {
                        "post-quantum"
                    } else {
                        "not post-quantum"
                    };
                    ui.label(RichText::new(format!("Key exchange: {kex} ({kind})")).weak());
                }
                if report.outcome != Outcome::Success && !report.messages.is_empty() {
                    ui.label(RichText::new(&report.messages).monospace());
                }
            }
        }
    }
}

fn connect(shared: &mut Shared, host: &str) {
    in_terminal(shared, &["ssh", "host", "connect", "--wait-on-error", host]);
}

/// Installs a key on a host, and if wanted, lets the host log in here too.
fn install_key(shared: &mut Shared, key: &str, host: &str, port: Option<u16>, both_ways: bool) {
    let port = port.map(|port| port.to_string());
    let mut arguments = vec!["ssh", "host", "deploy-key", "--wait"];
    if both_ways {
        arguments.push("--both-ways");
    }
    if let Some(port) = &port {
        arguments.extend(["--port", port]);
    }
    arguments.extend(["--key", key, host]);
    in_terminal(shared, &arguments);
}
