//! First steps, often used actions, and an overview of the system.

use super::{Page, Pages, Shared};
use crate::activity::{BACKED_UP, INSTALLED_SSH_KEY};
use crate::gui::commands::{Command, Intent};
use crate::gui::widgets::{hideable_card, page_header, strength_badge};
use crate::gui::worker::Task;
use egui::{Grid, RichText, Ui};
use egui_phosphor::regular as icon;
use km_agent::git::Scope;
use km_core::activity::Log;
use km_core::algorithm::Strength;
use km_platform::paths::Paths;
use km_platform::tools::{self, Tool};
use km_ssh::store::PrivatePart;

/// Cards of the dashboard: the identifier in the settings, and the title.
pub const CARDS: [(&str, &str); 4] = [
    ("first-steps", "First steps"),
    ("actions", "Often used"),
    ("defaults", "Defaults for new keys"),
    ("system", "System"),
];

/// What the user has set up already.
// A user can take these steps in any order, so every combination is valid.
#[expect(clippy::struct_excessive_bools, reason = "independent facts")]
pub struct Progress {
    ssh_key: bool,
    pgp_key: bool,
    git: bool,
    installed: bool,
    backup: bool,
}

impl Progress {
    /// Reads it from the files. Slow, because it asks git.
    fn read(paths: &Paths) -> Self {
        let own_ssh = |key: &km_ssh::store::KeyEntry| {
            key.private != PrivatePart::Missing && crate::own::is_own_ssh(paths, &key.fingerprint)
        };
        let own_pgp = |key: &km_pgp::store::KeyEntry| key.own;
        let ssh = km_ssh::store::KeyStore::new(paths.ssh()).list();
        let pgp = km_pgp::store::KeyStore::new(paths.openpgp()).list();
        let git = crate::signing_setup::git(paths).current(&Scope::Global);
        // The log is the only place that may know about these. It can be off.
        let log = Log::new(paths.activity_log()).entries().unwrap_or_default();
        let happened = |action: &str| log.iter().any(|entry| entry.action == action);
        Self {
            installed: happened(INSTALLED_SSH_KEY),
            backup: happened(BACKED_UP),
            ssh_key: ssh.is_ok_and(|keys| keys.iter().any(own_ssh)),
            pgp_key: pgp.is_ok_and(|list| list.keys.iter().any(own_pgp)),
            git: git.is_ok_and(|git| git.signs_commits),
        }
    }
}

/// One of the first steps.
struct Step {
    /// `None` until it is known.
    done: Option<bool>,
    title: &'static str,
    explanation: &'static str,
    button: &'static str,
    command: Command,
}

fn steps(progress: Option<&Progress>) -> [Step; 5] {
    [
        Step {
            done: progress.map(|p| p.ssh_key),
            title: "Create an SSH key",
            explanation: "It lets you log in to servers without a password.",
            button: "New SSH key",
            command: Command::Start(Intent::NewSshKey),
        },
        Step {
            done: progress.map(|p| p.installed),
            title: "Install it on a server",
            explanation: "The server then accepts your key. You can test the connection there.",
            button: "Choose a host",
            command: Command::Open(Page::Hosts),
        },
        Step {
            done: progress.map(|p| p.pgp_key),
            title: "Create an OpenPGP key",
            explanation: "It signs and encrypts files and messages.",
            button: "New OpenPGP key",
            command: Command::Start(Intent::NewPgpKey),
        },
        Step {
            done: progress.map(|p| p.git),
            title: "Sign your commits",
            explanation: "Others can then see that a commit in git is yours.",
            button: "Set up git",
            command: Command::Open(Page::Git),
        },
        Step {
            done: progress.map(|p| p.backup),
            title: "Back up your keys",
            explanation: "Without a backup, a lost disk means lost keys.",
            button: "Make a backup",
            command: Command::Start(Intent::BackUp),
        },
    ]
}

fn run(command: Command, shared: &mut Shared) {
    match command {
        Command::Start(intent) => shared.start(intent, None),
        Command::Open(page) => shared.requested = Some(page),
        _ => {}
    }
}

impl Pages {
    pub(super) fn dashboard(&mut self, ui: &mut Ui) {
        page_header(
            ui,
            "Dashboard",
            "Start here. You can also drop a file on the window to see what can be done with it.",
        );
        let hidden = self.shared.settings.dashboard.hidden.clone();
        for (id, title) in CARDS {
            if hidden.contains(id) {
                continue;
            }
            let hide = hideable_card(ui, title, |ui| match id {
                "first-steps" => self.first_steps(ui),
                "actions" => self.actions(ui),
                "defaults" => self.defaults_overview(ui),
                _ => self.system_check(ui),
            });
            if hide {
                let cards = &mut self.shared.settings.dashboard.hidden;
                cards.insert(id.to_owned());
                let text = format!("{title} is hidden. The settings bring it back.");
                self.shared.notices.success(text);
            }
            ui.add_space(4.0);
        }
        if CARDS.iter().all(|(id, _)| hidden.contains(*id)) {
            ui.label("All cards are hidden.");
            if ui.button("Show all cards").clicked() {
                self.shared.settings.dashboard.hidden.clear();
            }
        }
    }

    fn first_steps(&mut self, ui: &mut Ui) {
        let progress = self.progress.get_or_insert_with(|| {
            let paths = self.shared.paths.clone();
            Task::spawn(ui.ctx(), move || Progress::read(&paths))
        });
        progress.poll();
        let progress = match progress {
            Task::Done(progress) => Some(&*progress),
            _ => None,
        };
        let shared = &mut self.shared;
        Grid::new("first-steps").num_columns(2).show(ui, |ui| {
            for step in steps(progress) {
                if ui.button(step.button).clicked() {
                    run(step.command, shared);
                }
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(step.title).strong());
                        if step.done == Some(true) {
                            ui.label(format!("{}  Done", icon::CHECK_CIRCLE));
                        }
                    });
                    ui.label(RichText::new(step.explanation).weak());
                });
                ui.end_row();
            }
        });
    }

    fn actions(&mut self, ui: &mut Ui) {
        ui.horizontal_wrapped(|ui| {
            for intent in [
                Intent::Sign,
                Intent::Verify,
                Intent::Encrypt,
                Intent::Decrypt,
                Intent::ImportSshKey,
                Intent::ImportPgpKey,
                Intent::CheckServer,
            ] {
                let text = format!("{}  {}", intent.page().icon(), intent.title());
                if ui.button(text).clicked() {
                    self.shared.start(intent, None);
                }
            }
        });
        let search = Command::Palette.shortcut(&self.shared.settings.shortcuts);
        if let Some(shortcut) = search {
            let text = format!("{shortcut} finds everything else.");
            ui.label(RichText::new(text).weak());
        }
    }

    fn defaults_overview(&mut self, ui: &mut Ui) {
        let defaults = &self.shared.settings.defaults;
        let ssh = crate::new_keys::ssh(defaults).algorithm;
        let pgp = crate::new_keys::pgp(defaults).algorithm;
        let rows: [(&str, &str, Strength); 3] = [
            ("SSH", ssh.label(), ssh.strength()),
            ("OpenPGP", pgp.label(), pgp.strength()),
            (
                "Certificates",
                defaults.certificate.label(),
                defaults.certificate.strength(),
            ),
        ];
        let space = ui.available_width();
        Grid::new("defaults").num_columns(3).show(ui, |ui| {
            for (purpose, algorithm, strength) in rows {
                let start = ui.cursor().left();
                ui.label(RichText::new(purpose).weak());
                strength_badge(ui, strength);
                // A grid does not limit its last column by itself.
                let used = ui.cursor().left() - start;
                ui.scope(|ui| {
                    ui.set_max_width((space - used).max(80.0));
                    ui.add(egui::Label::new(algorithm).wrap());
                });
                ui.end_row();
            }
        });
        if ui.button("Change defaults").clicked() {
            self.shared.requested = Some(Page::Settings);
        }
    }

    fn system_check(&mut self, ui: &mut Ui) {
        let task = self
            .tools
            .get_or_insert_with(|| Task::spawn(ui.ctx(), tools::detect));
        task.poll();
        match task {
            Task::Running(_) => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Checking installed programs");
                });
            }
            Task::Failed => {
                ui.label("The system check failed.");
            }
            Task::Done(tools) => {
                for tool in tools {
                    tool_row(ui, tool);
                }
            }
        }
        if !matches!(self.tools, Some(Task::Running(_))) && ui.button("Check again").clicked() {
            self.tools = None;
        }
    }
}

fn tool_row(ui: &mut Ui, tool: &Tool) {
    let (symbol, explanation) = match (&tool.version, tool.post_quantum) {
        (None, _) => (icon::X_CIRCLE, Some("Not installed.")),
        (Some(_), Some(false)) => (
            icon::WARNING,
            Some("Too old for post-quantum SSH keys. Version 10.6 or later is needed."),
        ),
        (Some(_), Some(true)) => (icon::CHECK_CIRCLE, Some("Supports post-quantum SSH keys.")),
        (Some(_), None) => (icon::CHECK_CIRCLE, None),
    };
    ui.horizontal_wrapped(|ui| {
        ui.label(symbol);
        ui.label(RichText::new(tool.name).strong());
        if let Some(version) = &tool.version {
            ui.label(RichText::new(version).weak());
        }
    });
    if let Some(explanation) = explanation {
        ui.label(explanation);
    }
}
