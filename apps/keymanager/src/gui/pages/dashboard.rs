//! First steps, often used actions, and an overview of the system.

use super::{Page, Pages, Shared};
use crate::activity::{BACKED_UP, INSTALLED_SSH_KEY, user_actions};
use crate::gui::about;
use crate::gui::commands::{Command, Intent};
use crate::gui::facts::named;
use crate::gui::theme::{self, Tone};
use crate::gui::widgets::{
    badge, callout, columns, description, hideable_card, item_title, page_header, section_gap,
    strength_badge, working,
};
use crate::gui::worker::Task;
use crate::through_gnupg;
use egui::{Align, Layout, RichText, Ui};
use egui_phosphor::regular as icon;
use km_agent::git::Scope;
use km_core::algorithm::Strength;
use km_platform::paths::Paths;
use km_platform::tools::{self, Tool};
use km_ssh::store::PrivatePart;

/// Cards of the dashboard: the identifier in the settings, and the title.
const CARDS: [(&str, &str); 6] = [
    ("first-steps", "First steps"),
    ("hosts", "Hosts"),
    ("actions", "Often used"),
    ("defaults", "Defaults for new keys"),
    ("system", "System"),
    ("about", about::TITLE),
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
        // Asks GnuPG, and only if there is no other key.
        let in_gnupg = || through_gnupg::own_keys(paths).is_ok_and(|keys| !keys.is_empty());
        let ssh = km_ssh::store::KeyStore::new(paths.ssh()).list();
        let pgp = km_pgp::store::KeyStore::new(paths.openpgp()).list();
        let git = crate::signing_setup::git(paths).current(&Scope::Global);
        // The log is the only place that may know about these. It can be off.
        let log = user_actions(paths);
        let happened = |action: &str| log.iter().any(|entry| entry.action == action);
        Self {
            installed: happened(INSTALLED_SSH_KEY),
            backup: happened(BACKED_UP),
            ssh_key: ssh.is_ok_and(|keys| keys.iter().any(own_ssh)),
            pgp_key: pgp.is_ok_and(|list| list.keys.iter().any(own_pgp)) || in_gnupg(),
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
        let text = if crate::gui::takes_dropped_files() {
            "Drop a file on the window to see what can be done with it."
        } else {
            "Your keys, and what to do next."
        };
        page_header(ui, "Dashboard", text);
        let hidden = self.shared.settings.dashboard.hidden.clone();
        let (hidden, visible): (Vec<_>, Vec<_>) =
            CARDS.into_iter().partition(|(id, _)| hidden.contains(*id));
        columns(ui, visible.len(), 380.0, |ui, index| {
            let (id, title) = visible[index];
            let hide = hideable_card(ui, title, |ui| match id {
                "first-steps" => self.first_steps(ui),
                "actions" => self.actions(ui),
                "defaults" => self.defaults_overview(ui),
                "hosts" => self.hosts.overview(ui, &mut self.shared),
                "about" => about::contents(ui),
                _ => self.system_check(ui),
            });
            if hide {
                let cards = &mut self.shared.settings.dashboard.hidden;
                cards.insert(id.to_owned());
                let text = format!("{title} is hidden. The button below the cards brings it back.");
                self.shared.notices.success(text);
            }
        });
        self.hosts.connect_dialog(ui, &self.shared);
        if !hidden.is_empty() {
            section_gap(ui);
            let titles: Vec<_> = hidden.iter().map(|(_, title)| *title).collect();
            let button = ui.button("Show hidden cards");
            if button.on_hover_text(titles.join(", ")).clicked() {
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
        for step in steps(progress) {
            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                if ui.button(step.button).clicked() {
                    run(step.command, shared);
                }
                ui.with_layout(Layout::top_down(Align::Min), |ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.horizontal_wrapped(|ui| {
                        item_title(ui, step.title);
                        if step.done == Some(true) {
                            badge(ui, Tone::Good, "Done");
                        }
                    });
                    description(ui, step.explanation);
                });
            });
        }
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
        if let Some(shortcut) = Command::Palette.shortcut() {
            description(ui, format!("{shortcut} finds everything else."));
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
        let names = rows.map(|(purpose, ..)| purpose);
        named(ui, &names, |ui, index, _| {
            let (_, algorithm, strength) = rows[index];
            ui.horizontal_wrapped(|ui| {
                strength_badge(ui, strength);
                ui.label(algorithm);
            });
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
                working(ui, "Checking installed programs");
            }
            Task::Failed => {
                callout(ui, Tone::Error, "The system check failed.");
            }
            Task::Done(tools) => {
                for tool in tools {
                    tool_row(ui, tool);
                }
            }
        }
        if !matches!(self.tools, Some(Task::Running(_))) && ui.button("Check again").clicked() {
            self.tools = None;
            let context = ui.ctx().clone();
            crate::new_keys::refresh(true, move || context.request_repaint());
        }
    }
}

fn tool_row(ui: &mut Ui, tool: &Tool) {
    let is_ssh = tool.name == "OpenSSH";
    let (symbol, tone, explanation) = match (&tool.version, tool.post_quantum) {
        (None, _) => (icon::X_CIRCLE, Tone::Neutral, Some("Not installed.")),
        (Some(_), Some(false)) => {
            let text = if is_ssh {
                "Too old for post-quantum SSH keys. Version 10.6 or later is needed."
            } else {
                "Too old for post-quantum OpenPGP keys."
            };
            (icon::WARNING, Tone::Warning, Some(text))
        }
        (Some(_), Some(true)) => {
            let text = if is_ssh {
                "Supports post-quantum SSH keys."
            } else {
                "Supports post-quantum OpenPGP keys."
            };
            (icon::CHECK_CIRCLE, Tone::Good, Some(text))
        }
        (Some(_), None) => (icon::CHECK_CIRCLE, Tone::Good, None),
    };
    let (color, _) = theme::tone_colors(tone, ui.visuals());
    ui.horizontal_top(|ui| {
        // Nothing here is clicked, so the lines can be as high as their text.
        ui.spacing_mut().interact_size.y = 0.0;
        ui.label(RichText::new(symbol).color(color));
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.horizontal_wrapped(|ui| {
                item_title(ui, tool.name);
                if let Some(version) = &tool.version {
                    description(ui, version);
                }
            });
            if let Some(explanation) = explanation {
                description(ui, explanation);
            }
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::pages::testing::{open, wait};
    use egui_kittest::kittest::Queryable as _;
    use km_testkit::{Sandbox, have_tools};

    #[test]
    fn hosts_are_one_click_away() {
        use std::fmt::Write as _;
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        std::fs::create_dir(paths.ssh()).unwrap();
        let gone = paths.ssh().join("gone");
        let mut config = format!(
            "Host web\n  HostName web.example.org\n  IdentityFile \"{}\"\n",
            gone.display()
        );
        for number in 2..=9 {
            writeln!(config, "Host host{number}").unwrap();
        }
        std::fs::write(paths.ssh_config(), config).unwrap();
        let mut harness = open(Page::Dashboard, paths);
        wait(&mut harness, |h| {
            h.query_by_label("web.example.org").is_some()
        });
        assert!(harness.query_by_label("Key missing").is_some());
        assert!(harness.query_by_label("Connect to host8").is_some());
        // Eight are enough here.
        assert!(harness.query_by_label("Connect to host9").is_none());
        harness.get_by_label("Connect to web").click();
        wait(&mut harness, |h| h.query_by_label("User name").is_some());
        harness.get_by_label("Cancel").click();
        harness.run_steps(3);
        harness.get_by_label("Show all (9)").click();
        harness.run_steps(3);
        assert_eq!(harness.state().shared.requested, Some(Page::Hosts));
    }

    #[test]
    fn first_host_can_be_added_from_here() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = open(Page::Dashboard, Paths::below(dir.path()));
        wait(&mut harness, |h| {
            h.query_by_label_contains("Add host").is_some()
        });
        harness.get_by_label_contains("Add host").click();
        harness.run_steps(3);
        assert_eq!(harness.state().shared.requested, Some(Page::Hosts));
    }

    #[test]
    fn key_that_only_gnupg_has_counts_as_an_openpgp_key() {
        if !have_tools(&["gpg"]) {
            return;
        }
        let sandbox = Sandbox::new();
        // GnuPG has its files here, and ours are below.
        let paths = Paths::below(sandbox.path());
        assert!(!Progress::read(&paths).pgp_key);
        let home = paths.gnupg().unwrap();
        std::fs::create_dir_all(&home).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let home = home.to_str().unwrap();
        let key = [
            "--homedir",
            home,
            "--batch",
            "--passphrase",
            "",
            "--quick-generate-key",
        ];
        sandbox.run_ok("gpg", &[&key[..], &["Me <me@example.org>"]].concat(), b"");
        assert!(Progress::read(&paths).pgp_key);
    }
}
