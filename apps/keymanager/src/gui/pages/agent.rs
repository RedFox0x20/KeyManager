//! Our own agent, and the keys held by the SSH agent that programs use now.

use super::parts::{KeyList, SignerField, SigningKey, output_box};
use super::{Shared, finish_work};
use crate::activity::record;
use crate::dates;
use crate::gui::widgets::{SecretInput, card, page_header, primary_button, sentence};
use crate::gui::worker::{Task, Work};
use crate::messages::printable;
use crate::signing_setup::{MISSES_LOCK, describe_other, describe_policy};
use anyhow::{Context as _, Result, bail};
use egui::{ComboBox, RichText, Ui};
use egui_phosphor::regular as icon;
use km_agent::client::{Client, ClientError, Status};
use km_agent::policy::{Approval, Policy};
use km_platform::paths::Paths;
use km_platform::tools::background_command;
use km_ssh::agent_client::{self, AgentKey};
use km_ssh::authority::certificate_for;
use secrecy::SecretString;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

/// Time the agent gets to start.
const START_TIME: Duration = Duration::from_secs(10);

const fn minutes(number: u64) -> Duration {
    Duration::from_secs(number * 60)
}

const APPROVALS: [(Approval, &str); 4] = [
    (Approval::Ask, "Ask each time"),
    (
        Approval::Remember(minutes(15)),
        "Ask, then allow for 15 minutes",
    ),
    (
        Approval::Remember(minutes(8 * 60)),
        "Ask, then allow for 8 hours",
    ),
    (Approval::Always, "Allow without asking"),
];

/// How long the agent keeps a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Keep {
    /// As the settings say when the key is added.
    Usual,
    For(Option<Duration>),
}

/// Describes how long the agent keeps a key.
pub(super) fn describe_lifetime(lifetime: Option<Duration>) -> String {
    lifetime.map_or_else(|| "Until the agent stops".to_owned(), dates::span)
}

/// The form for a new key.
struct NewKey {
    keys: KeyList,
    key: SignerField,
    approval: Approval,
    keep: Keep,
    only_git: bool,
}

impl Default for NewKey {
    fn default() -> Self {
        Self {
            keys: KeyList::default(),
            key: SignerField::default(),
            approval: Approval::Ask,
            keep: Keep::Usual,
            only_git: false,
        }
    }
}

#[derive(Default)]
pub struct Agent {
    status: Option<Task<Result<Option<Status>, String>>>,
    work: Option<Work>,
    new_key: NewKey,
    password: SecretInput,
    list: Option<Task<Result<Vec<AgentKey>, String>>>,
    removal: Option<Work>,
}

/// Asks our agent for its state. Returns `None` when it is not running.
fn status(socket: &std::path::Path) -> Result<Option<Status>, String> {
    match Client::connect(socket).and_then(|mut client| client.status()) {
        Ok(status) => Ok(Some(status)),
        Err(ClientError::NotRunning) => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

/// Starts the agent as a program of its own, which stays when the window
/// closes.
fn start(socket: PathBuf) -> Result<String> {
    let mut command = background_command(std::env::current_exe()?);
    command
        .args(["agent", "run"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Not ended by Ctrl+C in the terminal that started the window.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let mut agent = command.spawn().context("cannot start the agent")?;
    let deadline = Instant::now() + START_TIME;
    while Instant::now() < deadline {
        if matches!(status(&socket), Ok(Some(_))) {
            return Ok("The agent is running.".to_owned());
        }
        if agent.try_wait()?.is_some() {
            bail!("The agent did not start. Try `keymanager agent run` in a terminal.");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    bail!("The agent does not answer.")
}

fn add(
    paths: &Paths,
    key: &SigningKey,
    passphrase: Option<&SecretString>,
    policy: Policy,
) -> Result<String> {
    let mut client = Client::connect(&paths.agent_socket())?;
    let name = match key {
        SigningKey::Ssh(name) => {
            let store = km_ssh::store::KeyStore::new(paths.ssh());
            let certificate = certificate_for(&store.get(name)?, km_pgp::info::now());
            let certificate = certificate.as_ref().map(|c| c.text.as_str());
            client.add_ssh(name, &store.load(name, passphrase)?, certificate, policy)?;
            name
        }
        SigningKey::Pgp(id) => {
            client.add_pgp(id, passphrase, policy)?;
            id
        }
    };
    record(paths, "Added a key to the agent", name);
    Ok("The agent now holds the key.".to_owned())
}

/// Lets the user pick one of a few values.
pub(super) fn choice<T: PartialEq + Copy>(
    ui: &mut Ui,
    label: &str,
    value: &mut T,
    options: &[(T, &str)],
) {
    let caption = ui.label(label);
    let current = options.iter().find(|(option, _)| option == value);
    ComboBox::from_id_salt(label)
        .selected_text(current.map_or("", |(_, text)| text))
        .width(260.0)
        .show_ui(ui, |ui| {
            for (option, text) in options {
                ui.selectable_value(value, *option, *text);
            }
        })
        .response
        .labelled_by(caption.id);
}

impl Agent {
    /// Reads everything again the next time the page is visible.
    pub fn refresh(&mut self) {
        self.status = None;
        self.new_key.keys.refresh();
        self.list = None;
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(
            ui,
            "Agent",
            "An agent holds unlocked keys in memory, so programs can use them without asking for \
             a passphrase.",
        );
        if finish_work(&mut self.work, shared) {
            self.status = None;
            self.list = None;
        }
        if finish_work(&mut self.removal, shared) {
            self.list = None;
        }
        card(ui, "Agent of Key Manager", |ui| self.own(ui, shared));
        ui.add_space(4.0);
        card(ui, "SSH agent in use", |ui| self.system(ui, shared));
    }

    /// Runs an order to the agent in the background.
    fn order(
        &mut self,
        ui: &Ui,
        shared: &Shared,
        done: &'static str,
        order: impl FnOnce(&mut Client) -> Result<(), ClientError> + Send + 'static,
    ) {
        let socket = shared.paths.agent_socket();
        self.work = Some(Task::spawn(ui.ctx(), move || {
            Client::connect(&socket)
                .and_then(|mut client| order(&mut client))
                .map(|()| done.to_owned())
                .map_err(|e| e.to_string())
        }));
    }

    fn own(&mut self, ui: &mut Ui, shared: &mut Shared) {
        let text = "Signs for git and SSH. It can ask you before each use of a key, and limit a \
                    key to one purpose.";
        ui.label(text);
        ui.add_space(4.0);
        let paths = &shared.paths;
        let task = self.status.get_or_insert_with(|| {
            let socket = paths.agent_socket();
            Task::spawn(ui.ctx(), move || status(&socket))
        });
        task.poll();
        let status = match task {
            Task::Running(_) => {
                ui.spinner();
                return;
            }
            Task::Failed => Err("The agent could not be asked.".to_owned()),
            Task::Done(status) => status.clone(),
        };
        let idle = self.work.is_none();
        match status {
            Err(error) => {
                ui.colored_label(ui.visuals().error_fg_color, sentence(&error));
            }
            Ok(None) => {
                ui.label("It is not running.");
                if primary_button(ui, "Start the agent", idle && shared.may_open_windows) {
                    let socket = paths.agent_socket();
                    self.work = Some(Task::spawn(ui.ctx(), move || {
                        start(socket).map_err(|error| format!("{error:#}"))
                    }));
                }
            }
            Ok(Some(status)) => self.running(ui, shared, &status),
        }
        if !idle {
            ui.spinner();
        }
    }

    fn running(&mut self, ui: &mut Ui, shared: &mut Shared, status: &Status) {
        let idle = self.work.is_none();
        if status.misses_lock {
            ui.label(format!("{}  {MISSES_LOCK}", icon::WARNING));
        }
        if status.locked {
            ui.label(format!("{}  The agent is locked.", icon::LOCK));
            self.password.show(ui, "Password of the agent");
            if primary_button(ui, "Unlock", idle && !self.password.is_empty()) {
                let password = self.password.take();
                self.order(ui, shared, "The agent is unlocked.", move |client| {
                    client.unlock(&password)
                });
            }
        } else {
            if status.keys.is_empty() {
                ui.label("It is running and holds no keys.");
            }
            for key in &status.keys {
                ui.separator();
                ui.label(RichText::new(printable(&key.name)).strong());
                ui.add(egui::Label::new(RichText::new(&key.fingerprint).monospace()).wrap());
                if let Some(certificate) = &key.certificate {
                    ui.label(format!("With the certificate {}", printable(certificate)));
                }
                ui.horizontal(|ui| {
                    ui.label(RichText::new(describe_policy(&key.policy)).weak());
                    let button = egui::Button::new(format!("{}  Forget", icon::X));
                    if ui.add_enabled(idle, button).clicked() {
                        let (id, paths) = (key.fingerprint.clone(), shared.paths.clone());
                        let name = key.name.clone();
                        self.order(ui, shared, "The agent forgot the key.", move |client| {
                            client
                                .remove(&id)
                                .inspect(|()| record(&paths, "Removed a key from the agent", &name))
                        });
                    }
                });
            }
            ui.separator();
            self.add_form(ui, shared);
            ui.separator();
            self.others(ui, shared, status);
            ui.separator();
            ui.label("Lock the agent while you are away. The password is only for this.");
            self.password.show(ui, "New password for the lock");
            let button = egui::Button::new(format!("{}  Lock", icon::LOCK));
            let ready = idle && !self.password.is_empty();
            if ui.add_enabled(ready, button).clicked() {
                let password = self.password.take();
                self.order(ui, shared, "The agent is locked.", move |client| {
                    client.lock(&password)
                });
            }
        }
        ui.separator();
        ui.horizontal(|ui| {
            let button = egui::Button::new(format!("{}  Stop the agent", icon::STOP));
            if ui.add_enabled(idle, button).clicked() {
                self.order(ui, shared, "The agent has stopped.", Client::stop);
            }
        });
        let text = "Git finds OpenPGP keys in this agent by itself. For SSH keys, add this line \
                    to the start file of your shell:";
        ui.add_space(4.0);
        ui.label(text);
        let line = "eval \"$(keymanager agent env)\"";
        output_box(ui, "Use this agent for SSH", line, shared);
    }

    /// Other agents whose keys ours offers as well.
    fn others(&mut self, ui: &mut Ui, shared: &mut Shared, status: &Status) {
        ui.label(RichText::new("Keys of other agents").strong());
        ui.label(
            "Programs that use this agent can find the keys of your other SSH agents through it, \
             for example those of GnuPG. The other agents decide about the use of their keys.",
        );
        let idle = self.work.is_none();
        for other in &status.others {
            ui.horizontal(|ui| {
                ui.label(describe_other(other));
                // The others were named when the agent was started.
                if !shared.settings.agent.join.contains(&other.socket) {
                    return;
                }
                let button = egui::Button::new(format!("{}  Leave out", icon::X));
                if ui.add_enabled(idle, button).clicked() {
                    let socket = other.socket.clone();
                    let known = &mut shared.settings.agent.join;
                    known.retain(|known| *known != socket);
                    let done = "The agent no longer offers these keys.";
                    self.order(ui, shared, done, move |client| client.leave(&socket));
                }
            });
        }
        let current = agent_client::socket().filter(|socket| {
            *socket != shared.paths.agent_socket()
                && status.others.iter().all(|other| other.socket != *socket)
        });
        if let Some(socket) = current {
            let button = egui::Button::new(format!("{}  Add the agent in use now", icon::PLUS));
            let button = ui.add_enabled(idle, button);
            if button.on_hover_text(socket.display().to_string()).clicked() {
                shared.settings.agent.add(&socket);
                let done = "The agent offers the keys of the other agent too.";
                self.order(ui, shared, done, move |client| client.join(&socket));
            }
        } else if status.others.is_empty() {
            ui.label(RichText::new("No other agent is in use.").weak());
        }
    }

    fn add_form(&mut self, ui: &mut Ui, shared: &Shared) {
        ui.label(RichText::new("Add a key").strong());
        let form = &mut self.new_key;
        let Some(keys) = form.keys.show(ui, &shared.paths) else {
            return;
        };
        let label = "Key for the agent";
        if !form.key.show_choice(ui, label, &keys, None, true) {
            return;
        }
        let ready = form.key.show_passphrase(ui, "Passphrase of the key");
        choice(ui, "When a program uses it", &mut form.approval, &APPROVALS);
        let usual = shared.settings.agent.lifetime();
        let usual_text = format!("As usual ({})", describe_lifetime(usual).to_lowercase());
        let lifetimes = [
            (Keep::Usual, usual_text.as_str()),
            (Keep::For(Some(minutes(60))), "1 hour"),
            (Keep::For(Some(minutes(8 * 60))), "8 hours"),
            (Keep::For(Some(minutes(24 * 60))), "24 hours"),
            (Keep::For(None), "Until the agent stops"),
        ];
        choice(ui, "Keep it", &mut form.keep, &lifetimes);
        let is_ssh = matches!(form.key.chosen, Some(SigningKey::Ssh(_)));
        if is_ssh {
            ui.checkbox(&mut form.only_git, "Only for signing in git");
        }
        if !primary_button(ui, "Add key", ready && self.work.is_none()) {
            return;
        }
        let Some(key) = form.key.chosen.clone() else {
            return;
        };
        let policy = Policy {
            approval: form.approval,
            lifetime: match form.keep {
                Keep::Usual => usual,
                Keep::For(time) => time,
            },
            only: if is_ssh && form.only_git {
                vec!["git".to_owned()]
            } else {
                Vec::new()
            },
        };
        let passphrase = form.key.take_passphrase();
        let paths = shared.paths.clone();
        self.work = Some(Task::spawn(ui.ctx(), move || {
            add(&paths, &key, passphrase.as_ref(), policy).map_err(|error| format!("{error:#}"))
        }));
    }

    /// The agent that `SSH_AUTH_SOCK` points to, which may be another program.
    fn system(&mut self, ui: &mut Ui, shared: &Shared) {
        ui.label("The agent that SSH programs started from here use.");
        if ui
            .button(format!("{}  Refresh", icon::ARROWS_CLOCKWISE))
            .clicked()
        {
            self.list = None;
        }
        let list = self.list.get_or_insert_with(|| {
            Task::spawn(ui.ctx(), || agent_client::list().map_err(|e| e.to_string()))
        });
        list.poll();
        match list {
            Task::Running(_) => {
                ui.spinner();
            }
            Task::Failed => {
                ui.label("The agent could not be asked.");
            }
            Task::Done(Err(error)) => {
                let color = ui.visuals().error_fg_color;
                ui.colored_label(color, format!("Cannot use the agent: {error}"));
            }
            Task::Done(Ok(keys)) if keys.is_empty() => {
                ui.label("The agent holds no keys.");
            }
            Task::Done(Ok(keys)) => {
                for key in keys {
                    let title = if key.comment.is_empty() {
                        &key.algorithm
                    } else {
                        &key.comment
                    };
                    let remove = card(ui, title, |ui| {
                        ui.label(&key.algorithm);
                        ui.label(RichText::new(&key.fingerprint).monospace());
                        ui.button(format!("{}  Remove from agent", icon::X))
                            .clicked()
                    });
                    if remove {
                        let public_key = key.public_key.clone();
                        let (paths, id) = (shared.paths.clone(), key.fingerprint.clone());
                        self.removal = Some(Task::spawn(ui.ctx(), move || {
                            agent_client::remove(&public_key)
                                .inspect(|()| {
                                    record(&paths, "Removed a key from the SSH agent", &id);
                                })
                                .map(|()| "Removed the key from the agent.".to_owned())
                                .map_err(|e| e.to_string())
                        }));
                    }
                }
            }
        }
    }
}
