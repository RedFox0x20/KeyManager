//! Our own agent, and the keys held by the SSH agent that programs use now.

mod add_key;
#[cfg(test)]
#[cfg(unix)]
mod tests;
mod used_by;

use super::Shared;
use crate::activity::record;
use crate::agent_process;
use crate::dates;
use crate::gui::dialogs::{Action, Dialogs};
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    SecretInput, badge, button_width, buttons, callout, came_back, card_frame, columns,
    delete_buttons, description, field_width, icon_button, item_title, labelled, page_header,
    primary_button, section_gap, section_title, sentence, working,
};
use crate::gui::worker::{Latest, Task, Work};
use crate::messages::printable;
use crate::signing_setup::{
    CAN_BE_SWAPPED, CANNOT_ASK, MISSES_LOCK, describe_key, outdated, refuses_keys,
};
use add_key::NewKey;
use egui::{Align, ComboBox, Layout, Response, RichText, TextStyle, Ui};
use egui_phosphor::regular as icon;
use km_agent::client::{Client, ClientError, HeldKey, Status};
use km_core::settings::Settings;
use km_platform::paths::Paths;
use km_ssh::agent_client::{self, AgentKey};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

/// Describes how long the agent keeps a key.
pub(super) fn describe_lifetime(lifetime: Option<Duration>) -> String {
    lifetime.map_or_else(|| "Until the agent stops".to_owned(), dates::span)
}

/// The agent that SSH programs started from here use.
#[derive(Debug, Clone, PartialEq, Eq)]
enum InUse {
    Nothing,
    Ours,
    /// Another one, at this address.
    Other(PathBuf),
}

impl InUse {
    fn find(paths: &Paths) -> Self {
        match agent_client::socket() {
            None => Self::Nothing,
            Some(socket) if socket == paths.agent_socket() => Self::Ours,
            Some(socket) => Self::Other(socket),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dialog {
    AddKey,
    Lock,
    Stop,
    /// What the user has to do so that GnuPG has its own agent back.
    #[cfg(unix)]
    LeftGnupg,
}

impl Dialog {
    /// Whether the dialog still makes sense when the agent says this.
    const fn fits(self, state: &State) -> bool {
        match self {
            Self::AddKey | Self::Lock => matches!(state, Ok(Some(status)) if !status.locked),
            Self::Stop => matches!(state, Ok(Some(_))),
            // One of the steps is to stop the agent.
            #[cfg(unix)]
            Self::LeftGnupg => true,
        }
    }
}

/// A change of the settings that is made once the work for it has succeeded.
enum Change {
    #[cfg(unix)]
    Gnupg,
    Join(PathBuf),
    Leave(PathBuf),
}

impl Change {
    fn apply(self, agent: &mut km_core::settings::Agent) {
        match self {
            #[cfg(unix)]
            Self::Gnupg => agent.gnupg = true,
            Self::Join(socket) => _ = agent.add(&socket),
            Self::Leave(socket) => agent.join.retain(|known| *known != socket),
        }
    }
}

/// What our agent says, or `None` when it is not running.
type State = Result<Option<Status>, String>;

#[derive(Default)]
pub struct Agent {
    status: Latest<State>,
    /// Work after which the settings change.
    change: Option<(Work, Change)>,
    dialogs: Dialogs<Dialog>,
    new_key: NewKey,
    password: SecretInput,
    /// Keys whose details are visible.
    expanded: BTreeSet<String>,
    /// Whether the command for the shell is visible.
    shows_command: bool,
    in_use: Option<InUse>,
    /// The keys of the agent in use, if it is another one.
    list: Option<Task<Result<Vec<AgentKey>, String>>>,
}

/// Asks our agent for its state. Returns `None` when it is not running.
fn status(socket: &std::path::Path) -> Result<Option<Status>, String> {
    match Client::connect(socket).and_then(|mut client| client.status()) {
        Ok(status) => Ok(Some(status)),
        Err(ClientError::NotRunning) => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

/// Lets the user pick one of a few values.
pub(super) fn choice<T: PartialEq + Copy>(
    ui: &mut Ui,
    label: &str,
    value: &mut T,
    options: &[(T, &str)],
) {
    let current = options.iter().find(|(option, _)| option == value);
    let current = current.map_or("", |(_, text)| text);
    labelled(ui, label, |ui| {
        ComboBox::from_id_salt(label)
            .selected_text(current)
            .width(field_width(ui))
            .show_ui(ui, |ui| {
                for (option, text) in options {
                    ui.selectable_value(value, *option, *text);
                }
            })
            .response
    });
}

/// Something with a button at its right. Returns what happened to the button.
fn row(
    ui: &mut Ui,
    button: Option<(&str, bool)>,
    contents: impl FnOnce(&mut Ui),
) -> Option<Response> {
    let space = button.map_or(0.0, |(text, _)| {
        button_width(ui, text) + ui.spacing().item_spacing.x
    });
    let text = TextStyle::Body.resolve(ui.style()).size;
    let width = ui.available_width() - space;
    let draw = |ui: &mut Ui| {
        ui.spacing_mut().item_spacing.y /= 3.0;
        contents(ui);
    };
    let add = |ui: &mut Ui| {
        button.map(|(text, enabled)| ui.add_enabled(enabled, egui::Button::new(text)))
    };
    // Too narrow for both beside each other.
    if width < text * 11.0 {
        ui.scope(draw);
        return add(ui);
    }
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            ui.set_width(width);
            draw(ui);
        });
        add(ui)
    })
    .inner
}

fn was_clicked(button: Option<Response>, hint: &str) -> bool {
    button.is_some_and(|button| button.on_hover_text(hint).clicked())
}

fn fingerprint(ui: &mut Ui, text: &str) {
    ui.add(egui::Label::new(RichText::new(text).monospace()).wrap());
}

/// Gives our agent an order in the background.
fn ask(
    ui: &Ui,
    shared: &Shared,
    done: &'static str,
    order: impl FnOnce(&mut Client) -> Result<(), ClientError> + Send + 'static,
) -> Work {
    let socket = shared.paths.agent_socket();
    Task::action(ui.ctx(), move || {
        Client::connect(&socket)
            .and_then(|mut client| order(&mut client))
            .map(|()| done.to_owned())
            .map_err(|e| e.to_string())
    })
}

impl Agent {
    /// Reads everything again the next time the page is visible.
    pub fn refresh(&mut self) {
        self.status.refresh();
        self.new_key.refresh();
        self.in_use = None;
        self.list = None;
    }

    /// Takes the results of work that has ended.
    pub fn collect(&mut self, shared: &mut Shared) {
        self.finish_change(&mut shared.settings);
        if self.dialogs.collect(&mut shared.notices) {
            self.status.refresh();
            self.list = None;
        }
    }

    fn is_idle(&self) -> bool {
        self.change.is_none() && !self.dialogs.is_working()
    }

    /// Erases what was typed in a dialog.
    fn forget(&mut self) {
        self.password = SecretInput::default();
        self.new_key.forget_passphrase();
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(ui, "Agent", "Keeps keys unlocked for other programs.");
        if came_back(ui) {
            // It may have been stopped, locked or given keys elsewhere.
            self.status.refresh();
        }
        match self.state(ui, shared) {
            Some(state) => self.overview(ui, shared, &state),
            None => working(ui, "Asking the agent"),
        }
        self.dialog(ui, shared);
    }

    fn overview(&mut self, ui: &mut Ui, shared: &mut Shared, state: &State) {
        let running = state.as_ref().ok().and_then(Option::as_ref);
        if let Some(status) = running {
            warnings(ui, status);
        }
        // A locked agent does not tell its keys.
        let open = running.filter(|status| !status.locked);
        let paths = &shared.paths;
        let in_use = self.in_use.get_or_insert_with(|| InUse::find(paths));
        let in_use = in_use.clone();
        columns(ui, 2, 380.0, |ui, part| match (part, open) {
            (0, Some(status)) => self.keys(ui, shared, status),
            (0, None) => self.status(ui, shared, state),
            _ => {
                if open.is_some() {
                    self.status(ui, shared, state);
                    section_gap(ui);
                }
                self.used_by(ui, shared, open, &in_use);
                if let InUse::Other(socket) = &in_use {
                    section_gap(ui);
                    self.other_agent(ui, shared, socket);
                }
            }
        });
        if self
            .dialogs
            .current()
            .is_some_and(|dialog| !dialog.fits(state))
        {
            self.dialogs.close();
            self.forget();
        }
    }

    /// What our agent says, once that is known.
    fn state(&mut self, ui: &Ui, shared: &Shared) -> Option<State> {
        let (task, _) = self.status.get(|| {
            let socket = shared.paths.agent_socket();
            Task::spawn(ui.ctx(), move || status(&socket))
        });
        match task {
            Task::Running(_) => None,
            Task::Failed => Some(Err("The agent could not be asked.".to_owned())),
            Task::Done(state) => Some(state.clone()),
        }
    }

    /// Changes the settings if the work for that has succeeded.
    fn finish_change(&mut self, settings: &mut Settings) {
        let Some((mut work, change)) = self.change.take() else {
            return;
        };
        work.poll();
        if matches!(work, Task::Running(_)) {
            self.change = Some((work, change));
            return;
        }
        if matches!(work, Task::Done(Ok(_))) {
            change.apply(&mut settings.agent);
        }
        // Tells the user.
        self.dialogs.run(work);
    }

    /// Runs an order to the agent in the background.
    fn order(
        &mut self,
        ui: &Ui,
        shared: &Shared,
        done: &'static str,
        order: impl FnOnce(&mut Client) -> Result<(), ClientError> + Send + 'static,
    ) {
        self.dialogs.run(ask(ui, shared, done, order));
    }

    /// Whether our agent runs, and what can be done with it as a whole.
    fn status(&mut self, ui: &mut Ui, shared: &Shared, state: &State) {
        card_frame(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                section_title(ui, "Status");
                match state {
                    Err(_) => {}
                    Ok(None) => _ = badge(ui, Tone::Neutral, "Not running"),
                    Ok(Some(status)) if status.locked => _ = badge(ui, Tone::Warning, "Locked"),
                    Ok(Some(_)) => _ = badge(ui, Tone::Good, "Running"),
                }
                if !self.is_idle() {
                    working(ui, "Working");
                }
            });
            let idle = self.is_idle();
            match state {
                Err(error) => callout(ui, Tone::Error, &sentence(error)),
                Ok(None) => {
                    if primary_button(ui, "Start the agent", idle && shared.may_open_windows) {
                        let paths = shared.paths.clone();
                        self.dialogs.run(Task::action(ui.ctx(), move || {
                            agent_process::start(&paths)
                                .map(|_| "The agent is running.".to_owned())
                                .map_err(|error| sentence(&format!("{error:#}")))
                        }));
                    }
                }
                Ok(Some(status)) => {
                    if status.locked {
                        description(ui, "No key can be used until you unlock it.");
                        self.password.show(ui, "Password of the agent");
                    }
                    ui.horizontal_wrapped(|ui| {
                        if status.locked {
                            self.unlock_button(ui, shared);
                        } else {
                            let button = egui::Button::new(format!("{}  Lock", icon::LOCK));
                            let button = ui.add_enabled(idle, button);
                            let hint = "Keeps programs from using the keys while you are away";
                            if button.on_hover_text(hint).clicked() {
                                self.dialogs.open(Dialog::Lock);
                            }
                        }
                        let button = egui::Button::new(format!("{}  Stop the agent", icon::STOP));
                        let button = ui.add_enabled(idle, button);
                        if button.on_hover_text("It forgets all keys").clicked() {
                            self.dialogs.open(Dialog::Stop);
                        }
                    });
                }
            }
        });
    }

    fn unlock_button(&mut self, ui: &mut Ui, shared: &Shared) {
        let ready = self.is_idle() && !self.password.is_empty();
        if primary_button(ui, "Unlock", ready) {
            let password = self.password.take();
            self.order(ui, shared, "The agent is unlocked.", move |client| {
                client.unlock(&password)
            });
        }
    }

    fn keys(&mut self, ui: &mut Ui, shared: &Shared, status: &Status) {
        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                section_title(ui, "Keys");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let text = format!("{}  Add key", icon::PLUS);
                    if primary_button(ui, text, self.is_idle()) {
                        // There may be new ones since the last time.
                        self.new_key.refresh();
                        self.dialogs.open(Dialog::AddKey);
                    }
                });
            });
            if status.keys.is_empty() {
                description(ui, "The agent holds no keys.");
            }
            for (number, key) in status.keys.iter().enumerate() {
                if number > 0 {
                    ui.separator();
                }
                self.key(ui, shared, key);
            }
        });
    }

    fn key(&mut self, ui: &mut Ui, shared: &Shared, key: &HeldKey) {
        // The same key can be there with and without a certificate.
        let id = format!(
            "{} {}",
            key.fingerprint,
            key.certificate.as_deref().unwrap_or_default()
        );
        let name = printable(&key.name);
        let is_expanded = self.expanded.contains(&id);
        let forget = format!("{}  Forget", icon::X);
        let button = Some((forget.as_str(), self.is_idle()));
        let button = row(ui, button, |ui| {
            let (symbol, verb) = if is_expanded {
                (icon::CARET_DOWN, "Hide")
            } else {
                (icon::CARET_RIGHT, "Show")
            };
            let indent = ui.horizontal_wrapped(|ui| {
                let start = ui.cursor().left();
                let label = format!("{verb} details of {name}");
                let caret = ui.scope(|ui| {
                    // A frame would make it stand out more than the name.
                    ui.visuals_mut().button_frame = false;
                    icon_button(ui, symbol, &label, true)
                });
                if caret.inner.clicked() {
                    if is_expanded {
                        self.expanded.remove(&id);
                    } else {
                        self.expanded.insert(id);
                    }
                }
                let indent = ui.cursor().left() - start;
                item_title(ui, &name);
                let (tone, kind, why) = if key.openpgp {
                    (
                        Tone::Info,
                        "OpenPGP key",
                        "For GnuPG and programs that use it",
                    )
                } else {
                    (Tone::Good, "SSH key", "For ssh and programs that use it")
                };
                badge(ui, tone, kind).on_hover_text(why);
                if key.certificate.is_some() {
                    badge(ui, Tone::Neutral, "With certificate");
                }
                indent
            });
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                ui.add_space(indent.inner);
                ui.vertical(|ui| {
                    ui.label(uses(key));
                    description(ui, sentence(&describe_key(key)));
                    if is_expanded {
                        details(ui, key);
                    }
                });
            });
        });
        if let Some(outdated) = outdated(key) {
            callout(ui, Tone::Warning, &outdated.to_string());
        }
        if was_clicked(button, "The file of the key stays") {
            let (id, paths) = (key.fingerprint.clone(), shared.paths.clone());
            let name = key.name.clone();
            self.order(ui, shared, "The agent forgot the key.", move |client| {
                client
                    .remove(&id)
                    .inspect(|()| record(&paths, "Removed a key from the agent", &name))
            });
        }
    }

    fn dialog(&mut self, ui: &Ui, shared: &Shared) {
        let Some(open) = self.dialogs.current() else {
            return;
        };
        let (id, width) = match open {
            Dialog::AddKey => ("add-to-agent", 440.0),
            Dialog::Lock => ("lock-agent", 380.0),
            Dialog::Stop => ("stop-agent", 380.0),
            #[cfg(unix)]
            Dialog::LeftGnupg => ("gnupg-steps", 640.0),
        };
        let Self {
            dialogs,
            new_key,
            password,
            ..
        } = self;
        dialogs.show(ui.ctx(), id, width, |ui, dialog| match dialog {
            Dialog::AddKey => {
                let ready = new_key.show(ui, shared);
                match buttons(ui, "Add key", ready) {
                    (true, _) => Action::Close,
                    (_, true) => new_key.add(ui, shared).map_or(Action::None, Action::Run),
                    _ => Action::None,
                }
            }
            Dialog::Lock => lock(ui, password, shared),
            Dialog::Stop => stop(ui, shared),
            #[cfg(unix)]
            Dialog::LeftGnupg => used_by::left_gnupg(ui),
        });
        if self.dialogs.current().is_none() {
            self.forget();
        }
    }
}

fn stop(ui: &mut Ui, shared: &Shared) -> Action {
    ui.heading("Stop the agent?");
    ui.label(
        "It forgets all keys. Programs can use them again after you have started the agent and \
         entered the passwords.",
    );
    match delete_buttons(ui, "Stop the agent", true) {
        (true, _) => Action::Close,
        (_, true) => Action::Run(ask(ui, shared, "The agent has stopped.", Client::stop)),
        _ => Action::None,
    }
}

fn lock(ui: &mut Ui, password: &mut SecretInput, shared: &Shared) -> Action {
    ui.heading("Lock the agent");
    ui.label("No key can be used until you enter this password again.");
    password.show(ui, "New password for the lock");
    description(
        ui,
        "It is only for this lock. If you forget it, stop the agent and add the keys again.",
    );
    match buttons(ui, "Lock", !password.is_empty()) {
        (true, _) => Action::Close,
        (_, true) => {
            let password = password.take();
            let order = move |client: &mut Client| client.lock(&password);
            Action::Run(ask(ui, shared, "The agent is locked.", order))
        }
        _ => Action::None,
    }
}

/// What a key is for, so that two of the same person are not confused.
fn uses(key: &HeldKey) -> String {
    if !key.openpgp {
        // The name in the protocol is all that the agent tells.
        let algorithm = printable(&key.algorithm);
        return format!("For SSH logins and signatures ({algorithm})");
    }
    let known = [
        (key.signs_with.is_some(), "signs"),
        (key.opens, "decrypts"),
        (!key.logs_in_with.is_empty(), "logs in to servers"),
    ];
    let known = known.into_iter().filter(|(is, _)| *is);
    let uses: Vec<_> = known.map(|(_, text)| text).collect();
    match &uses[..] {
        // Without its secret, the agent may not know the parts of the key.
        _ if key.waiting => "For OpenPGP signatures and messages".to_owned(),
        [] => "For OpenPGP".to_owned(),
        [one] => sentence(one),
        [most @ .., last] => sentence(&format!("{} and {last}", most.join(", "))),
    }
}

/// What tells a key apart from others.
fn details(ui: &mut Ui, key: &HeldKey) {
    fingerprint(ui, &key.fingerprint);
    if let Some(certificate) = &key.certificate {
        ui.label(format!("With the certificate {}", printable(certificate)));
    }
    for login in &key.logs_in_with {
        ui.label("Logs in over SSH as");
        fingerprint(ui, login);
    }
}

/// What makes the agent less safe or useful than one would expect.
fn warnings(ui: &mut Ui, status: &Status) {
    for (applies, text) in [
        (status.misses_lock, MISSES_LOCK),
        (refuses_keys(status), CANNOT_ASK),
        (status.can_be_swapped, CAN_BE_SWAPPED),
    ] {
        if applies {
            callout(ui, Tone::Warning, text);
        }
    }
}
