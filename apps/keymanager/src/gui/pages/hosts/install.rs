//! Installs a key on a host in the background. The dialog that started it shows the
//! questions of OpenSSH, such as the one for the password of the server.

use super::Hosts;
use crate::cli::ssh::client;
use crate::deploy::{Deployment, Guide, Named};
use crate::gui::pages::Shared;
use crate::gui::pages::ssh_keys::new_key::name_for;
use crate::gui::questions::{Asker, Questions, Shown};
use crate::gui::theme::{self, Tone};
use crate::gui::widgets::{
    NewPassphrase, buttons, callout, columns, description, form_dialog, item_title, labelled,
    primary_button, section_gap, sentence, text_field, working,
};
use crate::gui::worker::Task;
use crate::host_access::user_name;
use crate::messages::{printable, printable_lines};
use crate::prompt::{Prompt, asking_for_setup};
use anyhow::{Context as _, Result};
use egui::{ComboBox, RichText, ScrollArea, Ui};
use km_platform::paths::Paths;
use km_platform::process::computer_name;
use km_ssh::host_config::{Here, INCLUDE};
use km_ssh::login::{Commands, Login};
use km_ssh::session::{Asking, SessionError};
use km_ssh::store::{KeyStore, check_new_name};
use km_ssh::way_back::Wanted;
use secrecy::SecretString;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};

/// Width of the dialogs.
const WIDTH: f32 = 520.0;

/// The key of the host, and whether it may log in here with it.
pub(super) struct BothWays {
    pub is_on: bool,
    /// File name of the key on the host.
    name: String,
    passphrase: NewPassphrase,
    /// How the host reaches this computer.
    here: Here,
}

/// What the user chose for the key of the host, if it may log in here.
pub(super) struct Theirs {
    name: String,
    passphrase: Option<SecretString>,
    /// What its SSH configuration gets, unless the user wants none of that.
    here: Option<Here>,
}

/// The first part of a name such as `web.example.org`. Addresses stay whole.
pub(super) fn short_name(host: &str) -> &str {
    let host = host.trim();
    if host.parse::<std::net::IpAddr>().is_ok() {
        return host;
    }
    host.split('.').next().unwrap_or(host)
}

/// Shows lines that a file will get.
fn added_lines<'a>(ui: &mut Ui, file: &str, lines: impl Iterator<Item = &'a str>) {
    changed_lines(ui, file, lines.map(|line| (true, line)));
}

/// Shows lines that a file will get, which come with `true`, or lose.
pub(super) fn changed_lines<'a>(
    ui: &mut Ui,
    file: &str,
    lines: impl Iterator<Item = (bool, &'a str)>,
) {
    description(ui, file);
    let color = |tone| theme::tone_colors(tone, ui.visuals()).0;
    let (added, removed) = (color(Tone::Good), color(Tone::Error));
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 2.0;
        for (is_added, line) in lines {
            let (sign, color) = if is_added {
                ('+', added)
            } else {
                ('-', removed)
            };
            let text = RichText::new(format!("{sign} {line}")).monospace();
            ui.label(text.color(color));
        }
    });
}

/// How a host is called in the middle of a sentence. The full name is in the lines that are
/// added.
pub(super) fn called(host: &str) -> String {
    // The user name can be a part of it.
    let host = host.rsplit_once('@').map_or(host, |(_, host)| host);
    let host = printable(short_name(host));
    if host.is_empty() {
        "the host".to_owned()
    } else {
        host
    }
}

impl BothWays {
    /// `address` is where the host reaches this computer, if that is known.
    pub fn new(is_on: bool, address: Option<&str>, paths: &Paths) -> Self {
        let own = computer_name().unwrap_or_else(|| "computer".to_owned());
        let name = short_name(&own).to_lowercase().replace(' ', "_");
        Self {
            is_on,
            name: name_for(&name),
            passphrase: NewPassphrase::optional(),
            here: Here {
                name,
                address: address.unwrap_or(&own).to_owned(),
                user: user_name(paths),
            },
        }
    }

    /// The name of this computer.
    pub fn own_name(&self) -> &str {
        &self.here.name
    }

    /// Draws the fields.
    pub fn show(&mut self, ui: &mut Ui, host: &str) {
        let host = called(host);
        ui.checkbox(
            &mut self.is_on,
            format!("Let {host} log in to this computer"),
        );
        if !self.is_on {
            return;
        }
        columns(ui, 2, 160.0, |ui, index| {
            if index == 0 {
                text_field(ui, "File name there", &mut self.name, "id_computer");
            } else {
                let hint = "not added there";
                let address = &mut self.here.address;
                text_field(ui, "Address of this computer", address, hint)
                    .on_hover_text("As the host reaches it. It goes into the configuration there.");
            }
        });
        let fields = ("Password there", "Repeat password there");
        self.passphrase.show_fields(ui, fields);
        if let Some(problem) = self.problem() {
            callout(ui, Tone::Warning, &problem);
        }
    }

    /// Shows what changes in the files of the host. `key` is the one from here.
    pub fn changes(&self, ui: &mut Ui, host: &str, key: &str) {
        item_title(ui, format!("Changes on {}", called(host)));
        let line = format!("the public key of {key}");
        added_lines(ui, "~/.ssh/authorized_keys", std::iter::once(line.as_str()));
        if let Some(lines) = self
            .entry()
            .and_then(|here| here.lines(self.name.trim()).ok())
        {
            added_lines(ui, "~/.ssh/keymanager.conf", lines.lines());
            let file = "~/.ssh/config, if it is missing there";
            added_lines(ui, file, std::iter::once(INCLUDE));
        }
    }

    fn entry(&self) -> Option<Here> {
        let address = self.here.address.trim();
        (self.is_on && !address.is_empty()).then(|| Here {
            address: address.to_owned(),
            ..self.here.clone()
        })
    }

    /// Why the key of the host cannot be created yet.
    pub fn problem(&self) -> Option<String> {
        if !self.is_on {
            return None;
        }
        if let Err(error) = check_new_name(self.name.trim()) {
            return Some(error.to_string());
        }
        if let Some(Err(error)) = self.entry().map(|here| here.check()) {
            return Some(sentence(&error.to_string()));
        }
        self.passphrase.problem().map(str::to_owned)
    }

    /// Hands over what was entered, and clears the passphrase.
    pub fn take(&mut self) -> Option<Theirs> {
        self.is_on.then(|| Theirs {
            name: self.name.trim().to_owned(),
            here: self.entry(),
            passphrase: self.passphrase.take(),
        })
    }
}

/// A message that may begin with the name of a key or host, which stays as it is.
fn told(text: &str) -> String {
    if text.starts_with("warning: ") {
        sentence(text)
    } else {
        text.to_owned()
    }
}

/// What to install.
pub(super) struct Wish {
    pub host: String,
    pub port: Option<u16>,
    /// Name of the key.
    pub key: String,
    pub both_ways: Option<Theirs>,
}

enum News {
    Step(String),
    Tell(String),
}

/// Talks to the user through the dialog.
struct InWindow {
    host: String,
    passphrase: Option<SecretString>,
    news: Sender<News>,
    asker: Asker,
    stop: Arc<AtomicBool>,
    has_begun: Arc<AtomicBool>,
}

impl Guide for InWindow {
    fn step(&self, text: &str) {
        // Fails only if the dialog is gone.
        let _ = self.news.send(News::Step(text.to_owned()));
    }

    fn tell(&self, text: &str) {
        let _ = self.news.send(News::Tell(text.to_owned()));
    }

    fn may_run(&self, login: &Login) -> Result<bool> {
        let may_run = match login.commands() {
            Commands::Allowed => true,
            Commands::Forced => {
                self.tell("The key that logs in there may run only one command.");
                false
            }
            Commands::Unknown => {
                let question = Prompt::Commands(self.host.clone());
                let is_over = || self.stop.load(Ordering::SeqCst);
                self.asker.ask(question, is_over).is_some()
            }
        };
        // From now on, something changes on the host.
        self.has_begun.store(may_run, Ordering::SeqCst);
        if self.stop.load(Ordering::SeqCst) {
            return Err(SessionError::Stopped.into());
        }
        Ok(may_run)
    }

    fn name(&self, _: &Login, _: &Wanted<'_>) -> Result<Named> {
        // The form has asked already.
        Ok((None, None))
    }

    fn passphrase(&self) -> Result<Option<SecretString>> {
        Ok(self.passphrase.clone())
    }
}

/// Returns whether nothing is left for the user to do.
fn install(paths: &Paths, wish: &Wish, place: &Asking, guide: &InWindow) -> Result<bool> {
    let client = client(paths).with_port(wish.port);
    let key = KeyStore::new(paths.ssh()).get(&wish.key)?;
    let login = Login::asking(&client, &wish.host, place, &guide.stop)?;
    let theirs = wish.both_ways.as_ref();
    let deployment = Deployment {
        paths,
        client: &client,
        host: &wish.host,
        key: &key,
        both_ways: theirs.is_some(),
        remote_name: theirs.map(|theirs| theirs.name.as_str()),
        here: theirs.and_then(|theirs| theirs.here.as_ref()),
    };
    Ok(deployment.run(&login, guide)?.is_complete)
}

/// An installation that runs. Dropping it ends the login, if it has not worked yet.
pub(super) struct Installing {
    host: String,
    questions: Questions,
    news: Receiver<News>,
    step: String,
    /// What was done, and what the user has to know.
    messages: Vec<String>,
    stop: Arc<AtomicBool>,
    has_begun: Arc<AtomicBool>,
    work: Task<Result<bool, String>>,
}

impl Drop for Installing {
    fn drop(&mut self) {
        // Later, something would be left half done.
        if self.can_stop() {
            self.stop.store(true, Ordering::SeqCst);
        }
    }
}

impl Installing {
    pub fn start(ui: &Ui, shared: &Shared, mut wish: Wish) -> Result<Self, String> {
        let start = || {
            let questions = Questions::new(ui.ctx())?;
            let place = asking_for_setup(&wish.host, questions.socket())
                .context("there is nowhere to ask")?;
            anyhow::Ok((questions, place))
        };
        let (questions, place) = start().map_err(|error| sentence(&format!("{error:#}")))?;
        let (sender, news) = channel();
        let guide = InWindow {
            host: wish.host.clone(),
            passphrase: wish
                .both_ways
                .as_mut()
                .and_then(|theirs| theirs.passphrase.take()),
            news: sender,
            asker: questions.asker(),
            stop: Arc::default(),
            has_begun: Arc::default(),
        };
        let host = printable(&wish.host);
        Ok(Self {
            step: format!("Logging in to {host}"),
            host,
            questions,
            news,
            messages: Vec::new(),
            stop: Arc::clone(&guide.stop),
            has_begun: Arc::clone(&guide.has_begun),
            work: Task::action(ui.ctx(), {
                let paths = shared.paths.clone();
                move || {
                    install(&paths, &wish, &place, &guide)
                        .map_err(|error| sentence(&format!("{error:#}")))
                }
            }),
        })
    }

    /// Whether nothing has changed on the host yet.
    pub fn can_stop(&self) -> bool {
        !self.has_begun.load(Ordering::SeqCst)
    }

    /// Shows the progress or a question. Returns whether the user wants to stop.
    pub fn show(&mut self, ui: &mut Ui) -> bool {
        match self.questions.show(ui) {
            Shown::Refused => return true,
            Shown::Question => return false,
            Shown::Nothing => {}
        }
        ui.heading(format!("Set up {}", self.host));
        working(ui, &self.step);
        if !self.can_stop() {
            return false;
        }
        ui.add_space(8.0);
        ui.button("Cancel").clicked()
    }

    /// The end, once it is there: what was done, or what is wrong.
    pub fn result(&mut self) -> Option<Result<Vec<String>, String>> {
        self.work.poll();
        // Afterwards, so that nothing is missing at the end.
        for news in self.news.try_iter() {
            match news {
                News::Step(text) => self.step = text,
                News::Tell(text) => self.messages.push(printable_lines(&told(&text))),
            }
        }
        let problem = match &self.work {
            Task::Running(_) => return None,
            Task::Done(Ok(true)) => return Some(Ok(std::mem::take(&mut self.messages))),
            Task::Done(Ok(false)) => None,
            Task::Done(Err(error)) => Some(printable_lines(error)),
            Task::Failed => Some("The installation failed unexpectedly.".to_owned()),
        };
        self.messages.extend(problem);
        Some(Err(self.messages.join("\n\n")))
    }
}

/// The dialog that installs a key on a host that is known already.
pub(super) struct Install {
    host: String,
    key: String,
    both_ways: BothWays,
    installing: Option<Installing>,
    /// Why the last attempt failed.
    error: Option<String>,
}

impl Install {
    pub fn new(host: &str, key: &str, both_ways: bool, paths: &Paths) -> Self {
        Self {
            host: host.to_owned(),
            key: key.to_owned(),
            both_ways: BothWays::new(both_ways, None, paths),
            installing: None,
            error: None,
        }
    }

    /// Returns whether to cancel and whether to go on.
    fn form(&mut self, ui: &mut Ui, names: &[String]) -> (bool, bool) {
        ui.heading(format!("Install a key on {}", printable(&self.host)));
        labelled(ui, "Key to install", |ui| {
            ComboBox::from_id_salt("key-to-install")
                .selected_text(&self.key)
                .width(220.0)
                .show_ui(ui, |ui| {
                    for name in names {
                        ui.selectable_value(&mut self.key, name.clone(), name);
                    }
                })
                .response
        });
        self.both_ways.show(ui, &self.host);
        let problem = self.both_ways.problem();
        section_gap(ui);
        self.both_ways.changes(ui, &self.host, &self.key);
        if self.both_ways.is_on {
            section_gap(ui);
            changes_here(ui, &self.host);
        }
        if let Some(error) = &self.error {
            callout(ui, Tone::Error, error);
        }
        let label = if self.both_ways.is_on {
            "Set up both ways"
        } else {
            "Install the key"
        };
        buttons(ui, label, problem.is_none())
    }
}

/// Shows what changes here if the host may log in.
pub(super) fn changes_here(ui: &mut Ui, host: &str) {
    item_title(ui, "Changes on this computer");
    access_here(ui, host);
}

pub(super) fn access_here(ui: &mut Ui, host: &str) {
    let line = format!("the public key of {}", called(host));
    added_lines(ui, "~/.ssh/authorized_keys", std::iter::once(line.as_str()));
}

/// What was done, for the user to read.
pub(super) struct Outcome {
    pub host: String,
    pub messages: Vec<String>,
}

impl Hosts {
    /// Tells the user that the host is ready. A single sentence needs no dialog.
    pub(super) fn tell_outcome(&mut self, shared: &mut Shared, host: &str, messages: Vec<String>) {
        if let [] | [_] = messages.as_slice() {
            let text = messages.into_iter().next();
            let text = text.unwrap_or_else(|| "The key was installed before.".to_owned());
            shared.notices.success(text);
        } else {
            self.outcome = Some(Outcome {
                host: printable(host),
                messages,
            });
        }
    }

    pub(super) fn outcome_dialog(&mut self, ui: &Ui) {
        let Some(outcome) = &self.outcome else {
            return;
        };
        let (dismissed, closed) = form_dialog(ui.ctx(), "host-outcome", WIDTH, |ui| {
            ui.heading(format!("{} is set up", outcome.host));
            let height = (ui.ctx().content_rect().height() - 220.0).max(120.0);
            ScrollArea::vertical().max_height(height).show(ui, |ui| {
                for message in &outcome.messages {
                    ui.add(egui::Label::new(message).wrap());
                }
            });
            ui.add_space(8.0);
            primary_button(ui, "Close", true)
        });
        if dismissed || closed {
            self.outcome = None;
        }
    }

    pub(super) fn install_dialog(&mut self, ui: &Ui, shared: &mut Shared) {
        let Some(install) = &mut self.install else {
            return;
        };
        let result = install.installing.as_mut().and_then(Installing::result);
        if let Some(result) = result {
            install.installing = None;
            match result {
                Ok(messages) => {
                    let host = install.host.clone();
                    self.install = None;
                    self.tell_outcome(shared, &host, messages);
                    return;
                }
                Err(error) => install.error = Some(error),
            }
        }
        let names = self.keys.as_ref().and_then(|keys| keys.as_ref().ok());
        let names = names.map_or_default(Vec::as_slice);
        let (dismissed, (cancel, go)) = form_dialog(ui.ctx(), "install-key", WIDTH, |ui| {
            if let Some(installing) = &mut install.installing {
                return (installing.show(ui), false);
            }
            install.form(ui, names)
        });
        if let Some(installing) = &install.installing {
            if cancel || dismissed && installing.can_stop() {
                install.installing = None;
            }
        } else if cancel || dismissed {
            self.install = None;
        } else if go {
            install.error = None;
            let wish = Wish {
                host: install.host.clone(),
                port: None,
                key: install.key.clone(),
                both_ways: install.both_ways.take(),
            };
            match Installing::start(ui, shared, wish) {
                Ok(installing) => install.installing = Some(installing),
                Err(error) => install.error = Some(error),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_of_the_host_needs_a_usable_name_and_address() {
        let dir = tempfile::tempdir().unwrap();
        let mut theirs = BothWays::new(true, Some("desk.example.org"), &Paths::below(dir.path()));
        assert_eq!(theirs.problem(), None);
        for name in ["", "../x", "a\tb"] {
            theirs.name = name.to_owned();
            assert!(theirs.problem().is_some(), "{name}");
        }
        theirs.name = "id_desk".to_owned();
        theirs.here.address = "a b".to_owned();
        assert!(theirs.problem().is_some());
        // Without an address, the host gets only the key.
        theirs.here.address = String::new();
        assert_eq!(theirs.problem(), None);
        let taken = theirs.take().unwrap();
        assert!(taken.here.is_none() && taken.passphrase.is_none());
        theirs.is_on = false;
        assert!(theirs.take().is_none());
    }

    #[test]
    fn hosts_are_called_by_their_short_name() {
        assert_eq!(called("me@web.example.org"), "web");
        assert_eq!(called("192.0.2.1"), "192.0.2.1");
        assert_eq!(called(" "), "the host");
        assert_eq!(name_for("My Web"), "id_my_web");
    }

    #[test]
    fn names_keep_their_letters_in_messages() {
        assert_eq!(told("admin can log in."), "admin can log in.");
        assert_eq!(told("warning: web is old."), "Warning: web is old.");
    }
}
