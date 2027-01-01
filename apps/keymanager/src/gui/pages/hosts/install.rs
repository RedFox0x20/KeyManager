//! Installs a key on a host in the background. The dialog that started it shows the
//! questions of OpenSSH, such as the one for the password of the server.

use super::{Hosts, remote_name_problem};
use crate::cli::ssh::client;
use crate::deploy::{Deployment, Guide, Named, both_ways_warning};
use crate::gui::pages::Shared;
use crate::gui::questions::{Asker, Questions, Shown};
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    NewPassphrase, buttons, callout, description, form_dialog, labelled, primary_button, sentence,
    text_field, working,
};
use crate::gui::worker::Task;
use crate::messages::{printable, printable_lines};
use crate::prompt::{Prompt, asking_for_setup};
use anyhow::{Context as _, Result};
use egui::{ComboBox, ScrollArea, Ui};
use km_platform::paths::Paths;
use km_ssh::login::{Commands, Login};
use km_ssh::session::{Asking, SessionError};
use km_ssh::store::KeyStore;
use km_ssh::way_back::Wanted;
use secrecy::SecretString;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};

/// Width of the dialogs.
const WIDTH: f32 = 520.0;

/// Whether the host may log in here too, and with which key.
#[derive(Default)]
pub(super) struct BothWays {
    pub is_on: bool,
    /// File name of the key on the host. Empty for the usual one.
    name: String,
    passphrase: NewPassphrase,
}

/// The key of the host, if it may log in here.
pub(super) struct Theirs {
    name: Option<String>,
    passphrase: Option<SecretString>,
}

impl BothWays {
    /// Draws the fields, and says what this means.
    pub fn show(&mut self, ui: &mut Ui, host: &str) {
        ui.checkbox(
            &mut self.is_on,
            "Set up both ways: also let it log in to this computer",
        );
        if !self.is_on {
            return;
        }
        let host = if host.is_empty() { "the host" } else { host };
        callout(ui, Tone::Warning, &both_ways_warning(host));
        ui.indent("both-ways", |ui| {
            text_field(
                ui,
                "File name of the host's own key",
                &mut self.name,
                "the usual name",
            );
            if let Some(problem) = remote_name_problem(&self.name) {
                callout(ui, Tone::Warning, &problem);
            }
            let fields = (
                "Passphrase for the host's key",
                "Repeat the passphrase for the host's key",
            );
            self.passphrase.show_named(
                ui,
                "No passphrase for the host's key (less secure)",
                fields,
            );
            description(
                ui,
                "The key is created on the host and stays there. If the host has one already, it \
                 is used with the passphrase that it has.",
            );
        });
    }

    /// Why the key of the host cannot be created yet.
    pub fn problem(&self) -> Option<String> {
        if !self.is_on {
            return None;
        }
        remote_name_problem(&self.name).or_else(|| {
            let problem = self.passphrase.problem()?;
            Some(format!("The host's key: {problem}"))
        })
    }

    /// Hands over what was entered, and clears the passphrase.
    pub fn take(&mut self) -> Option<Theirs> {
        let name = self.name.trim();
        self.is_on.then(|| Theirs {
            name: (!name.is_empty()).then(|| name.to_owned()),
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
        remote_name: theirs.and_then(|theirs| theirs.name.as_deref()),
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
    pub fn new(host: &str, key: &str, both_ways: bool) -> Self {
        Self {
            host: host.to_owned(),
            key: key.to_owned(),
            both_ways: BothWays {
                is_on: both_ways,
                ..BothWays::default()
            },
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
        if let Some(problem) = &problem {
            description(ui, problem);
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
    fn names_keep_their_letters_in_messages() {
        assert_eq!(told("admin can log in."), "admin can log in.");
        assert_eq!(told("warning: web is old."), "Warning: web is old.");
    }
}
