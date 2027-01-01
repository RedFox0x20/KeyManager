//! Encrypting and decrypting with age.

use super::keys::{Key, Keys, Kind};
use super::{FolderButton, Slow, two_cards};
use crate::activity;
use crate::contacts::{Advice, open_book};
use crate::files::{
    age_keys, decrypted_name, encrypt_path, encrypted_name, is_folder_name, open_counted, unpack,
};
use crate::gui::pages::Shared;
use crate::gui::pages::parts::{
    Input, Source, Subject, output_box, recipient_box, secret_box, unverified_notes,
};
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    SecretInput, callout, description, field_width, labelled, primary_button, section_gap,
    strength_badge, working,
};
use crate::gui::worker::Task;
use crate::messages::{with_extension, write_file};
use anyhow::{Context as _, Result, bail};
use egui::{ComboBox, Ui};
use km_core::algorithm::Strength;
use km_files::PrivatePart;
use km_files::age::{Audience, Opener, Sealed, encrypt};
use km_files::progress::Progress;
use km_platform::fs::Access;
use km_platform::paths::Paths;
use secrecy::SecretString;
use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use zeroize::Zeroizing;

enum Output {
    Text(Zeroizing<String>),
    /// What was written, for the notice.
    Saved(String),
}

/// What a file needs to be opened.
enum Need {
    /// One of these keys, with whether it has a passphrase. Several if the
    /// file could be for any of them.
    Keys(Vec<(String, bool)>),
    Password,
}

/// Everything that an encrypted text depends on, apart from the text itself.
#[derive(Default, PartialEq, Eq)]
struct Question {
    /// `None` if it is for a password.
    recipients: Option<BTreeSet<String>>,
    /// Whether another password was typed since. The used one is forgotten.
    has_password: bool,
}

pub struct Age {
    keys: Keys,
    input: Input,
    folder: FolderButton,
    with_password: bool,
    recipients: BTreeSet<String>,
    password: SecretInput,
    repeat: SecretInput,
    replace: bool,
    encrypting: Slow<Output>,
    /// What the encrypted text is the answer to.
    asked: (Subject, Question),
    encrypted: Option<Zeroizing<String>>,
    sealed: Input,
    need: Option<(Subject, Task<Result<Need, String>>)>,
    candidate: usize,
    secret: SecretInput,
    replace_opened: bool,
    decrypting: Slow<Output>,
    /// The text that is or was decrypted, and the result.
    opened: Subject,
    decrypted: Option<Zeroizing<String>>,
}

impl Default for Age {
    fn default() -> Self {
        // This page is about files first of all.
        let input = || Input {
            is_file: true,
            ..Input::default()
        };
        Self {
            keys: Keys::new(Kind::Age),
            input: input(),
            folder: FolderButton::default(),
            with_password: false,
            recipients: BTreeSet::new(),
            password: SecretInput::default(),
            repeat: SecretInput::default(),
            replace: false,
            encrypting: Slow::default(),
            asked: Default::default(),
            encrypted: None,
            sealed: input(),
            need: None,
            candidate: 0,
            secret: SecretInput::default(),
            replace_opened: false,
            decrypting: Slow::default(),
            opened: Subject::default(),
            decrypted: None,
        }
    }
}

fn seal(
    paths: &Paths,
    recipients: &BTreeSet<String>,
    password: Option<SecretString>,
    source: &Source,
    replace: bool,
    progress: &Progress,
) -> Result<Output> {
    let audience = if let Some(password) = password {
        Audience::Password(password)
    } else {
        let keys = age_keys(paths);
        let contacts = open_book(paths)?;
        let recipients = recipients.iter().map(|name| {
            let key = keys.get(name)?;
            // The user may have rejected it since the list was read.
            Advice::for_age(&contacts, &key).note()?;
            Ok(key.recipient)
        });
        Audience::Recipients(recipients.collect::<Result<_>>()?)
    };
    match source {
        Source::Text(text) => {
            let mut output = Vec::new();
            encrypt(&audience, true, text.as_bytes(), &mut output)?;
            activity::record(paths, "Encrypted with age", "a text");
            Ok(Output::Text(String::from_utf8(output)?.into()))
        }
        Source::File(path) => {
            let target = encrypted_name(path);
            write_file(&target, replace, Access::Default, |output| {
                encrypt_path(path, &audience, false, output, progress)
            })?;
            activity::record(paths, "Encrypted with age", &path.display().to_string());
            Ok(Output::Saved(format!(
                "Saved the encrypted file as {}.",
                target.display()
            )))
        }
    }
}

fn read<'a>(source: &'a Source, progress: &Progress) -> Result<Sealed<Box<dyn Read + 'a>>> {
    let input: Box<dyn Read> = match source {
        Source::Text(text) => Box::new(text.as_bytes()),
        Source::File(file) => Box::new(open_counted(file, progress)?),
    };
    Ok(Sealed::read(input)?)
}

fn find_need(paths: &Paths, source: &Source) -> Result<Need> {
    let sealed = read(source, &Progress::default())?;
    if sealed.needs_password() {
        return Ok(Need::Password);
    }
    let keys = age_keys(paths);
    let mut locked = Vec::new();
    for key in keys.list()? {
        if key.private == PrivatePart::Missing || !sealed.accepts(key.algorithm()) {
            continue;
        }
        if key.private == PrivatePart::Encrypted {
            locked.push((key.name, true));
        } else if sealed.opens_with(&keys.load(&key.name, None)?)? {
            return Ok(Need::Keys(vec![(key.name, false)]));
        }
    }
    if locked.is_empty() {
        bail!("you do not have a key that opens this file");
    }
    Ok(Need::Keys(locked))
}

/// Opens a file with a key, or with a password if there is no key.
fn open(
    paths: &Paths,
    source: &Source,
    key: Option<&str>,
    secret: Option<SecretString>,
    replace: bool,
    progress: &Progress,
) -> Result<Output> {
    let opener = match (key, secret) {
        (Some(name), secret) => Opener::Identity(age_keys(paths).load(name, secret.as_ref())?),
        (None, Some(password)) => Opener::Password(password),
        (None, None) => bail!("enter the password"),
    };
    let sealed = read(source, progress)?;
    let file = match source {
        Source::Text(text) => {
            // Large enough for the result: growing would leave a copy of it.
            let mut output = Zeroizing::new(Vec::with_capacity(text.len()));
            sealed.open(&opener, &mut *output)?;
            activity::record(paths, "Decrypted with age", "a text");
            let text = std::str::from_utf8(&output)
                .context("this contains no text; save it as a file and open that")?;
            return Ok(Output::Text(text.to_owned().into()));
        }
        Source::File(file) => file,
    };
    let saved = if is_folder_name(file) {
        let folder = match file.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        let created = unpack(sealed, &opener, folder, replace)?;
        let created: Vec<_> = created.iter().map(|p| p.display().to_string()).collect();
        format!("Unpacked {}.", created.join(", "))
    } else {
        let target = decrypted_name(file).unwrap_or_else(|| with_extension(file, "decrypted"));
        write_file(&target, replace, Access::Private, |output| {
            Ok(sealed.open(&opener, output)?)
        })?;
        format!("Saved the decrypted file as {}.", target.display())
    };
    activity::record(paths, "Decrypted with age", &file.display().to_string());
    Ok(Output::Saved(saved))
}

impl Age {
    pub fn refresh(&mut self) {
        self.keys.refresh();
        self.need = None;
    }

    pub fn encrypt(&mut self, path: &Path) {
        self.input.choose(path);
    }

    pub fn open(&mut self, path: &Path) {
        self.sealed.choose(path);
    }

    pub fn import_key(&mut self, path: Option<&Path>) {
        self.keys.import(path);
    }

    pub fn collect(&mut self, shared: &mut Shared) {
        self.keys.collect(shared);
        match self.encrypting.collect(shared) {
            Some(Output::Text(text)) => self.encrypted = Some(text),
            Some(Output::Saved(text)) => shared.notices.success(text),
            None => {}
        }
        match self.decrypting.collect(shared) {
            Some(Output::Text(text)) => self.decrypted = Some(text),
            Some(Output::Saved(text)) => shared.notices.success(text),
            None => {}
        }
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        self.keys.show(ui, shared);
        section_gap(ui);
        two_cards(ui, ["Encrypt", "Decrypt"], |ui, index| {
            if index == 0 {
                self.encrypt_card(ui, shared);
            } else {
                self.decrypt_card(ui, shared);
            }
        });
    }

    fn recipient_list(&mut self, ui: &mut Ui, keys: &[Key]) {
        self.recipients.retain(|name| {
            keys.iter()
                .any(|key| key.name == *name && !matches!(key.advice, Advice::Rejected(_)))
        });
        ui.label("Who can open it");
        if keys.is_empty() {
            let text = "There is no key yet. Create or import one above, or use a password.";
            description(ui, text);
        }
        egui::ScrollArea::vertical()
            .id_salt("age-recipients")
            .max_height(180.0)
            .show(ui, |ui| {
                for key in keys {
                    ui.horizontal_wrapped(|ui| {
                        let mut chosen = self.recipients.contains(&key.name);
                        let own = key.is_own();
                        if recipient_box(ui, &mut chosen, &key.name, own, &key.advice).changed() {
                            if chosen {
                                self.recipients.insert(key.name.clone());
                            } else {
                                self.recipients.remove(&key.name);
                            }
                        }
                        strength_badge(ui, key.strength);
                    });
                }
            });
    }

    /// Explains why encryption cannot start yet.
    fn problem(&self, keys: &[Key]) -> Option<&'static str> {
        let chosen = || keys.iter().filter(|k| self.recipients.contains(&k.name));
        let weak = |key: &Key| key.strength == Strength::Classical;
        if self.input.is_empty() {
            Some("Enter a text or choose a file or folder.")
        } else if self.with_password {
            if self.password.is_empty() {
                Some("Enter a password.")
            } else if !self.password.matches(&self.repeat) {
                Some("The passwords do not match.")
            } else {
                None
            }
        } else if self.recipients.is_empty() {
            Some("Choose who can open it.")
        } else if chosen().any(weak) && !chosen().all(weak) {
            Some(
                "Hybrid and classical keys cannot share a file, because the weakest key decides \
                 how safe it is. Encrypt it once for each kind.",
            )
        } else {
            None
        }
    }

    fn encrypt_card(&mut self, ui: &mut Ui, shared: &mut Shared) {
        self.input
            .show(ui, "Text, file or folder to encrypt", shared);
        if self.input.is_file
            && let Some(folder) = self.folder.show(ui, shared)
        {
            self.input.choose(&folder);
        }
        ui.horizontal_wrapped(|ui| {
            ui.radio_value(&mut self.with_password, false, "For chosen people");
            ui.radio_value(&mut self.with_password, true, "With a password");
        });
        let mut keys = Arc::default();
        if self.with_password {
            self.password.show(ui, "Password of the new file");
            self.repeat.show(ui, "Repeat the password");
        } else {
            let Some(loaded) = self.keys.load(ui, &shared.paths) else {
                return;
            };
            keys = loaded;
            self.recipient_list(ui, &keys);
        }
        let problem = self.problem(&keys);
        let chosen = keys.iter().filter(|k| self.recipients.contains(&k.name));
        unverified_notes(ui, chosen.clone().map(|key| &key.advice));
        let is_weak = chosen.clone().any(|key| !key.strength.is_quantum_safe());
        if is_weak && problem.is_none() {
            let text = "Not post-quantum: the chosen keys are classical. Someone who records the \
                        file now could read it with a future quantum computer.";
            callout(ui, Tone::Warning, text);
        }
        if self.input.is_file {
            let text = "Replace the encrypted file if there is one";
            ui.checkbox(&mut self.replace, text);
        }
        ui.horizontal_wrapped(|ui| {
            let ready = problem.is_none() && !self.encrypting.is_running();
            if primary_button(ui, "Encrypt", ready) {
                self.start_encrypting(ui, shared);
            }
            self.encrypting.show(ui);
        });
        if let Some(problem) = problem.filter(|_| !self.encrypting.is_running()) {
            description(ui, problem);
        }
        if self.encrypted.is_some()
            && !(self.input.is_about(&self.asked.0) && self.asked.1 == self.question())
        {
            // The text would seem to be for the new recipients.
            self.encrypted = None;
        }
        if let Some(text) = &self.encrypted {
            output_box(ui, "Encrypted", text, shared);
        }
    }

    fn question(&self) -> Question {
        Question {
            recipients: (!self.with_password).then(|| self.recipients.clone()),
            has_password: self.with_password && !self.password.is_empty(),
        }
    }

    fn start_encrypting(&mut self, ui: &Ui, shared: &Shared) {
        self.encrypted = None;
        let paths = shared.paths.clone();
        let recipients = self.recipients.clone();
        let password = self.with_password.then(|| self.password.take());
        self.repeat = SecretInput::default();
        // The password was taken out above.
        self.asked = (self.input.subject(), self.question());
        let (source, replace) = (self.input.source(), self.replace);
        self.encrypting.start(ui, move |progress| {
            seal(&paths, &recipients, password, &source, replace, progress)
        });
    }

    /// Finds out what the file needs whenever the user changes it.
    fn update_need(&mut self, ui: &Ui, paths: &Paths) {
        if !self.sealed.is_about(&self.opened) {
            // The result would seem to be about the new file.
            self.decrypted = None;
        }
        if self.sealed.is_empty() {
            self.need = None;
        } else if self
            .need
            .as_ref()
            .is_none_or(|(old, _)| !self.sealed.is_about(old))
        {
            let subject = self.sealed.subject();
            let (paths, source) = (paths.clone(), self.sealed.source());
            let task = Task::spawn(ui.ctx(), move || {
                find_need(&paths, &source).map_err(|error| format!("{error:#}"))
            });
            self.need = Some((subject, task));
            self.candidate = 0;
            // It was meant for the file before.
            self.secret = SecretInput::default();
        }
        if let Some((_, task)) = &mut self.need {
            task.poll();
        }
    }

    /// Asks for what is missing. Returns the key, and whether all is there.
    fn show_need(&mut self, ui: &mut Ui) -> (Option<String>, bool) {
        match self.need.as_ref().map(|(_, task)| task) {
            None => (None, false),
            Some(Task::Running(_)) => {
                working(ui, "Reading the file");
                (None, false)
            }
            Some(Task::Failed) => {
                callout(ui, Tone::Error, "The file could not be read.");
                (None, false)
            }
            Some(Task::Done(Err(problem))) => {
                callout(ui, Tone::Warning, problem);
                (None, false)
            }
            Some(Task::Done(Ok(Need::Password))) => {
                self.secret.show(ui, "Password of the file");
                (None, !self.secret.is_empty())
            }
            Some(Task::Done(Ok(Need::Keys(keys)))) => {
                if keys.len() > 1 {
                    let text = "The file does not say which key opens it. Try one after another.";
                    description(ui, text);
                    let before = self.candidate;
                    let name = |index: usize| keys.get(index).map_or("", |(name, _)| name);
                    labelled(ui, "Decrypt with", |ui| {
                        let field = ComboBox::from_id_salt("age-key");
                        let field = field.selected_text(name(self.candidate));
                        let field = field.width(field_width(ui)).truncate();
                        let field = field.show_ui(ui, |ui| {
                            for (index, (name, _)) in keys.iter().enumerate() {
                                ui.selectable_value(&mut self.candidate, index, name);
                            }
                        });
                        field.response
                    });
                    if self.candidate != before {
                        // It was meant for the other key.
                        self.secret = SecretInput::default();
                    }
                }
                let Some((name, locked)) = keys.get(self.candidate) else {
                    return (None, false);
                };
                if *locked {
                    self.secret.show(ui, &format!("Password of {name}"));
                } else {
                    ui.label(format!("Opens with your key {name}."));
                }
                (Some(name.clone()), !locked || !self.secret.is_empty())
            }
        }
    }

    fn decrypt_card(&mut self, ui: &mut Ui, shared: &mut Shared) {
        self.sealed.show(ui, "Encrypted text or .age file", shared);
        self.update_need(ui, &shared.paths);
        let (key, ready) = self.show_need(ui);
        if self.sealed.is_file {
            let is_folder = is_folder_name(&self.sealed.file.path());
            let text = if is_folder {
                "Replace files in the folder if it exists"
            } else {
                "Replace the decrypted file if there is one"
            };
            ui.checkbox(&mut self.replace_opened, text);
        }
        ui.horizontal_wrapped(|ui| {
            let ready = ready && !self.decrypting.is_running();
            if primary_button(ui, "Decrypt", ready) {
                self.decrypted = None;
                self.opened = self.sealed.subject();
                let paths = shared.paths.clone();
                let source = self.sealed.source();
                let secret = (!self.secret.is_empty()).then(|| self.secret.take());
                let replace = self.replace_opened;
                self.decrypting.start(ui, move |progress| {
                    open(&paths, &source, key.as_deref(), secret, replace, progress)
                });
            }
            self.decrypting.show(ui);
        });
        if let Some(text) = &self.decrypted {
            secret_box(ui, "Decrypted", text);
            if ui.button("Clear").clicked() {
                self.decrypted = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::pages::Page;
    use crate::gui::pages::testing::{open, wait};
    use egui_kittest::kittest::Queryable;
    use km_files::age::Algorithm;

    #[test]
    fn encrypted_text_disappears_when_the_recipients_change() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        for name in ["anna", "bob"] {
            let store = crate::files::age_keys(&paths);
            store.generate(name, Algorithm::X25519, None).unwrap();
        }
        let mut harness = open(Page::Files, paths);
        wait(&mut harness, |h| h.query_by_label("bob (you)").is_some());
        let age = &mut harness.state_mut().files.age;
        age.input.is_file = false;
        age.input.text.push_str("hello");
        harness.run_steps(3);
        harness.get_by_label("anna (you)").click();
        harness.run_steps(3);
        let button = egui::Role::Button;
        harness.get_by_role_and_label(button, "Encrypt").click();
        wait(&mut harness, |h| h.state().files.age.encrypted.is_some());
        harness.get_by_label("bob (you)").click();
        harness.run_steps(3);
        assert!(harness.state().files.age.encrypted.is_none());
    }

    #[test]
    fn passphrase_for_another_file_is_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = open(Page::Files, Paths::below(dir.path()));
        harness.state_mut().files.age.sealed.file.path = "/a.age".to_owned();
        harness.run_steps(3);
        harness.state_mut().files.age.secret = SecretInput::typed("secret");
        harness.state_mut().files.age.sealed.file.path = "/b.age".to_owned();
        harness.run_steps(3);
        assert!(harness.state().files.age.secret.is_empty());
    }
}
