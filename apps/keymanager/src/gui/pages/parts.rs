//! What the pages for signing and for encryption have in common.

use super::Shared;
use crate::agent_keys::InAgent;
use crate::cards::{self, OnCard};
use crate::contacts::{Advice, open_book};
use crate::gui::browser::Group;
use crate::gui::card_pin::{CardPin, Unlock};
use crate::gui::clipboard::copy_secret;
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    NewPassphrase, SecretInput, announced_callout, buttons, callout, description, field_width,
    item_title, labelled, secret_text, section_gap, working,
};
use crate::gui::worker::Task;
use crate::messages::{Outcome, Report, can_sign, can_sign_somehow, printable};
use crate::{ssh_keys, through_gnupg};
use egui::{Checkbox, ComboBox, Response, RichText, TextEdit, Ui};
use egui_phosphor::regular as icon;
use km_core::outdated::{Outdated, Urgency};
use km_pgp::gnupg::GnupgKey;
use km_pgp::store::{KeyEntry, KeyStore, SecretPart};
use km_platform::paths::Paths;
use km_ssh::store::{KeyEntry as SshKeyEntry, KeyStore as SshKeyStore};
use secrecy::SecretString;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Field for the name of a file, with a button to look for it.
#[derive(Default)]
pub struct FileField {
    pub path: String,
    picker: Option<Task<Option<PathBuf>>>,
}

impl FileField {
    pub fn show(&mut self, ui: &mut Ui, label: &str, hint: &str, shared: &Shared) {
        if let Some(picker) = &mut self.picker {
            picker.poll();
            match picker {
                Task::Running(_) => {}
                Task::Done(chosen) => {
                    if let Some(path) = chosen.take() {
                        self.path = path.display().to_string();
                    }
                    self.picker = None;
                }
                Task::Failed => self.picker = None,
            }
        }
        labelled(ui, label, |ui| {
            let row = ui.horizontal(|ui| {
                // Leaves space for the button in a narrow column.
                let width = (ui.available_width() - 130.0).clamp(120.0, 480.0);
                let field = TextEdit::singleline(&mut self.path)
                    .hint_text(hint)
                    .desired_width(width);
                let field = ui.add(field);
                let button = egui::Button::new(format!("{}  Browse", icon::FOLDER_OPEN));
                let ready = self.picker.is_none() && shared.may_open_windows;
                if ui.add_enabled(ready, button).clicked() {
                    // Some systems insist on starting this in the main thread. The
                    // waiting must not happen there.
                    let choice = rfd::AsyncFileDialog::new().pick_file();
                    self.picker = Some(Task::spawn(ui.ctx(), move || {
                        pollster::block_on(choice).map(|file| file.path().to_owned())
                    }));
                }
                field
            });
            row.inner
        });
    }

    pub fn path(&self) -> PathBuf {
        PathBuf::from(self.path.trim())
    }

    pub fn is_empty(&self) -> bool {
        self.path.trim().is_empty()
    }
}

/// What to work on.
pub enum Source {
    Text(Zeroizing<String>),
    File(PathBuf),
}

impl Source {
    /// Names it without telling the contents.
    pub fn describe(&self) -> String {
        match self {
            Self::Text(_) => "a text".to_owned(),
            Self::File(path) => path.display().to_string(),
        }
    }
}

/// The text, or the path of the file.
#[derive(Default, PartialEq, Eq)]
pub struct Subject(bool, Zeroizing<String>);

/// Lets the user enter text or choose a file.
#[derive(Default)]
pub struct Input {
    pub is_file: bool,
    pub text: Zeroizing<String>,
    pub file: FileField,
}

impl Input {
    pub fn show(&mut self, ui: &mut Ui, label: &str, shared: &Shared) {
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.is_file, false, "Text");
            ui.selectable_value(&mut self.is_file, true, "File");
        });
        if self.is_file {
            let hint = crate::gui::file_hint();
            self.file.show(ui, label, hint, shared);
        } else {
            labelled(ui, label, |ui| {
                // Long texts scroll inside, so that the button stays near.
                let area = egui::ScrollArea::vertical().id_salt(label);
                let area = area.max_height(220.0).show(ui, |ui| {
                    ui.add(
                        TextEdit::multiline(&mut *self.text)
                            .id_salt(label)
                            .code_editor()
                            .desired_width(f32::INFINITY)
                            .desired_rows(6),
                    )
                });
                area.inner
            });
        }
    }

    /// Takes a file that the user dropped on the window.
    pub fn choose(&mut self, path: &Path) {
        self.is_file = true;
        self.file.path = path.display().to_string();
    }

    pub fn is_empty(&self) -> bool {
        if self.is_file {
            self.file.is_empty()
        } else {
            self.text.is_empty()
        }
    }

    /// What the result of an operation is about.
    pub fn subject(&self) -> Subject {
        let text = if self.is_file {
            self.file.path.trim().to_owned().into()
        } else {
            self.text.clone()
        };
        Subject(self.is_file, text)
    }

    /// Whether a result is about what is entered now. Unlike a comparison with
    /// [`Self::subject`], this copies nothing, so it can run in every frame.
    pub fn is_about(&self, subject: &Subject) -> bool {
        let text = if self.is_file {
            self.file.path.trim()
        } else {
            &self.text
        };
        subject.0 == self.is_file && *subject.1 == text
    }

    pub fn source(&self) -> Source {
        if self.is_file {
            Source::File(self.file.path())
        } else {
            Source::Text(self.text.clone())
        }
    }
}

/// The keys one can choose from.
#[derive(Default)]
pub struct Keys {
    pub pgp: Vec<KeyEntry>,
    pub ssh: Vec<SshKeyEntry>,
    /// What is outdated about SSH keys, by name.
    pub ssh_warnings: HashMap<String, Vec<Outdated>>,
    /// What the user decided about each OpenPGP key, by fingerprint.
    pub advice: HashMap<String, Advice>,
    /// Keys that sign with a card, by fingerprint.
    pub signing_cards: HashMap<String, OnCard>,
    /// Keys that the agent uses without their passphrase or PIN.
    pub in_agent: InAgent,
    /// Keys that can sign, and whose secret only GnuPG has.
    pub in_gnupg: Vec<GnupgKey>,
}

fn load_keys(paths: &Paths) -> anyhow::Result<Keys> {
    let (pgp, ssh) = (
        KeyStore::new(paths.openpgp()),
        SshKeyStore::new(paths.ssh()),
    );
    let keys = pgp.list()?.keys;
    // Signing works without the contacts. Encrypting reads them again and fails.
    let contacts = open_book(paths).ok();
    let (mut advice, mut signing_cards) = (HashMap::new(), HashMap::new());
    for key in &keys {
        if let Some(contacts) = &contacts {
            let id = key.info.fingerprint.clone();
            advice.insert(id, Advice::for_pgp(contacts, key));
        }
        if let Some(place) = cards::signing_card(&pgp, key)? {
            signing_cards.insert(key.info.fingerprint.clone(), place);
        }
    }
    let is_here = |id: &str| {
        let mut keys = keys.iter().filter(|key| can_sign_somehow(key));
        keys.any(|key| key.info.fingerprint == id)
    };
    // The keys that are here work even if GnuPG has a problem.
    let mut in_gnupg = through_gnupg::own_keys(paths).unwrap_or_default();
    in_gnupg.retain(|key| key.can_sign() && !is_here(&key.fingerprint));
    let ssh = ssh.list()?;
    let warnings = |key: &SshKeyEntry| (key.name.clone(), ssh_keys::warnings(key));
    Ok(Keys {
        in_gnupg,
        pgp: keys,
        ssh_warnings: ssh.iter().map(warnings).collect(),
        ssh,
        advice,
        signing_cards,
        in_agent: InAgent::find(paths),
    })
}

/// Something that a page reads in the background, such as a list of keys. What was read
/// last stays until it was read again, so that choices and dialogs keep their places.
pub struct Reading<T> {
    task: Option<Task<Result<T, String>>>,
    /// The last result, or why there is none.
    last: Option<Result<Arc<T>, String>>,
    is_current: bool,
}

impl<T> Default for Reading<T> {
    fn default() -> Self {
        Self {
            task: None,
            last: None,
            is_current: false,
        }
    }
}

impl<T: Send + 'static> Reading<T> {
    /// Reads it again when it is needed next.
    pub fn refresh(&mut self) {
        // What is being read could be from before the change.
        self.task = None;
        self.is_current = false;
    }

    /// Returns it once it is there, and starts to read it if that is needed.
    pub fn get(
        &mut self,
        ctx: &egui::Context,
        paths: &Paths,
        read: impl FnOnce(&Paths) -> Result<T, String> + Send + 'static,
    ) -> Option<Arc<T>> {
        if !self.is_current && self.task.is_none() {
            let paths = paths.clone();
            self.task = Some(Task::spawn(ctx, move || read(&paths)));
        }
        if let Some(task) = &mut self.task {
            task.poll();
        }
        match self.task.take() {
            Some(Task::Done(result)) => self.finish(result.map(Arc::new)),
            Some(Task::Failed) => self.finish(Err("The files could not be read.".to_owned())),
            running => self.task = running,
        }
        self.last.as_ref()?.as_ref().ok().cloned()
    }

    /// Whether nothing changed since it was read.
    pub const fn is_current(&self) -> bool {
        self.is_current
    }

    fn finish(&mut self, result: Result<Arc<T>, String>) {
        self.last = Some(result);
        self.is_current = true;
    }

    /// What was read last.
    #[cfg(test)]
    pub fn last(&self) -> Option<&T> {
        self.last.as_ref()?.as_deref().ok()
    }

    /// Like [`Self::get`], and shows progress or the error.
    pub fn show(
        &mut self,
        ui: &mut Ui,
        paths: &Paths,
        read: impl FnOnce(&Paths) -> Result<T, String> + Send + 'static,
    ) -> Option<Arc<T>> {
        let found = self.get(ui.ctx(), paths, read);
        if found.is_none() {
            self.show_state(ui);
        }
        found
    }

    /// Shows progress, or why there is nothing.
    pub fn show_state(&self, ui: &mut Ui) {
        match &self.last {
            Some(Err(error)) => {
                announced_callout(ui, Tone::Error, error);
            }
            _ => {
                working(ui, "Loading");
            }
        }
    }
}

/// The groups of a list. They are made again only if the list or the search changed, as
/// that takes long with many entries.
pub struct Groups<T> {
    source: Option<(Arc<T>, String)>,
    groups: Arc<[Group]>,
}

impl<T> Default for Groups<T> {
    fn default() -> Self {
        Self {
            source: None,
            groups: Arc::new([]),
        }
    }
}

impl<T> Groups<T> {
    /// `make` gets the search in lower case.
    pub fn get(
        &mut self,
        list: &Arc<T>,
        search: &str,
        make: impl FnOnce(&str) -> Vec<Group>,
    ) -> Arc<[Group]> {
        let is_same = |(old, text): &(Arc<T>, String)| Arc::ptr_eq(old, list) && text == search;
        if !self.source.as_ref().is_some_and(is_same) {
            self.groups = make(&search.to_lowercase()).into();
            self.source = Some((Arc::clone(list), search.to_owned()));
        }
        Arc::clone(&self.groups)
    }
}

/// What to say after the passphrase of a key changed.
pub fn passphrase_changed(name: &str, is_protected: bool) -> String {
    if is_protected {
        format!("Changed the passphrase of {name}.")
    } else {
        format!("The private key of {name} has no passphrase now.")
    }
}

/// The keys, read in the background.
#[derive(Default)]
pub struct KeyList(Reading<Keys>);

impl KeyList {
    /// Reads the keys again when they are needed next.
    pub fn refresh(&mut self) {
        self.0.refresh();
    }

    /// Returns the keys once they are there, and shows progress or errors.
    pub fn show(&mut self, ui: &mut Ui, paths: &Paths) -> Option<Arc<Keys>> {
        let read = |paths: &Paths| load_keys(paths).map_err(|error| format!("{error:#}"));
        self.0.show(ui, paths, read)
    }
}

/// The result of a check. It stays when the user leaves the page. Afterwards it says that
/// it is from before, because what counts may have changed in the meantime: a key that was
/// imported or rejected, an authority that is trusted now, or the file itself.
pub struct Finding<T> {
    value: Option<T>,
    was_shown: bool,
    is_old: bool,
}

impl<T> Default for Finding<T> {
    fn default() -> Self {
        Self {
            value: None,
            was_shown: false,
            is_old: false,
        }
    }
}

impl<T> Finding<T> {
    pub fn set(&mut self, value: T) {
        *self = Self {
            value: Some(value),
            was_shown: false,
            is_old: false,
        };
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }

    pub const fn get(&self) -> Option<&T> {
        self.value.as_ref()
    }

    /// Called when the page opens. A check that ended while another page was open is new.
    pub const fn page_opened(&mut self) {
        self.is_old = self.was_shown;
    }

    /// Returns what to show, below a note if it is old.
    pub fn show(&mut self, ui: &mut Ui) -> Option<&T> {
        let value = self.value.as_ref()?;
        self.was_shown = true;
        if self.is_old {
            let text = "This result is from before you left the page. Check again if something \
                        changed.";
            callout(ui, Tone::Info, text);
        }
        Some(value)
    }
}

/// Fields that change the passphrase of a key.
#[derive(Default)]
pub struct PassphraseChange {
    /// Whether the key has a passphrase now.
    locked: bool,
    old: SecretInput,
    new: NewPassphrase,
}

impl PassphraseChange {
    pub fn new(locked: bool) -> Self {
        Self {
            locked,
            ..Self::default()
        }
    }

    /// Shows the dialog for the key with this name. The result is as for [`buttons`].
    pub fn show(&mut self, ui: &mut Ui, name: &str) -> (bool, bool) {
        ui.heading("Change passphrase");
        ui.label(name);
        if self.locked {
            self.old.show(ui, "Current passphrase");
            section_gap(ui);
        }
        item_title(ui, "New passphrase");
        self.new.show(ui);
        let problem = if self.locked && self.old.is_empty() {
            Some("Enter the current passphrase.")
        } else {
            self.new.problem()
        };
        if let Some(problem) = problem
            && ui.is_enabled()
        {
            description(ui, problem);
        }
        buttons(ui, "Change passphrase", problem.is_none())
    }

    /// Hands over the old and the new passphrase, and clears the fields.
    pub fn take(&mut self) -> [Option<SecretString>; 2] {
        let old = self.old.take();
        [self.locked.then_some(old), self.new.take()]
    }
}

/// A checkbox for someone who can read a message. A key that the user rejected
/// cannot be chosen.
pub fn recipient_box(
    ui: &mut Ui,
    chosen: &mut bool,
    name: &str,
    is_own: bool,
    advice: &Advice,
) -> Response {
    let rejected = matches!(advice, Advice::Rejected(_));
    let label = match (rejected, is_own) {
        (true, _) => format!("{name} (rejected)"),
        (_, true) => format!("{name} (you)"),
        _ => name.to_owned(),
    };
    ui.add_enabled(!rejected, Checkbox::new(chosen, label))
        .on_disabled_hover_text("You rejected this key on the page Contacts.")
}

/// Tells which of the chosen keys nobody verified.
pub fn unverified_notes<'a>(ui: &mut Ui, chosen: impl IntoIterator<Item = &'a Advice>) {
    for advice in chosen {
        if let Advice::Unverified(note) = advice {
            callout(ui, Tone::Warning, note);
        }
    }
}

/// Tells what is outdated about a key.
pub fn warnings<'a>(ui: &mut Ui, found: impl IntoIterator<Item = &'a Outdated>) {
    for warning in found {
        let tone = match warning.urgency {
            Urgency::Insecure => Tone::Error,
            Urgency::Aging => Tone::Warning,
        };
        callout(ui, tone, &printable(&warning.to_string()));
    }
}

/// A key to sign with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningKey {
    Pgp(String),
    Ssh(String),
}

/// Choice of a key to sign with, and its passphrase.
#[derive(Default)]
pub struct SignerField {
    pub chosen: Option<SigningKey>,
    /// Whether the chosen key has a passphrase.
    locked: bool,
    passphrase: SecretInput,
    /// The card that holds the chosen key.
    place: Option<OnCard>,
    pub card: CardPin,
    /// Whether to offer keys that only GnuPG has.
    pub with_gnupg: bool,
    /// The chosen key, if only GnuPG has it.
    pub in_gnupg: Option<GnupgKey>,
}

struct Choice {
    key: SigningKey,
    in_gnupg: Option<GnupgKey>,
    label: String,
    locked: bool,
    place: Option<OnCard>,
}

fn choices(keys: &Keys, with_ssh: bool, with_cards: bool) -> Vec<Choice> {
    let usable = |key: &&KeyEntry| {
        // Without a PIN here, the agent or `km-gpg` asks for it.
        if keys.signing_cards.contains_key(&key.info.fingerprint) {
            can_sign_somehow(key)
        } else {
            can_sign(key)
        }
    };
    let pgp = keys.pgp.iter().filter(usable).map(|key| {
        let id = &key.info.fingerprint;
        let is_ready = with_cards && keys.in_agent.signing.contains(id);
        let place = keys.signing_cards.get(id);
        let place = place.filter(|_| with_cards && !is_ready).cloned();
        Choice {
            key: SigningKey::Pgp(id.clone()),
            in_gnupg: None,
            label: format!(
                "{}  {}  ({})",
                icon::IDENTIFICATION_CARD,
                printable(key.info.name()),
                &id[..id.len().min(8)]
            ),
            locked: place.is_none() && key.secret == SecretPart::Encrypted && !is_ready,
            place,
        }
    });
    let ssh = keys.ssh.iter();
    let ssh = ssh.filter(|key| with_ssh && key.private.is_usable());
    let ssh = ssh.map(|key| Choice {
        key: SigningKey::Ssh(key.name.clone()),
        in_gnupg: None,
        label: format!("{}  SSH key {}", icon::KEY, key.name),
        locked: key.private.is_encrypted(),
        place: None,
    });
    pgp.chain(ssh).collect()
}

fn gnupg_choice(key: &GnupgKey) -> Choice {
    let id = &key.fingerprint;
    Choice {
        key: SigningKey::Pgp(id.clone()),
        in_gnupg: Some(key.clone()),
        label: format!(
            "{}  {}  ({}, in GnuPG)",
            icon::IDENTIFICATION_CARD,
            printable(key.name()),
            &id[..id.len().min(8)]
        ),
        locked: false,
        place: None,
    }
}

/// Field for a passphrase that GnuPG may not need.
pub fn gnupg_passphrase(ui: &mut Ui, key: &GnupgKey, passphrase: &mut SecretInput) {
    let text = format!(
        "Only GnuPG has the key of {}, so GnuPG does the work.",
        printable(key.name())
    );
    description(ui, text);
    passphrase.show(ui, "Passphrase in GnuPG, if it has one");
}

/// Shows warnings about old algorithms, without the commands that solve them. The
/// window has buttons for that.
pub fn outdated_notes(ui: &mut Ui, mut list: Vec<Outdated>) {
    for outdated in &mut list {
        outdated.command = None;
    }
    warnings(ui, &list);
}

impl SignerField {
    /// Shows the choice. `none` is the label for not signing, if that is
    /// possible. Returns whether everything needed is filled in.
    pub fn show(&mut self, ui: &mut Ui, keys: &Keys, none: Option<&str>, with_ssh: bool) -> bool {
        self.show_as(ui, ("Sign with", "signing key"), keys, none, with_ssh)
    }

    /// Like [`Self::show`], with a label and a name for the key.
    pub fn show_as(
        &mut self,
        ui: &mut Ui,
        (label, name): (&str, &str),
        keys: &Keys,
        none: Option<&str>,
        with_ssh: bool,
    ) -> bool {
        let mut choices = choices(keys, with_ssh, true);
        if self.with_gnupg {
            choices.extend(keys.in_gnupg.iter().map(gnupg_choice));
        }
        if !self.choose(ui, label, keys, choices, none) {
            return false;
        }
        if let Some(key) = &self.in_gnupg {
            gnupg_passphrase(ui, key, &mut self.passphrase);
            return true;
        }
        if let Some(place) = &self.place {
            return self.card.show(ui, &place.card);
        }
        let label = match &self.chosen {
            Some(SigningKey::Ssh(key)) => format!("Passphrase of the SSH key {key}"),
            _ => format!("Passphrase of the {name}"),
        };
        self.show_passphrase(ui, &label)
    }

    /// Shows the field for the passphrase if the chosen key has one. Returns
    /// whether nothing is missing.
    pub fn show_passphrase(&mut self, ui: &mut Ui, label: &str) -> bool {
        if self.locked {
            self.passphrase.show(ui, label);
        }
        !self.locked || !self.passphrase.is_empty()
    }

    /// Shows only the choice, without the passphrase or the PIN.
    /// Returns whether there is anything to choose.
    pub fn show_choice(
        &mut self,
        ui: &mut Ui,
        label: &str,
        keys: &Keys,
        none: Option<&str>,
        with_ssh: bool,
    ) -> bool {
        self.choose(ui, label, keys, choices(keys, with_ssh, false), none)
    }

    fn choose(
        &mut self,
        ui: &mut Ui,
        label: &str,
        keys: &Keys,
        choices: Vec<Choice>,
        none: Option<&str>,
    ) -> bool {
        let before = self.chosen.clone();
        if !choices.iter().any(|c| Some(&c.key) == self.chosen.as_ref()) {
            // Signing is the purpose where it is not optional.
            let first = choices.first().filter(|_| none.is_none());
            self.chosen = first.map(|choice| choice.key.clone());
        }
        if choices.is_empty() && none.is_none() {
            let text = "You have no key that can sign yet. Create one on the page OpenPGP keys.";
            callout(ui, Tone::Info, text);
            return false;
        }
        let current = choices
            .iter()
            .find(|c| Some(&c.key) == self.chosen.as_ref());
        let text = current.map_or(none.unwrap_or_default(), |choice| &choice.label);
        labelled(ui, label, |ui| {
            let field = ComboBox::from_id_salt("signer").selected_text(text);
            let field = field.width(field_width(ui)).truncate();
            let field = field.show_ui(ui, |ui| {
                if let Some(none) = none {
                    ui.selectable_value(&mut self.chosen, None, none);
                }
                for choice in &choices {
                    ui.selectable_value(&mut self.chosen, Some(choice.key.clone()), &choice.label);
                }
            });
            field.response
        });
        if self.chosen != before {
            // It was meant for the other key.
            self.passphrase = SecretInput::default();
        }
        let chosen = choices
            .into_iter()
            .find(|c| Some(&c.key) == self.chosen.as_ref());
        self.locked = chosen.as_ref().is_some_and(|choice| choice.locked);
        (self.place, self.in_gnupg) =
            chosen.map_or((None, None), |choice| (choice.place, choice.in_gnupg));
        if let Some(SigningKey::Ssh(name)) = &self.chosen {
            warnings(ui, keys.ssh_warnings.get(name).into_iter().flatten());
        }
        true
    }

    /// Hands over the passphrase or PIN and clears the fields.
    pub fn take_unlock(&mut self, ctx: &egui::Context) -> Unlock {
        Unlock {
            passphrase: self.take_passphrase(),
            card: self.place.clone().map(|place| self.card.take(ctx, place)),
        }
    }

    /// Hands over the passphrase and clears the field. There is none if the chosen
    /// key does not need it, even if one was typed for another key.
    pub fn take_passphrase(&mut self) -> Option<SecretString> {
        let is_needed = self.locked || self.in_gnupg.is_some();
        let is_there = is_needed && !self.passphrase.is_empty();
        let passphrase = self.passphrase.take();
        is_there.then_some(passphrase)
    }
}

/// Shows the results of checking signatures.
pub fn reports(ui: &mut Ui, reports: &[Report]) {
    if reports.is_empty() {
        let text = "There is no signature, so anyone could have written this.";
        callout(ui, Tone::Warning, text);
    }
    for report in reports {
        announced_callout(ui, tone_of(report.outcome), &report.summary);
        for warning in &report.warnings {
            callout(ui, Tone::Warning, &printable(&warning.to_string()));
        }
        description(ui, report.details());
    }
}

/// Only a genuine signature by a trusted key looks good.
const fn tone_of(outcome: Outcome) -> Tone {
    match outcome {
        Outcome::Valid => Tone::Good,
        Outcome::Unconfirmed | Outcome::UnknownKey => Tone::Warning,
        Outcome::Invalid => Tone::Error,
    }
}

/// Shows text that others may see. It can be selected and copied, but not changed. For
/// everything else there is [`secret_box`].
///
/// ```ignore
/// output_box(ui, "Signed", &signed, shared);
/// ```
pub fn output_box(ui: &mut Ui, label: &str, text: &str, shared: &mut Shared) {
    result_text(ui, label, text, |ui, field| ui.add(field));
    if copy_button(ui) {
        ui.ctx().copy_text(text.to_owned());
        shared.notices.success("Copied.");
    }
}

/// Like [`output_box`], for a text that is secret, such as a decrypted message or a
/// passphrase. What the user copies from it stays out of the history of the clipboard, and
/// is removed after a minute.
///
/// ```ignore
/// secret_box(ui, "Decrypted", &text);
/// ```
pub fn secret_box(ui: &mut Ui, label: &str, text: &str) {
    result_text(ui, label, text, secret_text);
    if copy_button(ui) {
        copy_secret(ui.ctx(), text);
    }
}

fn copy_button(ui: &mut Ui) -> bool {
    ui.button(format!("{}  Copy", icon::COPY)).clicked()
}

fn result_text(
    ui: &mut Ui,
    label: &str,
    text: &str,
    show: impl FnOnce(&mut Ui, TextEdit<'_>) -> Response,
) {
    section_gap(ui);
    labelled(ui, label, |ui| {
        let area = egui::ScrollArea::vertical().id_salt(label);
        let area = area.max_height(280.0).show(ui, |ui| {
            let mut text = text;
            let field = TextEdit::multiline(&mut text)
                .id_salt(label)
                .code_editor()
                .desired_width(f32::INFINITY)
                .desired_rows(4);
            show(ui, field)
        });
        area.inner
    });
}

/// Lines with a name and a value each, below one another.
pub fn facts<'a>(ui: &mut Ui, lines: impl IntoIterator<Item = (&'a str, String)>) {
    /// Space for the longest name.
    const NAME: f32 = 116.0;
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y /= 3.0;
        for (name, value) in lines {
            ui.horizontal_top(|ui| {
                ui.spacing_mut().interact_size.y = 0.0;
                ui.vertical(|ui| {
                    ui.set_width(NAME);
                    description(ui, name);
                });
                ui.add(egui::Label::new(value).wrap());
            });
        }
    });
}

/// A long identifier, such as a fingerprint, that wraps where the space ends.
pub fn identifier(ui: &mut Ui, text: impl Into<String>) {
    let text = RichText::new(text).monospace();
    ui.add(egui::Label::new(text).wrap());
}

/// Keeps actions that cannot be undone apart from the others.
pub fn danger_zone<R>(ui: &mut Ui, contents: impl FnOnce(&mut Ui) -> R) -> R {
    section_gap(ui);
    ui.separator();
    ui.horizontal_wrapped(contents).inner
}

/// Button for an action that cannot be undone.
pub fn danger_button(ui: &mut Ui, text: String) -> Response {
    let color = ui.visuals().error_fg_color;
    ui.button(RichText::new(text).color(color))
}

/// Collects the result of background work. Errors go to the notices.
pub fn collect<T: Send + 'static>(
    work: &mut Option<Task<anyhow::Result<T>>>,
    shared: &mut Shared,
) -> Option<T> {
    let running = work.as_mut()?;
    running.poll();
    if matches!(running, Task::Running(_)) {
        return None;
    }
    let result = match work.take()? {
        Task::Done(result) => result,
        _ => Err(anyhow::anyhow!("The operation failed unexpectedly.")),
    };
    result
        .map_err(|error| shared.notices.error(format!("{error:#}")))
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passphrase_of_another_key_is_not_handed_over() {
        for locked in [false, true] {
            let mut field = SignerField {
                passphrase: SecretInput::typed("secret"),
                locked,
                ..SignerField::default()
            };
            assert_eq!(field.take_passphrase().is_some(), locked);
            assert!(field.passphrase.is_empty());
        }
    }

    #[test]
    fn passphrase_goes_when_its_key_vanishes() {
        let field = SignerField {
            chosen: Some(SigningKey::Pgp("deleted".to_owned())),
            passphrase: SecretInput::typed("secret"),
            locked: true,
            ..SignerField::default()
        };
        let harness = egui_kittest::Harness::new_ui_state(
            |ui, field: &mut SignerField| {
                let choice = Choice {
                    key: SigningKey::Pgp("other".to_owned()),
                    in_gnupg: None,
                    label: "Other".to_owned(),
                    locked: true,
                    place: None,
                };
                field.choose(ui, "Sign with", &Keys::default(), vec![choice], None);
            },
            field,
        );
        let field = harness.state();
        assert_eq!(field.chosen, Some(SigningKey::Pgp("other".to_owned())));
        assert!(field.passphrase.is_empty());
    }

    #[test]
    fn list_stays_until_it_was_read_again() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let ctx = egui::Context::default();
        let mut reading = Reading::default();
        let wait_for = |reading: &mut Reading<u8>, number: u8| {
            let before = reading.get(&ctx, &paths, move |_| Ok(number));
            for _ in 0..500 {
                if reading.is_current {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
                reading.get(&ctx, &paths, |_| Err("read twice".to_owned()));
            }
            (before, reading.get(&ctx, &paths, |_| Ok(0)))
        };
        let (_, first) = wait_for(&mut reading, 1);
        assert_eq!(first.as_deref(), Some(&1));
        reading.refresh();
        let (before, second) = wait_for(&mut reading, 2);
        assert_eq!((before.as_deref(), second.as_deref()), (Some(&1), Some(&2)));
    }

    #[test]
    fn only_a_result_that_was_seen_before_is_old() {
        let mut finding = Finding::default();
        finding.set("fine");
        // The check ended while another page was open.
        finding.page_opened();
        assert!(!finding.is_old);
        egui::__run_test_ui(|ui| assert_eq!(finding.show(ui), Some(&"fine")));
        finding.page_opened();
        assert!(finding.is_old);
        finding.set("new");
        assert!(!finding.is_old);
    }

    #[test]
    fn only_a_trusted_signature_looks_good() {
        assert_eq!(tone_of(Outcome::Valid), Tone::Good);
        assert_eq!(tone_of(Outcome::Unconfirmed), Tone::Warning);
        assert_eq!(tone_of(Outcome::UnknownKey), Tone::Warning);
        assert_eq!(tone_of(Outcome::Invalid), Tone::Error);
    }
}
