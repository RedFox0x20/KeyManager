//! What the pages for signing and for encryption have in common.

use super::Shared;
use crate::agent_keys::InAgent;
use crate::cards::{self, OnCard};
use crate::contacts::{Advice, open_book};
use crate::gui::card_pin::{CardPin, Unlock};
use crate::gui::theme;
use crate::gui::widgets::{SecretInput, loaded, secret_text};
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
        let caption = ui.label(label);
        ui.horizontal(|ui| {
            // Leaves space for the button in a narrow window.
            let width = (ui.available_width() - 130.0).clamp(120.0, 420.0);
            ui.add(
                TextEdit::singleline(&mut self.path)
                    .hint_text(hint)
                    .desired_width(width),
            )
            .labelled_by(caption.id);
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
            let hint = "Type a path, or drop a file here";
            self.file.show(ui, label, hint, shared);
        } else {
            let caption = ui.label(label);
            // Long texts scroll inside, so that the button stays near.
            egui::ScrollArea::vertical()
                .id_salt(label)
                .max_height(220.0)
                .show(ui, |ui| {
                    ui.add(
                        TextEdit::multiline(&mut *self.text)
                            .id_salt(label)
                            .code_editor()
                            .desired_width(f32::INFINITY)
                            .desired_rows(6),
                    )
                    .labelled_by(caption.id);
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

/// The keys, read in the background.
#[derive(Default)]
pub struct KeyList(Option<Task<Result<Arc<Keys>, String>>>);

impl KeyList {
    /// Reads the keys again when they are needed next.
    pub fn refresh(&mut self) {
        self.0 = None;
    }

    /// Returns the keys once they are there, and shows progress or errors.
    pub fn show(&mut self, ui: &mut Ui, paths: &Paths) -> Option<Arc<Keys>> {
        let task = self.0.get_or_insert_with(|| {
            let paths = paths.clone();
            Task::spawn(ui.ctx(), move || {
                load_keys(&paths)
                    .map(Arc::new)
                    .map_err(|error| format!("{error:#}"))
            })
        });
        loaded(ui, task, "The keys could not be read.").cloned()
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
            ui.colored_label(ui.visuals().warn_fg_color, note);
        }
    }
}

/// Tells what is outdated about a key.
pub fn warnings<'a>(ui: &mut Ui, found: impl IntoIterator<Item = &'a Outdated>) {
    for warning in found {
        let visuals = ui.visuals();
        let color = match warning.urgency {
            Urgency::Insecure => visuals.error_fg_color,
            Urgency::Aging => visuals.warn_fg_color,
        };
        let text = printable(&warning.to_string());
        ui.colored_label(color, format!("{}  {text}", icon::WARNING));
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
    ui.label(format!(
        "Only GnuPG has the key of {}, so GnuPG does the work.",
        printable(key.name())
    ));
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
        if !choices.iter().any(|c| Some(&c.key) == self.chosen.as_ref()) {
            // Signing is the purpose where it is not optional.
            let first = choices.first().filter(|_| none.is_none());
            self.chosen = first.map(|choice| choice.key.clone());
        }
        if choices.is_empty() && none.is_none() {
            ui.label("You have no key that can sign yet. Create one on the page OpenPGP keys.");
            return false;
        }
        let caption = ui.label(label);
        let current = choices
            .iter()
            .find(|c| Some(&c.key) == self.chosen.as_ref());
        let text = current.map_or(none.unwrap_or_default(), |choice| &choice.label);
        ComboBox::from_id_salt("signer")
            .selected_text(text)
            .width(420.0)
            .show_ui(ui, |ui| {
                if let Some(none) = none {
                    ui.selectable_value(&mut self.chosen, None, none);
                }
                for choice in &choices {
                    ui.selectable_value(&mut self.chosen, Some(choice.key.clone()), &choice.label);
                }
            })
            .response
            .labelled_by(caption.id);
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

    /// Hands over the passphrase and clears the field.
    pub fn take_passphrase(&mut self) -> Option<secrecy::SecretString> {
        (!self.passphrase.is_empty()).then(|| self.passphrase.take())
    }
}

/// Shows the results of checking signatures.
pub fn reports(ui: &mut Ui, reports: &[Report]) {
    if reports.is_empty() {
        let text = "There is no signature, so anyone could have written this.";
        ui.colored_label(ui.visuals().warn_fg_color, text);
    }
    for report in reports {
        let visuals = ui.visuals();
        let (symbol, color) = match report.outcome {
            Outcome::Valid => (icon::SEAL_CHECK, visuals.strong_text_color()),
            Outcome::Unconfirmed | Outcome::UnknownKey => (icon::QUESTION, visuals.warn_fg_color),
            Outcome::Invalid => (icon::X_CIRCLE, visuals.error_fg_color),
        };
        let text = format!("{symbol}  {}", report.summary);
        ui.label(
            RichText::new(text)
                .color(color)
                .text_style(theme::item_style()),
        );
        for warning in &report.warnings {
            ui.colored_label(ui.visuals().warn_fg_color, printable(&warning.to_string()));
        }
        ui.label(RichText::new(report.details()).weak());
    }
}

/// Shows text that can be selected and copied, but not changed.
pub fn output_box(ui: &mut Ui, label: &str, text: &str, shared: &mut Shared) {
    ui.add_space(8.0);
    let caption = ui.label(label);
    egui::ScrollArea::vertical()
        .id_salt(label)
        .max_height(280.0)
        .show(ui, |ui| {
            let mut text = text;
            let field = TextEdit::multiline(&mut text)
                .id_salt(label)
                .code_editor()
                .desired_width(f32::INFINITY)
                .desired_rows(4);
            // Often a decrypted text.
            secret_text(ui, field).labelled_by(caption.id);
        });
    if ui.button(format!("{}  Copy", icon::COPY)).clicked() {
        ui.ctx().copy_text(text.to_owned());
        shared.notices.success("Copied.");
    }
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
