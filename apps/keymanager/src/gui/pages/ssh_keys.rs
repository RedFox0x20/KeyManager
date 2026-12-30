//! SSH keys: list, create, import, protect and delete.

use super::parts::warnings;
use super::{Page, Shared, finish_work};
use crate::activity::record;
use crate::agent_keys::add_ssh_in_use;
use crate::cards::describe_security_key;
use crate::cli::ssh::delete_key;
use crate::gui::commands::Intent;
use crate::gui::widgets::{
    Action, NewPassphrase, SecretInput, buttons, card, dialog as dialog_window, page_header,
    primary_button, search_field, strength_badge, text_field,
};
use crate::gui::worker::{Task, Work};
use crate::new_keys::{self, Choice};
use crate::own;
use crate::rotation::free_name;
use crate::ssh_keys;
use egui::{ComboBox, RichText, Ui};
use egui_phosphor::regular as icon;
use km_core::algorithm::SshAlgorithm;
use km_core::outdated::Outdated;
use km_platform::paths::Paths;
use km_ssh::health::{Unlisted, unlisted_keys};
use km_ssh::store::{KeyEntry, KeyStore, PrivatePart, check_new_name};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

struct CreateForm {
    name: String,
    comment: String,
    algorithm: SshAlgorithm,
    suggested: Choice<SshAlgorithm>,
    passphrase: NewPassphrase,
    /// Also create an Ed25519 key for hosts without post-quantum support.
    fallback: bool,
}

impl CreateForm {
    fn new(suggested: Choice<SshAlgorithm>, existing: &[KeyEntry]) -> Self {
        Self {
            name: free_name(suggested.algorithm, existing),
            comment: String::new(),
            algorithm: suggested.algorithm,
            suggested,
            passphrase: NewPassphrase::default(),
            fallback: false,
        }
    }

    /// Explains why the form cannot be submitted yet.
    fn problem(&self) -> Option<String> {
        match check_new_name(&self.name) {
            Err(error) => Some(error.to_string()),
            Ok(()) => self.passphrase.problem().map(str::to_owned),
        }
    }
}

#[derive(Default)]
struct ImportForm {
    path: String,
    name: String,
    mine: bool,
    /// The path that was looked at last, and whether the key there needs its
    /// passphrase.
    checked: (String, bool),
    passphrase: SecretInput,
}

enum Dialog {
    Create(CreateForm),
    Import(ImportForm),
    Convert {
        name: String,
        encrypted: bool,
        passphrase: SecretInput,
    },
    Claim(KeyEntry),
    Passphrase {
        key: KeyEntry,
        old: SecretInput,
        new: SecretInput,
        repeat: SecretInput,
    },
    AddToAgent {
        key: KeyEntry,
        passphrase: SecretInput,
        minutes: u64,
    },
    Delete {
        key: KeyEntry,
        /// The file with the key, if there is only a link to it.
        target: Option<PathBuf>,
        typed: String,
    },
}

/// What is in the folder of SSH.
#[derive(Clone, Default)]
struct Listing {
    keys: Vec<KeyEntry>,
    /// What is outdated about the keys, by name.
    warnings: HashMap<String, Vec<Outdated>>,
    unlisted: Vec<Unlisted>,
}

fn load(paths: &Paths) -> Result<Listing, String> {
    let message = |error: km_ssh::store::StoreError| error.to_string();
    let keys = KeyStore::new(paths.ssh()).list().map_err(message)?;
    let warnings = |key: &KeyEntry| (key.name.clone(), ssh_keys::warnings(key));
    Ok(Listing {
        warnings: keys.iter().map(warnings).collect(),
        unlisted: unlisted_keys(paths.ssh()).map_err(message)?,
        keys,
    })
}

#[derive(Default)]
pub struct SshKeys {
    list: Option<Task<Result<Listing, String>>>,
    search: String,
    selected: Option<String>,
    dialog: Option<Dialog>,
    work: Option<Work>,
}

impl SshKeys {
    /// Names of the keys that can be offered for deployment.
    pub fn loaded(&mut self, ui: &Ui, shared: &Shared) -> &[KeyEntry] {
        let list = self.list.get_or_insert_with(|| {
            let paths = shared.paths.clone();
            Task::spawn(ui.ctx(), move || load(&paths))
        });
        list.poll();
        match list {
            Task::Done(Ok(list)) => &list.keys,
            _ => &[],
        }
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(ui, "SSH keys", "The keys in your .ssh folder.");
        if finish_work(&mut self.work, shared) {
            self.list = None;
        }
        self.take_request(ui, shared);
        self.toolbar(ui, shared);
        ui.add_space(4.0);
        self.table(ui, shared);
        self.dialog(ui, shared);
    }

    fn toolbar(&mut self, ui: &mut Ui, shared: &Shared) {
        ui.horizontal_wrapped(|ui| {
            if primary_button(ui, format!("{}  New key", icon::PLUS), true) {
                self.open_create(ui, shared);
            }
            if ui
                .button(format!("{}  Import", icon::DOWNLOAD_SIMPLE))
                .clicked()
            {
                self.dialog = Some(import_dialog(Path::new("")));
            }
            if ui
                .button(format!("{}  Refresh", icon::ARROWS_CLOCKWISE))
                .clicked()
            {
                self.list = None;
            }
            search_field(ui, &mut self.search);
            if self.work.is_some() {
                ui.spinner();
            }
        });
    }

    fn open_create(&mut self, ui: &Ui, shared: &Shared) {
        let suggested = new_keys::ssh(&shared.settings.defaults);
        let form = CreateForm::new(suggested, self.loaded(ui, shared));
        self.dialog = Some(Dialog::Create(form));
    }

    /// Does what was started elsewhere, or by dropping a file on the window.
    fn take_request(&mut self, ui: &Ui, shared: &mut Shared) {
        let Some(request) = shared.take_request(Page::SshKeys) else {
            return;
        };
        if request.intent == Intent::NewSshKey {
            self.open_create(ui, shared);
        } else {
            self.dialog = Some(import_dialog(&request.file.unwrap_or_default()));
        }
    }

    fn table(&mut self, ui: &mut Ui, shared: &mut Shared) {
        self.loaded(ui, shared);
        let list = match &self.list {
            Some(Task::Done(Ok(list))) => list.clone(),
            Some(Task::Done(Err(error))) => {
                ui.label(error);
                return;
            }
            Some(Task::Failed) => {
                ui.label("The keys could not be read.");
                return;
            }
            _ => {
                ui.spinner();
                return;
            }
        };
        self.unlisted(ui, &list.unlisted);
        if list.keys.is_empty() && list.unlisted.is_empty() {
            card(ui, "No SSH keys yet", |ui| {
                ui.label("Create a key to log in to servers and sign Git commits.");
            });
            return;
        }
        let search = self.search.to_lowercase();
        for key in &list.keys {
            let text = format!("{} {} {}", key.name, key.comment, key.fingerprint);
            if text.to_lowercase().contains(&search) {
                let old = list.warnings.get(&key.name).map_or(&[][..], Vec::as_slice);
                self.row(ui, key, old, shared);
            }
        }
    }

    /// Keys about which only the name is known.
    fn unlisted(&mut self, ui: &mut Ui, keys: &[Unlisted]) {
        if keys.iter().any(|key| key.problem.is_none()) {
            card(ui, "Keys in an old format", |ui| {
                ui.label(
                    "These keys are encrypted in an old format, and their public key files are \
                     missing. Convert them to see and use them here.",
                );
                warnings(ui, [&Outdated::key_file()]);
                for key in keys.iter().filter(|key| key.problem.is_none()) {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(&key.name).strong());
                        if convert_button(ui, &key.name) {
                            self.dialog = Some(convert_dialog(&key.name, true));
                        }
                    });
                }
            });
        }
        if keys.iter().any(|key| key.problem.is_some()) {
            card(ui, "Keys that cannot be read", |ui| {
                for key in keys {
                    if let Some(problem) = &key.problem {
                        ui.label(RichText::new(&key.name).strong());
                        ui.label(problem);
                    }
                }
            });
        }
    }

    fn row(&mut self, ui: &mut Ui, key: &KeyEntry, old: &[Outdated], shared: &mut Shared) {
        let open = self.selected.as_ref() == Some(&key.name);
        ui.horizontal_wrapped(|ui| {
            let arrow = if open {
                icon::CARET_DOWN
            } else {
                icon::CARET_RIGHT
            };
            let label = format!("{arrow}  {}", key.name);
            if ui
                .selectable_label(open, RichText::new(label).strong())
                .clicked()
            {
                self.selected = (!open).then(|| key.name.clone());
            }
            if let Some(strength) = key.strength {
                strength_badge(ui, strength);
            }
            ui.label(&key.algorithm);
            let (symbol, state) = match key.private {
                PrivatePart::Missing => (icon::USER, "Public key only"),
                PrivatePart::Unsupported => (icon::FILE_X, "The private key cannot be read"),
                private if private.is_encrypted() => (icon::LOCK_KEY, "Protected by a passphrase"),
                _ => (icon::LOCK_KEY_OPEN, "No passphrase"),
            };
            ui.label(symbol).on_hover_text(state);
            if !old.is_empty() {
                let text: Vec<_> = old.iter().map(ToString::to_string).collect();
                let color = ui.visuals().warn_fg_color;
                ui.colored_label(color, format!("{} Outdated", icon::WARNING))
                    .on_hover_text(text.join("\n"));
            }
            if let Some(device) = &key.security_key {
                ui.label(icon::USB)
                    .on_hover_text(describe_security_key(device));
            }
            ui.label(RichText::new(&key.comment).weak());
        });
        if open {
            card(ui, &key.name, |ui| self.details(ui, key, old, shared));
        }
    }

    fn details(&mut self, ui: &mut Ui, key: &KeyEntry, old: &[Outdated], shared: &mut Shared) {
        ui.label(RichText::new(&key.fingerprint).monospace());
        warnings(ui, old);
        if let Some(device) = &key.security_key {
            ui.label(describe_security_key(device));
        }
        match key.private {
            // The file alone is useless.
            PrivatePart::Unencrypted if key.security_key.is_some() => {}
            PrivatePart::Unencrypted | PrivatePart::OldFormat { encrypted: false } => {
                ui.label("This key has no passphrase. Anyone who copies the file can use it.");
            }
            PrivatePart::Unsupported => {
                ui.label("The file of the private key cannot be read. It may be damaged.");
            }
            PrivatePart::Missing | PrivatePart::Encrypted | PrivatePart::OldFormat { .. } => {}
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .button(format!("{}  Copy public key", icon::COPY))
                .clicked()
            {
                ui.ctx().copy_text(key.public_key.clone());
                shared.notices.success("Public key copied.");
            }
            if key.private.is_old() && convert_button(ui, &key.name) {
                self.dialog = Some(convert_dialog(&key.name, key.private.is_encrypted()));
            }
            if key.private.is_usable() {
                if ui.button(format!("{}  Add to agent", icon::KEY)).clicked() {
                    self.dialog = Some(Dialog::AddToAgent {
                        key: key.clone(),
                        passphrase: SecretInput::default(),
                        minutes: 60,
                    });
                }
                if ui
                    .button(format!("{}  Change passphrase", icon::PASSWORD))
                    .clicked()
                {
                    self.dialog = Some(Dialog::Passphrase {
                        key: key.clone(),
                        old: SecretInput::default(),
                        new: SecretInput::default(),
                        repeat: SecretInput::default(),
                    });
                }
            }
            if key.private != PrivatePart::Missing
                && !own::is_own_ssh(&shared.paths, &key.fingerprint)
                && ui
                    .button(format!("{}  This is my key", icon::USER_CHECK))
                    .on_hover_text("Signatures by your own keys count as trusted")
                    .clicked()
            {
                self.dialog = Some(Dialog::Claim(key.clone()));
            }
            if ui
                .button(format!("{}  Use for a host", icon::DESKTOP_TOWER))
                .clicked()
            {
                shared.key_for_host = Some(key.name.clone());
                shared.requested = Some(Page::Hosts);
            }
            if ui.button(format!("{}  Delete", icon::TRASH)).clicked() {
                self.dialog = Some(Dialog::Delete {
                    key: key.clone(),
                    target: key.link_target(),
                    typed: String::new(),
                });
            }
        });
    }

    fn dialog(&mut self, ui: &Ui, shared: &Shared) {
        let Some(dialog) = &mut self.dialog else {
            return;
        };
        let paths = &shared.paths;
        let (dismissed, action) =
            dialog_window(ui.ctx(), "ssh-key-dialog", 420.0, |ui| match dialog {
                Dialog::Create(form) => create(ui, form, paths),
                Dialog::Import(form) => import(ui, form, paths),
                Dialog::Convert {
                    name,
                    encrypted,
                    passphrase,
                } => convert(ui, name, *encrypted, passphrase, paths),
                Dialog::Claim(key) => claim(ui, key, paths),
                Dialog::Passphrase {
                    key,
                    old,
                    new,
                    repeat,
                } => change_passphrase(ui, key, [old, new, repeat], paths),
                Dialog::AddToAgent {
                    key,
                    passphrase,
                    minutes,
                } => add_to_agent(ui, key, passphrase, minutes, paths),
                Dialog::Delete { key, target, typed } => {
                    delete(ui, key, target.as_deref(), typed, paths)
                }
            });
        match action {
            Action::Run(work) => {
                self.work = Some(work);
                self.dialog = None;
            }
            Action::Close => self.dialog = None,
            Action::None if dismissed => self.dialog = None,
            Action::None => {}
        }
    }
}

fn import_dialog(path: &Path) -> Dialog {
    Dialog::Import(ImportForm {
        name: path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        path: path.display().to_string(),
        ..ImportForm::default()
    })
}

fn convert_dialog(name: &str, encrypted: bool) -> Dialog {
    Dialog::Convert {
        name: name.to_owned(),
        encrypted,
        passphrase: SecretInput::default(),
    }
}

fn convert_button(ui: &mut Ui, name: &str) -> bool {
    let text = format!("{}  Convert", icon::ARROWS_CLOCKWISE);
    ui.button(text)
        .on_hover_text(format!("Give {name} the current format"))
        .clicked()
}

fn convert(
    ui: &mut Ui,
    name: &str,
    encrypted: bool,
    passphrase: &mut SecretInput,
    paths: &Paths,
) -> Action {
    ui.heading(format!("Convert {name}"));
    ui.label(
        "The key gets the current format of OpenSSH. It stays the same key with the same \
         passphrase, so nothing changes for your servers.",
    );
    ui.label(
        "The original is kept in the folder backups in your .ssh folder. It still has the old \
         protection, so delete it as soon as you have tested the key.",
    );
    if encrypted {
        passphrase.show(ui, &format!("Passphrase of the SSH key {name}"));
    }
    match buttons(ui, "Convert key", !(encrypted && passphrase.is_empty())) {
        (true, _) => Action::Close,
        (_, true) => {
            let (name, paths) = (name.to_owned(), paths.clone());
            let passphrase = encrypted.then(|| passphrase.take());
            Action::Run(Task::spawn(ui.ctx(), move || {
                let done = ssh_keys::convert(&paths, &name, passphrase.as_ref())
                    .map_err(|error| format!("{error:#}"))?;
                Ok(done.unwrap_or_else(|| format!("{name} has the current format already.")))
            }))
        }
        _ => Action::None,
    }
}

fn claim(ui: &mut Ui, key: &KeyEntry, paths: &Paths) -> Action {
    ui.heading("Is this your own key?");
    ui.label(&key.name);
    ui.label(RichText::new(&key.fingerprint).monospace());
    ui.label(
        "Signatures by your own keys count as trusted. Say no if somebody sent you this key: they \
         have it too.",
    );
    match buttons(ui, "It is my key", true) {
        (true, _) => Action::Close,
        (_, true) => {
            let (key, paths) = (key.clone(), paths.clone());
            Action::Run(Task::spawn(ui.ctx(), move || {
                own::claim_ssh(&paths, &key.fingerprint).map_err(|e| format!("{e:#}"))?;
                record(&paths, "Confirmed an own SSH key", &key.name);
                Ok(format!("{} is your own key now.", key.name))
            }))
        }
        _ => Action::None,
    }
}

/// Whether a file is a key that needs its passphrase to be imported. Called once for
/// each letter of the path, so it reads only small files.
fn file_needs_passphrase(path: &Path) -> bool {
    let is_small = |file: std::fs::Metadata| file.is_file() && file.len() <= 64 * 1024;
    path.metadata().is_ok_and(is_small) && own::import_needs_passphrase(path).unwrap_or(false)
}

fn create(ui: &mut Ui, form: &mut CreateForm, paths: &Paths) -> Action {
    ui.heading("New SSH key");
    text_field(ui, "File name", &mut form.name, "id_mldsa44_ed25519");
    text_field(
        ui,
        "Comment",
        &mut form.comment,
        "For example your email address",
    );
    let caption = ui.label("Algorithm");
    ui.horizontal(|ui| {
        ComboBox::from_id_salt("ssh-algorithm")
            .selected_text(form.algorithm.label())
            .width(220.0)
            .show_ui(ui, |ui| {
                for algorithm in SshAlgorithm::ALL {
                    ui.selectable_value(&mut form.algorithm, *algorithm, algorithm.label());
                }
            })
            .response
            .labelled_by(caption.id);
        strength_badge(ui, form.algorithm.strength());
    });
    ui.label(RichText::new(form.algorithm.note()).weak());
    // The note above already says what a post-quantum key needs.
    let classical = !form.algorithm.strength().is_quantum_safe();
    if let Some(why) = form.suggested.why(&form.algorithm).filter(|_| classical) {
        ui.label(why);
    }
    if form.algorithm.strength().is_quantum_safe() {
        ui.checkbox(
            &mut form.fallback,
            "Also create an Ed25519 key for older servers",
        );
    }
    form.passphrase.show(ui);
    let problem = form.problem();
    if let Some(problem) = &problem {
        ui.label(RichText::new(problem).weak());
    }
    let (cancel, submit) = buttons(ui, "Create key", problem.is_none());
    if cancel {
        return Action::Close;
    }
    if !submit {
        return Action::None;
    }
    let passphrase = form.passphrase.take();
    let (name, comment, algorithm) = (form.name.clone(), form.comment.clone(), form.algorithm);
    let (store, paths) = (KeyStore::new(paths.ssh()), paths.clone());
    let fallback = form.fallback && algorithm.strength().is_quantum_safe();
    Action::Run(Task::spawn(ui.ctx(), move || {
        let create = |name: &str, algorithm| {
            store
                .generate(name, algorithm, &comment, passphrase.as_ref())
                .inspect(|_| record(&paths, "Created an SSH key", name))
                .map_err(|e| e.to_string())
        };
        create(&name, algorithm)?;
        if !fallback {
            return Ok(format!("Created {name}."));
        }
        let second = format!("{name}_fallback");
        create(&second, SshAlgorithm::Ed25519)
            .map_err(|e| format!("Created {name}, but not the fallback key: {e}"))?;
        Ok(format!("Created {name} and {second}."))
    }))
}

fn import(ui: &mut Ui, form: &mut ImportForm, paths: &Paths) -> Action {
    ui.heading("Import SSH key");
    ui.label(RichText::new("You can also drop a key file on the window.").weak());
    text_field(ui, "Private key file", &mut form.path, "/path/to/key");
    if form.checked.0 != form.path {
        let is_locked = file_needs_passphrase(Path::new(form.path.trim()));
        form.checked = (form.path.clone(), is_locked);
    }
    let is_locked = form.checked.1;
    text_field(ui, "Name of the new key", &mut form.name, "id_imported");
    if is_locked {
        ui.label(
            "This key has an old format. The copy gets the current one, which needs the \
             passphrase once.",
        );
        form.passphrase.show(ui, "Passphrase of the SSH key");
    }
    ui.checkbox(&mut form.mine, "This is my own key");
    let is_named = !form.path.trim().is_empty() && check_new_name(&form.name).is_ok();
    let ready = is_named && !(is_locked && form.passphrase.is_empty());
    match buttons(ui, "Import", ready) {
        (true, _) => Action::Close,
        (_, true) => {
            let path = PathBuf::from(form.path.trim());
            let (name, mine) = (form.name.clone(), form.mine);
            let passphrase = is_locked.then(|| form.passphrase.take());
            let paths = paths.clone();
            Action::Run(Task::spawn(ui.ctx(), move || {
                let key = own::import_ssh(&paths, &path, &name, passphrase.as_ref())
                    .map_err(|e| format!("{e:#}"))?;
                record(&paths, "Imported an SSH key", &name);
                if mine {
                    own::claim_ssh(&paths, &key.fingerprint).map_err(|e| format!("{e:#}"))?;
                } else if !own::is_own_ssh(&paths, &key.fingerprint) {
                    return Ok(format!("Imported {name}. {}", own::SSH_HINT));
                }
                Ok(format!("Imported {name}."))
            }))
        }
        _ => Action::None,
    }
}

fn change_passphrase(
    ui: &mut Ui,
    key: &KeyEntry,
    [old, new, repeat]: [&mut SecretInput; 3],
    paths: &Paths,
) -> Action {
    ui.heading(format!("Change the passphrase of {}", key.name));
    let encrypted = key.private.is_encrypted();
    if encrypted {
        old.show(
            ui,
            &format!("Current passphrase of the SSH key {}", key.name),
        );
    }
    new.show(ui, "New passphrase");
    repeat.show(ui, "Repeat the new passphrase");
    let ready = !new.is_empty() && new.matches(repeat) && !(encrypted && old.is_empty());
    match buttons(ui, "Change passphrase", ready) {
        (true, _) => Action::Close,
        (_, true) => {
            let name = key.name.clone();
            let (store, paths) = (KeyStore::new(paths.ssh()), paths.clone());
            let old = encrypted.then(|| old.take());
            let new = new.take();
            Action::Run(Task::spawn(ui.ctx(), move || {
                store
                    .change_passphrase(&name, old.as_ref(), Some(&new))
                    .inspect(|_| record(&paths, "Changed a passphrase", &name))
                    .map(|original| ssh_keys::changed_passphrase(&name, original.as_deref()))
                    .map_err(|e| e.to_string())
            }))
        }
        _ => Action::None,
    }
}

fn add_to_agent(
    ui: &mut Ui,
    key: &KeyEntry,
    passphrase: &mut SecretInput,
    minutes: &mut u64,
    paths: &Paths,
) -> Action {
    ui.heading(format!("Add {} to the agent", key.name));
    ui.label("The agent keeps the key unlocked, so you do not need to type the passphrase again.");
    let encrypted = key.private.is_encrypted();
    if encrypted {
        passphrase.show(ui, &format!("Passphrase of the SSH key {}", key.name));
    }
    ui.horizontal(|ui| {
        let caption = ui.label("Remove it after");
        ui.add(
            egui::DragValue::new(minutes)
                .range(0..=10_080)
                .suffix(" min"),
        )
        .labelled_by(caption.id);
        ui.label(RichText::new("0 leaves that to the agent").weak());
    });
    match buttons(ui, "Add to agent", !(encrypted && passphrase.is_empty())) {
        (true, _) => Action::Close,
        (_, true) => {
            let name = key.name.clone();
            let paths = paths.clone();
            let passphrase = encrypted.then(|| passphrase.take());
            let lifetime = (*minutes > 0).then(|| Duration::from_secs(*minutes * 60));
            Action::Run(Task::spawn(ui.ctx(), move || {
                let warning = add_ssh_in_use(&paths, &name, passphrase.as_ref(), lifetime)
                    .map_err(|error| format!("{error:#}"))?;
                record(&paths, "Added a key to the SSH agent", &name);
                let done = format!("Added {name} to the agent.");
                Ok(warning.map_or(done.clone(), |warning| format!("{done} {warning}")))
            }))
        }
        _ => Action::None,
    }
}

fn delete(
    ui: &mut Ui,
    key: &KeyEntry,
    target: Option<&Path>,
    typed: &mut String,
    paths: &Paths,
) -> Action {
    ui.heading(format!("Delete {}?", key.name));
    if let Some(target) = target {
        ui.label(format!(
            "This is only a link. It is deleted, but the key itself stays in {}.",
            target.display()
        ));
    } else {
        ui.label(
            "This deletes the private and the public key, and a certificate for it, permanently. \
             You lose access to every system that accepts only this key.",
        );
    }
    ui.label(RichText::new(&key.fingerprint).monospace());
    text_field(ui, "Type the name of the key to confirm", typed, "");
    match buttons(ui, "Delete permanently", *typed == key.name) {
        (true, _) => Action::Close,
        (_, true) => {
            let (key, paths) = (key.clone(), paths.clone());
            Action::Run(Task::spawn(ui.ctx(), move || {
                delete_key(&paths, &key).map_err(|error| format!("{error:#}"))
            }))
        }
        _ => Action::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::pages::testing::{open, wait};
    use egui_kittest::kittest::Queryable;
    use km_testkit::{Sandbox, have_tools};

    #[test]
    fn encrypted_key_in_an_old_format_is_converted() {
        if !have_tools(&["ssh-keygen"]) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        std::fs::create_dir(paths.ssh()).unwrap();
        let sandbox = Sandbox::new();
        let args = "-q -t rsa -b 2048 -m PEM -N secret -f made".split(' ');
        sandbox.run_ok("ssh-keygen", &args.collect::<Vec<_>>(), b"");
        std::fs::copy(sandbox.path().join("made"), paths.ssh().join("my key")).unwrap();
        let store = KeyStore::new(paths.ssh());
        assert!(store.get("my key").is_err());

        let mut harness = open(Page::SshKeys, paths);
        wait(&mut harness, |h| h.query_by_label("my key").is_some());
        harness.get_by_label_contains("  Convert").click();
        harness.run_steps(3);
        let field = "Passphrase of the SSH key my key";
        harness.get_by_label(field).focus();
        harness.run_steps(2);
        harness.get_by_label(field).type_text("secret");
        harness.run_steps(2);
        harness.get_by_label("Convert key").click();
        wait(&mut harness, |_| {
            let private = store.private_part("my key");
            private.unwrap() == PrivatePart::Encrypted
        });
        assert!(store.get("my key").is_ok());
        // The list is read again, and warns about the length of the key.
        wait(&mut harness, |h| {
            h.query_by_label_contains("Outdated").is_some()
        });
    }
}
