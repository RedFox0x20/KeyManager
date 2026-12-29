//! SSH keys: list, create, import, protect and delete.

use super::{Page, Shared, finish_work};
use crate::activity::record;
use crate::cards::describe_security_key;
use crate::gui::commands::Intent;
use crate::gui::widgets::{
    Action, NewPassphrase, SecretInput, buttons, card, dialog as dialog_window, page_header,
    primary_button, search_field, strength_badge, text_field,
};
use crate::gui::worker::{Task, Work};
use crate::own;
use egui::{ComboBox, RichText, Ui};
use egui_phosphor::regular as icon;
use km_core::algorithm::SshAlgorithm;
use km_platform::paths::Paths;
use km_ssh::agent_client;
use km_ssh::store::{KeyEntry, KeyStore, PrivatePart, check_name};
use std::path::{Path, PathBuf};
use std::time::Duration;

struct CreateForm {
    name: String,
    comment: String,
    algorithm: SshAlgorithm,
    passphrase: NewPassphrase,
    /// Also create an Ed25519 key for hosts without post-quantum support.
    fallback: bool,
}

impl CreateForm {
    fn new(algorithm: SshAlgorithm, existing: &[KeyEntry]) -> Self {
        Self {
            name: free_name(algorithm, existing),
            comment: String::new(),
            algorithm,
            passphrase: NewPassphrase::default(),
            fallback: false,
        }
    }

    /// Explains why the form cannot be submitted yet.
    fn problem(&self) -> Option<String> {
        match check_name(&self.name) {
            Err(error) => Some(error.to_string()),
            Ok(()) => self.passphrase.problem().map(str::to_owned),
        }
    }
}

/// A file name in the style of `ssh-keygen` that is not taken yet.
fn free_name(algorithm: SshAlgorithm, existing: &[KeyEntry]) -> String {
    let base = format!("id_{}", algorithm.id().replace('-', "_"));
    let taken = |name: &str| existing.iter().any(|key| key.name == name);
    std::iter::once(base.clone())
        .chain((2..=u32::MAX).map(|number| format!("{base}_{number}")))
        .find(|name| !taken(name))
        .unwrap_or(base)
}

enum Dialog {
    Create(CreateForm),
    Import {
        path: String,
        name: String,
        mine: bool,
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
        typed: String,
    },
}

#[derive(Default)]
pub struct SshKeys {
    list: Option<Task<Result<Vec<KeyEntry>, String>>>,
    search: String,
    selected: Option<String>,
    dialog: Option<Dialog>,
    work: Option<Work>,
}

impl SshKeys {
    /// Names of the keys that can be offered for deployment.
    pub fn loaded(&mut self, ui: &Ui, shared: &Shared) -> &[KeyEntry] {
        let list = self.list.get_or_insert_with(|| {
            let store = KeyStore::new(shared.paths.ssh());
            Task::spawn(ui.ctx(), move || store.list().map_err(|e| e.to_string()))
        });
        list.poll();
        match list {
            Task::Done(Ok(keys)) => keys,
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
        let algorithm = shared.settings.defaults.ssh;
        let form = CreateForm::new(algorithm, self.loaded(ui, shared));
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
        let keys = match &self.list {
            Some(Task::Done(Ok(keys))) => keys.clone(),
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
        if keys.is_empty() {
            card(ui, "No SSH keys yet", |ui| {
                ui.label("Create a key to log in to servers and sign Git commits.");
            });
            return;
        }
        let search = self.search.to_lowercase();
        for key in &keys {
            let text = format!("{} {} {}", key.name, key.comment, key.fingerprint);
            if text.to_lowercase().contains(&search) {
                self.row(ui, key, shared);
            }
        }
    }

    fn row(&mut self, ui: &mut Ui, key: &KeyEntry, shared: &mut Shared) {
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
                PrivatePart::Encrypted => (icon::LOCK_KEY, "Protected by a passphrase"),
                PrivatePart::Unencrypted => (icon::LOCK_KEY_OPEN, "No passphrase"),
                PrivatePart::Missing => (icon::USER, "Public key only"),
                PrivatePart::Unsupported => (icon::FILE, "Older file format"),
            };
            ui.label(symbol).on_hover_text(state);
            if let Some(device) = &key.security_key {
                ui.label(icon::USB)
                    .on_hover_text(describe_security_key(device));
            }
            ui.label(RichText::new(&key.comment).weak());
        });
        if open {
            card(ui, &key.name, |ui| self.details(ui, key, shared));
        }
    }

    fn details(&mut self, ui: &mut Ui, key: &KeyEntry, shared: &mut Shared) {
        ui.label(RichText::new(&key.fingerprint).monospace());
        if let Some(device) = &key.security_key {
            ui.label(describe_security_key(device));
        }
        match key.private {
            // The file alone is useless.
            PrivatePart::Unencrypted if key.security_key.is_some() => {}
            PrivatePart::Unencrypted => {
                ui.label("This key has no passphrase. Anyone who copies the file can use it.");
            }
            PrivatePart::Unsupported => {
                ui.label(
                    "This key is in an older format. Convert it with `ssh-keygen -p` to manage it \
                     here.",
                );
            }
            PrivatePart::Missing | PrivatePart::Encrypted => {}
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .button(format!("{}  Copy public key", icon::COPY))
                .clicked()
            {
                ui.ctx().copy_text(key.public_key.clone());
                shared.notices.success("Public key copied.");
            }
            if matches!(
                key.private,
                PrivatePart::Encrypted | PrivatePart::Unencrypted
            ) {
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
                Dialog::Import { path, name, mine } => import(ui, path, name, mine, paths),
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
                Dialog::Delete { key, typed } => delete(ui, key, typed, paths),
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
    Dialog::Import {
        name: path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        path: path.display().to_string(),
        mine: false,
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

fn import(
    ui: &mut Ui,
    path: &mut String,
    name: &mut String,
    mine: &mut bool,
    paths: &Paths,
) -> Action {
    ui.heading("Import SSH key");
    ui.label(RichText::new("You can also drop a key file on the window.").weak());
    text_field(ui, "Private key file", path, "/path/to/key");
    text_field(ui, "Name of the new key", name, "id_imported");
    ui.checkbox(mine, "This is my own key");
    let ready = !path.trim().is_empty() && check_name(name).is_ok();
    match buttons(ui, "Import", ready) {
        (true, _) => Action::Close,
        (_, true) => {
            let (path, name, mine) = (PathBuf::from(path.trim()), name.clone(), *mine);
            let paths = paths.clone();
            Action::Run(Task::spawn(ui.ctx(), move || {
                let key = own::import_ssh(&paths, &path, &name).map_err(|e| format!("{e:#}"))?;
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
    let encrypted = key.private == PrivatePart::Encrypted;
    if encrypted {
        old.show(ui, "Current passphrase");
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
                    .inspect(|()| record(&paths, "Changed a passphrase", &name))
                    .map(|()| format!("Changed the passphrase of {name}."))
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
    let encrypted = key.private == PrivatePart::Encrypted;
    if encrypted {
        passphrase.show(ui, "Passphrase");
    }
    ui.horizontal(|ui| {
        let caption = ui.label("Remove it after");
        ui.add(
            egui::DragValue::new(minutes)
                .range(0..=10_080)
                .suffix(" min"),
        )
        .labelled_by(caption.id);
        ui.label(RichText::new("0 keeps it until the agent stops").weak());
    });
    match buttons(ui, "Add to agent", !(encrypted && passphrase.is_empty())) {
        (true, _) => Action::Close,
        (_, true) => {
            let name = key.name.clone();
            let (store, paths) = (KeyStore::new(paths.ssh()), paths.clone());
            let passphrase = encrypted.then(|| passphrase.take());
            let lifetime = (*minutes > 0).then(|| Duration::from_secs(*minutes * 60));
            Action::Run(Task::spawn(ui.ctx(), move || {
                let key = store
                    .load(&name, passphrase.as_ref())
                    .map_err(|e| e.to_string())?;
                agent_client::add(&key, lifetime).map_err(|e| e.to_string())?;
                record(&paths, "Added a key to the SSH agent", &name);
                Ok(format!("Added {name} to the agent."))
            }))
        }
        _ => Action::None,
    }
}

fn delete(ui: &mut Ui, key: &KeyEntry, typed: &mut String, paths: &Paths) -> Action {
    ui.heading(format!("Delete {}?", key.name));
    ui.label(
        "This deletes the private and the public key permanently. You lose access to every system \
         that accepts only this key.",
    );
    ui.label(RichText::new(&key.fingerprint).monospace());
    text_field(ui, "Type the name of the key to confirm", typed, "");
    match buttons(ui, "Delete permanently", *typed == key.name) {
        (true, _) => Action::Close,
        (_, true) => {
            let (name, id) = (key.name.clone(), key.fingerprint.clone());
            let (store, paths) = (KeyStore::new(paths.ssh()), paths.clone());
            Action::Run(Task::spawn(ui.ctx(), move || {
                store
                    .delete(&name)
                    .inspect(|()| drop(own::forget_ssh(&paths, &id)))
                    .inspect(|()| record(&paths, "Deleted an SSH key", &name))
                    .map(|()| format!("Deleted {name}."))
                    .map_err(|e| e.to_string())
            }))
        }
        _ => Action::None,
    }
}
