//! SSH keys: list, create, import, protect and delete.

pub mod new_key;

use super::parts::{FileField, danger_button, warnings};
use super::{Page, Shared};
use crate::activity::record;
use crate::agent_keys::add_ssh_in_use;
use crate::cards::describe_security_key;
use crate::cli::ssh::delete_key;
use crate::gui::browser::{Badge, Browser, Entry, Group, Place, card_actions, line, view_switch};
use crate::gui::commands::Intent;
use crate::gui::dialogs::{Action, Dialogs};
use crate::gui::facts::facts;
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    SecretInput, buttons, callout, card, delete_buttons, description, loaded, page_header,
    primary_button, search_field, strength_badge, symbol_button, text_field, working,
};
use crate::gui::worker::Task;
use crate::own;
use crate::rotation::signs_in_git;
use crate::ssh_keys;
use egui::{RichText, Ui};
use egui_phosphor::regular as icon;
use km_core::outdated::Outdated;
use km_platform::paths::Paths;
use km_ssh::health::{Unlisted, unlisted_keys};
use km_ssh::store::{KeyEntry, KeyStore, PrivatePart, check_new_name};
use new_key::NewKey;
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Default)]
struct ImportForm {
    file: FileField,
    name: String,
    mine: bool,
    /// The path that was looked at last, and whether the key there needs its passphrase.
    checked: Option<(PathBuf, Task<bool>)>,
    passphrase: SecretInput,
}

/// The name of a file, as the name for a copy.
fn name_of(path: &Path) -> String {
    let name = path.file_name().unwrap_or_default();
    name.to_string_lossy().into_owned()
}

impl ImportForm {
    /// Looks at another file if one was chosen. The name follows, unless the user typed
    /// another one.
    fn follow_file(&mut self, ui: &Ui) {
        let path = self.file.path();
        let before = self.checked.as_ref().map(|(path, _)| path.as_path());
        if before != Some(&path) {
            if self.name.is_empty() || before.is_some_and(|path| self.name == name_of(path)) {
                self.name = name_of(&path);
            }
            let file = path.clone();
            let check = Task::spawn(ui.ctx(), move || file_needs_passphrase(&file));
            self.checked = Some((path, check));
        }
        if let Some((_, check)) = &mut self.checked {
            check.poll();
        }
    }

    /// Whether the key needs its passphrase, once that is known.
    const fn is_locked(&self) -> Option<bool> {
        match &self.checked {
            Some((_, Task::Done(is_locked))) => Some(*is_locked),
            Some((_, Task::Failed)) => Some(false),
            _ => None,
        }
    }
}

const UNREADABLE: &str = "The keys could not be read.";

enum Dialog {
    Create(NewKey),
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
        /// Whether git signs with the key. Asking git takes a moment.
        git: Task<bool>,
        typed: String,
    },
}

/// What is in the folder of SSH.
struct Listing {
    keys: Vec<KeyEntry>,
    /// What is outdated about the keys, by name.
    warnings: HashMap<String, Vec<Outdated>>,
    unlisted: Vec<Unlisted>,
    /// Fingerprints of private keys that the user has not confirmed as their own.
    unconfirmed: BTreeSet<String>,
}

fn load(paths: &Paths) -> Result<Listing, String> {
    let message = |error: km_ssh::store::StoreError| error.to_string();
    let keys = KeyStore::new(paths.ssh()).list().map_err(message)?;
    let warnings = |key: &KeyEntry| (key.name.clone(), ssh_keys::warnings(key));
    let unconfirmed = keys.iter().filter(|key| {
        key.private != PrivatePart::Missing && !own::is_own_ssh(paths, &key.fingerprint)
    });
    Ok(Listing {
        unconfirmed: unconfirmed.map(|key| key.fingerprint.clone()).collect(),
        warnings: keys.iter().map(warnings).collect(),
        unlisted: unlisted_keys(paths.ssh()).map_err(message)?,
        keys,
    })
}

#[derive(Default)]
pub struct SshKeys {
    list: Option<Task<Result<Listing, String>>>,
    search: String,
    browser: Browser,
    dialogs: Dialogs<Dialog>,
    /// Whether to ask for a new key, once the names in use are known.
    is_requested: bool,
}

impl SshKeys {
    /// The keys that can be offered for deployment, or why they cannot be read.
    /// There is nothing yet while they are being read.
    pub fn listed(&mut self, ui: &Ui, shared: &Shared) -> Option<Result<&[KeyEntry], &str>> {
        let list = self.list.get_or_insert_with(|| {
            let paths = shared.paths.clone();
            Task::spawn(ui.ctx(), move || load(&paths))
        });
        list.poll();
        match list {
            Task::Running(_) => None,
            Task::Done(Ok(list)) => Some(Ok(&list.keys)),
            Task::Done(Err(error)) => Some(Err(error)),
            Task::Failed => Some(Err(UNREADABLE)),
        }
    }

    /// Reads the keys again, after another page created one.
    pub fn refresh(&mut self) {
        self.list = None;
    }

    /// Takes the results of work that has ended.
    pub fn collect(&mut self, shared: &mut Shared) {
        if self.dialogs.collect(&mut shared.notices) {
            self.list = None;
        }
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(ui, "SSH keys", "The keys in ~/.ssh.");
        self.take_request(shared);
        self.toolbar(ui, shared);
        self.open_create(ui, shared);
        self.keys(ui, shared);
        self.dialog(ui, shared);
    }

    fn toolbar(&mut self, ui: &mut Ui, shared: &mut Shared) {
        ui.horizontal_wrapped(|ui| {
            if primary_button(ui, format!("{}  New key", icon::PLUS), true) {
                self.is_requested = true;
            }
            if ui
                .button(format!("{}  Import", icon::DOWNLOAD_SIMPLE))
                .clicked()
            {
                self.dialogs.open(import_dialog(Path::new("")));
            }
            if ui
                .button(format!("{}  Refresh", icon::ARROWS_CLOCKWISE))
                .clicked()
            {
                self.list = None;
            }
            search_field(ui, &mut self.search);
            view_switch(ui, &mut shared.settings.lists.view);
            if self.dialogs.is_working() {
                working(ui, "Working");
            }
        });
    }

    /// Opens the form for a new key if somebody asked for it. That waits for the list, so
    /// that no name is suggested that is taken.
    fn open_create(&mut self, ui: &Ui, shared: &Shared) {
        if !self.is_requested {
            return;
        }
        let Some(listed) = self.listed(ui, shared) else {
            return;
        };
        let form = NewKey::new(&shared.settings.defaults, listed.unwrap_or_default());
        self.dialogs.open(Dialog::Create(form));
        self.is_requested = false;
    }

    /// Does what was started elsewhere, or by dropping a file on the window.
    fn take_request(&mut self, shared: &mut Shared) {
        let Some(request) = shared.take_request(Page::SshKeys) else {
            return;
        };
        if request.intent == Intent::NewSshKey {
            self.is_requested = true;
        } else {
            self.dialogs
                .open(import_dialog(&request.file.unwrap_or_default()));
        }
    }

    fn keys(&mut self, ui: &mut Ui, shared: &mut Shared) {
        self.listed(ui, shared);
        // Taken out, so that the buttons can change the rest.
        let Some(mut task) = self.list.take() else {
            return;
        };
        if let Some(list) = loaded(ui, &mut task, UNREADABLE) {
            self.listing(ui, list, shared);
        }
        self.list = Some(task);
    }

    fn listing(&mut self, ui: &mut Ui, list: &Listing, shared: &mut Shared) {
        if list.keys.is_empty() && list.unlisted.is_empty() {
            card(ui, "No SSH keys yet", |ui| {
                ui.label("Create a key to log in to servers and sign Git commits.");
            });
            return;
        }
        let groups = groups(list, &self.search.to_lowercase());
        if groups.iter().all(|group| group.entries.is_empty()) {
            description(ui, "No key matches the search.");
            return;
        }
        let view = shared.settings.lists.view;
        let mut browser = std::mem::take(&mut self.browser);
        browser.show(ui, view, &groups, |ui, name, place| {
            if let Some(key) = list.keys.iter().find(|key| key.name == name) {
                match place {
                    Place::Card => {
                        line(ui, RichText::new(&key.fingerprint).monospace());
                        self.actions(ui, key, list, shared);
                    }
                    Place::Row => self.row(ui, key, list, shared),
                    Place::Details => self.details(ui, key, list, shared),
                }
            } else if let Some(key) = list.unlisted.iter().find(|key| key.name == name) {
                self.unlisted(ui, key, place);
            }
        });
        self.browser = browser;
    }

    /// A key about which only the name is known.
    fn unlisted(&mut self, ui: &mut Ui, key: &Unlisted, place: Place) {
        if let Some(problem) = &key.problem {
            callout(ui, Tone::Error, problem);
            return;
        }
        if place != Place::Card {
            ui.label(
                "This key is encrypted in an old format, and its public key file is missing. \
                 Convert it to use it here.",
            );
            warnings(ui, [&Outdated::key_file()]);
        }
        if convert_button(ui, &key.name) {
            self.dialogs.open(convert_dialog(&key.name, true));
        }
    }

    /// Everything about a key that its title and badges do not tell.
    fn row(&mut self, ui: &mut Ui, key: &KeyEntry, list: &Listing, shared: &mut Shared) {
        let fingerprint = RichText::new(&key.fingerprint).monospace();
        facts(ui, [("Fingerprint", fingerprint)]);
        if let Some(device) = &key.security_key {
            ui.label(describe_security_key(device));
        }
        warnings(ui, list.warnings.get(&key.name).into_iter().flatten());
        self.actions(ui, key, list, shared);
    }

    fn details(&mut self, ui: &mut Ui, key: &KeyEntry, list: &Listing, shared: &mut Shared) {
        if !key.comment.is_empty() {
            description(ui, &key.comment);
        }
        ui.horizontal_wrapped(|ui| {
            if let Some(strength) = key.strength {
                strength_badge(ui, strength);
            }
            ui.label(&key.algorithm);
        });
        ui.add(egui::Label::new(RichText::new(&key.fingerprint).monospace()).wrap());
        warnings(ui, list.warnings.get(&key.name).into_iter().flatten());
        if let Some(device) = &key.security_key {
            ui.label(describe_security_key(device));
        }
        match key.private {
            // The file alone is useless.
            PrivatePart::Unencrypted if key.security_key.is_some() => {}
            PrivatePart::Unencrypted | PrivatePart::OldFormat { encrypted: false } => {
                let text = "This key has no password. Anyone who copies the file can use it.";
                callout(ui, Tone::Warning, text);
            }
            PrivatePart::Unsupported => {
                let text = "The private key cannot be read. The file may be damaged.";
                callout(ui, Tone::Error, text);
            }
            PrivatePart::Missing | PrivatePart::Encrypted | PrivatePart::OldFormat { .. } => {}
        }
        self.actions(ui, key, list, shared);
    }

    fn actions(&mut self, ui: &mut Ui, key: &KeyEntry, list: &Listing, shared: &mut Shared) {
        let mut next = None;
        card_actions(ui, |ui| {
            if ui
                .button(format!("{}  Copy public key", icon::COPY))
                .clicked()
            {
                ui.ctx().copy_text(key.public_key.clone());
                shared.notices.success("Public key copied.");
            }
            if key.private.is_old() && convert_button(ui, &key.name) {
                next = Some(convert_dialog(&key.name, key.private.is_encrypted()));
            }
            let is_usable = key.private.is_usable();
            if is_usable && ui.button(format!("{}  Add to agent", icon::KEY)).clicked() {
                next = Some(Dialog::AddToAgent {
                    key: key.clone(),
                    passphrase: SecretInput::default(),
                    minutes: 60,
                });
            }
            if ui
                .button(format!("{}  Use for a host", icon::DESKTOP_TOWER))
                .clicked()
            {
                shared.key_for_host = Some(key.name.clone());
                shared.requested = Some(Page::Hosts);
            }
            if is_usable && symbol_button(ui, true, icon::PASSWORD, "Change password").clicked() {
                next = Some(Dialog::Passphrase {
                    key: key.clone(),
                    old: SecretInput::default(),
                    new: SecretInput::default(),
                    repeat: SecretInput::default(),
                });
            }
            if list.unconfirmed.contains(&key.fingerprint)
                && symbol_button(ui, true, icon::USER_CHECK, "This is my key")
                    .on_hover_text("Signatures by your own keys count as trusted")
                    .clicked()
            {
                next = Some(Dialog::Claim(key.clone()));
            }
            if danger_button(ui, format!("{}  Delete", icon::TRASH)).clicked() {
                let (paths, signer) = (shared.paths.clone(), key.clone());
                next = Some(Dialog::Delete {
                    key: key.clone(),
                    git: Task::spawn(ui.ctx(), move || signs_in_git(&paths, &signer)),
                    target: key.link_target(),
                    typed: String::new(),
                });
            }
        });
        if let Some(dialog) = next {
            self.dialogs.open(dialog);
        }
    }

    fn dialog(&mut self, ui: &Ui, shared: &Shared) {
        let paths = &shared.paths;
        self.dialogs.show(
            ui.ctx(),
            "ssh-key-dialog",
            420.0,
            |ui, dialog| match dialog {
                Dialog::Create(form) => create(ui, form, paths),
                Dialog::Import(form) => import(ui, form, shared),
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
                Dialog::Delete {
                    key,
                    target,
                    git,
                    typed,
                } => delete(ui, key, target.as_deref(), git, typed, paths),
            },
        );
    }
}

/// The keys that match a search, as entries.
fn groups(list: &Listing, search: &str) -> [Group; 2] {
    let matches = |text: String| text.to_lowercase().contains(search);
    let keys = list
        .keys
        .iter()
        .filter(|key| matches(format!("{} {} {}", key.name, key.comment, key.fingerprint)));
    let entry = |key: &KeyEntry| {
        let subtitle = [&key.algorithm, &key.comment];
        let subtitle = subtitle.into_iter().filter(|text| !text.is_empty());
        let old = list.warnings.get(&key.name).map_or(&[][..], Vec::as_slice);
        Entry {
            id: key.name.clone(),
            title: key.name.clone(),
            subtitle: subtitle.cloned().collect::<Vec<_>>().join(" · "),
            badges: badges(key, old),
        }
    };
    let unlisted = list.unlisted.iter().filter(|key| matches(key.name.clone()));
    let unlisted = unlisted.map(|key| Entry {
        id: key.name.clone(),
        title: key.name.clone(),
        subtitle: if key.problem.is_some() {
            "Cannot be read".to_owned()
        } else {
            "Old format".to_owned()
        },
        ..Entry::default()
    });
    [
        Group {
            title: String::new(),
            entries: keys.map(entry).collect(),
        },
        Group {
            title: "Needs attention".to_owned(),
            entries: unlisted.collect(),
        },
    ]
}

fn badges(key: &KeyEntry, old: &[Outdated]) -> Vec<Badge> {
    let mut badges: Vec<_> = key.strength.map(Badge::from).into_iter().collect();
    let state = match key.private {
        PrivatePart::Missing => Some((
            Tone::Neutral,
            "Public key only",
            "The private key is not here",
        )),
        PrivatePart::Unsupported => {
            Some((Tone::Error, "Unreadable", "The private key cannot be read"))
        }
        private if private.is_encrypted() || key.security_key.is_some() => None,
        _ => Some((
            Tone::Warning,
            "No password",
            "Anyone who copies the file can use it",
        )),
    };
    badges.extend(state.map(|(tone, text, why)| Badge::new(tone, text, why)));
    if !old.is_empty() {
        let text: Vec<_> = old.iter().map(ToString::to_string).collect();
        badges.push(Badge::new(Tone::Warning, "Outdated", text.join("\n")));
    }
    if let Some(device) = &key.security_key {
        let text = describe_security_key(device);
        badges.push(Badge::new(Tone::Neutral, "Security key", text));
    }
    badges
}

fn import_dialog(path: &Path) -> Dialog {
    // The name follows from the file.
    let mut form = ImportForm::default();
    form.file.path = path.display().to_string();
    Dialog::Import(form)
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
         password, so nothing changes for your servers.",
    );
    ui.label(
        "The original is kept in the folder backups in your .ssh folder. It still has the old \
         protection, so delete it as soon as you have tested the key.",
    );
    if encrypted {
        passphrase.show(ui, &format!("Password of the SSH key {name}"));
    }
    match buttons(ui, "Convert key", !(encrypted && passphrase.is_empty())) {
        (true, _) => Action::Close,
        (_, true) => {
            let (name, paths) = (name.to_owned(), paths.clone());
            let passphrase = encrypted.then(|| passphrase.take());
            Action::Run(Task::action(ui.ctx(), move || {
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
    // Enter does nothing, so that nobody trusts a key by accident.
    match delete_buttons(ui, "It is my key", true) {
        (true, _) => Action::Close,
        (_, true) => {
            let (key, paths) = (key.clone(), paths.clone());
            Action::Run(Task::action(ui.ctx(), move || {
                own::claim_ssh(&paths, &key.fingerprint).map_err(|e| format!("{e:#}"))?;
                record(&paths, "Confirmed an own SSH key", &key.name);
                Ok(format!("{} is your own key now.", key.name))
            }))
        }
        _ => Action::None,
    }
}

/// Whether a file is a key that needs its passphrase to be imported. Called for each letter
/// of the path, so it reads only small files.
fn file_needs_passphrase(path: &Path) -> bool {
    let is_small = |file: std::fs::Metadata| file.is_file() && file.len() <= 64 * 1024;
    path.metadata().is_ok_and(is_small) && own::import_needs_passphrase(path).unwrap_or(false)
}

fn create(ui: &mut Ui, form: &mut NewKey, paths: &Paths) -> Action {
    ui.heading("New SSH key");
    form.show(ui);
    let problem = form.problem();
    if let Some(problem) = &problem
        && ui.is_enabled()
    {
        description(ui, problem);
    }
    match buttons(ui, "Create key", problem.is_none()) {
        (true, _) => Action::Close,
        (_, true) => {
            let (request, paths) = (form.take(), paths.clone());
            Action::Run(Task::action(ui.ctx(), move || request.run(&paths)))
        }
        _ => Action::None,
    }
}

fn import(ui: &mut Ui, form: &mut ImportForm, shared: &Shared) -> Action {
    ui.heading("Import SSH key");
    description(ui, "You can also drop a key file on the window.");
    form.file
        .show(ui, "Private key file", "/path/to/key", shared);
    form.follow_file(ui);
    let checked = form.is_locked();
    let is_locked = checked == Some(true);
    text_field(ui, "Name of the new key", &mut form.name, "id_imported");
    if is_locked {
        ui.label(
            "This key has an old format. The copy gets the current one, which needs the \
             password once.",
        );
        form.passphrase.show(ui, "Password of the SSH key");
    }
    ui.checkbox(&mut form.mine, "This is my own key");
    let is_named = !form.file.is_empty() && check_new_name(&form.name).is_ok();
    let ready = is_named && checked.is_some() && !(is_locked && form.passphrase.is_empty());
    match buttons(ui, "Import", ready) {
        (true, _) => Action::Close,
        (_, true) => {
            let path = form.file.path();
            let (name, mine) = (form.name.clone(), form.mine);
            let passphrase = is_locked.then(|| form.passphrase.take());
            let paths = shared.paths.clone();
            Action::Run(Task::action(ui.ctx(), move || {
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
    ui.heading(format!("Change the password of {}", key.name));
    let encrypted = key.private.is_encrypted();
    if encrypted {
        old.show(ui, &format!("Current password of the SSH key {}", key.name));
    }
    new.show(ui, "New password");
    repeat.show(ui, "Repeat new password");
    let problem = if encrypted && old.is_empty() {
        Some("Enter the current password.")
    } else if new.is_empty() {
        Some("Enter a new password.")
    } else if !new.matches(repeat) {
        Some("The new passwords do not match.")
    } else {
        None
    };
    if let Some(problem) = problem
        && ui.is_enabled()
    {
        description(ui, problem);
    }
    match buttons(ui, "Change password", problem.is_none()) {
        (true, _) => Action::Close,
        (_, true) => {
            let name = key.name.clone();
            let (store, paths) = (KeyStore::new(paths.ssh()), paths.clone());
            let old = encrypted.then(|| old.take());
            let new = new.take();
            *repeat = SecretInput::default();
            Action::Run(Task::action(ui.ctx(), move || {
                store
                    .change_passphrase(&name, old.as_ref(), Some(&new))
                    .inspect(|_| record(&paths, "Changed a password", &name))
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
    ui.label("The agent keeps the key unlocked, so you do not need to type the password again.");
    let encrypted = key.private.is_encrypted();
    if encrypted {
        passphrase.show(ui, &format!("Password of the SSH key {}", key.name));
    }
    ui.horizontal_wrapped(|ui| {
        let caption = ui.label("Remove it after");
        ui.add(
            egui::DragValue::new(minutes)
                .range(0..=10_080)
                .suffix(" min"),
        )
        .labelled_by(caption.id);
        description(ui, "0 leaves that to the agent");
    });
    match buttons(ui, "Add to agent", !(encrypted && passphrase.is_empty())) {
        (true, _) => Action::Close,
        (_, true) => {
            let name = key.name.clone();
            let paths = paths.clone();
            let passphrase = encrypted.then(|| passphrase.take());
            let lifetime = (*minutes > 0).then(|| Duration::from_secs(*minutes * 60));
            Action::Run(Task::action(ui.ctx(), move || {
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
    git: &mut Task<bool>,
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
    // Below the field, which would lose the focus if something appeared above it.
    git.poll();
    if matches!(git, Task::Done(true)) {
        let text = "Git signs with this key, which fails once it is gone. Choose another one on the \
                    page Git signing first.";
        callout(ui, Tone::Warning, text);
    }
    match delete_buttons(ui, "Delete permanently", *typed == key.name) {
        (true, _) => Action::Close,
        (_, true) => {
            let (key, paths) = (key.clone(), paths.clone());
            Action::Run(Task::action(ui.ctx(), move || {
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
    use egui_kittest::kittest::{NodeT, Queryable};
    use km_testkit::{Sandbox, have_tools};

    fn generate(paths: &Paths, name: &str) {
        let words = ["ssh", "generate", name, "--algorithm", "ed25519"];
        let words = [&words[..], &["--no-passphrase"]].concat();
        crate::cli::run_for_test(paths, &words).unwrap();
    }

    #[test]
    fn name_for_a_new_key_is_suggested_once_the_others_are_known() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        generate(&paths, "id_ed25519");
        let mut harness = open(Page::SshKeys, paths);
        // As if the keys were still being read.
        let (sender, receiver) = std::sync::mpsc::channel();
        let state = harness.state_mut();
        state.shared.settings.defaults.ssh = Some(km_core::algorithm::SshAlgorithm::Ed25519);
        state.ssh_keys.list = Some(Task::Running(receiver));
        state.shared.start(Intent::NewSshKey, None);
        harness.run_steps(3);
        assert!(harness.query_by_label("File name").is_none());
        let list = load(&harness.state().shared.paths);
        sender.send(list).unwrap();
        harness.run_steps(3);
        let name = harness.get_by_label("File name").value().unwrap();
        assert!(
            name.starts_with("id_ed25519") && name != "id_ed25519",
            "{name}"
        );
    }

    #[test]
    fn import_looks_at_the_file_and_takes_its_name() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = open(Page::SshKeys, Paths::below(dir.path()));
        harness
            .state_mut()
            .ssh_keys
            .dialogs
            .open(import_dialog(Path::new("/x/id_one")));
        let is_checked = |h: &egui_kittest::Harness<'_, crate::gui::pages::Pages>| {
            h.query_by_label("Import")
                .is_some_and(|button| !button.accesskit_node().is_disabled())
        };
        wait(&mut harness, is_checked);
        let path = |harness: &mut egui_kittest::Harness<'_, crate::gui::pages::Pages>,
                    path: &str| {
            let dialog = harness.state_mut().ssh_keys.dialogs.current();
            let Some(Dialog::Import(form)) = dialog else {
                panic!("no form");
            };
            path.clone_into(&mut form.file.path);
            harness.run_steps(2);
            harness.get_by_label("Name of the new key").value().unwrap()
        };
        assert_eq!(path(&mut harness, "/x/id_two"), "id_two");
        let Some(Dialog::Import(form)) = harness.state_mut().ssh_keys.dialogs.current() else {
            panic!("no form");
        };
        "mine".clone_into(&mut form.name);
        assert_eq!(path(&mut harness, "/x/id_three"), "mine");
        assert!(harness.query_by_label_contains("Browse").is_some());
    }

    #[test]
    fn deleting_the_key_that_git_uses_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        generate(&paths, "id_git");
        let key = KeyStore::new(paths.ssh()).get("id_git").unwrap();
        let mut harness = open(Page::SshKeys, paths);
        harness.state_mut().ssh_keys.dialogs.open(Dialog::Delete {
            key,
            target: None,
            git: Task::Done(true),
            typed: String::new(),
        });
        harness.run_steps(3);
        assert!(
            harness
                .query_by_label_contains("Git signs with this key")
                .is_some()
        );
    }

    #[test]
    fn note_about_git_does_not_interrupt_typing() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        generate(&paths, "id_git");
        let key = KeyStore::new(paths.ssh()).get("id_git").unwrap();
        let mut harness = open(Page::SshKeys, paths);
        let (answer, git) = std::sync::mpsc::channel();
        harness.state_mut().ssh_keys.dialogs.open(Dialog::Delete {
            key,
            target: None,
            git: Task::Running(git),
            typed: String::new(),
        });
        harness.run_steps(3);
        let field = "Type the name of the key to confirm";
        assert!(harness.get_by_label(field).is_focused());
        answer.send(true).unwrap();
        harness.run_steps(3);
        assert!(
            harness
                .query_by_label_contains("Git signs with this key")
                .is_some()
        );
        assert!(harness.get_by_label(field).is_focused());
    }

    #[test]
    fn new_passphrase_says_what_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        generate(&paths, "id_open");
        let key = KeyStore::new(paths.ssh()).get("id_open").unwrap();
        let mut harness = open(Page::SshKeys, paths);
        for (new, repeat, text) in [
            ("", "", "Enter a new password."),
            ("a", "b", "The new passwords do not match."),
        ] {
            harness
                .state_mut()
                .ssh_keys
                .dialogs
                .open(Dialog::Passphrase {
                    key: key.clone(),
                    old: SecretInput::default(),
                    new: SecretInput::typed(new),
                    repeat: SecretInput::typed(repeat),
                });
            harness.run_steps(3);
            assert!(harness.query_by_label(text).is_some(), "{text}");
        }
    }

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
        wait(&mut harness, |h| {
            h.query_all_by_label("my key").next().is_some()
        });
        harness.get_by_label_contains("  Convert").click();
        harness.run_steps(3);
        let field = "Password of the SSH key my key";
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
