//! OpenPGP keys: list, create, change, and exchange with others and GnuPG.

use super::{Shared, finish_work};
use crate::dates;
use crate::gui::widgets::{
    Action, NewPassphrase, SecretInput, buttons, card, dialog as dialog_window, page_header,
    primary_button, strength_badge, text_field,
};
use crate::gui::worker::{Task, Work};
use egui::{ComboBox, Grid, RichText, ScrollArea, Ui};
use egui_phosphor::regular as icon;
use km_core::algorithm::PgpProfile;
use km_pgp::edit::{self, Reason};
use km_pgp::gnupg::{Gnupg, GnupgKey};
use km_pgp::info::{Status, now};
use km_pgp::key::{KeyError, check_user_id};
use km_pgp::store::{Import, KeyEntry, KeyStore, Listing, SecretPart, StoreError};
use secrecy::{ExposeSecret, SecretString};
use std::path::PathBuf;

const REASONS: [(Reason, &str); 4] = [
    (Reason::Unspecified, "No reason"),
    (Reason::Superseded, "Another key replaces it"),
    (Reason::Compromised, "Someone else may have it"),
    (Reason::Retired, "No longer needed"),
];

struct CreateForm {
    name: String,
    address: String,
    profile: PgpProfile,
    expires: String,
    passphrase: NewPassphrase,
}

impl CreateForm {
    fn user_id(&self) -> String {
        match (self.name.trim(), self.address.trim()) {
            (name, "") => name.to_owned(),
            ("", address) => address.to_owned(),
            (name, address) => format!("{name} <{address}>"),
        }
    }

    /// Explains why the form cannot be submitted yet.
    fn problem(&self) -> Option<String> {
        if self.user_id().is_empty() {
            return Some("Enter a name or an email address.".to_owned());
        }
        check_user_id(&self.user_id())
            .err()
            .map(|e| e.to_string())
            .or_else(|| dates::parse_expiry(&self.expires).err().map(expiry_problem))
            .or_else(|| self.passphrase.problem().map(str::to_owned))
    }
}

fn expiry_problem(error: String) -> String {
    format!("Expiry: {error}.")
}

/// A change to a key that needs its passphrase.
enum Change {
    Expiry(String),
    AddName(String),
    RevokeName(String),
    RotateEncryption,
    Revoke { reason: Reason, message: String },
}

enum Dialog {
    Create(CreateForm),
    Import {
        path: String,
        text: String,
    },
    Change {
        key: KeyEntry,
        change: Change,
        passphrase: SecretInput,
    },
    Passphrase {
        key: KeyEntry,
        old: SecretInput,
        new: SecretInput,
        repeat: SecretInput,
    },
    Export {
        key: KeyEntry,
        path: String,
        secret: bool,
    },
    ToGnupg {
        key: KeyEntry,
        secret: bool,
    },
    FromGnupg {
        list: Task<Result<Vec<GnupgKey>, String>>,
        selected: Option<GnupgKey>,
        secret: bool,
        passphrase: SecretInput,
    },
    Delete {
        key: KeyEntry,
        typed: String,
    },
}

/// Where the keys are.
#[derive(Clone)]
struct Places {
    store: KeyStore,
    gnupg: Gnupg,
}

#[derive(Default)]
pub struct OpenPgp {
    list: Option<Task<Result<Listing, String>>>,
    search: String,
    selected: Option<String>,
    dialog: Option<Dialog>,
    work: Option<Work>,
}

impl OpenPgp {
    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(
            ui,
            "OpenPGP keys",
            "Your own keys, and the public keys of others.",
        );
        if finish_work(&mut self.work, shared) {
            self.list = None;
        }
        let places = Places {
            store: KeyStore::new(shared.paths.openpgp()),
            gnupg: Gnupg::new(shared.paths.gnupg()),
        };
        self.toolbar(ui, shared, &places);
        ui.add_space(4.0);
        self.table(ui, shared, &places);
        self.dialog(ui, &places);
    }

    fn toolbar(&mut self, ui: &mut Ui, shared: &Shared, places: &Places) {
        ui.horizontal_wrapped(|ui| {
            if primary_button(ui, format!("{}  New key", icon::PLUS), true) {
                self.dialog = Some(Dialog::Create(CreateForm {
                    name: String::new(),
                    address: String::new(),
                    profile: shared.settings.defaults.pgp,
                    expires: dates::DEFAULT_LIFETIME.to_owned(),
                    passphrase: NewPassphrase::default(),
                }));
            }
            if ui
                .button(format!("{}  Import", icon::DOWNLOAD_SIMPLE))
                .clicked()
            {
                self.dialog = Some(Dialog::Import {
                    path: String::new(),
                    text: String::new(),
                });
            }
            if ui
                .button(format!("{}  From GnuPG", icon::ARROW_SQUARE_IN))
                .clicked()
            {
                let gnupg = places.gnupg.clone();
                self.dialog = Some(Dialog::FromGnupg {
                    list: Task::spawn(ui.ctx(), move || gnupg.list().map_err(|e| e.to_string())),
                    selected: None,
                    secret: false,
                    passphrase: SecretInput::default(),
                });
            }
            if ui
                .button(format!("{}  Refresh", icon::ARROWS_CLOCKWISE))
                .clicked()
            {
                self.list = None;
            }
            let caption = ui.label(icon::MAGNIFYING_GLASS);
            ui.add(egui::TextEdit::singleline(&mut self.search).hint_text("Search"))
                .labelled_by(caption.id);
            if self.work.is_some() {
                ui.spinner();
            }
        });
        let dropped = ui.input(|i| i.raw.dropped_files.first().map(|f| f.path().to_owned()));
        if let Some(path) = dropped {
            self.dialog = Some(Dialog::Import {
                path: path.display().to_string(),
                text: String::new(),
            });
        }
    }

    fn table(&mut self, ui: &mut Ui, shared: &mut Shared, places: &Places) {
        let list = self.list.get_or_insert_with(|| {
            let store = places.store.clone();
            Task::spawn(ui.ctx(), move || store.list().map_err(|e| e.to_string()))
        });
        list.poll();
        let listing = match list {
            Task::Running(_) => {
                ui.spinner();
                return;
            }
            Task::Failed => {
                ui.label("The keys could not be read.");
                return;
            }
            Task::Done(Err(error)) => {
                ui.label(error.as_str());
                return;
            }
            Task::Done(Ok(listing)) => listing.clone(),
        };
        for path in &listing.damaged {
            let text = format!("Cannot read {}", path.display());
            ui.colored_label(ui.visuals().warn_fg_color, text);
        }
        if listing.keys.is_empty() {
            card(ui, "No OpenPGP keys yet", |ui| {
                ui.label("Create a key to sign and encrypt, or import the key of someone else.");
            });
            return;
        }
        let search = self.search.to_lowercase();
        let (own, others): (Vec<_>, Vec<_>) = listing
            .keys
            .iter()
            .filter(|key| matches_search(key, &search))
            .partition(|key| key.secret != SecretPart::Missing);
        for (title, keys) in [("Your keys", own), ("Other people", others)] {
            if keys.is_empty() {
                continue;
            }
            ui.add_space(4.0);
            ui.label(RichText::new(title).weak());
            for key in keys {
                self.row(ui, key, shared, places);
            }
        }
    }

    fn row(&mut self, ui: &mut Ui, key: &KeyEntry, shared: &mut Shared, places: &Places) {
        let info = &key.info;
        let open = self.selected.as_ref() == Some(&info.fingerprint);
        ui.horizontal_wrapped(|ui| {
            let arrow = if open {
                icon::CARET_DOWN
            } else {
                icon::CARET_RIGHT
            };
            let label = format!("{arrow}  {}", info.name());
            if ui
                .selectable_label(open, RichText::new(label).strong())
                .clicked()
            {
                self.selected = (!open).then(|| info.fingerprint.clone());
            }
            if let Some(strength) = info.strength {
                strength_badge(ui, strength);
            }
            match info.status(now()) {
                Status::Valid => {}
                Status::Expired => {
                    ui.colored_label(ui.visuals().warn_fg_color, "Expired");
                }
                Status::Revoked => {
                    ui.colored_label(ui.visuals().error_fg_color, "Revoked");
                }
            }
            let (symbol, state) = match key.secret {
                SecretPart::Encrypted => (icon::LOCK_KEY, "Protected by a passphrase"),
                SecretPart::Unencrypted => (icon::LOCK_KEY_OPEN, "No passphrase"),
                SecretPart::Missing => (icon::USER, "Public key only"),
            };
            ui.label(symbol).on_hover_text(state);
        });
        if open {
            card(ui, info.name(), |ui| {
                details(ui, key);
                ui.add_space(4.0);
                self.actions(ui, key, shared, places);
            });
        }
    }

    fn actions(&mut self, ui: &mut Ui, key: &KeyEntry, shared: &mut Shared, places: &Places) {
        let mut next = None;
        let change = |change| {
            Some(Dialog::Change {
                key: key.clone(),
                change,
                passphrase: SecretInput::default(),
            })
        };
        ui.horizontal_wrapped(|ui| {
            if ui
                .button(format!("{}  Copy public key", icon::COPY))
                .clicked()
            {
                match places.store.export_public(&key.info.fingerprint) {
                    Ok(text) => {
                        ui.ctx().copy_text(text);
                        shared.notices.success("Public key copied.");
                    }
                    Err(error) => shared.notices.error(error.to_string()),
                }
            }
            if ui
                .button(format!("{}  Save to file", icon::FLOPPY_DISK))
                .clicked()
            {
                next = Some(Dialog::Export {
                    key: key.clone(),
                    path: String::new(),
                    secret: false,
                });
            }
            let to_gnupg = egui::Button::new(format!("{}  Copy to GnuPG", icon::EXPORT));
            if ui
                .add_enabled(key.info.version == 4, to_gnupg)
                .on_disabled_hover_text(
                    "GnuPG 2.4 cannot use keys in the current OpenPGP format, which post-quantum \
                     keys need.",
                )
                .clicked()
            {
                next = Some(Dialog::ToGnupg {
                    key: key.clone(),
                    secret: false,
                });
            }
            if ui.button(format!("{}  Delete", icon::TRASH)).clicked() {
                next = Some(Dialog::Delete {
                    key: key.clone(),
                    typed: String::new(),
                });
            }
        });
        if key.secret != SecretPart::Missing {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .button(format!("{}  Change passphrase", icon::PASSWORD))
                    .clicked()
                {
                    next = Some(Dialog::Passphrase {
                        key: key.clone(),
                        old: SecretInput::default(),
                        new: SecretInput::default(),
                        repeat: SecretInput::default(),
                    });
                }
                if key.info.revoked.is_some() || key.offline_primary {
                    return;
                }
                if ui
                    .button(format!("{}  Change expiry", icon::CALENDAR))
                    .clicked()
                {
                    next = change(Change::Expiry(dates::DEFAULT_LIFETIME.to_owned()));
                }
                if ui
                    .button(format!("{}  Add name", icon::USER_PLUS))
                    .clicked()
                {
                    next = change(Change::AddName(String::new()));
                }
                let names = key.info.user_ids.iter().filter(|user| !user.revoked);
                if names.clone().count() > 1 {
                    let title = format!("{}  Withdraw name", icon::USER_MINUS);
                    ui.menu_button(title, |ui| {
                        for user in names {
                            if ui.button(&user.name).clicked() {
                                next = change(Change::RevokeName(user.name.clone()));
                            }
                        }
                    });
                }
                if ui
                    .button(format!("{}  New encryption subkey", icon::ARROWS_CLOCKWISE))
                    .clicked()
                {
                    next = change(Change::RotateEncryption);
                }
                if ui.button(format!("{}  Revoke", icon::PROHIBIT)).clicked() {
                    next = change(Change::Revoke {
                        reason: Reason::Unspecified,
                        message: String::new(),
                    });
                }
            });
        }
        if next.is_some() {
            self.dialog = next;
        }
    }

    fn dialog(&mut self, ui: &Ui, places: &Places) {
        let Some(dialog) = &mut self.dialog else {
            return;
        };
        let (dismissed, action) =
            dialog_window(ui.ctx(), "openpgp-dialog", 460.0, |ui| match dialog {
                Dialog::Create(form) => create(ui, form, places),
                Dialog::Import { path, text } => import(ui, path, text, places),
                Dialog::Change {
                    key,
                    change,
                    passphrase,
                } => change_key(ui, key, change, passphrase, places),
                Dialog::Passphrase {
                    key,
                    old,
                    new,
                    repeat,
                } => change_passphrase(ui, key, [old, new, repeat], places),
                Dialog::Export { key, path, secret } => export(ui, key, path, secret, places),
                Dialog::ToGnupg { key, secret } => to_gnupg(ui, key, secret, places),
                Dialog::FromGnupg {
                    list,
                    selected,
                    secret,
                    passphrase,
                } => from_gnupg(ui, list, selected, secret, passphrase, places),
                Dialog::Delete { key, typed } => delete(ui, key, typed, places),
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

fn matches_search(key: &KeyEntry, search: &str) -> bool {
    let names = key.info.user_ids.iter().map(|user| &user.name);
    names
        .chain([&key.info.fingerprint])
        .any(|text| text.to_lowercase().contains(search))
}

/// Groups of four digits are easier to compare.
fn grouped(fingerprint: &str) -> String {
    let digits: Vec<_> = fingerprint.chars().collect();
    let groups: Vec<String> = digits
        .chunks(4)
        .map(|group| group.iter().collect())
        .collect();
    groups.join(" ")
}

fn details(ui: &mut Ui, key: &KeyEntry) {
    let info = &key.info;
    ui.label(RichText::new(grouped(&info.fingerprint)).monospace());
    if key.secret == SecretPart::Unencrypted {
        ui.label("This key has no passphrase. Anyone who copies the file can use it.");
    }
    if key.offline_primary {
        ui.label(
            "Only the subkeys are here. You can sign and decrypt, but names, dates and subkeys can \
             be changed only where the primary key is.",
        );
    }
    if let Some(reason) = &info.revoked {
        ui.colored_label(ui.visuals().error_fg_color, format!("Revoked: {reason}"));
    }
    Grid::new(("openpgp-details", &info.fingerprint))
        .num_columns(2)
        .show(ui, |ui| {
            let mut line = |title: &str, value: &str| {
                ui.label(RichText::new(title).weak());
                ui.label(value);
                ui.end_row();
            };
            for user in &info.user_ids {
                if user.revoked {
                    line("Withdrawn name", &user.name);
                } else {
                    line("Name", &user.name);
                }
            }
            line("Algorithm", &info.algorithm);
            line("Created", &dates::format(info.created));
            line("Expires", &dates::format_expiry(info.expires));
            for subkey in &info.subkeys {
                let title = match (subkey.encrypts, subkey.signs) {
                    (true, false) => "Encryption",
                    (false, true) => "Signing",
                    _ => "Subkey",
                };
                let state = if subkey.revoked { ", revoked" } else { "" };
                let created = dates::format(subkey.created);
                let text = format!("{}, created {created}{state}", subkey.algorithm);
                line(title, &text);
            }
        });
}

/// Runs a change of the stored keys in the background.
fn run<T: 'static>(
    ui: &Ui,
    work: impl FnOnce() -> Result<T, StoreError> + Send + 'static,
    message: impl FnOnce(T) -> String + Send + 'static,
) -> Action {
    Action::Run(Task::spawn(ui.ctx(), move || {
        work().map(message).map_err(|e| e.to_string())
    }))
}

fn create(ui: &mut Ui, form: &mut CreateForm, places: &Places) -> Action {
    ui.heading("New OpenPGP key");
    text_field(ui, "Name", &mut form.name, "Your name");
    text_field(ui, "Email address", &mut form.address, "you@example.org");
    ui.label("Algorithms");
    ComboBox::from_id_salt("openpgp-profile")
        .selected_text(form.profile.label())
        .width(360.0)
        .show_ui(ui, |ui| {
            for profile in PgpProfile::ALL {
                ui.selectable_value(&mut form.profile, *profile, profile.label());
            }
        });
    ui.horizontal_wrapped(|ui| {
        strength_badge(ui, form.profile.strength());
        ui.label(RichText::new(form.profile.note()).weak());
    });
    text_field(ui, "Expires", &mut form.expires, "3y, 90d, never or a date");
    form.passphrase.show(ui);
    let problem = form.problem();
    if let Some(problem) = &problem {
        ui.label(RichText::new(problem).weak());
    }
    match buttons(ui, "Create key", problem.is_none()) {
        (true, _) => Action::Close,
        (_, true) => {
            let Ok(expires) = dates::parse_expiry(&form.expires) else {
                return Action::None;
            };
            let (store, user_id, profile) = (places.store.clone(), form.user_id(), form.profile);
            let passphrase = form.passphrase.take();
            run(
                ui,
                move || store.generate(profile, &user_id, expires, passphrase.as_ref()),
                |key| format!("Created the key for {}.", key.info.name()),
            )
        }
        _ => Action::None,
    }
}

fn describe_import(import: Import) -> String {
    let skipped = import.skipped.iter().map(|skipped| format!("{skipped}."));
    let lines: Vec<_> = import
        .keys
        .iter()
        .map(|item| {
            let name = item.key.info.name();
            if item.key.info.revoked.is_some() {
                format!("{name} is revoked.")
            } else if item.new_passphrase {
                format!("Updated {name}. It now has the passphrase of the imported file.")
            } else if item.new {
                format!("Imported {name}.")
            } else {
                format!("Updated {name}.")
            }
        })
        .chain(skipped)
        .collect();
    lines.join("\n")
}

fn import(ui: &mut Ui, path: &mut String, text: &mut String, places: &Places) -> Action {
    ui.heading("Import OpenPGP keys");
    ui.label(
        RichText::new("Also reads revocations. You can drop a file on the window as well.").weak(),
    );
    text_field(ui, "File", path, "/path/to/key.asc");
    let caption = ui.label("Or paste the key here");
    ScrollArea::vertical().max_height(160.0).show(ui, |ui| {
        ui.add(
            egui::TextEdit::multiline(text)
                .code_editor()
                .desired_rows(6)
                .desired_width(f32::INFINITY),
        )
        .labelled_by(caption.id);
    });
    let ready = !path.trim().is_empty() || !text.trim().is_empty();
    match buttons(ui, "Import", ready) {
        (true, _) => Action::Close,
        (_, true) => {
            let store = places.store.clone();
            let path = PathBuf::from(path.trim());
            let text = zeroize::Zeroizing::new(std::mem::take(text));
            let read = move || {
                if text.trim().is_empty() {
                    let data = std::fs::read(&path);
                    data.map_err(|source| StoreError::Io { path, source })
                } else {
                    Ok(text.as_bytes().to_vec())
                }
            };
            run(ui, move || store.import(&read()?), describe_import)
        }
        _ => Action::None,
    }
}

/// Asks for the passphrase if the key has one. Returns whether it is complete.
fn passphrase_field(ui: &mut Ui, key: &KeyEntry, passphrase: &mut SecretInput) -> bool {
    if key.secret != SecretPart::Encrypted {
        return true;
    }
    passphrase.show(ui, "Passphrase");
    !passphrase.is_empty()
}

fn take_passphrase(key: &KeyEntry, passphrase: &mut SecretInput) -> Option<SecretString> {
    (key.secret == SecretPart::Encrypted).then(|| passphrase.take())
}

fn change_key(
    ui: &mut Ui,
    key: &KeyEntry,
    change: &mut Change,
    passphrase: &mut SecretInput,
    places: &Places,
) -> Action {
    let (label, ready) = match change {
        Change::Expiry(date) => {
            ui.heading("Change expiry");
            text_field(ui, "Expires", date, "3y, 90d, never or a date");
            let problem = dates::parse_expiry(date).err();
            let ready = problem.is_none();
            let hint = problem.map_or_else(
                || "Give others the public key again afterwards.".to_owned(),
                expiry_problem,
            );
            ui.label(RichText::new(hint).weak());
            ("Change expiry", ready)
        }
        Change::AddName(name) => {
            ui.heading("Add name");
            text_field(ui, "New name", name, "Your name <you@example.org>");
            ("Add name", check_user_id(name).is_ok())
        }
        Change::RevokeName(name) => {
            ui.heading("Withdraw name");
            ui.label(format!("Others will see that `{name}` is no longer yours."));
            ("Withdraw name", true)
        }
        Change::RotateEncryption => {
            ui.heading("New encryption subkey");
            ui.label(
                "Others will encrypt to the new subkey once they have your updated public key. \
                 The old one stays, so you can still read older messages.",
            );
            ("Create subkey", true)
        }
        Change::Revoke { reason, message } => {
            ui.heading(format!("Revoke the key of {}?", key.info.name()));
            ui.label(
                "This cannot be undone. You can still read old messages, but nobody should use the \
                 key any more.",
            );
            ui.label("Reason");
            let current = REASONS.iter().find(|(value, _)| value == reason);
            ComboBox::from_id_salt("revocation-reason")
                .selected_text(current.map_or("", |(_, label)| label))
                .width(260.0)
                .show_ui(ui, |ui| {
                    for (value, label) in REASONS {
                        ui.selectable_value(reason, value, label);
                    }
                });
            text_field(ui, "Explanation that everyone can read", message, "");
            ("Revoke permanently", true)
        }
    };
    let complete = passphrase_field(ui, key, passphrase);
    match buttons(ui, label, ready && complete) {
        (true, _) => Action::Close,
        (_, true) => {
            let store = places.store.clone();
            let id = key.info.fingerprint.clone();
            let secret = take_passphrase(key, passphrase);
            apply(ui, change, move |edit| {
                store.edit(&id, secret.as_ref(), edit)
            })
        }
        _ => Action::None,
    }
}

type Edit =
    Box<dyn FnOnce(&mut km_pgp::SecretKey, &km_pgp::Password) -> Result<(), KeyError> + Send>;

fn apply(
    ui: &Ui,
    change: &Change,
    store: impl FnOnce(Edit) -> Result<KeyEntry, StoreError> + Send + 'static,
) -> Action {
    let (edit, message): (Edit, &'static str) = match change {
        Change::Expiry(date) => {
            let Ok(date) = dates::parse_expiry(date) else {
                return Action::None;
            };
            let edit = move |key: &mut _, password: &_| edit::set_expiry(key, password, date);
            (Box::new(edit), "Changed the expiry date.")
        }
        Change::AddName(name) => {
            let name = name.trim().to_owned();
            let edit = move |key: &mut _, password: &_| edit::add_user_id(key, password, &name);
            (Box::new(edit), "Added the name.")
        }
        Change::RevokeName(name) => {
            let name = name.clone();
            let edit = move |key: &mut _, password: &_| edit::revoke_user_id(key, password, &name);
            (Box::new(edit), "Withdrew the name.")
        }
        Change::RotateEncryption => {
            let edit = |key: &mut _, password: &_| edit::add_encryption_subkey(key, password, None);
            (Box::new(edit), "Created a new encryption subkey.")
        }
        Change::Revoke { reason, message } => {
            let (reason, message) = (*reason, message.clone());
            let edit =
                move |key: &mut _, password: &_| edit::revoke(key, password, reason, &message);
            (Box::new(edit), "Revoked the key.")
        }
    };
    run(
        ui,
        move || store(edit),
        move |_| format!("{message} Others need your public key again to see it."),
    )
}

fn change_passphrase(
    ui: &mut Ui,
    key: &KeyEntry,
    [old, new, repeat]: [&mut SecretInput; 3],
    places: &Places,
) -> Action {
    ui.heading("Change passphrase");
    ui.label(key.info.name());
    let encrypted = key.secret == SecretPart::Encrypted;
    if encrypted {
        old.show(ui, "Current passphrase");
    }
    new.show(ui, "New passphrase");
    repeat.show(ui, "Repeat the new passphrase");
    let ready = !new.is_empty() && new.matches(repeat) && !(encrypted && old.is_empty());
    match buttons(ui, "Change passphrase", ready) {
        (true, _) => Action::Close,
        (_, true) => {
            let (store, id) = (places.store.clone(), key.info.fingerprint.clone());
            let (old, new) = (encrypted.then(|| old.take()), new.take());
            run(
                ui,
                move || store.change_passphrase(&id, old.as_ref(), Some(&new)),
                |key| format!("Changed the passphrase of {}.", key.info.name()),
            )
        }
        _ => Action::None,
    }
}

fn export(
    ui: &mut Ui,
    key: &KeyEntry,
    path: &mut String,
    secret: &mut bool,
    places: &Places,
) -> Action {
    ui.heading("Save key to file");
    ui.label(key.info.name());
    if key.secret != SecretPart::Missing {
        ui.checkbox(secret, "Save the secret key");
    }
    if *secret {
        let warning = if key.secret == SecretPart::Encrypted {
            "Keep this file to yourself. It has the same passphrase as the key."
        } else {
            "Keep this file to yourself. Anyone who gets it can use the key."
        };
        ui.colored_label(ui.visuals().warn_fg_color, warning);
    }
    text_field(ui, "File", path, "/path/to/key.asc");
    match buttons(ui, "Save", !path.trim().is_empty()) {
        (true, _) => Action::Close,
        (_, true) => {
            let (store, id) = (places.store.clone(), key.info.fingerprint.clone());
            let (path, secret) = (PathBuf::from(path.trim()), *secret);
            let shown = path.display().to_string();
            run(
                ui,
                move || {
                    let text = if secret {
                        store.export_secret(&id)?
                    } else {
                        SecretString::from(store.export_public(&id)?)
                    };
                    let keep = km_platform::fs::Existing::Keep;
                    let data = text.expose_secret().as_bytes();
                    Ok(km_platform::fs::write_private(&path, data, keep)?)
                },
                move |()| format!("Saved {shown}."),
            )
        }
        _ => Action::None,
    }
}

fn to_gnupg(ui: &mut Ui, key: &KeyEntry, secret: &mut bool, places: &Places) -> Action {
    ui.heading("Copy key to GnuPG");
    ui.label(key.info.name());
    if key.secret != SecretPart::Missing {
        ui.checkbox(secret, "Copy the secret key too");
    }
    match buttons(ui, "Copy", true) {
        (true, _) => Action::Close,
        (_, true) => {
            let (places, key, secret) = (places.clone(), key.clone(), *secret);
            let name = key.info.name().to_owned();
            run(
                ui,
                move || places.store.copy_to_gnupg(&places.gnupg, &key, secret),
                move |()| format!("Copied {name} to GnuPG."),
            )
        }
        _ => Action::None,
    }
}

fn from_gnupg(
    ui: &mut Ui,
    list: &mut Task<Result<Vec<GnupgKey>, String>>,
    selected: &mut Option<GnupgKey>,
    secret: &mut bool,
    passphrase: &mut SecretInput,
    places: &Places,
) -> Action {
    ui.heading("Copy key from GnuPG");
    ui.label(RichText::new("The key in GnuPG stays as it is.").weak());
    list.poll();
    match list {
        Task::Running(_) => {
            ui.spinner();
        }
        Task::Failed => {
            ui.label("The keys could not be read.");
        }
        Task::Done(Err(error)) => {
            ui.label(error.as_str());
        }
        Task::Done(Ok(keys)) if keys.is_empty() => {
            ui.label("GnuPG has no keys.");
        }
        Task::Done(Ok(keys)) => {
            ScrollArea::vertical().max_height(240.0).show(ui, |ui| {
                for key in keys.iter() {
                    let name = key.user_ids.first().unwrap_or(&key.fingerprint);
                    let symbol = if key.secret { icon::KEY } else { icon::USER };
                    let current = selected.as_ref() == Some(key);
                    let row = ui
                        .selectable_label(current, format!("{symbol}  {name}"))
                        .on_hover_text(&key.fingerprint);
                    if row.clicked() {
                        *selected = Some(key.clone());
                        *secret = key.secret;
                    }
                }
            });
        }
    }
    if selected.as_ref().is_some_and(|key| key.secret) {
        ui.checkbox(secret, "Copy the secret key too");
        if *secret {
            passphrase.show(ui, "Passphrase in GnuPG, if it has one");
        }
    }
    match (buttons(ui, "Copy", selected.is_some()), &selected) {
        ((true, _), _) => Action::Close,
        ((_, true), Some(key)) => {
            let (places, id) = (places.clone(), key.fingerprint.clone());
            let passphrase = (*secret && key.secret).then(|| passphrase.take());
            run(
                ui,
                move || match passphrase {
                    Some(passphrase) => {
                        let key = places.gnupg.export_secret(&id, Some(&passphrase))?;
                        places.store.import(key.expose_secret().as_bytes())
                    }
                    None => places.store.import(&places.gnupg.export_public(&id)?),
                },
                describe_import,
            )
        }
        _ => Action::None,
    }
}

fn delete(ui: &mut Ui, key: &KeyEntry, typed: &mut String, places: &Places) -> Action {
    ui.heading(format!("Delete the key of {}?", key.info.name()));
    let id = &key.info.fingerprint;
    let confirmed = if key.secret == SecretPart::Missing {
        ui.label("You can import the public key again later.");
        true
    } else {
        ui.label(
            "This deletes the secret key permanently. You will not be able to read messages that \
             were encrypted to it.",
        );
        let end = id.get(id.len().saturating_sub(4)..).unwrap_or(id);
        ui.label(format!("The fingerprint ends with {end}."));
        text_field(ui, "Type these four characters to confirm", typed, "");
        typed.trim().eq_ignore_ascii_case(end)
    };
    match buttons(ui, "Delete permanently", confirmed) {
        (true, _) => Action::Close,
        (_, true) => {
            let (store, id) = (places.store.clone(), id.clone());
            let name = key.info.name().to_owned();
            run(
                ui,
                move || store.delete(&id),
                move |()| format!("Deleted the key of {name}."),
            )
        }
        _ => Action::None,
    }
}
