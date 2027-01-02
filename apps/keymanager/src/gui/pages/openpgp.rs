//! OpenPGP keys: list, create, change, and exchange with others and GnuPG.

use super::parts::{
    Browse, FileField, Groups, PassphraseChange, Reading, danger_button, danger_zone, identifier,
    outdated_notes, passphrase_changed,
};
use super::{Page, Shared};
use crate::activity::record;
use crate::contacts::in_groups;
use crate::dates;
use crate::gui::browser::{Badge, Browser, Entry, Group, Place, card_actions, view_switch};
use crate::gui::commands::Intent;
use crate::gui::dialogs::{Action, Dialogs};
use crate::gui::facts::{facts, facts_in_columns};
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    NewPassphrase, SecretInput, algorithm_badges, algorithm_label, algorithm_warning, badge,
    buttons, callout, card, columns, delete_buttons, description, field_width, item_title,
    labelled, loaded, page_header, primary_button, search_field, secret_text, section_gap,
    symbol_button, text_field, working,
};
use crate::gui::worker::Task;
use crate::messages::{other_revocation, printable};
use crate::new_keys::{self, Choice};
use crate::outdated_pgp;
use crate::pgp_import::{copies_note, old_passphrase_note, replaced_note, settle, unclaimed_note};
use egui::{ComboBox, RichText, ScrollArea, Ui};
use egui_phosphor::regular as icon;
use km_core::algorithm::PgpProfile;
use km_pgp::edit::{self, Reason};
use km_pgp::gnupg::{Gnupg, GnupgKey};
use km_pgp::info::{Status, SubkeyInfo, now};
use km_pgp::key::{KeyError, check_user_id};
use km_pgp::store::{Import, KeyEntry, KeyStore, Listing, SecretPart, StoreError};
use km_platform::paths::Paths;
use secrecy::{ExposeSecret, SecretString};
use std::collections::HashSet;
use std::path::PathBuf;
use zeroize::Zeroizing;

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
    suggested: Choice<PgpProfile>,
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
            .or_else(|| {
                dates::parse_expiry(&self.expires)
                    .err()
                    .map(|error| expiry_problem(&error))
            })
            .or_else(|| self.passphrase.problem().map(str::to_owned))
    }
}

fn expiry_problem(error: &str) -> String {
    format!("Expiry: {error}.")
}

/// A change to a key that needs its passphrase.
enum Change {
    Expiry(String),
    AddName(String),
    RevokeName(String),
    RotateEncryption,
    AddLogin,
}

/// Withdraws a whole key.
struct RevokeForm {
    key: KeyEntry,
    /// Whether to use the revocation that was made together with the key. `None` if there
    /// is none.
    uses_prepared: Option<bool>,
    reason: Reason,
    message: String,
    passphrase: SecretInput,
}

enum Dialog {
    Create(CreateForm),
    Import {
        file: FileField,
        text: Zeroizing<String>,
        mine: bool,
    },
    Claim(KeyEntry),
    Change {
        key: KeyEntry,
        change: Change,
        passphrase: SecretInput,
    },
    Revoke(RevokeForm),
    Passphrase {
        key: KeyEntry,
        change: PassphraseChange,
    },
    Export {
        key: KeyEntry,
        path: FileField,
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
        mine: bool,
        passphrase: SecretInput,
    },
    Delete {
        key: KeyEntry,
        /// Tells about earlier copies of its secret.
        copies: Option<String>,
        typed: String,
    },
}

/// Where the keys are.
#[derive(Clone)]
struct Places {
    paths: Paths,
    store: KeyStore,
    gnupg: Gnupg,
}

/// What the page shows.
struct Stored {
    listing: Listing,
    /// Fingerprints of the keys whose revocation was made together with them.
    prepared: HashSet<String>,
}

fn read(store: &KeyStore) -> Result<Stored, String> {
    let listing = store.list().map_err(|error| error.to_string())?;
    let ids = listing.keys.iter().map(|key| &key.info.fingerprint);
    let prepared = ids.filter(|id| store.revocation_path(id).is_file());
    let prepared = prepared.cloned().collect();
    Ok(Stored { listing, prepared })
}

#[derive(Default)]
pub struct OpenPgp {
    list: Reading<Stored>,
    groups: Groups<Stored>,
    search: String,
    browser: Browser,
    dialogs: Dialogs<Dialog>,
}

impl OpenPgp {
    /// Reads the keys again the next time the page is visible.
    pub fn refresh(&mut self) {
        self.list.refresh();
    }

    /// Takes the results of work that has ended.
    pub fn collect(&mut self, shared: &mut Shared) {
        if self.dialogs.collect(&mut shared.notices) {
            self.refresh();
        }
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(ui, "OpenPGP keys", "");
        let places = Places {
            paths: shared.paths.clone(),
            store: KeyStore::new(shared.paths.openpgp()),
            gnupg: Gnupg::new(shared.paths.gnupg()),
        };
        if let Some(request) = shared.take_request(Page::OpenPgp) {
            self.dialogs.open(if request.intent == Intent::NewPgpKey {
                create_dialog(shared)
            } else {
                import_dialog(request.file)
            });
        }
        self.toolbar(ui, shared, &places);
        self.keys(ui, shared, &places);
        self.dialog(ui, shared, &places);
    }

    fn toolbar(&mut self, ui: &mut Ui, shared: &mut Shared, places: &Places) {
        ui.horizontal_wrapped(|ui| {
            if primary_button(ui, format!("{}  New key", icon::PLUS), true) {
                self.dialogs.open(create_dialog(shared));
            }
            if ui
                .button(format!("{}  Import", icon::DOWNLOAD_SIMPLE))
                .clicked()
            {
                self.dialogs.open(import_dialog(None));
            }
            if ui
                .button(format!("{}  From GnuPG", icon::ARROW_SQUARE_IN))
                .clicked()
            {
                let gnupg = places.gnupg.clone();
                self.dialogs.open(Dialog::FromGnupg {
                    list: Task::spawn(ui.ctx(), move || gnupg.list().map_err(|e| e.to_string())),
                    selected: None,
                    secret: false,
                    mine: false,
                    passphrase: SecretInput::default(),
                });
            }
            if ui
                .button(format!("{}  Refresh", icon::ARROWS_CLOCKWISE))
                .clicked()
            {
                self.refresh();
            }
            search_field(ui, &mut self.search);
            view_switch(ui, &mut shared.settings.lists.view);
            if self.dialogs.is_working() {
                working(ui, "Working");
            }
        });
    }

    fn keys(&mut self, ui: &mut Ui, shared: &mut Shared, places: &Places) {
        let store = places.store.clone();
        let read = move |_: &Paths| read(&store);
        let Some(stored) = self.list.show(ui, &places.paths, read) else {
            return;
        };
        let listing = &stored.listing;
        if !listing.damaged.is_empty() {
            let line = |path: &PathBuf| format!("Cannot read {}", path.display());
            let lines: Vec<_> = listing.damaged.iter().map(line).collect();
            callout(ui, Tone::Warning, &lines.join("\n"));
        }
        if listing.keys.is_empty() {
            card(ui, "No OpenPGP keys yet", |ui| {
                ui.label("Create a key to sign and encrypt, or import the key of someone else.");
            });
            return;
        }
        let groups = self.groups.get(&stored, &self.search, |search| {
            groups(&listing.keys, search).into()
        });
        if groups.iter().all(|group| group.entries.is_empty()) {
            description(ui, "No key matches the search.");
            return;
        }
        let view = shared.settings.lists.view;
        let mut browser = std::mem::take(&mut self.browser);
        browser.show(ui, view, &groups, |ui, id, place| {
            if let Some(key) = listing.keys.iter().find(|key| key.info.fingerprint == id) {
                let is_prepared = stored.prepared.contains(id);
                match place {
                    Place::Card => self.card(ui, key, is_prepared, shared, places),
                    Place::Row => self.row(ui, key, is_prepared, shared, places),
                    Place::Details => self.details(ui, key, is_prepared, shared, places),
                }
            }
        });
        self.browser = browser;
    }

    /// `is_prepared` tells whether the key can be revoked without its passphrase.
    fn details(
        &mut self,
        ui: &mut Ui,
        key: &KeyEntry,
        is_prepared: bool,
        shared: &mut Shared,
        places: &Places,
    ) {
        about(ui, key);
        let next = [
            ui.horizontal_wrapped(|ui| share_buttons(ui, key, shared, places))
                .inner,
            names(ui, key),
            dates_of(ui, key),
            subkeys(ui, key),
            secret_key(ui, key),
            danger_zone(ui, |ui| danger_buttons(ui, key, is_prepared, places)),
        ];
        if let Some(dialog) = next.into_iter().flatten().next() {
            self.dialogs.open(dialog);
        }
    }

    /// Everything about a key that its title and badges do not tell, with all actions.
    fn row(
        &mut self,
        ui: &mut Ui,
        key: &KeyEntry,
        is_prepared: bool,
        shared: &mut Shared,
        places: &Places,
    ) {
        let fingerprint = RichText::new(in_groups(&key.info.fingerprint)).monospace();
        let mut lines = vec![("Fingerprint", fingerprint)];
        // The title is one of the names.
        let own = name_of(key);
        let names = name_lines(key).filter(|(_, name)| *name != own);
        let rest = names.chain(date_lines(key)).chain(subkey_lines(key));
        lines.extend(rest.map(|(name, value)| (name, RichText::new(value))));
        facts_in_columns(ui, lines);
        revocations(ui, key);
        outdated_notes(ui, outdated_pgp::of_key(key));
        secret_notes(ui, key);
        card_actions(ui, |ui| {
            let next = [
                share_buttons(ui, key, shared, places),
                name_buttons(ui, key),
                expiry_button(ui, key),
                subkey_buttons(ui, key),
                secret_buttons(ui, key),
                danger_buttons(ui, key, is_prepared, places),
            ];
            if let Some(dialog) = next.into_iter().flatten().next() {
                self.dialogs.open(dialog);
            }
        });
    }

    /// How long a key lasts, and the actions for the whole key. Those for its
    /// names and subkeys are in the details.
    fn card(
        &mut self,
        ui: &mut Ui,
        key: &KeyEntry,
        is_prepared: bool,
        shared: &mut Shared,
        places: &Places,
    ) {
        let end = dates::format_expiry(key.info.expires);
        description(ui, format!("Expires: {end}"));
        card_actions(ui, |ui| {
            let next = [
                share_buttons(ui, key, shared, places),
                expiry_button(ui, key),
                secret_buttons(ui, key),
                danger_buttons(ui, key, is_prepared, places),
            ];
            if let Some(dialog) = next.into_iter().flatten().next() {
                self.dialogs.open(dialog);
            }
        });
    }

    fn dialog(&mut self, ui: &Ui, shared: &Shared, places: &Places) {
        self.dialogs.show(
            ui.ctx(),
            "openpgp-dialog",
            460.0,
            |ui, dialog| match dialog {
                Dialog::Create(form) => create(ui, form, places),
                Dialog::Import { file, text, mine } => import(ui, file, text, mine, shared, places),
                Dialog::Claim(key) => claim(ui, key, places),
                Dialog::Change {
                    key,
                    change,
                    passphrase,
                } => change_key(ui, key, change, passphrase, places),
                Dialog::Revoke(form) => revoke(ui, form, places),
                Dialog::Passphrase { key, change } => change_passphrase(ui, key, change, places),
                Dialog::Export { key, path, secret } => {
                    export(ui, key, path, secret, shared, places)
                }
                Dialog::ToGnupg { key, secret } => to_gnupg(ui, key, secret, places),
                Dialog::FromGnupg {
                    list,
                    selected,
                    secret,
                    mine,
                    passphrase,
                } => from_gnupg(ui, list, selected, [secret, mine], passphrase, places),
                Dialog::Delete { key, copies, typed } => {
                    delete(ui, key, copies.as_deref(), typed, places)
                }
            },
        );
    }
}

/// The keys that match a search, as entries.
fn groups(keys: &[KeyEntry], search: &str) -> [Group; 2] {
    let (own, others): (Vec<_>, Vec<_>) = keys
        .iter()
        .filter(|key| matches_search(key, search))
        .partition(|key| key.own);
    [("Your keys", own), ("Other people", others)].map(|(title, keys)| Group {
        title: title.to_owned(),
        entries: keys.into_iter().map(entry).collect(),
    })
}

fn entry(key: &KeyEntry) -> Entry {
    let id = &key.info.fingerprint;
    // Tells keys with the same name apart.
    let start = in_groups(&id[..id.len().min(8)]);
    Entry {
        id: id.clone(),
        title: name_of(key),
        subtitle: format!("{} · {start}", key.info.algorithm),
        badges: badges(key),
    }
}

fn badges(key: &KeyEntry) -> Vec<Badge> {
    let mut badges: Vec<_> = key.info.strength.map(Badge::from).into_iter().collect();
    match key.info.status(now()) {
        Status::Valid => {}
        Status::Expired => badges.push(Badge::new(
            Tone::Warning,
            "Expired",
            "It must not be used after its last day",
        )),
        Status::Revoked => badges.push(Badge::new(
            Tone::Error,
            "Revoked",
            "Its owner withdrew it, so nobody should use it",
        )),
    }
    let state = match key.secret {
        SecretPart::Encrypted if key.partly_open => Some((
            Tone::Warning,
            "Partly protected",
            "Only some parts have a password",
        )),
        SecretPart::Unencrypted => Some((
            Tone::Warning,
            "No password",
            "Anyone who copies the file can use it",
        )),
        SecretPart::Missing if !key.on_card.is_empty() => {
            Some((Tone::Neutral, "On a card", "The secret key is on a card"))
        }
        SecretPart::Missing => Some((
            Tone::Neutral,
            "Public key only",
            "The secret key is not here",
        )),
        SecretPart::Encrypted => None,
    };
    badges.extend(state.map(|(tone, text, why)| Badge::new(tone, text, why)));
    let old = outdated_pgp::of_key(key);
    if !old.is_empty() {
        let text: Vec<_> = old.iter().map(|old| printable(&old.to_string())).collect();
        badges.push(Badge::new(Tone::Warning, "Outdated", text.join("\n")));
    }
    badges
}

/// Buttons that pass a key on. Returns the dialog to open.
fn share_buttons(
    ui: &mut Ui,
    key: &KeyEntry,
    shared: &mut Shared,
    places: &Places,
) -> Option<Dialog> {
    let mut next = None;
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
    let logs_in = |subkey: &SubkeyInfo| subkey.authenticates && !subkey.revoked;
    if key.info.subkeys.iter().any(logs_in)
        && symbol_button(ui, true, icon::TERMINAL_WINDOW, "Copy for SSH")
            .on_hover_text("The line for authorized_keys on a server.")
            .clicked()
    {
        match places.store.export_login(&key.info.fingerprint) {
            Ok(text) => {
                ui.ctx().copy_text(text);
                shared.notices.success("Public key for SSH copied.");
            }
            Err(error) => shared.notices.error(error.to_string()),
        }
    }
    let to_file = symbol_button(ui, true, icon::FLOPPY_DISK, "Save to file");
    if to_file.clicked() {
        next = Some(Dialog::Export {
            key: key.clone(),
            path: FileField::default(),
            secret: false,
        });
    }
    if symbol_button(ui, key.info.version == 4, icon::EXPORT, "Copy to GnuPG")
        .on_disabled_hover_text(
            "GnuPG 2.4 cannot use keys in the current OpenPGP format, which post-quantum keys \
             need.",
        )
        .clicked()
    {
        next = Some(Dialog::ToGnupg {
            key: key.clone(),
            secret: false,
        });
    }
    next
}

fn change_dialog(key: &KeyEntry, change: Change) -> Dialog {
    Dialog::Change {
        key: key.clone(),
        change,
        passphrase: SecretInput::default(),
    }
}

/// Whether names, dates and subkeys can be changed here.
const fn can_change(key: &KeyEntry) -> bool {
    !matches!(key.secret, SecretPart::Missing) && key.info.revoked.is_none() && !key.offline_primary
}

/// The names on a key, and what can be done with them. Returns the dialog to
/// open.
fn names(ui: &mut Ui, key: &KeyEntry) -> Option<Dialog> {
    section_gap(ui);
    item_title(ui, "Names");
    facts(ui, name_lines(key));
    ui.horizontal_wrapped(|ui| name_buttons(ui, key)).inner
}

fn name_lines(key: &KeyEntry) -> impl Iterator<Item = (&'static str, String)> {
    key.info.user_ids.iter().map(|user| {
        let title = if user.revoked {
            "Withdrawn name"
        } else {
            "Name"
        };
        (title, printable(&user.name))
    })
}

fn name_buttons(ui: &mut Ui, key: &KeyEntry) -> Option<Dialog> {
    if !can_change(key) {
        return None;
    }
    let mut next = None;
    if ui
        .button(format!("{}  Add name", icon::USER_PLUS))
        .clicked()
    {
        next = Some(change_dialog(key, Change::AddName(String::new())));
    }
    let names = key.info.user_ids.iter().filter(|user| !user.revoked);
    if names.clone().count() > 1 {
        let title = format!("{}  Withdraw name", icon::USER_MINUS);
        ui.menu_button(title, |ui| {
            for user in names {
                if ui.button(printable(&user.name)).clicked() {
                    next = Some(change_dialog(key, Change::RevokeName(user.name.clone())));
                }
            }
        });
    }
    next
}

/// When a key was made, and how long it lasts. Returns the dialog to open.
fn dates_of(ui: &mut Ui, key: &KeyEntry) -> Option<Dialog> {
    section_gap(ui);
    item_title(ui, "Dates");
    facts(ui, date_lines(key));
    expiry_button(ui, key)
}

fn date_lines(key: &KeyEntry) -> [(&'static str, String); 2] {
    [
        ("Created", dates::format(key.info.created)),
        ("Expires", dates::format_expiry(key.info.expires)),
    ]
}

fn expiry_button(ui: &mut Ui, key: &KeyEntry) -> Option<Dialog> {
    let clicked =
        can_change(key) && symbol_button(ui, true, icon::CALENDAR, "Change expiry").clicked();
    let usual = || Change::Expiry(dates::DEFAULT_LIFETIME.to_owned());
    clicked.then(|| change_dialog(key, usual()))
}

/// The parts of a key and what they are for. Returns the dialog to open.
fn subkeys(ui: &mut Ui, key: &KeyEntry) -> Option<Dialog> {
    if key.info.subkeys.is_empty() && !can_change(key) {
        return None;
    }
    section_gap(ui);
    item_title(ui, "Subkeys");
    facts(ui, subkey_lines(key));
    ui.horizontal_wrapped(|ui| subkey_buttons(ui, key)).inner
}

fn subkey_lines(key: &KeyEntry) -> impl Iterator<Item = (&'static str, String)> {
    key.info.subkeys.iter().map(|subkey| {
        let title = match (subkey.encrypts, subkey.signs, subkey.authenticates) {
            (true, false, false) => "Encryption",
            (false, true, false) => "Signing",
            (false, false, true) => "Login",
            _ => "Subkey",
        };
        let state = if subkey.revoked { ", revoked" } else { "" };
        let created = dates::format(subkey.created);
        let mut parts = key.on_card.iter();
        let place = parts
            .find(|part| part.fingerprint == subkey.fingerprint)
            .map_or_default(|part| format!(", on the card {}", part.card_name()));
        let text = format!("{}, created {created}{state}{place}", subkey.algorithm);
        (title, text)
    })
}

fn subkey_buttons(ui: &mut Ui, key: &KeyEntry) -> Option<Dialog> {
    if !can_change(key) {
        return None;
    }
    let mut next = None;
    if ui
        .button(format!("{}  New encryption subkey", icon::ARROWS_CLOCKWISE))
        .clicked()
    {
        next = Some(change_dialog(key, Change::RotateEncryption));
    }
    if ui
        .button(format!("{}  Add login subkey", icon::SIGN_IN))
        .clicked()
    {
        next = Some(change_dialog(key, Change::AddLogin));
    }
    next
}

/// Whose the secret key is, and its passphrase. Returns the dialog to open.
fn secret_key(ui: &mut Ui, key: &KeyEntry) -> Option<Dialog> {
    if !key.has_secret() {
        return None;
    }
    section_gap(ui);
    item_title(ui, "Secret key");
    secret_notes(ui, key);
    ui.horizontal_wrapped(|ui| secret_buttons(ui, key)).inner
}

/// What to know about the secret key, if it is here.
fn secret_notes(ui: &mut Ui, key: &KeyEntry) {
    if !key.has_secret() {
        return;
    }
    if !key.own {
        let text = "Its secret key is here, but nobody confirmed that it is yours.";
        callout(ui, Tone::Info, text);
    }
    if key.offline_primary {
        description(
            ui,
            "Only the subkeys are here. You can sign and decrypt, but names, dates and subkeys can \
             be changed only where the primary key is.",
        );
    }
    let mut parts = key.on_card.iter();
    if let Some(part) = parts.find(|part| part.fingerprint == key.info.fingerprint) {
        facts(ui, [("Card", part.card_name())]);
    }
}

fn secret_buttons(ui: &mut Ui, key: &KeyEntry) -> Option<Dialog> {
    if key.has_secret()
        && !key.own
        && symbol_button(ui, true, icon::USER_CHECK, "This is my key")
            .on_hover_text("Signatures by your own keys count as trusted")
            .clicked()
    {
        return Some(Dialog::Claim(key.clone()));
    }
    let clicked = key.secret != SecretPart::Missing
        && symbol_button(ui, true, icon::PASSWORD, "Change password").clicked();
    clicked.then(|| Dialog::Passphrase {
        key: key.clone(),
        change: PassphraseChange::new(key.secret == SecretPart::Encrypted),
    })
}

/// Buttons for what cannot be undone. Returns the dialog to open.
fn danger_buttons(
    ui: &mut Ui,
    key: &KeyEntry,
    is_prepared: bool,
    places: &Places,
) -> Option<Dialog> {
    let is_prepared = is_prepared && key.info.revoked.is_none();
    let revoke = (can_change(key) || is_prepared)
        && danger_button(ui, format!("{}  Revoke", icon::PROHIBIT)).clicked();
    if danger_button(ui, format!("{}  Delete", icon::TRASH)).clicked() {
        return Some(Dialog::Delete {
            key: key.clone(),
            copies: copies_note(&places.store, &key.info.fingerprint),
            typed: String::new(),
        });
    }
    revoke.then(|| {
        Dialog::Revoke(RevokeForm {
            key: key.clone(),
            // The only way if the secret key is on a card or somewhere else.
            uses_prepared: is_prepared.then(|| !can_change(key)),
            reason: Reason::Unspecified,
            message: String::new(),
            passphrase: SecretInput::default(),
        })
    })
}

fn create_dialog(shared: &Shared) -> Dialog {
    let suggested = new_keys::pgp(&shared.settings.defaults);
    Dialog::Create(CreateForm {
        name: String::new(),
        address: String::new(),
        profile: suggested.algorithm,
        suggested,
        expires: dates::DEFAULT_LIFETIME.to_owned(),
        passphrase: NewPassphrase::default(),
    })
}

fn import_dialog(file: Option<PathBuf>) -> Dialog {
    let mut field = FileField::default();
    field.path = file.unwrap_or_default().display().to_string();
    Dialog::Import {
        file: field,
        text: Zeroizing::default(),
        mine: false,
    }
}

fn claim(ui: &mut Ui, key: &KeyEntry, places: &Places) -> Action {
    ui.heading("Is this your own key?");
    ui.label(name_of(key));
    identifier(ui, in_groups(&key.info.fingerprint));
    ui.label(
        "Signatures by your own keys count as trusted. Say no if somebody sent you this key: they \
         have it too.",
    );
    // This decides whom to trust, so Enter is not enough.
    match delete_buttons(ui, "It is my key", true) {
        (true, _) => Action::Close,
        (_, true) => {
            let (store, id) = (places.store.clone(), key.info.fingerprint.clone());
            run(
                ui,
                places,
                ("Confirmed an own OpenPGP key", key.info.name().to_owned()),
                move || store.claim(&id),
                |key| format!("{} is your own key now.", name_of(&key)),
            )
        }
        _ => Action::None,
    }
}

/// The main name on a key, which somebody else may have chosen.
fn name_of(key: &KeyEntry) -> String {
    printable(key.info.name())
}

fn matches_search(key: &KeyEntry, search: &str) -> bool {
    let names = key.info.user_ids.iter().map(|user| &user.name);
    names
        .chain([&key.info.fingerprint])
        .any(|text| text.to_lowercase().contains(search))
}

/// What identifies a key, and what is wrong with it.
fn about(ui: &mut Ui, key: &KeyEntry) {
    let info = &key.info;
    ui.horizontal_wrapped(|ui| {
        for about in badges(key) {
            badge(ui, about.tone, &about.text).on_hover_text(about.explanation);
        }
        ui.label(&info.algorithm);
    });
    identifier(ui, in_groups(&info.fingerprint));
    revocations(ui, key);
    if key.secret == SecretPart::Unencrypted {
        let text = "This key has no password. Anyone who copies the file can use it.";
        callout(ui, Tone::Warning, text);
    }
    if key.partly_open {
        let text = "Only some parts of this key have a password. Anyone who copies the file can \
                    use the others. Change the password to protect all of them.";
        callout(ui, Tone::Warning, text);
    }
    outdated_notes(ui, outdated_pgp::of_key(key));
}

/// Who revoked a key, and why.
fn revocations(ui: &mut Ui, key: &KeyEntry) {
    if let Some(reason) = &key.info.revoked {
        callout(ui, Tone::Error, &format!("Revoked: {}", printable(reason)));
    }
    if let Some(note) = other_revocation(&key.info) {
        callout(ui, Tone::Warning, &note);
    }
}

/// Runs a change of the stored keys in the background. `entry` is what the
/// activity log says about it.
fn run<T: 'static>(
    ui: &Ui,
    places: &Places,
    entry: (&'static str, String),
    work: impl FnOnce() -> Result<T, StoreError> + Send + 'static,
    message: impl FnOnce(T) -> String + Send + 'static,
) -> Action {
    let paths = places.paths.clone();
    Action::Run(Task::action(ui.ctx(), move || {
        work()
            .inspect(|_| record(&paths, entry.0, &entry.1))
            .map(message)
            .map_err(|e| e.to_string())
    }))
}

/// Adds that GnuPG has to be told, if it uses our agent.
fn with_news(
    places: &Places,
    message: impl FnOnce(&KeyEntry) -> String + Send + 'static,
) -> impl FnOnce(KeyEntry) -> String + Send + 'static {
    let paths = places.paths.clone();
    move |key| {
        let text = message(&key);
        #[cfg(unix)]
        if let Some(note) = crate::gnupg_setup::news_note(&paths, &key) {
            return format!("{text} {note}");
        }
        // Our agent cannot stand in for that of GnuPG there.
        #[cfg(not(unix))]
        let _ = &paths;
        text
    }
}

fn create(ui: &mut Ui, form: &mut CreateForm, places: &Places) -> Action {
    ui.heading("New OpenPGP key");
    columns(ui, 2, 160.0, |ui, index| {
        if index == 0 {
            text_field(ui, "Name", &mut form.name, "Your name");
        } else {
            text_field(ui, "Email address", &mut form.address, "you@example.org");
        }
    });
    labelled(ui, "Algorithms", |ui| {
        let field = ComboBox::from_id_salt("openpgp-profile");
        let field = field.selected_text(form.profile.label());
        let field = field.width(field_width(ui)).show_ui(ui, |ui| {
            for profile in PgpProfile::ALL {
                let label = algorithm_label(profile.label(), new_keys::pgp_warning(*profile));
                ui.selectable_value(&mut form.profile, *profile, label);
            }
        });
        field.response
    });
    let chosen = form.profile;
    algorithm_badges(
        ui,
        chosen.strength(),
        chosen.family(),
        chosen.brief(),
        chosen.note(),
    );
    // This already says what a post-quantum key needs.
    let classical = !form.profile.strength().is_quantum_safe();
    if let Some(why) = form.suggested.why(&form.profile).filter(|_| classical) {
        description(ui, why);
    }
    algorithm_warning(ui, new_keys::pgp_warning(form.profile));
    text_field(ui, "Expires", &mut form.expires, "3y, 90d, never or a date");
    form.passphrase.show(ui);
    let problem = form.problem();
    if let Some(problem) = &problem
        && ui.is_enabled()
    {
        description(ui, problem);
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
                places,
                ("Created an OpenPGP key", user_id.clone()),
                move || store.generate(profile, &user_id, expires, passphrase.as_ref()),
                with_news(places, |key| {
                    format!("Created the key for {}.", name_of(key))
                }),
            )
        }
        _ => Action::None,
    }
}

/// Imports keys in the background. Secret keys count as the user's own only if
/// they are `mine`.
fn run_import(
    ui: &Ui,
    places: &Places,
    mine: bool,
    work: impl FnOnce() -> Result<Import, StoreError> + Send + 'static,
) -> Action {
    let (paths, store) = (places.paths.clone(), places.store.clone());
    Action::Run(Task::action(ui.ctx(), move || {
        let mut import = work().map_err(|error| error.to_string())?;
        settle(&paths, &store, &mut import, |_| Ok(mine)).map_err(|e| format!("{e:#}"))?;
        Ok(describe_import(&import))
    }))
}

fn describe_import(import: &Import) -> String {
    let skipped = import.skipped.iter().map(|skipped| format!("{skipped}."));
    let lines = import.keys.iter().map(|item| {
        let name = name_of(&item.key);
        if item.key.info.revoked.is_some() {
            format!("{name} is revoked.")
        } else if item.new {
            format!("Imported {name}.")
        } else {
            format!("Updated {name}.")
        }
    });
    let lines: Vec<_> = lines
        .chain(import.keys.iter().filter_map(replaced_note))
        .chain(import.keys.iter().filter_map(unclaimed_note))
        .chain(import.keys.iter().flat_map(|item| {
            let list = outdated_pgp::of_key(&item.key).into_iter();
            list.map(|mut outdated| {
                outdated.command = None;
                printable(&outdated.to_string())
            })
        }))
        .chain(skipped)
        .collect();
    lines.join("\n")
}

fn import(
    ui: &mut Ui,
    file: &mut FileField,
    text: &mut Zeroizing<String>,
    mine: &mut bool,
    shared: &Shared,
    places: &Places,
) -> Action {
    ui.heading("Import OpenPGP keys");
    let hint = if crate::gui::takes_dropped_files() {
        "Also reads revocations. You can drop a file on the window as well."
    } else {
        "Also reads revocations."
    };
    description(ui, hint);
    file.show(ui, "File", "/path/to/key.asc", shared);
    labelled(ui, "Or paste the key here", |ui| {
        let area = ScrollArea::vertical().max_height(160.0).show(ui, |ui| {
            let field = egui::TextEdit::multiline(&mut **text)
                .code_editor()
                .desired_rows(6)
                .desired_width(f32::INFINITY);
            // It can be a secret key.
            secret_text(ui, field)
        });
        area.inner
    });
    ui.checkbox(mine, "If there is a secret key in it, it is my own");
    let (has_file, has_text) = (!file.is_empty(), !text.trim().is_empty());
    if has_file && has_text {
        description(ui, "Choose a file or paste a key, not both.");
    }
    match buttons(ui, "Import", has_file != has_text) {
        (true, _) => Action::Close,
        (_, true) => {
            let (store, mine) = (places.store.clone(), *mine);
            let path = file.path();
            // It stays in the field, in case this fails.
            let text = text.clone();
            run_import(ui, places, mine, move || {
                if text.trim().is_empty() {
                    let data = std::fs::read(&path).map(Zeroizing::new);
                    let data = data.map_err(|source| StoreError::Io { path, source })?;
                    store.import(&data)
                } else {
                    store.import(text.as_bytes())
                }
            })
        }
        _ => Action::None,
    }
}

/// Asks for the passphrase if the key has one. Returns whether it is complete.
fn passphrase_field(ui: &mut Ui, key: &KeyEntry, passphrase: &mut SecretInput) -> bool {
    if key.secret != SecretPart::Encrypted {
        return true;
    }
    passphrase.show(ui, "Password");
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
                |error| expiry_problem(&error),
            );
            description(ui, hint);
            ("Change expiry", ready)
        }
        Change::AddName(name) => {
            ui.heading("Add name");
            text_field(ui, "New name", name, "Your name <you@example.org>");
            ("Add name", check_user_id(name).is_ok())
        }
        Change::RevokeName(name) => {
            ui.heading("Withdraw name");
            ui.label(format!(
                "Others will see that `{}` is no longer yours.",
                printable(name)
            ));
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
        Change::AddLogin => {
            ui.heading("Add login subkey");
            ui.label(
                "With it, this key also logs in to servers over SSH. The agent offers it to SSH \
                 programs once it knows the key. It is not post-quantum, because SSH and OpenPGP \
                 have different algorithms for that.",
            );
            ("Create subkey", true)
        }
    };
    let complete = passphrase_field(ui, key, passphrase);
    // A withdrawn name cannot come back, so Enter is not enough.
    let buttons = match change {
        Change::RevokeName(_) => delete_buttons,
        _ => buttons,
    };
    match buttons(ui, label, ready && complete) {
        (true, _) => Action::Close,
        (_, true) => {
            let store = places.store.clone();
            let id = key.info.fingerprint.clone();
            let secret = take_passphrase(key, passphrase);
            let name = key.info.name().to_owned();
            apply(ui, places, name, change, move |edit| {
                store.edit(&id, secret.as_ref(), edit)
            })
        }
        _ => Action::None,
    }
}

fn choose_reason(ui: &mut Ui, reason: &mut Reason) {
    let current = REASONS.iter().find(|(value, _)| value == reason);
    labelled(ui, "Reason", |ui| {
        let field = ComboBox::from_id_salt("revocation-reason");
        let field = field.selected_text(current.map_or("", |(_, label)| label));
        let field = field.width(field_width(ui)).show_ui(ui, |ui| {
            for (value, label) in REASONS {
                ui.selectable_value(reason, value, label);
            }
        });
        field.response
    });
}

fn revoke(ui: &mut Ui, form: &mut RevokeForm, places: &Places) -> Action {
    let key = &form.key;
    ui.heading(format!("Revoke the key of {}?", name_of(key)));
    let text = "This cannot be undone. You can still read old messages, but nobody should use \
                the key any more.";
    callout(ui, Tone::Warning, text);
    if let Some(uses_prepared) = &mut form.uses_prepared {
        if can_change(key) {
            ui.radio_value(uses_prepared, false, "Say why, with the secret key");
            ui.radio_value(uses_prepared, true, "Use the prepared revocation");
        }
        if *uses_prepared {
            let text = "It was made together with the key. It needs no password and gives no \
                        reason.";
            description(ui, text);
        }
    }
    let uses_prepared = form.uses_prepared == Some(true);
    let complete = uses_prepared || {
        choose_reason(ui, &mut form.reason);
        let label = "Explanation that everyone can read";
        text_field(ui, label, &mut form.message, "");
        passphrase_field(ui, key, &mut form.passphrase)
    };
    match delete_buttons(ui, "Revoke permanently", complete) {
        (true, _) => Action::Close,
        (_, true) => {
            let (store, id) = (places.store.clone(), key.info.fingerprint.clone());
            let secret = take_passphrase(key, &mut form.passphrase);
            let (reason, message) = (form.reason, form.message.clone());
            run(
                ui,
                places,
                ("Revoked an OpenPGP key", key.info.name().to_owned()),
                move || {
                    if uses_prepared {
                        store.revoke_prepared(&id)
                    } else {
                        store.revoke(&id, secret.as_ref(), reason, &message)
                    }
                },
                with_news(places, |_| {
                    "Revoked the key. Others need your public key again to see it.".to_owned()
                }),
            )
        }
        _ => Action::None,
    }
}

type Edit =
    Box<dyn FnOnce(&mut km_pgp::SecretKey, &km_pgp::Password) -> Result<(), KeyError> + Send>;

fn apply(
    ui: &Ui,
    places: &Places,
    name: String,
    change: &Change,
    store: impl FnOnce(Edit) -> Result<KeyEntry, StoreError> + Send + 'static,
) -> Action {
    let action = match change {
        Change::Expiry(_) => "Changed the expiry of an OpenPGP key",
        Change::AddName(_) => "Added a name to an OpenPGP key",
        Change::RevokeName(_) => "Withdrew a name from an OpenPGP key",
        Change::RotateEncryption => "Added an encryption subkey",
        Change::AddLogin => "Added a subkey for logging in",
    };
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
        Change::AddLogin => {
            let edit = |key: &mut _, password: &_| edit::add_login_subkey(key, password, None);
            (Box::new(edit), "Created a subkey for logging in.")
        }
    };
    run(
        ui,
        places,
        (action, name),
        move || store(edit),
        with_news(places, move |_| {
            format!("{message} Others need your public key again to see it.")
        }),
    )
}

fn change_passphrase(
    ui: &mut Ui,
    key: &KeyEntry,
    change: &mut PassphraseChange,
    places: &Places,
) -> Action {
    match change.show(ui, &name_of(key)) {
        (true, _) => Action::Close,
        (_, true) => {
            let (store, id) = (places.store.clone(), key.info.fingerprint.clone());
            let [old, new] = change.take();
            let is_protected = new.is_some();
            let copies = store.clone();
            run(
                ui,
                places,
                ("Changed a password", key.info.name().to_owned()),
                move || store.change_passphrase(&id, old.as_ref(), new.as_ref()),
                move |key| {
                    let text = passphrase_changed(&name_of(&key), is_protected);
                    match old_passphrase_note(&copies, &key.info.fingerprint) {
                        Some(note) => format!("{text} {note}"),
                        None => text,
                    }
                },
            )
        }
        _ => Action::None,
    }
}

fn export(
    ui: &mut Ui,
    key: &KeyEntry,
    path: &mut FileField,
    secret: &mut bool,
    shared: &Shared,
    places: &Places,
) -> Action {
    ui.heading("Save key to file");
    ui.label(name_of(key));
    if key.secret != SecretPart::Missing {
        ui.checkbox(secret, "Save the secret key");
    }
    if *secret {
        let warning = if key.is_protected() {
            "Keep this file to yourself. It has the same password as the key."
        } else {
            "Keep this file to yourself. Anyone who gets it can use the key."
        };
        callout(ui, Tone::Warning, warning);
    }
    path.show_for(ui, "File", "/path/to/key.asc", Browse::NewFile, shared);
    match buttons(ui, "Save", !path.is_empty()) {
        (true, _) => Action::Close,
        (_, true) => {
            let (store, id) = (places.store.clone(), key.info.fingerprint.clone());
            let (path, secret) = (path.path(), *secret);
            let shown = path.display().to_string();
            let action = if secret {
                "Exported a secret OpenPGP key"
            } else {
                "Exported an OpenPGP key"
            };
            run(
                ui,
                places,
                (action, key.info.name().to_owned()),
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
    ui.label(name_of(key));
    if key.secret != SecretPart::Missing {
        ui.checkbox(secret, "Copy the secret key too");
    }
    match buttons(ui, "Copy", true) {
        (true, _) => Action::Close,
        (_, true) => {
            let (own, key, secret) = (places.clone(), key.clone(), *secret);
            let name = name_of(&key);
            run(
                ui,
                places,
                ("Copied a key to GnuPG", key.info.name().to_owned()),
                move || own.store.copy_to_gnupg(&own.gnupg, &key, secret),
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
    [secret, mine]: [&mut bool; 2],
    passphrase: &mut SecretInput,
    places: &Places,
) -> Action {
    ui.heading("Copy key from GnuPG");
    description(ui, "The key in GnuPG stays as it is.");
    match loaded(ui, list, "The keys could not be read.") {
        None => {}
        Some(keys) if keys.is_empty() => {
            ui.label("GnuPG has no keys.");
        }
        Some(keys) => {
            ScrollArea::vertical().max_height(240.0).show(ui, |ui| {
                for key in keys {
                    let name = key.user_ids.first().unwrap_or(&key.fingerprint);
                    let symbol = if key.secret { icon::KEY } else { icon::USER };
                    let current = selected.as_ref() == Some(key);
                    let row = ui
                        .selectable_label(current, format!("{symbol}  {}", printable(name)))
                        .on_hover_text(&key.fingerprint);
                    if row.clicked() && !current {
                        *selected = Some(key.clone());
                        *secret = key.secret;
                        // They were meant for the other key.
                        *mine = false;
                        *passphrase = SecretInput::default();
                    }
                }
            });
        }
    }
    if selected.as_ref().is_some_and(|key| key.secret) {
        ui.checkbox(secret, "Copy the secret key too");
        if *secret {
            passphrase.show(ui, "Password in GnuPG, if it has one");
            ui.checkbox(mine, "This is my own key");
        }
    }
    match (buttons(ui, "Copy", selected.is_some()), &selected) {
        ((true, _), _) => Action::Close,
        ((_, true), Some(key)) => {
            let (own, id) = (places.clone(), key.fingerprint.clone());
            let passphrase = (*secret && key.secret).then(|| passphrase.take());
            // Without the secret key, nobody was asked.
            let mine = *mine && passphrase.is_some();
            run_import(ui, places, mine, move || match passphrase {
                Some(passphrase) => {
                    let key = own.gnupg.export_secret(&id, Some(&passphrase))?;
                    own.store.import(key.expose_secret().as_bytes())
                }
                None => own.store.import(&own.gnupg.export_public(&id)?),
            })
        }
        _ => Action::None,
    }
}

fn delete(
    ui: &mut Ui,
    key: &KeyEntry,
    copies: Option<&str>,
    typed: &mut String,
    places: &Places,
) -> Action {
    ui.heading(format!("Delete the key of {}?", name_of(key)));
    let id = &key.info.fingerprint;
    let confirmed = if key.secret == SecretPart::Missing && copies.is_none() {
        ui.label("You can import the public key again later.");
        true
    } else {
        let text = "This deletes the secret key permanently. You will not be able to read \
                    messages that were encrypted to it.";
        callout(ui, Tone::Warning, text);
        if let Some(copies) = copies {
            ui.label(copies);
        }
        let end = id.get(id.len().saturating_sub(4)..).unwrap_or(id);
        ui.label(format!("The fingerprint ends with {end}."));
        text_field(ui, "Type these four characters to confirm", typed, "");
        typed.trim().eq_ignore_ascii_case(end)
    };
    match delete_buttons(ui, "Delete permanently", confirmed) {
        (true, _) => Action::Close,
        (_, true) => {
            let (store, id) = (places.store.clone(), id.clone());
            let name = name_of(key);
            run(
                ui,
                places,
                ("Deleted an OpenPGP key", key.info.name().to_owned()),
                move || store.delete(&id),
                move |()| format!("Deleted the key of {name}."),
            )
        }
        _ => Action::None,
    }
}

#[cfg(test)]
mod tests {
    use super::{Badge, Change, Dialog, PassphraseChange, badges, groups};
    use crate::gui::pages::testing::{open, wait};
    use crate::gui::pages::{Page, Pages};
    use crate::gui::widgets::SecretInput;
    use crate::gui::worker::Task;
    use egui::Role;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT, Queryable};
    use km_core::algorithm::PgpProfile;
    use km_pgp::gnupg::GnupgKey;
    use km_pgp::store::KeyStore;
    use km_platform::paths::Paths;
    use secrecy::ExposeSecret;

    #[test]
    fn new_passphrase_reminds_of_copies_with_an_old_one() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let store = KeyStore::new(paths.openpgp());
        let key = store
            .generate(PgpProfile::GnupgCompatible, "Anna", None, None)
            .unwrap();
        let replaced = paths.openpgp().join("replaced");
        std::fs::create_dir_all(&replaced).unwrap();
        let copy = format!("{}-1.asc", key.info.fingerprint);
        std::fs::write(replaced.join(copy), "older").unwrap();

        let mut harness = open(Page::OpenPgp, paths);
        harness
            .state_mut()
            .openpgp
            .dialogs
            .open(Dialog::Passphrase {
                key,
                change: PassphraseChange::new(false),
            });
        harness.run_steps(6);
        for label in ["Password", "Repeat password"] {
            let field = |h: &egui_kittest::Harness<'_, _>, text: Option<&str>| {
                let field = h.get_by_role_and_label(Role::PasswordInput, label);
                match text {
                    Some(text) => field.type_text(text),
                    None => field.focus(),
                }
            };
            field(&harness, None);
            harness.run_steps(2);
            field(&harness, Some("secret"));
            harness.run_steps(6);
        }
        harness
            .get_by_role_and_label(Role::Button, "Change password")
            .click();
        wait(&mut harness, |h| {
            h.query_by_label_contains("Changed the password of Anna. This computer still has")
                .is_some()
        });
    }

    /// The page with one key that has a passphrase, whose details are shown.
    fn with_locked_key(own: bool) -> (tempfile::TempDir, KeyStore, Harness<'static, Pages>) {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let store = KeyStore::new(paths.openpgp());
        let passphrase = "forgotten".into();
        let profile = PgpProfile::GnupgCompatible;
        if own {
            store
                .generate(profile, "Anna", None, Some(&passphrase))
                .unwrap();
        } else {
            let theirs = KeyStore::new(dir.path().join("theirs"));
            let key = theirs.generate(profile, "Anna", None, None).unwrap();
            let secret = theirs.export_secret(&key.info.fingerprint).unwrap();
            store.import(secret.expose_secret().as_bytes()).unwrap();
        }
        let mut harness = open(Page::OpenPgp, paths);
        let button = Role::Button;
        wait(&mut harness, |h| {
            h.query_by_role_and_label(button, "Anna").is_some()
        });
        harness.get_by_role_and_label(button, "Anna").click();
        harness.run_steps(3);
        (dir, store, harness)
    }

    #[test]
    fn key_with_a_forgotten_passphrase_can_be_revoked() {
        let (_dir, store, mut harness) = with_locked_key(true);
        harness.get_by_label_contains("  Revoke").click();
        harness.run_steps(6);
        harness.get_by_label("Use the prepared revocation").click();
        harness.run_steps(6);
        assert!(harness.query_by_label("Password").is_none());
        harness.get_by_label("Revoke permanently").click();
        wait(&mut harness, |h| {
            h.query_by_label_contains("Revoked the key.").is_some()
        });
        assert!(store.list().unwrap().keys[0].info.revoked.is_some());
    }

    #[test]
    fn enter_does_not_make_a_key_the_users_own() {
        let (_dir, store, mut harness) = with_locked_key(false);
        assert!(!store.find("Anna").unwrap().own);
        harness.get_by_label_contains("This is my key").click();
        harness.run_steps(6);
        harness.key_press(egui::Key::Enter);
        harness.run_steps(6);
        assert!(!harness.state().openpgp.dialogs.is_working());
        harness.get_by_label("It is my key").click();
        wait(&mut harness, |h| {
            h.query_by_label_contains("is your own key now").is_some()
        });
        assert!(store.find("Anna").unwrap().own);
    }

    #[test]
    fn enter_does_not_withdraw_a_name() {
        let (_dir, store, mut harness) = with_locked_key(true);
        let dialog = Dialog::Change {
            key: store.find("Anna").unwrap(),
            change: Change::RevokeName("Anna".to_owned()),
            passphrase: SecretInput::typed("forgotten"),
        };
        harness.state_mut().openpgp.dialogs.open(dialog);
        harness.run_steps(6);
        assert!(harness.query_by_label("Password").is_some());
        harness.key_press(egui::Key::Enter);
        harness.run_steps(6);
        assert!(!harness.state().openpgp.dialogs.is_working());
        assert!(harness.query_by_label("Password").is_some());
    }

    #[test]
    fn answers_about_one_key_in_gnupg_do_not_count_for_another() {
        let key = |name: &str| GnupgKey {
            fingerprint: name.repeat(8),
            user_ids: vec![name.to_owned()],
            secret: true,
            unusable: false,
            owner_judged: false,
            parts: Vec::new(),
        };
        let dir = tempfile::tempdir().unwrap();
        let mut harness = open(Page::OpenPgp, Paths::below(dir.path()));
        let dialog = Dialog::FromGnupg {
            list: Task::Done(Ok(vec![key("Anna"), key("Ben")])),
            selected: Some(key("Anna")),
            secret: true,
            mine: true,
            passphrase: SecretInput::typed("secret"),
        };
        harness.state_mut().openpgp.dialogs.open(dialog);
        harness.run_steps(6);
        let own = |h: &Harness<'_, Pages>| {
            h.get_by_label("This is my own key")
                .accesskit_node()
                .toggled()
        };
        assert_eq!(own(&harness), Some(egui::accesskit::Toggled::True));
        harness.get_by_label_contains("  Ben").click();
        harness.run_steps(6);
        assert_eq!(own(&harness), Some(egui::accesskit::Toggled::False));
        let field = harness.get_by_label("Password in GnuPG, if it has one");
        assert_eq!(field.value().unwrap_or_default(), "");
    }

    #[test]
    fn dialog_stays_filled_in_while_the_keys_are_read_again() {
        let (_dir, _store, mut harness) = with_locked_key(true);
        harness.state_mut().openpgp.refresh();
        harness.step();
        // The page does not become empty for a moment.
        assert!(harness.query_by_label("Fingerprint").is_some());
    }

    #[test]
    fn state_of_a_key_is_on_its_entry() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::new(Paths::below(dir.path()).openpgp());
        let mut key = store
            .generate(PgpProfile::GnupgCompatible, "Anna", None, None)
            .unwrap();
        let texts = |key: &_| {
            let list = badges(key).into_iter();
            list.map(|Badge { text, .. }| text).collect::<Vec<_>>()
        };
        assert_eq!(texts(&key), ["Classical", "No password"]);
        key.info.expires = Some(key.info.created);
        assert!(texts(&key).contains(&"Expired".to_owned()));
        key.info.revoked = Some("lost".to_owned());
        assert!(texts(&key).contains(&"Revoked".to_owned()));
    }

    #[test]
    fn keys_of_others_are_apart_and_cannot_hide_characters() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::new(Paths::below(dir.path()).openpgp());
        let mut key = store
            .generate(PgpProfile::GnupgCompatible, "Anna", None, None)
            .unwrap();
        key.own = false;
        key.info.user_ids[0].name = "Anna\u{202e}gro".to_owned();
        let id = key.info.fingerprint.clone();
        let [own, others] = groups(&[key], "");
        assert!(own.entries.is_empty());
        assert_eq!(others.entries[0].title, "Anna\u{fffd}gro");
        assert_eq!(others.entries[0].id, id);
    }

    #[test]
    fn list_shows_everything_about_every_key() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let store = KeyStore::new(paths.openpgp());
        let ids = ["Anna", "Ben"].map(|name| {
            let key = store.generate(PgpProfile::GnupgCompatible, name, None, None);
            super::in_groups(&key.unwrap().info.fingerprint)
        });
        let mut harness = open(Page::OpenPgp, paths);
        let button = Role::Button;
        wait(&mut harness, |h| {
            h.query_by_role_and_label(button, "Ben").is_some()
        });
        for (name, id) in ["Anna", "Ben"].into_iter().zip(&ids) {
            let entry = harness.get_by_role_and_label(button, name).rect();
            assert!(entry.contains_rect(harness.get_by_label(id).rect()));
            for text in [
                "Created",
                "Expires",
                "Encryption",
                "  Change password",
                "  Delete",
            ] {
                let all = harness.query_all_by_label_contains(text);
                let inside = all.filter(|node| entry.contains_rect(node.rect()));
                assert!(inside.count() > 0, "{name}: {text}");
            }
        }
    }
}
