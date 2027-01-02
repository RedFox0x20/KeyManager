//! The list of keys for age or minisign, with dialogs to change it.

use crate::activity;
use crate::contacts::{Advice, open_book};
use crate::files::{age_keys, minisign_keys};
use crate::gui::dialogs::{Action, Dialogs};
use crate::gui::pages::Shared;
use crate::gui::pages::parts::{
    FileField, PassphraseChange, Reading, danger_button, passphrase_changed,
};
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    NewPassphrase, SecretInput, algorithm_badges, badge, buttons, callout, card, delete_buttons,
    description, item_title, labelled, strength_badge, symbol_button, text_field, working,
};
use crate::gui::worker::Task;
use anyhow::{Context as _, Result, ensure};
use egui::{Align, ComboBox, Layout, Ui};
use egui_phosphor::regular as icon;
use km_core::algorithm::{Family, Strength};
use km_files::{PrivatePart, age, check_name, identities, minisign};
use km_platform::paths::Paths;
use secrecy::SecretString;
use std::path::Path;
use std::sync::Arc;
use zeroize::Zeroizing;

/// Which keys a list shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Age,
    Minisign,
}

/// A key as the page shows it.
#[derive(Debug, Clone)]
pub struct Key {
    pub name: String,
    pub algorithm: String,
    pub strength: Strength,
    pub private: PrivatePart,
    /// What to give to other people.
    pub public: String,
    /// What the user decided about a key that others can encrypt for.
    pub advice: Advice,
}

impl Key {
    pub fn is_own(&self) -> bool {
        self.private != PrivatePart::Missing
    }

    pub fn is_locked(&self) -> bool {
        self.private == PrivatePart::Encrypted
    }
}

impl Kind {
    const fn label(self) -> &'static str {
        match self {
            Self::Age => "age",
            Self::Minisign => "minisign",
        }
    }

    /// One key, as the records of the command line call it too.
    const fn one(self) -> &'static str {
        match self {
            Self::Age => "an age key",
            Self::Minisign => "a minisign key",
        }
    }

    fn list(self, paths: &Paths) -> Result<Vec<Key>> {
        Ok(match self {
            Self::Age => {
                // The list works without the contacts. Encrypting reads them
                // again and fails.
                let contacts = open_book(paths).ok();
                let keys = age_keys(paths).list()?.into_iter();
                keys.map(|key| Key {
                    advice: contacts
                        .as_ref()
                        .map_or(Advice::Fine, |book| Advice::for_age(book, &key)),
                    algorithm: key.algorithm().label().to_owned(),
                    strength: key.algorithm().strength(),
                    public: key.recipient.to_string(),
                    name: key.name,
                    private: key.private,
                })
                .collect()
            }
            Self::Minisign => {
                let keys = minisign_keys(paths).list()?.into_iter();
                keys.map(|key| Key {
                    algorithm: key.key.algorithm().label().to_owned(),
                    strength: key.key.algorithm().strength(),
                    public: key.key.line(),
                    advice: Advice::Fine,
                    name: key.name,
                    private: key.private,
                })
                .collect()
            }
        })
    }

    /// Kinds of new keys, with the default first.
    fn algorithms(self) -> Vec<Algorithm> {
        match self {
            Self::Age => age::Algorithm::ALL
                .iter()
                .copied()
                .map(Algorithm::Age)
                .collect(),
            Self::Minisign => minisign::Algorithm::ALL
                .iter()
                .copied()
                .map(Algorithm::Minisign)
                .collect(),
        }
    }

    fn import(
        self,
        paths: &Paths,
        name: &str,
        file: &Path,
        passphrase: Option<&SecretString>,
    ) -> Result<()> {
        let text = std::fs::read_to_string(file)
            .map(Zeroizing::new)
            .with_context(|| format!("cannot read {}", file.display()))?;
        let private = match self {
            Self::Age => identities::is_private(&text),
            Self::Minisign => minisign::is_private(&text),
        };
        if private {
            ensure!(
                passphrase.is_some(),
                "This is a private key. Enter its password, or a new one if it has none."
            );
        }
        match self {
            Self::Age => {
                age_keys(paths).import(name, &text, passphrase)?;
            }
            Self::Minisign => {
                ensure!(
                    !private || minisign::is_protected(&text),
                    "This private key has no password. Add one with `minisign -C` first."
                );
                minisign_keys(paths).import(name, &text, passphrase)?;
            }
        }
        activity::record(paths, &format!("Imported {}", self.one()), name);
        Ok(())
    }

    fn change_passphrase(
        self,
        paths: &Paths,
        name: &str,
        [old, new]: [Option<&SecretString>; 2],
    ) -> Result<()> {
        match self {
            Self::Age => {
                age_keys(paths).change_passphrase(name, old, new)?;
            }
            Self::Minisign => {
                minisign_keys(paths).change_passphrase(name, old, new)?;
            }
        }
        activity::record(paths, "Changed a password", name);
        Ok(())
    }

    fn delete(self, paths: &Paths, name: &str) -> Result<()> {
        match self {
            Self::Age => age_keys(paths).delete(name)?,
            Self::Minisign => minisign_keys(paths).delete(name)?,
        }
        activity::record(paths, &format!("Deleted {}", self.one()), name);
        Ok(())
    }
}

/// The kind of a new key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Algorithm {
    Age(age::Algorithm),
    Minisign(minisign::Algorithm),
}

impl Algorithm {
    fn default_of(kind: Kind) -> Self {
        match kind {
            Kind::Age => Self::Age(age::Algorithm::default()),
            Kind::Minisign => Self::Minisign(minisign::Algorithm::default()),
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Age(algorithm) => algorithm.label(),
            Self::Minisign(algorithm) => algorithm.label(),
        }
    }

    const fn family(self) -> Option<Family> {
        match self {
            Self::Age(algorithm) => algorithm.family(),
            Self::Minisign(algorithm) => algorithm.family(),
        }
    }

    const fn strength(self) -> Strength {
        match self {
            Self::Age(algorithm) => algorithm.strength(),
            Self::Minisign(algorithm) => algorithm.strength(),
        }
    }

    const fn brief(self) -> &'static str {
        match self {
            Self::Age(algorithm) => algorithm.brief(),
            Self::Minisign(algorithm) => algorithm.brief(),
        }
    }

    const fn note(self) -> &'static str {
        match self {
            Self::Age(algorithm) => algorithm.note(),
            Self::Minisign(algorithm) => algorithm.note(),
        }
    }

    fn generate(self, paths: &Paths, name: &str, passphrase: Option<&SecretString>) -> Result<()> {
        let kind = match self {
            Self::Age(algorithm) => {
                age_keys(paths).generate(name, algorithm, passphrase)?;
                Kind::Age
            }
            Self::Minisign(algorithm) => {
                minisign_keys(paths).generate(name, algorithm, passphrase)?;
                Kind::Minisign
            }
        };
        activity::record(paths, &format!("Created {}", kind.one()), name);
        Ok(())
    }
}

enum Dialog {
    Create {
        name: String,
        algorithm: Algorithm,
        passphrase: NewPassphrase,
    },
    Import {
        name: String,
        file: FileField,
        passphrase: SecretInput,
    },
    Passphrase {
        name: String,
        change: PassphraseChange,
    },
    Delete {
        key: Key,
        typed: String,
    },
}

pub struct Keys {
    kind: Kind,
    list: Reading<Vec<Key>>,
    dialogs: Dialogs<Dialog>,
}

impl Keys {
    pub fn new(kind: Kind) -> Self {
        Self {
            kind,
            list: Reading::default(),
            dialogs: Dialogs::new(),
        }
    }

    pub fn refresh(&mut self) {
        self.list.refresh();
    }

    /// Asks for the name of a key to import.
    pub fn import(&mut self, path: Option<&Path>) {
        let mut file = FileField::default();
        file.path = path.map_or_default(|path| path.display().to_string());
        self.dialogs.open(Dialog::Import {
            name: String::new(),
            file,
            passphrase: SecretInput::default(),
        });
    }

    #[cfg(test)]
    pub fn has(&self, name: &str) -> bool {
        let keys = self.list.last();
        keys.is_some_and(|keys| keys.iter().any(|key| key.name == name))
    }

    /// Returns whether the keys may have changed.
    pub fn collect(&mut self, shared: &mut Shared) -> bool {
        let is_changed = self.dialogs.collect(&mut shared.notices);
        if is_changed {
            self.refresh();
        }
        is_changed
    }

    /// Returns the keys once they are there, and shows progress or errors.
    pub fn load(&mut self, ui: &mut Ui, paths: &Paths) -> Option<Arc<Vec<Key>>> {
        let kind = self.kind;
        self.list.show(ui, paths, move |paths| {
            kind.list(paths).map_err(|error| format!("{error:#}"))
        })
    }

    /// Shows the card with all keys.
    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        let title = format!("Keys for {}", self.kind.label());
        card(ui, &title, |ui| {
            if let Some(keys) = self.load(ui, &shared.paths) {
                if keys.is_empty() {
                    let text = "Create a key, or import the public key of someone else.";
                    description(ui, text);
                }
                for key in keys.iter() {
                    self.row(ui, key, shared);
                    ui.separator();
                }
            }
            ui.horizontal_wrapped(|ui| {
                let label = |text| format!("{text} {} key", self.kind.label());
                if ui
                    .button(format!("{}  {}", icon::PLUS, label("New")))
                    .clicked()
                {
                    self.dialogs.open(Dialog::Create {
                        name: String::new(),
                        algorithm: Algorithm::default_of(self.kind),
                        passphrase: NewPassphrase::default(),
                    });
                }
                if ui
                    .button(format!("{}  {}", icon::DOWNLOAD_SIMPLE, label("Import")))
                    .clicked()
                {
                    self.import(None);
                }
                if self.dialogs.is_working() {
                    working(ui, "Reading your keys");
                }
            });
        });
        self.dialog(ui, shared);
    }

    fn row(&mut self, ui: &mut Ui, key: &Key, shared: &mut Shared) {
        /// Least width for the buttons beside the name.
        const WIDE: f32 = 800.0;
        if ui.available_width() < WIDE {
            ui.horizontal_wrapped(|ui| about(ui, key));
            ui.horizontal_wrapped(|ui| self.row_buttons(ui, key, shared));
            return;
        }
        ui.horizontal(|ui| {
            about(ui, key);
            let end = Layout::right_to_left(Align::Center);
            ui.with_layout(end, |ui| self.row_buttons(ui, key, shared));
        });
    }

    /// Shows the buttons of a key, in the opposite order where a row starts at
    /// its end.
    fn row_buttons(&mut self, ui: &mut Ui, key: &Key, shared: &mut Shared) {
        let mut buttons = [RowButton::Copy, RowButton::Passphrase, RowButton::Delete];
        if ui.layout().prefer_right_to_left() {
            buttons.reverse();
        }
        for button in buttons {
            match button {
                RowButton::Copy => {
                    if symbol_button(ui, true, icon::COPY, "Copy public key").clicked() {
                        ui.ctx().copy_text(key.public.clone());
                        shared.notices.success("Public key copied.");
                    }
                }
                RowButton::Passphrase => {
                    if key.is_own()
                        && symbol_button(ui, true, icon::PASSWORD, "Change password").clicked()
                    {
                        self.dialogs.open(Dialog::Passphrase {
                            name: key.name.clone(),
                            change: PassphraseChange::new(key.is_locked()),
                        });
                    }
                }
                RowButton::Delete => {
                    if danger_button(ui, format!("{}  Delete", icon::TRASH)).clicked() {
                        self.dialogs.open(Dialog::Delete {
                            key: key.clone(),
                            typed: String::new(),
                        });
                    }
                }
            }
        }
    }

    fn dialog(&mut self, ui: &Ui, shared: &Shared) {
        let kind = self.kind;
        let id = format!("{}-key-dialog", kind.label());
        let dialogs = &mut self.dialogs;
        dialogs.show(ui.ctx(), &id, 420.0, |ui, dialog| match dialog {
            Dialog::Create {
                name,
                algorithm,
                passphrase,
            } => create(ui, kind, name, algorithm, passphrase, shared),
            Dialog::Import {
                name,
                file,
                passphrase,
            } => import(ui, kind, name, file, passphrase, shared),
            Dialog::Passphrase { name, change } => {
                change_passphrase(ui, kind, name, change, shared)
            }
            Dialog::Delete { key, typed } => delete(ui, kind, key, typed, shared),
        });
    }
}

/// What can be done with a key in the list.
#[derive(Clone, Copy)]
enum RowButton {
    Copy,
    Passphrase,
    Delete,
}

/// Name and state of a key.
fn about(ui: &mut Ui, key: &Key) {
    item_title(ui, &key.name);
    strength_badge(ui, key.strength);
    match key.private {
        PrivatePart::Encrypted => {}
        PrivatePart::Unencrypted => {
            let why = "Anyone who copies the file can use it";
            badge(ui, Tone::Warning, "No password").on_hover_text(why);
        }
        PrivatePart::Missing => {
            let why = "Public key of someone else";
            badge(ui, Tone::Neutral, "Public key only").on_hover_text(why);
        }
    }
    description(ui, &key.algorithm);
}

/// Runs a change in the background and reports it with `message`.
fn run(ui: &Ui, message: String, change: impl FnOnce() -> Result<()> + Send + 'static) -> Action {
    Action::Run(Task::action(ui.ctx(), move || {
        change()
            .map(|()| message)
            .map_err(|error| format!("{error:#}"))
    }))
}

fn create(
    ui: &mut Ui,
    kind: Kind,
    name: &mut String,
    algorithm: &mut Algorithm,
    passphrase: &mut NewPassphrase,
    shared: &Shared,
) -> Action {
    ui.heading(format!("New {} key", kind.label()));
    text_field(ui, "Name", name, "For example work");
    labelled(ui, "Algorithm", |ui| {
        let field = ComboBox::from_id_salt("algorithm");
        let field = field.selected_text(algorithm.label()).width(220.0);
        let field = field.show_ui(ui, |ui| {
            for choice in kind.algorithms() {
                ui.selectable_value(algorithm, choice, choice.label());
            }
        });
        field.response
    });
    algorithm_badges(
        ui,
        algorithm.strength(),
        algorithm.family(),
        algorithm.brief(),
        algorithm.note(),
    );
    passphrase.show(ui);
    let problem = match check_name(name) {
        Err(_) if name.is_empty() => Some("Enter a name.".to_owned()),
        Err(error) => Some(error.to_string()),
        Ok(()) => passphrase.problem().map(str::to_owned),
    };
    if let Some(problem) = &problem
        && ui.is_enabled()
    {
        description(ui, problem);
    }
    match buttons(ui, "Create key", problem.is_none()) {
        (true, _) => Action::Close,
        (_, true) => {
            let (paths, name, algorithm) = (shared.paths.clone(), name.clone(), *algorithm);
            let passphrase = passphrase.take();
            run(ui, format!("Created {name}."), move || {
                algorithm.generate(&paths, &name, passphrase.as_ref())
            })
        }
        _ => Action::None,
    }
}

fn import(
    ui: &mut Ui,
    kind: Kind,
    name: &mut String,
    file: &mut FileField,
    passphrase: &mut SecretInput,
    shared: &Shared,
) -> Action {
    ui.heading(format!("Import {} key", kind.label()));
    text_field(ui, "Name", name, "For example a name");
    file.show(
        ui,
        "File with a public or private key",
        "/path/to/key",
        shared,
    );
    passphrase.show(ui, "Password, only for a private key");
    let ready = check_name(name).is_ok() && !file.is_empty();
    match buttons(ui, "Import", ready) {
        (true, _) => Action::Close,
        (_, true) => {
            let (paths, name, file) = (shared.paths.clone(), name.clone(), file.path());
            let passphrase = (!passphrase.is_empty()).then(|| passphrase.take());
            run(ui, format!("Imported {name}."), move || {
                kind.import(&paths, &name, &file, passphrase.as_ref())
            })
        }
        _ => Action::None,
    }
}

fn change_passphrase(
    ui: &mut Ui,
    kind: Kind,
    name: &str,
    change: &mut PassphraseChange,
    shared: &Shared,
) -> Action {
    match change.show(ui, name) {
        (true, _) => Action::Close,
        (_, true) => {
            let (paths, name) = (shared.paths.clone(), name.to_owned());
            let [old, new] = change.take();
            let text = passphrase_changed(&name, new.is_some());
            run(ui, text, move || {
                kind.change_passphrase(&paths, &name, [old.as_ref(), new.as_ref()])
            })
        }
        _ => Action::None,
    }
}

fn delete(ui: &mut Ui, kind: Kind, key: &Key, typed: &mut String, shared: &Shared) -> Action {
    ui.heading(format!("Delete {}?", key.name));
    let text = match (key.is_own(), kind) {
        (false, _) => "This deletes the public key of someone else.",
        (true, Kind::Age) => {
            "This deletes your private key permanently. Files that were encrypted only for it can \
             never be opened again."
        }
        (true, Kind::Minisign) => {
            "This deletes your private key permanently. You cannot sign with it again."
        }
    };
    if key.is_own() {
        callout(ui, Tone::Warning, text);
    } else {
        ui.label(text);
    }
    text_field(ui, "Type the name of the key to confirm", typed, "");
    match delete_buttons(ui, "Delete permanently", *typed == key.name) {
        (true, _) => Action::Close,
        (_, true) => {
            let (paths, name) = (shared.paths.clone(), key.name.clone());
            run(ui, format!("Deleted {name}."), move || {
                kind.delete(&paths, &name)
            })
        }
        _ => Action::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::commands::Intent;
    use crate::gui::pages::Page;
    use crate::gui::pages::testing::{open, wait};
    use egui::Role;
    use egui_kittest::kittest::Queryable;

    #[test]
    fn passphrase_of_a_key_can_be_changed() {
        for kind in [Kind::Age, Kind::Minisign] {
            let dir = tempfile::tempdir().unwrap();
            let paths = Paths::below(dir.path());
            let algorithm = Algorithm::default_of(kind);
            algorithm.generate(&paths, "work", None).unwrap();
            let page = match kind {
                Kind::Age => Page::Encryption,
                Kind::Minisign => Page::Files,
            };
            let mut harness = open(page, paths.clone());
            if kind == Kind::Age {
                harness.state_mut().shared.start(Intent::AgeKeys, None);
            }
            let button = Role::Button;
            let label = "  Change password";
            wait(&mut harness, |h| h.query_by_label_contains(label).is_some());
            harness.get_by_label_contains(label).click();
            harness.run_steps(6);
            for label in ["Password", "Repeat password"] {
                harness
                    .get_by_role_and_label(Role::PasswordInput, label)
                    .focus();
                harness.run_steps(2);
                harness
                    .get_by_role_and_label(Role::PasswordInput, label)
                    .type_text("secret");
                harness.run_steps(6);
            }
            let buttons = harness.query_all_by_role_and_label(button, "Change password");
            buttons.last().unwrap().click();
            wait(&mut harness, |h| {
                h.query_by_label("Changed the password of work.").is_some()
            });
            assert!(kind.list(&paths).unwrap()[0].is_locked());
        }
    }
}
