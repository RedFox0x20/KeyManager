//! The fields for a new SSH key, which several forms have, and what creates it.

use crate::activity::record;
use crate::gui::widgets::{
    Caption, NewPassphrase, algorithm_badges, algorithm_label, algorithm_warning, description,
    labelled, text_field,
};
use crate::new_keys::{self, Choice};
use crate::rotation::{free_name, numbered};
use egui::{ComboBox, Ui};
use km_core::algorithm::SshAlgorithm;
use km_core::settings::Defaults;
use km_platform::paths::Paths;
use km_ssh::store::{KeyEntry, KeyStore, check_new_name};
use secrecy::SecretString;

pub struct NewKey {
    name: String,
    comment: String,
    algorithm: SshAlgorithm,
    suggested: Choice<SshAlgorithm>,
    passphrase: NewPassphrase,
    /// Also create an Ed25519 key for hosts without post-quantum support.
    fallback: bool,
    /// The name that was suggested last. The user has not changed it while it is the same.
    suggested_name: String,
}

/// The name for a key that one computer uses for another one, with that name.
pub fn name_for(computer: &str) -> String {
    let letter = |c: char| match c.to_ascii_lowercase() {
        c if c.is_ascii_alphanumeric() || ".-".contains(c) => c,
        _ => '_',
    };
    format!(
        "id_{}",
        computer.trim().chars().map(letter).collect::<String>()
    )
}

/// Lets the user choose the kind of a key. `warning` tells what speaks against one.
pub fn algorithm_choice(
    ui: &mut Ui,
    caption: Caption<'_>,
    chosen: &mut SshAlgorithm,
    warning: impl Fn(SshAlgorithm) -> Option<&'static str>,
) {
    labelled(ui, caption, |ui| {
        // Two of them can be beside each other.
        ComboBox::from_id_salt(caption.said)
            .selected_text(chosen.label())
            .width(220.0)
            .show_ui(ui, |ui| {
                for algorithm in SshAlgorithm::ALL {
                    let label = algorithm_label(algorithm.label(), warning(*algorithm));
                    ui.selectable_value(chosen, *algorithm, label);
                }
            })
            .response
    });
    algorithm_badges(
        ui,
        chosen.strength(),
        chosen.family(),
        chosen.brief(),
        chosen.note(),
    );
}

impl NewKey {
    /// A key for a single host, which may go without a passphrase. [`Self::suggest_for`]
    /// gives it a name.
    pub fn for_host(defaults: &Defaults, existing: &[KeyEntry]) -> Self {
        let mut key = Self::new(defaults, existing);
        key.passphrase = NewPassphrase::optional();
        key
    }

    /// Names the key after a host, unless the user chose a name.
    pub fn suggest_for(&mut self, host: &str, existing: &[KeyEntry]) {
        if self.name != self.suggested_name {
            return;
        }
        self.name = numbered(name_for(host), existing);
        self.suggested_name.clone_from(&self.name);
    }

    /// Suggests an algorithm, and a name that no other key has.
    pub fn new(defaults: &Defaults, existing: &[KeyEntry]) -> Self {
        let suggested = new_keys::ssh(defaults);
        let name = free_name(suggested.algorithm, existing);
        Self {
            suggested_name: name.clone(),
            name,
            comment: String::new(),
            algorithm: suggested.algorithm,
            suggested,
            passphrase: NewPassphrase::default(),
            fallback: false,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Explains why the key cannot be created yet.
    pub fn problem(&self) -> Option<String> {
        match check_new_name(&self.name) {
            Err(error) => Some(error.to_string()),
            Ok(()) => self.passphrase.problem().map(str::to_owned),
        }
    }

    /// Draws all fields.
    pub fn show(&mut self, ui: &mut Ui) {
        self.name_field(ui);
        let hint = "For example your email address";
        text_field(ui, "Comment", &mut self.comment, hint);
        self.algorithm_field(ui);
        if self.algorithm.strength().is_quantum_safe() {
            ui.checkbox(
                &mut self.fallback,
                "Also create an Ed25519 key for older servers",
            );
        }
        self.passphrase.show(ui);
    }

    /// Draws what matters for a single host, except for the name.
    pub fn show_short(&mut self, ui: &mut Ui) {
        self.algorithm_choice(ui);
        let fields = ("Password".into(), "Repeat password".into());
        self.passphrase.show_fields(ui, fields);
        // At the end, so that the fields stay beside those for the key of the host.
        self.algorithm_notes(ui);
    }

    pub fn name_field(&mut self, ui: &mut Ui) {
        text_field(ui, "File name", &mut self.name, "id_mldsa44_ed25519");
    }

    fn algorithm_field(&mut self, ui: &mut Ui) {
        self.algorithm_choice(ui);
        self.algorithm_notes(ui);
    }

    fn algorithm_choice(&mut self, ui: &mut Ui) {
        let caption = "Algorithm".into();
        algorithm_choice(ui, caption, &mut self.algorithm, new_keys::ssh_warning);
    }

    fn algorithm_notes(&self, ui: &mut Ui) {
        // This already says what a post-quantum key needs.
        let classical = !self.algorithm.strength().is_quantum_safe();
        if let Some(why) = self.suggested.why(&self.algorithm).filter(|_| classical) {
            description(ui, why);
        }
        algorithm_warning(ui, new_keys::ssh_warning(self.algorithm));
    }

    /// Hands over what to create, with the passphrase, and clears its fields.
    pub fn take(&mut self) -> Request {
        Request {
            name: self.name.clone(),
            comment: self.comment.clone(),
            algorithm: self.algorithm,
            passphrase: self.passphrase.take(),
            fallback: self.fallback && self.algorithm.strength().is_quantum_safe(),
        }
    }
}

/// A key to create.
pub struct Request {
    pub name: String,
    comment: String,
    algorithm: SshAlgorithm,
    passphrase: Option<SecretString>,
    fallback: bool,
}

impl Request {
    /// Creates the key, and says so. This takes a while, so call it in the
    /// background.
    pub fn run(&self, paths: &Paths) -> Result<String, String> {
        let name = &self.name;
        self.create(paths, name, self.algorithm)?;
        if !self.fallback {
            return Ok(format!("Created {name}."));
        }
        let second = format!("{name}_fallback");
        self.create(paths, &second, SshAlgorithm::Ed25519)
            .map_err(|e| format!("Created {name}, but not the fallback key: {e}"))?;
        Ok(format!("Created {name} and {second}."))
    }

    fn create(&self, paths: &Paths, name: &str, algorithm: SshAlgorithm) -> Result<(), String> {
        KeyStore::new(paths.ssh())
            .generate(name, algorithm, &self.comment, self.passphrase.as_ref())
            .map_err(|error| error.to_string())?;
        record(paths, "Created an SSH key", name);
        Ok(())
    }
}
