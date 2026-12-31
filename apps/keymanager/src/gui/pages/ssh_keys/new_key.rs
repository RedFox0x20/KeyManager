//! The fields for a new SSH key, which several forms have, and what creates it.

use crate::activity::record;
use crate::gui::widgets::{
    NewPassphrase, algorithm_label, algorithm_warning, description, labelled, strength_badge,
    text_field,
};
use crate::new_keys::{self, Choice};
use crate::rotation::free_name;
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
}

impl NewKey {
    /// Suggests an algorithm, and a name that no other key has.
    pub fn new(defaults: &Defaults, existing: &[KeyEntry]) -> Self {
        let suggested = new_keys::ssh(defaults);
        Self {
            name: free_name(suggested.algorithm, existing),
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

    /// Draws only the fields that matter for a single host.
    pub fn show_short(&mut self, ui: &mut Ui) {
        self.name_field(ui);
        self.algorithm_field(ui);
        self.passphrase.show(ui);
    }

    fn name_field(&mut self, ui: &mut Ui) {
        text_field(ui, "File name", &mut self.name, "id_mldsa44_ed25519");
    }

    fn algorithm_field(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            labelled(ui, "Algorithm", |ui| {
                ui.horizontal(|ui| {
                    let choice = ComboBox::from_id_salt("ssh-algorithm")
                        .selected_text(self.algorithm.label())
                        .width(220.0)
                        .show_ui(ui, |ui| {
                            for algorithm in SshAlgorithm::ALL {
                                let warning = new_keys::ssh_warning(*algorithm);
                                let label = algorithm_label(algorithm.label(), warning);
                                ui.selectable_value(&mut self.algorithm, *algorithm, label);
                            }
                        });
                    strength_badge(ui, self.algorithm.strength());
                    choice.response
                })
                .inner
            });
        });
        description(ui, self.algorithm.note());
        // The note above already says what a post-quantum key needs.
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
