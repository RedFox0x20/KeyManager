//! Encrypting and decrypting texts and files, with OpenPGP or age.

mod age;
mod openpgp;

use super::parts::{Browse, Input, Subject};
use super::{Page, Shared};
use crate::gui::commands::Intent;
use crate::gui::detect::FileKind;
use crate::gui::theme::Tone;
use crate::gui::widgets::{callout, card, description, page_header, section_gap, tabs, working};
use crate::gui::worker::Task;
use egui::Ui;
use std::path::Path;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Tab {
    #[default]
    Encrypt,
    Decrypt,
    AgeKeys,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Format {
    #[default]
    OpenPgp,
    Age,
}

#[derive(Default)]
pub struct Encryption {
    tab: Tab,
    format: Format,
    /// What to encrypt. It stays when the format changes.
    input: Input,
    sealed: Input,
    /// What kind of message that is, if it can be told.
    kind: Option<(Subject, Task<Option<FileKind>>)>,
    openpgp: openpgp::OpenPgp,
    age: age::Age,
}

impl Encryption {
    /// Called when the page opens, since keys and files may have changed.
    pub fn refresh(&mut self) {
        self.kind = None;
        self.openpgp.refresh();
        self.age.refresh();
    }

    /// Takes the results of work that has ended, also in the other tabs.
    pub fn collect(&mut self, shared: &mut Shared) {
        self.openpgp.collect(shared);
        self.age.collect(shared);
    }

    /// Opens the tab for what was started elsewhere, or by dropping a file.
    fn start(&mut self, intent: Intent, file: Option<&Path>) {
        match intent {
            Intent::AgeKeys => self.tab = Tab::AgeKeys,
            Intent::ImportAgeKey => {
                self.tab = Tab::AgeKeys;
                self.age.import_key(file);
            }
            Intent::Decrypt | Intent::DecryptAge => {
                self.tab = Tab::Decrypt;
                file.inspect(|file| self.sealed.choose(file));
            }
            _ => {
                self.tab = Tab::Encrypt;
                self.format = if intent == Intent::EncryptForAge {
                    Format::Age
                } else {
                    Format::OpenPgp
                };
                file.inspect(|file| self.input.choose(file));
            }
        }
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(
            ui,
            "Encrypt & decrypt",
            "Make a text or file readable only for chosen people or with a password.",
        );
        if let Some(request) = shared.take_request(Page::Encryption) {
            self.start(request.intent, request.file.as_deref());
        }
        let names = [
            (Tab::Encrypt, "Encrypt"),
            (Tab::Decrypt, "Decrypt"),
            (Tab::AgeKeys, "age keys"),
        ];
        tabs(ui, &mut self.tab, &names);
        match self.tab {
            Tab::Encrypt => card(ui, "Encrypt", |ui| self.encrypt(ui, shared)),
            Tab::Decrypt => card(ui, "Decrypt", |ui| self.decrypt(ui, shared)),
            Tab::AgeKeys => {
                self.age.show_keys(ui, shared);
                return;
            }
        }
        section_gap(ui);
        ui.horizontal_wrapped(|ui| {
            description(ui, "Encrypted mail with certificates has its own page:");
            if ui.link("S/MIME").clicked() {
                shared.requested = Some(Page::Smime);
            }
        });
    }

    fn encrypt(&mut self, ui: &mut Ui, shared: &mut Shared) {
        ui.horizontal_wrapped(|ui| {
            ui.label("Format");
            ui.radio_value(&mut self.format, Format::OpenPgp, "OpenPGP");
            ui.radio_value(&mut self.format, Format::Age, "age");
        });
        match self.format {
            Format::OpenPgp => {
                description(
                    ui,
                    "For people who use GnuPG or a mail program. Can also be signed.",
                );
                self.input.show(ui, "Text or file to encrypt", shared);
                self.openpgp.encrypt(ui, &self.input, shared);
            }
            Format::Age => {
                let about = "For files and whole folders. Post-quantum with the usual keys.";
                description(ui, about);
                let label = "Text, file or folder to encrypt";
                let browse = Browse::FileOrFolder;
                self.input.show_for(ui, label, browse, shared);
                self.age.encrypt(ui, &self.input, shared);
            }
        }
    }

    /// Finds out what the message is whenever the user changes it.
    fn recognise(&mut self, ui: &Ui) {
        if self.sealed.is_empty() {
            self.kind = None;
            return;
        }
        let known = self.kind.as_ref();
        if known.is_none_or(|(old, _)| !self.sealed.is_about(old)) {
            if known.is_some() {
                // Passwords and results were for the message before.
                self.openpgp.forget();
                self.age.forget();
            }
            let task = if self.sealed.is_file {
                let path = self.sealed.file.path();
                // Without an answer, reading it as OpenPGP tells what is wrong.
                Task::spawn(ui.ctx(), move || FileKind::of_file(&path).ok())
            } else {
                Task::Done(Some(FileKind::of_text(&self.sealed.text)))
            };
            self.kind = Some((self.sealed.subject(), task));
        }
        if let Some((_, task)) = &mut self.kind {
            task.poll();
        }
    }

    fn decrypt(&mut self, ui: &mut Ui, shared: &mut Shared) {
        self.sealed.show(ui, "Encrypted text or file", shared);
        self.recognise(ui);
        match self.kind.as_ref().map(|(_, task)| task) {
            Some(Task::Running(_)) => {
                working(ui, "Reading the message");
            }
            Some(Task::Done(Some(FileKind::AgeFile))) => {
                self.age.decrypt(ui, &self.sealed, shared);
            }
            Some(Task::Done(Some(FileKind::Cms))) => {
                callout(ui, Tone::Info, "This is an S/MIME message.");
                if ui.button("Open it on the page S/MIME").clicked() {
                    let file = self.sealed.is_file.then(|| self.sealed.file.path());
                    shared.start(Intent::SmimeOpen, file);
                }
            }
            _ => self.openpgp.decrypt(ui, &self.sealed, shared),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::age_keys;
    use crate::gui::pages::Pages;
    use crate::gui::pages::testing::{open, wait};
    use egui::Role;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT, Queryable};
    use km_core::algorithm::PgpProfile;
    use km_files::age::Algorithm;
    use km_pgp::store::KeyStore;
    use km_platform::paths::Paths;

    fn click(harness: &mut Harness<'_, Pages>, role: Role, label: &str) {
        let is_ready = |h: &Harness<'_, Pages>| {
            let found = h.query_by_role_and_label(role, label);
            found.is_some_and(|node| !node.accesskit_node().is_disabled())
        };
        wait(harness, is_ready);
        harness.get_by_role_and_label(role, label).click();
        harness.run_steps(3);
    }

    fn output(harness: &Harness<'_, Pages>, label: &str) -> Option<String> {
        let found = harness.query_by_role_and_label(Role::MultilineTextInput, label);
        found.and_then(|node| node.value())
    }

    #[test]
    fn one_text_is_encrypted_in_both_formats_and_each_is_recognised() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let profile = PgpProfile::GnupgCompatible;
        let store = KeyStore::new(paths.openpgp());
        store.generate(profile, "Me", None, None).unwrap();
        let store = age_keys(&paths);
        store.generate("mine", Algorithm::X25519, None).unwrap();
        let mut harness = open(Page::Encryption, paths);
        harness.state_mut().encryption.input.text = "hello".to_owned().into();
        let mut messages = Vec::new();
        for (format, key, start) in [
            ("OpenPGP", "Me (you)", "-----BEGIN PGP MESSAGE-----"),
            ("age", "mine (you)", "-----BEGIN AGE ENCRYPTED FILE-----"),
        ] {
            click(&mut harness, Role::RadioButton, format);
            click(&mut harness, Role::CheckBox, key);
            click(&mut harness, Role::Button, "Encrypt");
            wait(&mut harness, |h| output(h, "Encrypted").is_some());
            let message = output(&harness, "Encrypted").unwrap();
            assert!(message.starts_with(start), "{message}");
            messages.push(message);
        }
        click(&mut harness, Role::Tab, "Decrypt");
        for message in messages {
            harness.state_mut().encryption.sealed.text = message.into();
            harness.run_steps(3);
            // Not the one of the message before.
            assert_eq!(output(&harness, "Decrypted"), None);
            click(&mut harness, Role::Button, "Decrypt");
            wait(&mut harness, |h| output(h, "Decrypted").is_some());
            assert_eq!(output(&harness, "Decrypted").unwrap(), "hello");
        }
    }

    #[test]
    fn smime_message_leads_to_its_page() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("mail.p7m");
        std::fs::write(&file, "-----BEGIN CMS-----\nAAAA\n-----END CMS-----\n").unwrap();
        let mut harness = open(Page::Encryption, Paths::below(dir.path()));
        let shared = &mut harness.state_mut().shared;
        shared.start(Intent::Decrypt, Some(file.clone()));
        click(&mut harness, Role::Button, "Open it on the page S/MIME");
        let request = harness.state_mut().shared.take_request(Page::Smime);
        assert_eq!(request.unwrap().file, Some(file));
    }

    #[test]
    fn folder_needs_the_format_age() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let store = KeyStore::new(paths.openpgp());
        let profile = PgpProfile::GnupgCompatible;
        store.generate(profile, "Me", None, None).unwrap();
        let mut harness = open(Page::Encryption, paths);
        harness.state_mut().encryption.input.choose(dir.path());
        click(&mut harness, Role::CheckBox, "Me (you)");
        click(&mut harness, Role::Button, "Encrypt");
        let hint = "choose the format age for a folder";
        wait(&mut harness, |h| h.query_by_label_contains(hint).is_some());
    }
}
