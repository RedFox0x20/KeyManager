//! Signing and checking with minisign.

use super::two_cards;
use crate::activity;
use crate::files::{MinisignKeys, minisign_keys, open_counted};
use crate::gui::pages::Shared;
use crate::gui::pages::file_keys::{Key, Keys, Kind};
use crate::gui::pages::parts::{FileField, Finding, reports};
use crate::gui::pages::slow::Slow;
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    SecretInput, callout, labelled, primary_button, section_gap, strength_badge, text_field,
};
use crate::messages::{Report, with_extension, write_file};
use anyhow::{Context as _, Result};
use egui::{ComboBox, Ui};
use km_files::minisign::Signature;
use km_files::progress::Progress;
use km_platform::fs::Access;
use km_platform::paths::Paths;
use secrecy::SecretString;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Choice of an own key, and its passphrase.
#[derive(Default)]
pub struct KeyChoice {
    pub chosen: Option<String>,
    /// Whether the chosen key has a passphrase.
    locked: bool,
    passphrase: SecretInput,
}

impl KeyChoice {
    /// Shows the choice. `none` is the label for no key, if that is possible.
    /// Returns whether everything needed is filled in.
    pub fn show(&mut self, ui: &mut Ui, label: &str, keys: &[Key], none: Option<&str>) -> bool {
        let before = self.chosen.clone();
        let own: Vec<_> = keys.iter().filter(|key| key.is_own()).collect();
        if !own
            .iter()
            .any(|key| Some(&key.name) == self.chosen.as_ref())
        {
            let first = own.first().filter(|_| none.is_none());
            self.chosen = first.map(|key| key.name.clone());
        }
        if own.is_empty() && none.is_none() {
            callout(ui, Tone::Info, "Create a key above first.");
            return false;
        }
        let is_chosen = |key: &&&Key, chosen: &Option<String>| Some(&key.name) == chosen.as_ref();
        labelled(ui, label, |ui| {
            let row = ui.horizontal(|ui| {
                let field = ComboBox::from_id_salt(label)
                    .selected_text(self.chosen.as_deref().or(none).unwrap_or_default());
                // Leaves space for the badge.
                let width = (ui.available_width() - 110.0).clamp(120.0, 480.0);
                let field = field.width(width).truncate().show_ui(ui, |ui| {
                    if let Some(none) = none {
                        ui.selectable_value(&mut self.chosen, None, none);
                    }
                    for key in &own {
                        ui.selectable_value(&mut self.chosen, Some(key.name.clone()), &key.name);
                    }
                });
                if let Some(key) = own.iter().find(|key| is_chosen(key, &self.chosen)) {
                    strength_badge(ui, key.strength);
                }
                field.response
            });
            row.inner
        });
        if self.chosen != before {
            // It was meant for the other key.
            self.passphrase = SecretInput::default();
        }
        let chosen = own.iter().find(|key| is_chosen(key, &self.chosen));
        let chosen = chosen.filter(|key| key.is_locked());
        self.locked = chosen.is_some();
        let Some(key) = chosen else {
            return true;
        };
        self.passphrase
            .show(ui, &format!("Password of {}", key.name));
        !self.passphrase.is_empty()
    }

    /// Hands over the passphrase and clears the field. There is none if the chosen key
    /// does not need it.
    pub fn take_passphrase(&mut self) -> Option<SecretString> {
        let passphrase = self.passphrase.take();
        self.locked.then_some(passphrase)
    }
}

pub struct Minisign {
    keys: Keys,
    file: FileField,
    key: KeyChoice,
    comment: String,
    replace: bool,
    signing: Slow<PathBuf>,
    signature: FileField,
    data: FileField,
    checking: Slow<Report>,
    /// What is or was checked.
    checked: (String, String),
    report: Finding<Report>,
}

impl Default for Minisign {
    fn default() -> Self {
        Self {
            keys: Keys::new(Kind::Minisign),
            file: FileField::default(),
            key: KeyChoice::default(),
            comment: String::new(),
            replace: false,
            signing: Slow::default(),
            signature: FileField::default(),
            data: FileField::default(),
            checking: Slow::default(),
            checked: Default::default(),
            report: Finding::default(),
        }
    }
}

fn sign(
    paths: &Paths,
    name: &str,
    passphrase: Option<&SecretString>,
    file: &Path,
    comment: Option<&str>,
    replace: bool,
    progress: &Progress,
) -> Result<PathBuf> {
    let key = minisign_keys(paths).load(name, passphrase)?;
    let file_name = file.file_name().map(|name| name.to_string_lossy());
    let signature = key.sign(open_counted(file, progress)?, file_name.as_deref(), comment)?;
    let target = with_extension(file, key.algorithm().extension());
    write_file(&target, replace, Access::Default, |output| {
        Ok(output.write_all(signature.as_bytes())?)
    })?;
    activity::record(paths, "Signed with minisign", &file.display().to_string());
    Ok(target)
}

fn verify(paths: &Paths, signature: &Path, data: &Path, progress: &Progress) -> Result<Report> {
    let text = std::fs::read_to_string(signature)
        .with_context(|| format!("cannot read {}", signature.display()))?;
    MinisignKeys::load(paths)?
        .verify(&Signature::parse(&text)?, || {
            let file = File::open(data)?;
            progress.expect(file.metadata()?.len());
            Ok(progress.reader(file))
        })
        .with_context(|| format!("cannot check {}", data.display()))
}

impl Minisign {
    pub fn refresh(&mut self) {
        self.keys.refresh();
        self.report.page_opened();
    }

    pub fn import_key(&mut self, path: Option<&Path>) {
        self.keys.import(path);
    }

    pub fn sign(&mut self, file: &Path) {
        self.file.path = file.display().to_string();
    }

    pub fn check(&mut self, signature: &Path) {
        self.signature.path = signature.display().to_string();
        self.data.path = signature.with_extension("").display().to_string();
    }

    /// Returns whether the keys may have changed.
    pub fn collect(&mut self, shared: &mut Shared) -> bool {
        let is_changed = self.keys.collect(shared);
        if let Some(path) = self.signing.collect(shared) {
            let text = format!("Saved the signature as {}.", path.display());
            shared.notices.success(text);
        }
        if let Some(report) = self.checking.collect(shared) {
            self.report.set(report);
        }
        is_changed
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        self.keys.show(ui, shared);
        section_gap(ui);
        two_cards(ui, ["Sign a file", "Check a file"], |ui, index| {
            if index == 0 {
                self.sign_card(ui, shared);
            } else {
                self.check_card(ui, shared);
            }
        });
    }

    fn sign_card(&mut self, ui: &mut Ui, shared: &Shared) {
        let hint = "Type a path";
        self.file.show(ui, "File to sign", hint, shared);
        let Some(keys) = self.keys.load(ui, &shared.paths) else {
            return;
        };
        let ready = self.key.show(ui, "Key", &keys, None);
        text_field(
            ui,
            "Signed comment (optional)",
            &mut self.comment,
            "Time and file name",
        );
        ui.checkbox(
            &mut self.replace,
            "Replace the signature file if there is one",
        );
        ui.horizontal_wrapped(|ui| {
            let ready = ready && !self.file.is_empty() && !self.signing.is_running();
            if primary_button(ui, "Sign", ready)
                && let Some(name) = self.key.chosen.clone()
            {
                let paths = shared.paths.clone();
                let passphrase = self.key.take_passphrase();
                let (file, replace) = (self.file.path(), self.replace);
                let comment = self.comment.trim().to_owned();
                self.signing.start(ui, move |progress| {
                    let comment = (!comment.is_empty()).then_some(comment.as_str());
                    let passphrase = passphrase.as_ref();
                    sign(&paths, &name, passphrase, &file, comment, replace, progress)
                });
            }
            self.signing.show(ui);
        });
    }

    fn check_card(&mut self, ui: &mut Ui, shared: &Shared) {
        let hint = "For example download.tar.gz.minisig";
        self.signature.show(ui, "Signature file", hint, shared);
        let usual = self.signature.path().with_extension("");
        let hint = usual.display().to_string();
        self.data.show(ui, "Signed file", &hint, shared);
        let current = (self.signature.path.clone(), self.data.path.clone());
        if current != self.checked {
            // The result would seem to be about the new choice.
            self.report.clear();
            self.checking.abandon();
        }
        ui.horizontal_wrapped(|ui| {
            let ready = !self.signature.is_empty() && !self.checking.is_running();
            if primary_button(ui, "Check", ready) {
                self.report.clear();
                self.checked = current;
                let paths = shared.paths.clone();
                let signature = self.signature.path();
                let data = if self.data.is_empty() {
                    usual
                } else {
                    self.data.path()
                };
                self.checking.start_check(ui, move |progress| {
                    verify(&paths, &signature, &data, progress)
                });
            }
            self.checking.show(ui);
        });
        if self.report.get().is_some() {
            section_gap(ui);
        }
        if let Some(report) = self.report.show(ui) {
            reports(ui, std::slice::from_ref(report));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::pages::testing::{open, wait};
    use crate::gui::pages::{Page, Pages};
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    #[test]
    fn passphrase_of_another_key_is_not_handed_over() {
        for locked in [false, true] {
            let mut choice = KeyChoice {
                chosen: Some("release".to_owned()),
                locked,
                passphrase: SecretInput::typed("secret"),
            };
            assert_eq!(choice.take_passphrase().is_some(), locked);
            assert!(choice.passphrase.is_empty());
        }
    }

    #[test]
    fn cancelled_check_stops_reading() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let data = dir.path().join("download");
        std::fs::write(&data, vec![0; 1 << 20]).unwrap();
        let signer = minisign_keys(&paths);
        let algorithm = km_files::minisign::Algorithm::default();
        signer.generate("release", algorithm, None).unwrap();
        let progress = Progress::default();
        let sign = || sign(&paths, "release", None, &data, None, false, &progress);
        let signature = sign().unwrap();
        assert!(verify(&paths, &signature, &data, &progress).is_ok());
        progress.cancel();
        assert!(verify(&paths, &signature, &data, &progress).is_err());
    }

    #[test]
    fn check_of_another_file_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = open(Page::Files, Paths::below(dir.path()));
        harness.run_steps(3);
        let minisign = &mut harness.state_mut().files.minisign;
        let progress = minisign.checking.pretend_check();
        minisign.signature.path = "/other.minisig".to_owned();
        harness.run_steps(3);
        assert!(progress.is_cancelled());
    }

    #[test]
    fn new_key_can_sign_releases_right_away() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = open(Page::Files, Paths::below(dir.path()));
        let tab = |harness: &mut Harness<'_, Pages>, name| {
            harness.get_by_role_and_label(egui::Role::Tab, name).click();
            harness.run_steps(3);
        };
        // This tab reads the keys now.
        tab(&mut harness, "Signed lists");
        tab(&mut harness, "minisign");
        wait(&mut harness, |h| {
            h.query_by_label_contains("New minisign key").is_some()
        });
        harness.get_by_label_contains("New minisign key").click();
        harness.run_steps(6);
        let name = harness.get_by_role_and_label(egui::Role::TextInput, "Name");
        name.focus();
        harness.run_steps(2);
        let name = harness.get_by_role_and_label(egui::Role::TextInput, "Name");
        name.type_text("release");
        harness.run_steps(6);
        harness.get_by_label("No password (less secure)").click();
        harness.run_steps(6);
        harness.get_by_label("Create key").click();
        wait(&mut harness, |h| h.query_by_label("Create key").is_none());
        tab(&mut harness, "Signed lists");
        wait(&mut harness, |h| h.state().files.releases.offers("release"));
    }
}
