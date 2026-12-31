//! Signing and checking the files of a release.

use super::keys::{Keys, Kind};
use super::minisign::KeyChoice;
use super::{FolderButton, Slow, two_cards};
use crate::cards;
use crate::files::{
    MinisignKeys, ReleaseOutcome, ReleaseReport, ReleaseSigner, Tolerance, sign_release,
    verify_release,
};
use crate::gui::pages::Shared;
use crate::gui::pages::parts::{
    FileField, Finding, KeyList, Keys as MessageKeys, SignerField, SigningKey, reports,
};
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    announced_callout, description, item_title, primary_button, section_gap,
};
use crate::messages::{KnownKeys, printable};
use egui::Ui;
use egui_phosphor::regular as icon;
use km_files::release::{Checked, State};
use std::path::{Path, PathBuf};

/// So many problems are shown; more would not help.
const SHOWN: usize = 200;

pub struct Releases {
    keys: KeyList,
    minisign_keys: Keys,
    folder: FileField,
    folder_button: FolderButton,
    pgp: SignerField,
    ssh: SignerField,
    minisign: KeyChoice,
    replace: bool,
    signing: Slow<Vec<PathBuf>>,
    download: FileField,
    download_button: FolderButton,
    tolerance: Tolerance,
    checking: Slow<ReleaseReport>,
    /// What is or was checked.
    checked: (String, bool, bool),
    report: Finding<ReleaseReport>,
}

impl Default for Releases {
    fn default() -> Self {
        Self {
            keys: KeyList::default(),
            minisign_keys: Keys::new(Kind::Minisign),
            folder: FileField::default(),
            folder_button: FolderButton::default(),
            pgp: SignerField::default(),
            ssh: SignerField::default(),
            minisign: KeyChoice::default(),
            replace: false,
            signing: Slow::default(),
            download: FileField::default(),
            download_button: FolderButton::default(),
            tolerance: Tolerance::default(),
            checking: Slow::default(),
            checked: Default::default(),
            report: Finding::default(),
        }
    }
}

/// Only a complete release with a trusted signature looks good.
const fn tone_of(outcome: ReleaseOutcome) -> Tone {
    match outcome {
        ReleaseOutcome::Valid => Tone::Good,
        ReleaseOutcome::InvalidSignature | ReleaseOutcome::FilesChanged => Tone::Error,
        ReleaseOutcome::Unsigned
        | ReleaseOutcome::FilesMissing
        | ReleaseOutcome::AdditionalFiles
        | ReleaseOutcome::Unconfirmed
        | ReleaseOutcome::UnknownKey => Tone::Warning,
    }
}

fn show_report(ui: &mut Ui, report: &ReleaseReport) {
    announced_callout(ui, tone_of(report.outcome), report.outcome.summary());
    let count = |state| report.files.iter().filter(|f| f.state == state).count();
    let counts = [
        (State::Intact, "intact"),
        (State::Changed, "changed"),
        (State::Missing, "missing"),
        (State::Additional, "not signed"),
    ];
    let counts: Vec<_> = counts
        .iter()
        .map(|(state, label)| format!("{} {label}", count(*state)))
        .collect();
    ui.label(format!("Files: {}", counts.join(", ")));
    if !report.signatures.is_empty() {
        item_title(ui, "Signatures of the list");
        reports(ui, &report.signatures);
    }
    let problems: Vec<_> = report
        .files
        .iter()
        .filter(|file| file.state != State::Intact)
        .collect();
    if problems.is_empty() {
        return;
    }
    item_title(ui, "Files that do not fit");
    egui::ScrollArea::vertical()
        .id_salt("release-problems")
        .max_height(220.0)
        .show(ui, |ui| {
            for Checked { path, state } in problems.iter().take(SHOWN) {
                let (symbol, label) = match state {
                    State::Changed => (icon::X_CIRCLE, "Changed"),
                    State::Missing => (icon::MINUS_CIRCLE, "Missing"),
                    State::Additional | State::Intact => (icon::QUESTION, "Not signed"),
                };
                ui.label(format!("{symbol}  {label}: {}", printable(path)));
            }
            if problems.len() > SHOWN {
                ui.label(format!("and {} more", problems.len() - SHOWN));
            }
        });
}

impl Releases {
    pub fn refresh(&mut self) {
        self.keys.refresh();
        self.refresh_keys();
        self.report.page_opened();
    }

    /// Whether a key for minisign can be chosen.
    #[cfg(test)]
    pub fn offers(&self, name: &str) -> bool {
        self.minisign_keys.has(name)
    }

    /// Reads the keys for minisign again.
    pub fn refresh_keys(&mut self) {
        self.minisign_keys.refresh();
    }

    /// Takes the folder of a release, or the list of its files.
    pub fn sign(&mut self, path: &Path) {
        let folder = path.parent().filter(|_| path.is_file());
        self.folder.path = folder.unwrap_or(path).display().to_string();
    }

    pub fn check(&mut self, path: &Path) {
        self.download.path = path.display().to_string();
    }

    pub fn collect(&mut self, shared: &mut Shared) {
        if let Some(files) = self.signing.collect(shared) {
            let names: Vec<_> = files
                .iter()
                .filter_map(|path| Some(path.file_name()?.to_string_lossy()))
                .collect();
            shared
                .notices
                .success(format!("Saved {}.", names.join(", ")));
        }
        if let Some(report) = self.checking.collect(shared) {
            self.report.set(report);
        }
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &Shared) {
        two_cards(ui, ["Sign a release", "Check a release"], |ui, index| {
            if index == 0 {
                self.sign_card(ui, shared);
            } else {
                self.check_card(ui, shared);
            }
        });
    }

    /// Shows a choice for each kind of key. Returns whether at least one is
    /// chosen and nothing is missing.
    fn signers(&mut self, ui: &mut Ui, shared: &Shared) -> bool {
        let Some(keys) = self.keys.show(ui, &shared.paths) else {
            return false;
        };
        let Some(minisign) = self.minisign_keys.load(ui, &shared.paths) else {
            return false;
        };
        let text =
            "Choose one or several keys, so that people can check with the program they have.";
        description(ui, text);
        let mut complete = true;
        let ssh = MessageKeys {
            ssh: keys.ssh.clone(),
            ssh_warnings: keys.ssh_warnings.clone(),
            ..MessageKeys::default()
        };
        for (field, label, keys, with_ssh) in [
            (&mut self.pgp, "OpenPGP key", &*keys, false),
            (&mut self.ssh, "SSH key", &ssh, true),
        ] {
            ui.push_id(label, |ui| {
                complete &= field.show_as(ui, (label, label), keys, Some("Not used"), with_ssh);
            });
        }
        let label = "minisign key";
        complete &= self.minisign.show(ui, label, &minisign, Some("Not used"));
        let any = self.pgp.chosen.is_some()
            || self.ssh.chosen.is_some()
            || self.minisign.chosen.is_some();
        complete && any
    }

    fn sign_card(&mut self, ui: &mut Ui, shared: &Shared) {
        let hint = "Folder with all files, or one file";
        self.folder.show(ui, "Files to release", hint, shared);
        if let Some(folder) = self.folder_button.show(ui, shared) {
            self.folder.path = folder.display().to_string();
        }
        let ready = self.signers(ui, shared);
        let text = "Replace an existing list and its signatures";
        ui.checkbox(&mut self.replace, text);
        ui.horizontal_wrapped(|ui| {
            let ready = ready && !self.folder.is_empty() && !self.signing.is_running();
            if primary_button(ui, "Sign release", ready) {
                self.start_signing(ui, shared);
            }
            self.signing.show(ui);
            if self.signing.is_running() {
                self.pgp.card.light.show(ui);
            }
            if !ready && !self.signing.is_running() {
                description(ui, "Choose the files and at least one key.");
            }
        });
    }

    fn start_signing(&mut self, ui: &Ui, shared: &Shared) {
        let paths = shared.paths.clone();
        let (files, replace) = (vec![self.folder.path()], self.replace);
        let pgp = (self.pgp.chosen.clone(), self.pgp.take_unlock(ui.ctx()));
        let ssh = (self.ssh.chosen.clone(), self.ssh.take_unlock(ui.ctx()));
        let minisign = (
            self.minisign.chosen.clone(),
            self.minisign.take_passphrase(),
        );
        self.signing.start(ui, move |progress| {
            let mut signers = Vec::new();
            for (key, unlock) in [pgp, ssh] {
                match key {
                    Some(SigningKey::Pgp(id)) => {
                        signers.push(ReleaseSigner::pgp(unlock.signer(&paths, &id)?));
                    }
                    Some(SigningKey::Ssh(name)) => {
                        let keys = km_ssh::store::KeyStore::new(paths.ssh());
                        let key = keys.load(&name, unlock.passphrase.as_ref())?;
                        signers.push(ReleaseSigner::ssh(key, cards::window_prompts));
                    }
                    None => {}
                }
            }
            if let (Some(name), passphrase) = &minisign {
                signers.push(ReleaseSigner::minisign(&paths, name, passphrase.as_ref())?);
            }
            sign_release(&paths, &files, &signers, replace, progress)
        });
    }

    fn check_card(&mut self, ui: &mut Ui, shared: &Shared) {
        let hint = "Folder with SHA256SUMS, or drop it here";
        self.download.show(ui, "Release to check", hint, shared);
        if let Some(folder) = self.download_button.show(ui, shared) {
            self.download.path = folder.display().to_string();
        }
        ui.checkbox(
            &mut self.tolerance.missing,
            "Accept missing files, because I downloaded only some",
        );
        ui.checkbox(
            &mut self.tolerance.additional,
            "Accept other files in the folder",
        );
        let Tolerance {
            missing,
            additional,
        } = self.tolerance;
        let current = (self.download.path.clone(), missing, additional);
        if current != self.checked {
            // The result would seem to be about the new choice.
            self.report.clear();
            self.checking.abandon();
        }
        ui.horizontal(|ui| {
            let ready = !self.download.is_empty() && !self.checking.is_running();
            if primary_button(ui, "Check release", ready) {
                self.report.clear();
                self.checked = current;
                let paths = shared.paths.clone();
                let (path, tolerance) = (self.download.path(), self.tolerance);
                self.checking.start_check(ui, move |progress| {
                    let known = KnownKeys::load(&paths, None)?;
                    let minisign = MinisignKeys::load(&paths)?;
                    verify_release(&path, &known, &minisign, tolerance, progress)
                });
            }
            self.checking.show(ui);
        });
        if self.report.get().is_some() {
            section_gap(ui);
        }
        if let Some(report) = self.report.show(ui) {
            show_report(ui, report);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_complete_release_by_a_trusted_key_looks_good() {
        assert_eq!(tone_of(ReleaseOutcome::Valid), Tone::Good);
        for outcome in [
            ReleaseOutcome::Unsigned,
            ReleaseOutcome::FilesMissing,
            ReleaseOutcome::AdditionalFiles,
            ReleaseOutcome::Unconfirmed,
            ReleaseOutcome::UnknownKey,
        ] {
            assert_eq!(tone_of(outcome), Tone::Warning, "{outcome:?}");
        }
        for outcome in [
            ReleaseOutcome::InvalidSignature,
            ReleaseOutcome::FilesChanged,
        ] {
            assert_eq!(tone_of(outcome), Tone::Error, "{outcome:?}");
        }
    }
}
