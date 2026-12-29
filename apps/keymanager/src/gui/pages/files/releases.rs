//! Signing and checking the files of a release.

use super::keys::{Keys, Kind};
use super::minisign::KeyChoice;
use super::{FolderButton, Slow, next_card};
use crate::agent_keys::InAgent;
use crate::cards;
use crate::files::{
    MinisignKeys, ReleaseOutcome, ReleaseReport, ReleaseSigner, Tolerance, sign_release,
    verify_release,
};
use crate::gui::pages::Shared;
use crate::gui::pages::parts::{
    FileField, KeyList, Keys as MessageKeys, SignerField, SigningKey, reports,
};
use crate::gui::widgets::{card, primary_button};
use crate::messages::{KnownKeys, printable};
use egui::{RichText, Ui};
use egui_phosphor::regular as icon;
use km_files::release::{Checked, State};
use std::collections::HashMap;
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
    report: Option<ReleaseReport>,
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
            report: None,
        }
    }
}

fn show_report(ui: &mut Ui, report: &ReleaseReport) {
    let visuals = ui.visuals();
    let (symbol, color) = match report.outcome {
        ReleaseOutcome::Valid => (icon::SEAL_CHECK, visuals.strong_text_color()),
        ReleaseOutcome::InvalidSignature | ReleaseOutcome::FilesChanged => {
            (icon::X_CIRCLE, visuals.error_fg_color)
        }
        _ => (icon::WARNING, visuals.warn_fg_color),
    };
    let text = format!("{symbol}  {}", report.outcome.summary());
    ui.label(RichText::new(text).color(color).strong());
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
    ui.add_space(4.0);
    if !report.signatures.is_empty() {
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
    ui.add_space(4.0);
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
            self.report = Some(report);
        }
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &Shared) {
        card(ui, "Sign a release", |ui| self.sign_card(ui, shared));
        next_card(ui, "Check a release", |ui| self.check_card(ui, shared));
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
        ui.label(
            "Choose one or several keys, so that people can check with the program they have.",
        );
        let mut complete = true;
        let (pgp, ssh) = (
            MessageKeys {
                pgp: keys.pgp,
                signing_cards: keys.signing_cards,
                in_agent: keys.in_agent,
                ssh: Vec::new(),
            },
            MessageKeys {
                pgp: Vec::new(),
                signing_cards: HashMap::new(),
                in_agent: InAgent::default(),
                ssh: keys.ssh,
            },
        );
        for (field, label, keys) in [
            (&mut self.pgp, "OpenPGP key", &pgp),
            (&mut self.ssh, "SSH key", &ssh),
        ] {
            ui.push_id(label, |ui| {
                complete &= field.show_as(ui, (label, label), keys, Some("Not used"), true);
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
        ui.add_space(4.0);
        let ready = self.signers(ui, shared);
        let text = "Replace an existing list and its signatures";
        ui.checkbox(&mut self.replace, text);
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let ready = ready && !self.folder.is_empty() && !self.signing.is_running();
            if primary_button(ui, "Sign release", ready) {
                self.start_signing(ui, shared);
            }
            self.signing.show(ui);
            if self.signing.is_running() {
                self.pgp.card.light.show(ui);
            }
            if !ready && !self.signing.is_running() {
                ui.weak("Choose the files and at least one key.");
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
            self.report = None;
        }
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let ready = !self.download.is_empty() && !self.checking.is_running();
            if primary_button(ui, "Check release", ready) {
                self.report = None;
                self.checked = current;
                let paths = shared.paths.clone();
                let (path, tolerance) = (self.download.path(), self.tolerance);
                self.checking.start(ui, move |progress| {
                    let known = KnownKeys::load(&paths, None)?;
                    let minisign = MinisignKeys::load(&paths)?;
                    verify_release(&path, &known, &minisign, tolerance, progress)
                });
            }
            self.checking.show(ui);
        });
        if let Some(report) = &self.report {
            ui.add_space(8.0);
            show_report(ui, report);
        }
    }
}
