//! Backups, shares of their passphrases, and keys on paper.

use super::parts::{FileField, collect, secret_box};
use super::{Page, Shared};
use crate::backups::{
    self, PAPER_HINT, PaperKey, Target, combine_text, passphrase_page, print_key, share_pages,
    share_text, write_paper,
};
use crate::dates;
use crate::gui::commands::Intent;
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    SecretInput, callout, card, columns, description, field_width, item_title, labelled,
    page_header, primary_button, scroll_to_card, secret_text, section_gap, text_field,
};
use crate::gui::worker::Task;
use crate::messages::printable;
use crate::own::SSH_HINT;
use anyhow::{Context as _, Result};
use egui::{ComboBox, TextEdit, Ui};
use km_backup::archive::{Backup as Archive, Comparison, Places, State, default_name};
use km_backup::shares::{MAX_SHARES, split};
use km_backup::{RECOVERY_TEXT, passphrase};
use km_pgp::store::{KeyStore, SecretPart};
use km_platform::paths::Paths;
use km_ssh::store::{KeyStore as SshKeyStore, PrivatePart};
use secrecy::{ExposeSecret, SecretString};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use zeroize::Zeroizing;

const CREATE: &str = "Create a backup";
const RESTORE: &str = "Check or restore a backup";
const PRINT: &str = "Print one key";
const TYPE_IN: &str = "Type in a key from paper";
const SHARES: &str = "Shares, each on its own line";
const LINES: &str = "All lines of the page, with their numbers and check characters";

/// A path in the home directory, where backups are not among the keys.
fn at_home(paths: &Paths, name: &str) -> String {
    paths.home().join(name).display().to_string()
}

/// How a new backup is protected.
struct Protection {
    /// Whether to create a random passphrase.
    generate: bool,
    passphrase: SecretInput,
    repeat: SecretInput,
    split: bool,
    threshold: u8,
    count: u8,
    paper: bool,
    paper_file: String,
}

impl Protection {
    fn new(paths: &Paths) -> Self {
        Self {
            generate: true,
            passphrase: SecretInput::default(),
            repeat: SecretInput::default(),
            split: false,
            threshold: 2,
            count: 3,
            paper: false,
            paper_file: at_home(paths, "keymanager-recovery.html"),
        }
    }

    fn show(&mut self, ui: &mut Ui) {
        ui.radio_value(&mut self.generate, true, "Create a random passphrase");
        ui.radio_value(&mut self.generate, false, "Choose a passphrase");
        if !self.generate {
            self.passphrase.show(ui, "Passphrase");
            self.repeat.show(ui, "Repeat the passphrase");
        }
        let text = "Split the passphrase into shares, of which some are enough";
        ui.checkbox(&mut self.split, text);
        if self.split {
            ui.horizontal(|ui| {
                let caption = ui.label("Any");
                let range = 2..=self.count;
                ui.add(egui::DragValue::new(&mut self.threshold).range(range))
                    .labelled_by(caption.id);
                let caption = ui.label("of");
                let range = self.threshold..=MAX_SHARES;
                ui.add(egui::DragValue::new(&mut self.count).range(range))
                    .labelled_by(caption.id);
                ui.label("shares give it back.");
            });
            description(ui, "Fewer reveal nothing.");
        }
        if self.split || self.generate {
            ui.checkbox(&mut self.paper, "Make pages to print, with QR codes");
            if self.paper {
                text_field(ui, "File for printing", &mut self.paper_file, "");
            }
        }
    }

    fn problem(&self) -> Option<&'static str> {
        if self.generate {
            None
        } else if self.passphrase.is_empty() {
            Some("Enter a passphrase.")
        } else if !self.passphrase.matches(&self.repeat) {
            Some("The passphrases do not match.")
        } else {
            None
        }
    }

    fn take(&mut self) -> Secrets {
        self.repeat = SecretInput::default();
        Secrets {
            passphrase: if self.generate {
                passphrase::generate()
            } else {
                self.passphrase.take()
            },
            show_passphrase: self.generate && !self.split,
            parts: self.split.then_some((self.threshold, self.count)),
            paper: (self.paper && (self.split || self.generate))
                .then(|| PathBuf::from(self.paper_file.trim())),
        }
    }
}

struct Secrets {
    passphrase: SecretString,
    show_passphrase: bool,
    parts: Option<(u8, u8)>,
    paper: Option<PathBuf>,
}

/// A backup that was just made.
struct Made {
    file: PathBuf,
    files: usize,
    notes: Vec<String>,
    /// The passphrase or the shares, for the user to keep.
    secrets: Zeroizing<String>,
}

fn make(paths: &Paths, file: PathBuf, secrets: &Secrets, replace: bool) -> Result<Made> {
    backups::check_outputs(&file, secrets.paper.as_deref())?;
    let shares = match secrets.parts {
        Some((threshold, count)) => split(&secrets.passphrase, threshold, count)?,
        None => Vec::new(),
    };
    let created = backups::create(paths, &secrets.passphrase, &file, replace)?;
    let skipped = created.skipped.iter().map(|skipped| {
        let path = printable(&skipped.path.display().to_string());
        format!("Left out {path}: {}.", skipped.reason)
    });
    let mut notes: Vec<_> = skipped.collect();
    if let Some(paper) = &secrets.paper {
        let pages = if shares.is_empty() {
            vec![passphrase_page(&secrets.passphrase)]
        } else {
            share_pages(&shares)
        };
        notes.push(match write_paper(paths, &pages, paper, replace) {
            Ok(()) => format!("Pages to print are in {}. {PAPER_HINT}", paper.display()),
            Err(error) => format!("There are no pages to print: {error:#}."),
        });
    }
    let text = if secrets.show_passphrase {
        Zeroizing::new(secrets.passphrase.expose_secret().to_owned())
    } else {
        share_text(&shares)
    };
    Ok(Made {
        file,
        files: created.files,
        notes,
        secrets: text,
    })
}

/// A decrypted backup, compared with this computer.
struct Opened {
    archive: Arc<Archive>,
    comparison: Comparison,
}

/// Files and folders to restore, and where to.
#[derive(Default)]
struct Restoring {
    chosen: BTreeSet<String>,
    to_folder: bool,
    folder: String,
    replace: bool,
}

/// Names of the user's keys that can go on paper.
#[derive(Clone)]
struct KeyNames(Vec<(PaperKey, String)>);

fn key_names(paths: &Paths) -> Result<KeyNames> {
    let ssh = SshKeyStore::new(paths.ssh()).list()?;
    let ssh = ssh
        .into_iter()
        .filter(|k| k.private != PrivatePart::Missing);
    let ssh = ssh.map(|key| {
        let label = format!("SSH key {}", key.name);
        (PaperKey::Ssh(key.name), label)
    });
    let pgp = KeyStore::new(paths.openpgp()).list()?.keys;
    let pgp = pgp.into_iter().filter(|k| k.secret != SecretPart::Missing);
    let pgp = pgp.map(|key| {
        let label = format!("OpenPGP key of {}", printable(key.info.name()));
        (PaperKey::Pgp(key.info.fingerprint), label)
    });
    Ok(KeyNames(ssh.chain(pgp).collect()))
}

/// Field for a file that will be written.
fn path_field(ui: &mut Ui, label: &str, path: &mut String, hint: &str) {
    let field = TextEdit::singleline(path)
        .hint_text(hint)
        .desired_width(f32::INFINITY);
    labelled(ui, label, |ui| ui.add(field));
}

pub struct Backup {
    file: String,
    protection: Protection,
    replace: bool,
    making: Option<Task<Result<Made>>>,
    made: Option<Made>,

    source: FileField,
    with_shares: bool,
    secret: SecretInput,
    shares: Zeroizing<String>,
    opening: Option<Task<Result<Opened>>>,
    opened: Option<Opened>,
    restoring: Restoring,
    restored: Option<Task<Result<(String, Comparison)>>>,

    keys: Option<Task<Result<KeyNames, String>>>,
    /// Position of the key in the list, or `None` for a file.
    paper_key: Option<usize>,
    key_file: FileField,
    paper_file: String,
    replace_paper: bool,
    printing: Option<Task<Result<String>>>,

    /// Lines of a printed key.
    typed: Zeroizing<String>,
    typed_file: String,
    /// The passphrase of the typed key, once it is known that one is needed.
    typed_passphrase: Option<SecretInput>,
}

impl Backup {
    pub fn new(paths: &Paths) -> Self {
        Self {
            file: at_home(paths, &default_name()),
            protection: Protection::new(paths),
            replace: false,
            making: None,
            made: None,
            source: FileField::default(),
            with_shares: false,
            secret: SecretInput::default(),
            shares: Zeroizing::default(),
            opening: None,
            opened: None,
            restoring: Restoring::default(),
            restored: None,
            keys: None,
            paper_key: Some(0),
            key_file: FileField::default(),
            paper_file: at_home(paths, "keymanager-key.html"),
            replace_paper: false,
            printing: None,
            typed: Zeroizing::default(),
            typed_file: String::new(),
            typed_passphrase: None,
        }
    }

    /// Whether the secrets of a new backup would be lost with the window.
    pub fn has_new_secrets(&mut self) -> bool {
        if let Some(making) = &mut self.making {
            making.poll();
        }
        let made = match &self.making {
            Some(Task::Done(Ok(made))) => Some(made),
            _ => self.made.as_ref(),
        };
        made.is_some_and(|made| !made.secrets.is_empty())
    }

    /// Shows a new backup with this secret.
    #[cfg(test)]
    pub fn show_made(&mut self, secrets: &str) {
        self.made = Some(Made {
            file: PathBuf::from("backup.age"),
            files: 1,
            notes: Vec::new(),
            secrets: Zeroizing::new(secrets.to_owned()),
        });
    }

    /// Reads everything again the next time the page is visible.
    pub fn refresh(&mut self) {
        self.keys = None;
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(
            ui,
            "Backup",
            "One encrypted file with all SSH keys, OpenPGP keys, certificates and settings.",
        );
        self.take_request(ui, shared);
        if let Some(made) = collect(&mut self.making, shared) {
            self.source.path = made.file.display().to_string();
            self.made = Some(made);
        }
        if let Some(opened) = collect(&mut self.opening, shared) {
            self.restoring = Restoring::default();
            self.opened = Some(opened);
        }
        if let Some((text, comparison)) = collect(&mut self.restored, shared) {
            shared.notices.success(text);
            self.restoring.chosen.clear();
            if let Some(opened) = &mut self.opened {
                opened.comparison = comparison;
            }
        }
        if let Some(text) = collect(&mut self.printing, shared) {
            shared.notices.success(text);
        }
        // Never more than two beside each other: the cards about whole backups are
        // above those about single keys.
        let width = 380.0_f32.max(ui.available_width() / 2.5);
        columns(ui, 4, width, |ui, part| match part {
            0 => card(ui, CREATE, |ui| self.create_card(ui, shared)),
            1 => card(ui, RESTORE, |ui| self.open_card(ui, shared)),
            2 => card(ui, PRINT, |ui| self.paper_card(ui, shared)),
            _ => card(ui, TYPE_IN, |ui| self.typing_card(ui, shared)),
        });
        section_gap(ui);
        card(ui, "Open a backup without this program", |ui| {
            ui.label(RECOVERY_TEXT);
        });
    }

    /// Shows the part for what was started elsewhere, or by dropping a file.
    fn take_request(&mut self, ui: &Ui, shared: &mut Shared) {
        let Some(request) = shared.take_request(Page::Backup) else {
            return;
        };
        if let Some(file) = request.file {
            // A backup that is open already belongs to another file.
            self.opened = None;
            self.opening = None;
            self.source.path = file.display().to_string();
        }
        let title = match request.intent {
            Intent::Restore => RESTORE,
            Intent::PrintKey => PRINT,
            Intent::TypeInKey => TYPE_IN,
            _ => CREATE,
        };
        scroll_to_card(ui, title);
    }

    fn create_card(&mut self, ui: &mut Ui, shared: &mut Shared) {
        if let Some(made) = &self.made {
            let text = format!("Saved {} files in {}", made.files, made.file.display());
            callout(ui, Tone::Good, &text);
            for note in &made.notes {
                ui.label(note);
            }
            if !made.secrets.is_empty() {
                let label = "Write this down now. It is not stored anywhere";
                secret_box(ui, label, &made.secrets);
            }
            let text = "Copy the backup to another device, and keep the passphrase elsewhere.";
            callout(ui, Tone::Warning, text);
            if ui.button("Done").clicked() {
                self.made = None;
            }
            return;
        }
        path_field(ui, "Backup file", &mut self.file, "");
        ui.scope(|ui| {
            // A choice is as high as a button already.
            ui.spacing_mut().item_spacing.y /= 3.0;
            self.protection.show(ui);
            ui.checkbox(&mut self.replace, "Replace existing files");
        });
        let problem = self.protection.problem();
        ui.horizontal(|ui| {
            let ready = problem.is_none() && self.making.is_none() && !self.file.trim().is_empty();
            if primary_button(ui, "Create backup", ready) {
                let secrets = self.protection.take();
                let (paths, replace) = (shared.paths.clone(), self.replace);
                let file = PathBuf::from(self.file.trim());
                self.making = Some(Task::action(ui.ctx(), move || {
                    make(&paths, file, &secrets, replace)
                }));
            }
            if self.making.is_some() {
                ui.spinner();
            } else if let Some(problem) = problem {
                description(ui, problem);
            }
        });
    }

    fn open_card(&mut self, ui: &mut Ui, shared: &mut Shared) {
        if self.opened.is_some() {
            self.restore_card(ui, shared);
            return;
        }
        description(
            ui,
            "Decrypts it only in memory, checks it, and compares it with this computer.",
        );
        self.source
            .show(ui, "Backup to open", "/path/to/backup.tar.pgp", shared);
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.with_shares, false, "Passphrase");
            ui.selectable_value(&mut self.with_shares, true, "Shares");
        });
        let has_secret = if self.with_shares {
            let field = TextEdit::multiline(&mut *self.shares)
                .code_editor()
                .hint_text("KMS-…")
                .desired_width(f32::INFINITY)
                .desired_rows(4);
            labelled(ui, SHARES, |ui| secret_text(ui, field));
            !self.shares.trim().is_empty()
        } else {
            self.secret.show(ui, "Passphrase of the backup");
            !self.secret.is_empty()
        };
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let ready = has_secret && !self.source.is_empty() && self.opening.is_none();
            if primary_button(ui, "Test backup", ready) {
                let (paths, file) = (shared.paths.clone(), self.source.path());
                let typed = self.with_shares.then(|| self.shares.clone());
                let secret = self.secret.take();
                self.opening = Some(Task::spawn(ui.ctx(), move || {
                    let secret = match &typed {
                        Some(text) => combine_text(text)?,
                        None => secret,
                    };
                    let archive = Archive::open(&file, &secret)?;
                    let comparison = archive.compare(&Places::of(&paths))?;
                    Ok(Opened {
                        archive: Arc::new(archive),
                        comparison,
                    })
                }));
            }
            if self.opening.is_some() {
                ui.spinner();
            }
        });
    }

    fn restore_card(&mut self, ui: &mut Ui, shared: &Shared) {
        let Some(opened) = &self.opened else { return };
        let files = &opened.comparison.files;
        let count = |state| files.iter().filter(|(_, own)| *own == state).count();
        let text = format!(
            "The backup from {} is intact. It holds {} files.",
            dates::format(opened.archive.created()),
            files.len()
        );
        callout(ui, Tone::Good, &text);
        ui.label(format!(
            "{} files are the same here, {} differ, and {} are missing here.",
            count(State::Same),
            count(State::Different),
            count(State::Missing)
        ));
        let newer = &opened.comparison.not_in_backup;
        if !newer.is_empty() {
            let names: Vec<_> = newer.iter().take(3).map(|path| printable(path)).collect();
            let more = if newer.len() > 3 { " and others" } else { "" };
            let text = format!(
                "Not in this backup: {}{more}. Make a new one.",
                names.join(", ")
            );
            callout(ui, Tone::Warning, &text);
        }
        item_title(ui, "Files to restore");
        let chosen = &mut self.restoring.chosen;
        ui.horizontal(|ui| {
            for (label, wanted) in [
                ("All", None),
                ("Missing", Some(State::Missing)),
                ("Different", Some(State::Different)),
            ] {
                if ui.button(label).clicked() {
                    let fitting = files.iter().filter(|(_, s)| wanted.is_none_or(|w| w == *s));
                    *chosen = fitting.map(|(path, _)| path.clone()).collect();
                }
            }
            if ui.button("None").clicked() {
                chosen.clear();
            }
        });
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            egui::ScrollArea::vertical()
                .id_salt("backup-files")
                .max_height(220.0)
                .auto_shrink([false, true])
                .show_rows(ui, ui.spacing().interact_size.y, files.len(), |ui, rows| {
                    for (path, state) in files.get(rows).unwrap_or_default() {
                        ui.horizontal(|ui| {
                            let mut is_chosen = chosen.contains(path);
                            if ui.checkbox(&mut is_chosen, printable(path)).changed() {
                                if is_chosen {
                                    chosen.insert(path.clone());
                                } else {
                                    chosen.remove(path);
                                }
                            }
                            match state {
                                State::Same => ui.weak("same"),
                                State::Different => ui.label("different here"),
                                State::Missing => ui.label("missing here"),
                                State::PublicOnly => ui.weak("public half only, stays out"),
                                State::Provided => ui.weak("provided settings, stay out"),
                            };
                        });
                    }
                });
        });
        self.target(ui, shared);
    }

    /// Where to restore the chosen files, and the button that does it.
    fn target(&mut self, ui: &mut Ui, shared: &Shared) {
        let form = &mut self.restoring;
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.y /= 3.0;
            ui.radio_value(&mut form.to_folder, false, "Put them where they belong");
            ui.radio_value(&mut form.to_folder, true, "Put them into another folder");
        });
        if form.to_folder {
            text_field(ui, "Folder", &mut form.folder, "/path/to/folder");
        }
        ui.checkbox(&mut form.replace, "Replace files with other contents");
        let missing_folder = form.to_folder && form.folder.trim().is_empty();
        let mut close = false;
        ui.horizontal(|ui| {
            let ready = !form.chosen.is_empty() && !missing_folder && self.restored.is_none();
            let label = match form.chosen.len() {
                0 => "Restore".to_owned(),
                1 => "Restore 1 file".to_owned(),
                count => format!("Restore {count} files"),
            };
            if primary_button(ui, label, ready)
                && let Some(opened) = &self.opened
            {
                let (paths, archive) = (shared.paths.clone(), Arc::clone(&opened.archive));
                let items: Vec<_> = form.chosen.iter().cloned().collect();
                let target = if form.to_folder {
                    Target::Folder(PathBuf::from(form.folder.trim()))
                } else {
                    Target::InPlace
                };
                let replace = form.replace;
                self.restored = Some(Task::action(ui.ctx(), move || {
                    let done = backups::restore(&paths, &archive, &target, &items, replace)?;
                    let (done, notes) = (done.files, done.notes);
                    let count = |n: usize| match n {
                        1 => "1 file".to_owned(),
                        n => format!("{n} files"),
                    };
                    let mut text = format!("Restored {}.", count(done.written.len()));
                    // Writing to a string cannot fail, so the results do not matter.
                    if done.same > 0 {
                        let _ = write!(text, " Already there: {}.", count(done.same));
                    }
                    if !done.kept.is_empty() {
                        let _ = write!(
                            text,
                            " Left out because they are only public halves: {}.",
                            done.kept.len()
                        );
                    }
                    for skipped in &done.skipped {
                        let path = printable(&skipped.path.display().to_string());
                        let _ = write!(text, " Skipped {path}: {}.", skipped.reason);
                    }
                    for note in &notes {
                        let _ = write!(text, " {}", printable(note));
                    }
                    Ok((text, archive.compare(&Places::of(&paths))?))
                }));
            }
            close = ui.button("Close backup").clicked();
            if self.restored.is_some() {
                ui.spinner();
            }
        });
        if close {
            // Also erases the decrypted contents.
            self.opened = None;
            self.shares = Zeroizing::default();
        }
    }

    fn paper_card(&mut self, ui: &mut Ui, shared: &Shared) {
        description(
            ui,
            "A page with a QR code and text, for a single key. Post-quantum SSH and OpenPGP keys \
             are too long for paper; print the shares of a backup instead.",
        );
        let paths = shared.paths.clone();
        let task = self.keys.get_or_insert_with(|| {
            Task::spawn(ui.ctx(), move || {
                key_names(&paths).map_err(|error| format!("{error:#}"))
            })
        });
        task.poll();
        let keys = match task {
            Task::Running(_) => {
                ui.spinner();
                return;
            }
            Task::Failed => {
                callout(ui, Tone::Error, "The keys could not be read.");
                return;
            }
            Task::Done(Err(error)) => {
                callout(ui, Tone::Error, error);
                return;
            }
            Task::Done(Ok(keys)) => keys.0.clone(),
        };
        if self.paper_key.is_some_and(|index| index >= keys.len()) {
            self.paper_key = (!keys.is_empty()).then_some(0);
        }
        let from_file = "A file, such as an identity for age";
        let current = self.paper_key.and_then(|index| keys.get(index));
        labelled(ui, "Key to print", |ui| {
            ComboBox::from_id_salt("paper-key")
                .selected_text(current.map_or(from_file, |(_, label)| label))
                .width(field_width(ui))
                .show_ui(ui, |ui| {
                    for (index, (_, label)) in keys.iter().enumerate() {
                        ui.selectable_value(&mut self.paper_key, Some(index), label);
                    }
                    ui.selectable_value(&mut self.paper_key, None, from_file);
                })
                .response
        });
        if self.paper_key.is_none() {
            self.key_file
                .show(ui, "Key file", "/path/to/key.txt", shared);
        }
        path_field(ui, "Page to write", &mut self.paper_file, "");
        ui.checkbox(&mut self.replace_paper, "Replace the page if there is one");
        callout(
            ui,
            Tone::Warning,
            "Paper with a key that has no passphrase is itself a key: whoever sees it can use it.",
        );
        let key = match self.paper_key.and_then(|index| keys.get(index)) {
            Some((key, _)) => Some(key.clone()),
            None => (!self.key_file.is_empty()).then(|| PaperKey::File(self.key_file.path())),
        };
        let ready = key.is_some() && !self.paper_file.trim().is_empty() && self.printing.is_none();
        if primary_button(ui, "Make page", ready)
            && let Some(key) = key
        {
            let (paths, replace) = (shared.paths.clone(), self.replace_paper);
            let file = PathBuf::from(self.paper_file.trim());
            self.printing = Some(Task::action(ui.ctx(), move || {
                print_key(&paths, &key, &file, replace)
                    .with_context(|| format!("cannot make {}", file.display()))?;
                Ok(format!("Wrote {}. {PAPER_HINT}", file.display()))
            }));
        }
    }

    fn typing_card(&mut self, ui: &mut Ui, shared: &mut Shared) {
        let field = TextEdit::multiline(&mut *self.typed)
            .code_editor()
            .desired_width(f32::INFINITY)
            .desired_rows(4);
        labelled(ui, LINES, |ui| secret_text(ui, field));
        let hint = "/path/to/key";
        path_field(ui, "Save the key as", &mut self.typed_file, hint);
        if let Some(passphrase) = &mut self.typed_passphrase {
            callout(
                ui,
                Tone::Info,
                "This SSH key has an old format, which is replaced by the current one. That needs \
                 the passphrase of the key.",
            );
            passphrase.show(ui, "Passphrase of the SSH key");
        }
        let ready = !self.typed.trim().is_empty() && !self.typed_file.trim().is_empty();
        if primary_button(ui, "Save key", ready) {
            let file = PathBuf::from(self.typed_file.trim());
            let secret = self.typed_passphrase.as_mut().map(SecretInput::take);
            match backups::type_in(&shared.paths, &self.typed, &file, false, secret.as_ref()) {
                Ok(is_doubtful) => {
                    self.typed = Zeroizing::default();
                    self.typed_passphrase = None;
                    let hint = if is_doubtful { SSH_HINT } else { "" };
                    let text = format!("Saved the key in {}. {hint}", file.display());
                    shared.notices.success(text);
                }
                Err(error) => {
                    if backups::needs_passphrase(&error) {
                        self.typed_passphrase.get_or_insert_default();
                    }
                    shared.notices.error(format!("{error:#}"));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::pages::testing::{open, wait};
    use egui::Role;
    use egui::text_edit::TextEditState;
    use egui_kittest::kittest::Queryable;
    use std::sync::mpsc::channel;

    #[test]
    fn backup_that_was_opening_is_forgotten_when_another_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = open(Page::Backup, Paths::below(dir.path()));
        let (sender, receiver) = channel();
        harness.state_mut().backup.opening = Some(Task::Running(receiver));
        harness.run_steps(2);
        let other = PathBuf::from("/other.tar.pgp");
        let shared = &mut harness.state_mut().shared;
        shared.start(Intent::Restore, Some(other.clone()));
        harness.run_steps(2);
        let error = anyhow::anyhow!("the first one is broken");
        // Nobody waits for the result of the first one any more.
        assert!(sender.send(Err(error)).is_err());
        let backup = &harness.state().backup;
        assert!(backup.opening.is_none());
        assert_eq!(backup.source.path(), other);
    }

    #[test]
    fn typed_secrets_are_not_kept_for_undoing() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = open(Page::Backup, Paths::below(dir.path()));
        harness.state_mut().backup.with_shares = true;
        wait(&mut harness, |h| h.query_by_label(SHARES).is_some());
        for label in [SHARES, LINES] {
            let field = harness.get_by_role_and_label(Role::MultilineTextInput, label);
            field.focus();
            harness.run_steps(2);
            for text in ["KMS-1", "KMS-2"] {
                harness.event(egui::Event::Text(text.to_owned()));
                // The history grows only after a second without changes.
                harness.run_steps(100);
            }
            let id = harness.ctx.memory(egui::Memory::focused).unwrap();
            let state = TextEditState::load(&harness.ctx, id).unwrap();
            let now = (egui::text::CCursorRange::default(), String::new());
            assert!(!state.undoer().has_undo(&now), "{label}");
        }
        let backup = &harness.state().backup;
        assert!(backup.shares.contains("KMS-2") && backup.typed.contains("KMS-2"));
    }
}
