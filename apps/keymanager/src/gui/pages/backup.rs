//! Backups, shares of their passphrases, and keys on paper.

use super::parts::{FileField, Reading, collect, secret_box};
use super::{Page, Shared};
use crate::backups::{
    self, PAPER_HINT, PaperKey, Target, combine_text, passphrase_page, print_key, share_pages,
    share_text, write_paper,
};
use crate::dates;
use crate::gui::commands::Intent;
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    SecretInput, announced_callout, callout, card, columns, description, field_width, item_title,
    labelled, page_header, primary_button, scroll_to_card, secret_text, section_gap, text_field,
    working,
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
        ui.radio_value(&mut self.generate, true, "Create a random password");
        ui.radio_value(&mut self.generate, false, "Choose a password");
        if !self.generate {
            self.passphrase.show(ui, "Password");
            self.repeat.show(ui, "Repeat password");
        }
        let text = "Split the password into shares, of which some are enough";
        ui.checkbox(&mut self.split, text);
        if self.split {
            ui.horizontal_wrapped(|ui| {
                let caption = ui.label("Shares to make");
                let range = self.threshold..=MAX_SHARES;
                ui.add(egui::DragValue::new(&mut self.count).range(range))
                    .labelled_by(caption.id);
                let caption = ui.label("Shares that are enough");
                let range = 2..=self.count;
                ui.add(egui::DragValue::new(&mut self.threshold).range(range))
                    .labelled_by(caption.id);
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
            Some("Enter a password.")
        } else if !self.passphrase.matches(&self.repeat) {
            Some("The passwords do not match.")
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

/// What became of the files that were restored.
struct Restored {
    archive: Arc<Archive>,
    comparison: Comparison,
    summary: String,
    /// What happened to single files, and what the user should do.
    notes: Vec<String>,
}

fn restore(
    paths: &Paths,
    archive: Arc<Archive>,
    target: &Target,
    items: &[String],
    replace: bool,
) -> Result<Restored> {
    let done = backups::restore(paths, &archive, target, items, replace)?;
    let files = &done.files;
    let count = |n: usize| match n {
        1 => "1 file".to_owned(),
        n => format!("{n} files"),
    };
    let mut summary = format!("Restored {}.", count(files.written.len()));
    let same = files.same + files.newer.len();
    if same > 0 {
        summary = format!("{summary} Already there: {}.", count(same));
    }
    let path = |path: &std::path::Path| printable(&path.display().to_string());
    let combined = files.combined.iter();
    let combined = combined.map(|file| format!("Combined {} with what was here.", printable(file)));
    let copies = files.copies.iter();
    let copies = copies.map(|copy| format!("The replaced file is now {}.", path(copy)));
    let kept = files.kept.iter().map(|file| {
        let file = printable(file);
        format!(
            "Left out {file}: only the public half of a key, which would replace the secret one."
        )
    });
    let skipped = files.skipped.iter();
    let skipped = skipped.map(|file| format!("Skipped {}: {}.", path(&file.path), file.reason));
    let notes = done.notes.iter().map(|note| printable(note));
    let notes = notes
        .chain(combined)
        .chain(copies)
        .chain(kept)
        .chain(skipped);
    Ok(Restored {
        notes: notes.collect(),
        summary,
        comparison: archive.compare(&Places::of(paths))?,
        archive,
    })
}

/// Files and folders to restore, and where to.
#[derive(Default)]
struct Restoring {
    chosen: BTreeSet<String>,
    to_folder: bool,
    folder: String,
    replace: bool,
}

/// The user's keys that can go on paper, with their names.
fn key_names(paths: &Paths) -> Result<Vec<(PaperKey, String)>> {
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
    Ok(ssh.chain(pgp).collect())
}

/// Field for a file that will be written.
fn path_field(ui: &mut Ui, label: &str, path: &mut String, hint: &str) {
    let field = TextEdit::singleline(path)
        .hint_text(hint)
        .desired_width(f32::INFINITY);
    labelled(ui, label, |ui| ui.add(field));
}

// Each one is a choice in another card or a mark, and every combination is valid.
#[expect(clippy::struct_excessive_bools, reason = "independent choices")]
pub struct Backup {
    file: String,
    /// The name that was suggested for it, which has the date.
    suggested: String,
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
    restored: Option<Task<Result<Restored>>>,
    /// What to say about the files that were restored last.
    outcome: Option<(String, Vec<String>)>,
    /// Whether files here may have changed since the comparison.
    is_outdated: bool,
    comparing: Option<Task<Result<Comparison>>>,

    keys: Reading<Vec<(PaperKey, String)>>,
    /// Whether to print a file and not a key of the list.
    prints_file: bool,
    paper_key: Option<PaperKey>,
    key_file: FileField,
    paper_file: String,
    replace_paper: bool,
    printing: Option<Task<Result<String>>>,

    /// Lines of a printed key.
    typed: Zeroizing<String>,
    typed_file: String,
    /// The passphrase of the typed key, once it is known that one is needed.
    typed_passphrase: Option<SecretInput>,
    /// Tells where the key is, and whether nobody confirmed it.
    typing: Option<Task<Result<(PathBuf, bool)>>>,
}

impl Backup {
    pub fn new(paths: &Paths) -> Self {
        let file = at_home(paths, &default_name());
        Self {
            suggested: file.clone(),
            file,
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
            outcome: None,
            is_outdated: false,
            comparing: None,
            keys: Reading::default(),
            prints_file: false,
            paper_key: None,
            key_file: FileField::default(),
            paper_file: at_home(paths, "keymanager-key.html"),
            replace_paper: false,
            printing: None,
            typed: Zeroizing::default(),
            typed_file: String::new(),
            typed_passphrase: None,
            typing: None,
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
        self.keys.refresh();
        self.is_outdated = true;
    }

    /// Takes the results of work that has ended.
    pub fn collect(&mut self, shared: &mut Shared) {
        if let Some(made) = collect(&mut self.making, shared) {
            self.source.path = made.file.display().to_string();
            self.made = Some(made);
        }
        if let Some(opened) = collect(&mut self.opening, shared) {
            self.restoring = Restoring::default();
            self.outcome = None;
            self.is_outdated = false;
            self.opened = Some(opened);
            // They have done their work.
            self.shares = Zeroizing::default();
        }
        if let Some(comparison) = collect(&mut self.comparing, shared)
            && let Some(opened) = &mut self.opened
        {
            opened.comparison = comparison;
        }
        if let Some(restored) = collect(&mut self.restored, shared) {
            let is_same = |opened: &&mut Opened| Arc::ptr_eq(&opened.archive, &restored.archive);
            if let Some(opened) = self.opened.as_mut().filter(is_same) {
                opened.comparison = restored.comparison;
                self.restoring.chosen.clear();
                shared.notices.success(restored.summary.clone());
                self.outcome = Some((restored.summary, restored.notes));
            } else {
                // The card is about another backup now.
                let text = [vec![restored.summary], restored.notes].concat().join(" ");
                shared.notices.success(text);
            }
        }
        if let Some(text) = collect(&mut self.printing, shared) {
            shared.notices.success(text);
        }
        self.collect_typed(shared);
    }

    fn collect_typed(&mut self, shared: &mut Shared) {
        let Some(typing) = &mut self.typing else {
            return;
        };
        typing.poll();
        if let Task::Done(Err(error)) = typing
            && backups::needs_passphrase(error)
        {
            self.typed_passphrase.get_or_insert_default();
        }
        if let Some((file, is_doubtful)) = collect(&mut self.typing, shared) {
            self.typed = Zeroizing::default();
            self.typed_passphrase = None;
            let hint = if is_doubtful { SSH_HINT } else { "" };
            let text = format!("Saved the key in {}. {hint}", file.display());
            shared.notices.success(text.trim_end());
        }
    }

    /// Follows what changed since the page was open last.
    fn update(&mut self, ui: &Ui, paths: &Paths) {
        if !std::mem::take(&mut self.is_outdated) {
            return;
        }
        let suggested = at_home(paths, &default_name());
        if self.file == self.suggested {
            self.file.clone_from(&suggested);
        }
        self.suggested = suggested;
        if let Some(opened) = &self.opened {
            let (paths, archive) = (paths.clone(), Arc::clone(&opened.archive));
            self.comparing = Some(Task::spawn(ui.ctx(), move || {
                Ok(archive.compare(&Places::of(&paths))?)
            }));
        }
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(
            ui,
            "Backup",
            "One encrypted file with all SSH keys, OpenPGP keys, certificates and settings.",
        );
        self.take_request(ui, shared);
        self.update(ui, &shared.paths);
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
            self.comparing = None;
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
            announced_callout(ui, Tone::Good, &text);
            for note in &made.notes {
                ui.label(note);
            }
            if !made.secrets.is_empty() {
                let label = "Write this down now. It is not stored anywhere";
                secret_box(ui, label, &made.secrets);
            }
            let text = "Copy the backup to another device, and keep the password elsewhere.";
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
        ui.horizontal_wrapped(|ui| {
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
                working(ui, "Creating the backup");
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
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.with_shares, false, "Password");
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
            self.secret.show(ui, "Password of the backup");
            !self.secret.is_empty()
        };
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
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
                working(ui, "Opening the backup");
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
        announced_callout(ui, Tone::Good, &text);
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
        if let Some((summary, notes)) = &self.outcome {
            item_title(ui, "Last restore");
            ui.label(summary);
            for note in notes {
                callout(ui, Tone::Info, note);
            }
        }
        item_title(ui, "Files to restore");
        let chosen = &mut self.restoring.chosen;
        ui.horizontal_wrapped(|ui| {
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
                        ui.horizontal_wrapped(|ui| {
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
        ui.horizontal_wrapped(|ui| {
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
                self.outcome = None;
                self.restored = Some(Task::action(ui.ctx(), move || {
                    restore(&paths, archive, &target, &items, replace)
                }));
            }
            // What is being restored would not be told any more.
            let button = egui::Button::new("Close backup");
            close = ui.add_enabled(self.restored.is_none(), button).clicked();
            if self.restored.is_some() {
                working(ui, "Restoring");
            }
        });
        if close {
            // Also erases the decrypted contents.
            self.opened = None;
            self.outcome = None;
            self.comparing = None;
        }
    }

    fn paper_card(&mut self, ui: &mut Ui, shared: &Shared) {
        description(
            ui,
            "A page with a QR code and text, for a single key. Post-quantum SSH and OpenPGP keys \
             are too long for paper; print the shares of a backup instead.",
        );
        let read = |paths: &Paths| key_names(paths).map_err(|error| format!("{error:#}"));
        let Some(keys) = self.keys.show(ui, &shared.paths, read) else {
            return;
        };
        // By its name, as the places in the list change with it.
        let is_chosen = |(key, _): &&(PaperKey, String)| Some(key) == self.paper_key.as_ref();
        if !keys.iter().any(|entry| is_chosen(&entry)) {
            self.paper_key = keys.first().map(|(key, _)| key.clone());
        }
        let from_file = "A file, such as an identity for age";
        let mut choice = self.paper_key.clone().filter(|_| !self.prints_file);
        let current = keys.iter().find(|(key, _)| Some(key) == choice.as_ref());
        labelled(ui, "Key to print", |ui| {
            ComboBox::from_id_salt("paper-key")
                .selected_text(current.map_or(from_file, |(_, label)| label))
                .width(field_width(ui))
                .show_ui(ui, |ui| {
                    for (key, label) in keys.iter() {
                        ui.selectable_value(&mut choice, Some(key.clone()), label);
                    }
                    ui.selectable_value(&mut choice, None, from_file);
                })
                .response
        });
        self.prints_file = choice.is_none();
        if choice.is_some() {
            self.paper_key.clone_from(&choice);
        } else {
            self.key_file
                .show(ui, "Key file", "/path/to/key.txt", shared);
        }
        path_field(ui, "Page to write", &mut self.paper_file, "");
        ui.checkbox(&mut self.replace_paper, "Replace the page if there is one");
        callout(
            ui,
            Tone::Warning,
            "Paper with a key that has no password is itself a key: whoever sees it can use it.",
        );
        let file = || (!self.key_file.is_empty()).then(|| PaperKey::File(self.key_file.path()));
        let key = choice.or_else(file);
        let ready = key.is_some() && !self.paper_file.trim().is_empty() && self.printing.is_none();
        if primary_button(ui, "Make page", ready)
            && let Some(key) = key
        {
            let (paths, replace) = (shared.paths.clone(), self.replace_paper);
            let file = PathBuf::from(self.paper_file.trim());
            self.printing = Some(Task::action(ui.ctx(), move || {
                let note = print_key(&paths, &key, &file, replace)
                    .with_context(|| format!("cannot make {}", file.display()))?;
                let note = note.map_or_default(|note| format!(" {note}"));
                Ok(format!("Wrote {}. {PAPER_HINT}{note}", file.display()))
            }));
        }
    }

    fn typing_card(&mut self, ui: &mut Ui, shared: &Shared) {
        let is_idle = self.typing.is_none();
        // What was typed is erased once it is saved, so it must not change before.
        ui.add_enabled_ui(is_idle, |ui| self.typing_fields(ui));
        ui.horizontal_wrapped(|ui| {
            let is_filled = !self.typed.trim().is_empty() && !self.typed_file.trim().is_empty();
            if primary_button(ui, "Save key", is_filled && is_idle) {
                let (paths, typed) = (shared.paths.clone(), self.typed.clone());
                let file = PathBuf::from(self.typed_file.trim());
                let secret = self.typed_passphrase.as_mut().map(SecretInput::take);
                self.typing = Some(Task::action(ui.ctx(), move || {
                    let is_doubtful =
                        backups::type_in(&paths, &typed, &file, false, secret.as_ref())?;
                    Ok((file, is_doubtful))
                }));
            }
            if self.typing.is_some() {
                working(ui, "Saving the key");
            }
        });
    }

    fn typing_fields(&mut self, ui: &mut Ui) {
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
                 the password of the key.",
            );
            passphrase.show(ui, "Password of the SSH key");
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

    /// The page, and a backup of one SSH key that is open.
    fn with_opened() -> (
        tempfile::TempDir,
        egui_kittest::Harness<'static, crate::gui::pages::Pages>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        std::fs::create_dir_all(paths.ssh()).unwrap();
        std::fs::write(paths.ssh().join("config"), "Host a\n").unwrap();
        let (file, secret) = (dir.path().join("backup.tar.pgp"), "secret".into());
        backups::create(&paths, &secret, &file, false).unwrap();
        let archive = Archive::open(&file, &secret).unwrap();
        let comparison = archive.compare(&Places::of(&paths)).unwrap();
        let mut harness = open(Page::Backup, paths);
        harness.state_mut().backup.opened = Some(Opened {
            archive: Arc::new(archive),
            comparison,
        });
        harness.run_steps(2);
        (dir, harness)
    }

    #[test]
    fn restore_tells_what_happened_to_the_old_files() {
        let (dir, mut harness) = with_opened();
        let config = Paths::below(dir.path()).ssh().join("config");
        std::fs::write(&config, "Host b\n").unwrap();
        // Changes are noticed when the page opens again.
        harness.state_mut().opened(Page::Backup);
        wait(&mut harness, |h| {
            h.query_by_label_contains("1 differ").is_some()
        });
        harness.get_by_label("Different").click();
        harness.run_steps(3);
        harness
            .get_by_label("Replace files with other contents")
            .click();
        harness.run_steps(3);
        harness.get_by_label("Restore 1 file").click();
        wait(&mut harness, |h| h.state().backup.outcome.is_some());
        assert_eq!(std::fs::read_to_string(&config).unwrap(), "Host a\n");
        let (summary, notes) = harness.state().backup.outcome.as_ref().unwrap();
        assert_eq!(summary, "Restored 1 file.");
        let copied = notes
            .iter()
            .any(|note| note.starts_with("The replaced file"));
        assert!(copied, "{notes:?}");
        assert!(harness.query_by_label("Last restore").is_some());
    }

    #[test]
    fn typed_shares_are_erased_once_they_opened_the_backup() {
        let (_dir, mut harness) = with_opened();
        let backup = &mut harness.state_mut().backup;
        let opened = backup.opened.take().unwrap();
        backup.with_shares = true;
        backup.shares.push_str("KMS-1");
        // Leaving the page does not lose what somebody typed for minutes.
        harness.state_mut().opened(Page::Backup);
        harness.run_steps(2);
        assert_eq!(*harness.state().backup.shares, "KMS-1");
        let (sender, receiver) = channel();
        harness.state_mut().backup.opening = Some(Task::Running(receiver));
        sender.send(Ok(opened)).unwrap();
        wait(&mut harness, |h| h.state().backup.opened.is_some());
        assert!(harness.state().backup.shares.is_empty());
    }

    #[test]
    fn same_key_stays_chosen_when_the_list_changes() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let store = SshKeyStore::new(paths.ssh());
        let generate = |name: &str| {
            let algorithm = km_core::algorithm::SshAlgorithm::Ed25519;
            store.generate(name, algorithm, "", None).unwrap();
        };
        generate("work");
        let mut harness = open(Page::Backup, paths);
        let work = Some(PaperKey::Ssh("work".to_owned()));
        wait(&mut harness, |h| h.state().backup.paper_key == work);
        // This one comes first in the list.
        generate("home");
        harness.state_mut().opened(Page::Backup);
        wait(&mut harness, |h| {
            let keys = h.state().backup.keys.last();
            keys.is_some_and(|keys| keys.len() == 2)
        });
        assert_eq!(harness.state().backup.paper_key, work);
    }

    #[test]
    fn typed_key_is_saved_in_the_background_and_erased() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let file = dir.path().join("identity");
        let mut harness = open(Page::Backup, paths);
        let backup = &mut harness.state_mut().backup;
        backup.typed.push_str("nothing that was printed");
        backup.typed_file = file.display().to_string();
        harness.run_steps(3);
        harness.get_by_label("Save key").click();
        harness.step();
        assert!(harness.state().backup.typing.is_some());
        wait(&mut harness, |h| h.state().backup.typing.is_none());
        // A mistake can be corrected.
        assert!(!harness.state().backup.typed.is_empty());
        assert!(!file.exists());
        let (sender, receiver) = channel();
        harness.state_mut().backup.typing = Some(Task::Running(receiver));
        sender.send(Ok((file, false))).unwrap();
        wait(&mut harness, |h| h.state().backup.typing.is_none());
        assert!(harness.state().backup.typed.is_empty());
    }

    #[test]
    fn secrets_of_a_backup_count_before_the_page_shows_them() {
        let dir = tempfile::tempdir().unwrap();
        let mut backup = Backup::new(&Paths::below(dir.path()));
        assert!(!backup.has_new_secrets());
        let (sender, receiver) = channel();
        backup.making = Some(Task::Running(receiver));
        assert!(!backup.has_new_secrets());
        let made = Made {
            file: PathBuf::from("backup.tar.pgp"),
            files: 1,
            notes: Vec::new(),
            secrets: Zeroizing::new("words".to_owned()),
        };
        sender.send(Ok(made)).unwrap();
        assert!(backup.has_new_secrets());
    }
}
