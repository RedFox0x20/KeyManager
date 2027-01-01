//! Decrypting messages and checking signatures.

use super::fields::{MoreFiles, WeakChoice, reports, warning};
use crate::activity;
use crate::gui::pages::parts::{
    Browse, FileField, Finding, Input, Source, Subject, collect, secret_box, warnings,
};
use crate::gui::pages::{Shared, finish_work};
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    SecretInput, callout, description, primary_button, section_gap, working,
};
use crate::gui::worker::{Task, Work};
use crate::messages::{printable_lines, write_file};
use crate::smime::{
    Checked, NO_PROTECTION, Report, Sealed, Stored, forged, trusted, verify, verify_beside,
    verify_or_read, without_extension,
};
use anyhow::{Context as _, Result, bail};
use egui::Ui;
use km_core::outdated::Outdated;
use km_platform::fs::Access;
use km_platform::paths::Paths;
use km_x509::cms::{Kind, kind, mail};
use km_x509::store::PrivatePart;
use km_x509::weak::Weak;
use secrecy::SecretString;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::Zeroizing;

/// What can be done with a message.
enum Need {
    Check,
    /// Decrypt it with this certificate.
    Decrypt(Box<Stored>),
}

/// What is in a message.
struct Contents {
    data: Arc<Zeroizing<Vec<u8>>>,
    /// `None` if it is no text.
    text: Option<Zeroizing<String>>,
}

impl Contents {
    fn new(data: Zeroizing<Vec<u8>>) -> Self {
        let text = std::str::from_utf8(&data).ok();
        Self {
            text: text.map(|text| Zeroizing::new(text.to_owned())),
            data: Arc::new(data),
        }
    }
}

struct Opened {
    /// `None` if the message was encrypted but not signed.
    reports: Option<Vec<Report>>,
    contents: Option<Contents>,
    /// Where they are, if they were saved right away.
    file: Option<PathBuf>,
    is_unprotected: bool,
    /// What is no longer secure about the encryption.
    outdated: Vec<Outdated>,
    /// Why authorities of the system are missing.
    system_problem: Option<String>,
}

#[derive(Default)]
pub struct Open {
    input: Input,
    data: FileField,
    more: MoreFiles,
    need: Option<(Subject, Task<Result<Need, String>>)>,
    passphrase: SecretInput,
    replace: bool,
    weak: WeakChoice,
    work: Option<Task<Result<Opened>>>,
    /// Whether the work only checks something.
    is_check: bool,
    /// What the result is about: the message, the path of the signed file, and the
    /// other files for the check.
    subject: (Subject, String, [String; 2]),
    opened: Finding<Opened>,
    /// Where to save the contents.
    target: FileField,
    saving: Option<Work>,
}

fn load(source: &Source) -> Result<Vec<u8>> {
    match source {
        Source::Text(text) => Ok(text.trim_start().as_bytes().to_vec()),
        Source::File(file) => {
            std::fs::read(file).with_context(|| format!("cannot read {}", file.display()))
        }
    }
}

fn inspect(paths: &Paths, source: &Source) -> Result<Need> {
    let data = load(source)?;
    let found = mail::read(&data)?;
    Ok(match kind(&found.message) {
        Some(Kind::Encrypted) => {
            Need::Decrypt(Box::new(Sealed::read(&data)?.find_own(paths, None)?))
        }
        _ => Need::Check,
    })
}

fn check(
    paths: &Paths,
    source: &Source,
    file: Option<PathBuf>,
    [authorities, lists]: [Vec<PathBuf>; 2],
    accepted: Weak,
) -> Result<Opened> {
    let trusted = trusted(paths, &authorities, &lists)?;
    let message = load(source)?;
    let checked = match (file, source) {
        (Some(file), _) => {
            let signed = std::fs::read(&file);
            let signed = signed.with_context(|| format!("cannot read {}", file.display()))?;
            verify(&message, Some(&signed), &trusted, accepted)?
        }
        // The file next to it could be taken for what was signed.
        (None, Source::File(path)) => {
            if without_extension(path).is_some_and(|file| file.is_file()) {
                verify_beside(path, &message, &trusted, accepted)?
            } else {
                let missing = || bail!("Choose the signed file.");
                verify_or_read(&message, missing, &trusted, accepted)?
            }
        }
        (None, Source::Text(_)) => verify(&message, None, &trusted, accepted)?,
    };
    let Checked { reports, contents } = checked;
    // Contents that were changed could deceive the reader.
    let contents = contents.filter(|_| forged(&reports).is_none());
    Ok(Opened {
        reports: Some(reports),
        contents: contents.map(Contents::new),
        file: None,
        is_unprotected: false,
        outdated: Vec::new(),
        system_problem: trusted.system_problem,
    })
}

fn decrypt(
    paths: &Paths,
    own: &Stored,
    passphrase: Option<&SecretString>,
    source: &Source,
    replace: bool,
    [authorities, lists]: [Vec<PathBuf>; 2],
    accepted: Weak,
) -> Result<Opened> {
    let sealed = Sealed::read(&load(source)?)?;
    let opened = sealed.open(
        own,
        passphrase,
        true,
        accepted,
        [&authorities, &lists],
        paths,
    )?;
    if let Some(report) = opened.reports.as_deref().and_then(forged) {
        if !report.needs.is_none() {
            // The user can still decide to accept it.
            return Ok(Opened {
                reports: opened.reports,
                contents: None,
                file: None,
                is_unprotected: !sealed.is_authenticated(),
                outdated: sealed.outdated(own),
                system_problem: opened.system_problem,
            });
        }
        bail!("{} The contents are not shown.", report.summary);
    }
    let mut contents = None;
    let mut file = None;
    match source {
        Source::Text(_) => contents = Some(Contents::new(opened.contents)),
        Source::File(path) => {
            let path = without_extension(path).unwrap_or_else(|| path.with_extension("decrypted"));
            write_file(&path, replace, Access::Private, |output| {
                Ok(output.write_all(&opened.contents)?)
            })?;
            file = Some(path);
        }
    }
    activity::record(paths, "Decrypted with a certificate", &own.name);
    Ok(Opened {
        reports: opened.reports,
        contents,
        file,
        is_unprotected: !sealed.is_authenticated(),
        outdated: sealed.outdated(own),
        system_problem: opened.system_problem,
    })
}

/// The weak signatures that were the only reason for the last result.
fn needs(opened: Option<&Opened>) -> Weak {
    let reports = opened.and_then(|opened| opened.reports.as_deref());
    let reports = reports.unwrap_or_default().iter();
    reports
        .map(|report| report.needs)
        .fold(Weak::NONE, Weak::and)
}

impl Open {
    #[cfg(test)]
    pub fn set_list(&mut self, path: &str) {
        self.more.set_list(path);
    }

    /// Looks again for the right certificate.
    pub fn refresh(&mut self) {
        self.need = None;
    }

    pub fn page_opened(&mut self) {
        self.refresh();
        self.opened.page_opened();
    }

    /// Takes the results of work that has ended.
    pub fn collect(&mut self, shared: &mut Shared) {
        finish_work(&mut self.saving, shared);
        if let Some(opened) = collect(&mut self.work, shared) {
            if let Some(file) = &opened.file {
                let text = format!("Saved the decrypted file as {}.", file.display());
                shared.notices.success(text);
            }
            self.opened.set(opened);
        }
    }

    /// Whether the fields are still as for the last result.
    fn is_current(&self) -> bool {
        let (message, data, more) = &self.subject;
        self.input.is_about(message) && self.data.path == *data && self.more.are(more)
    }

    pub fn choose(&mut self, path: &Path) {
        self.input.choose(path);
        self.data.path.clear();
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &Shared) {
        self.input.show(ui, "Message or signature to open", shared);
        if !self.is_current() {
            // The result would seem to be about the new choice.
            self.opened.clear();
            self.weak = WeakChoice::default();
            // The user hears of a file that is being decrypted in any case.
            if self.is_check {
                self.work = None;
            }
        }
        if self.input.is_empty() {
            self.need = None;
            return;
        }
        self.inspect(ui, shared);
        let need = match &self.need {
            Some((_, Task::Done(Ok(need)))) => need,
            Some((_, Task::Done(Err(error)))) => {
                warning(ui, &printable_lines(error));
                return;
            }
            Some((_, Task::Failed)) => {
                callout(ui, Tone::Error, "The message could not be read.");
                return;
            }
            _ => {
                working(ui, "Reading the message");
                return;
            }
        };
        let idle = self.work.is_none();
        let start = match need {
            Need::Check => {
                if self.input.is_file {
                    let usual = without_extension(&self.input.file.path());
                    let usual = usual.map(|path| path.display().to_string());
                    let hint = usual.unwrap_or_default();
                    self.data
                        .show(ui, "Signed file, if it is separate", &hint, shared);
                }
                self.more.show(ui, "message-files", shared);
                self.weak.show(ui, needs(self.opened.get()));
                primary_button(ui, "Check", idle)
            }
            Need::Decrypt(own) => {
                ui.label(format!("Encrypted for your certificate {}.", own.name));
                let locked = own.private == PrivatePart::Encrypted;
                if locked {
                    self.passphrase
                        .show(ui, &format!("Password of {}", own.name));
                }
                if self.input.is_file {
                    let text = "Replace the decrypted file if there is one";
                    ui.checkbox(&mut self.replace, text);
                }
                self.more.show(ui, "message-files", shared);
                self.weak.show(ui, needs(self.opened.get()));
                let ready = idle && (!locked || !self.passphrase.is_empty());
                primary_button(ui, "Decrypt", ready)
            }
        };
        if start {
            self.start(ui, shared);
        }
        if self.work.is_some() {
            working(ui, "Opening the message");
        }
        self.show_result(ui, shared);
    }

    fn inspect(&mut self, ui: &Ui, shared: &Shared) {
        let is_known = |(old, _): &(Subject, _)| self.input.is_about(old);
        if !self.need.as_ref().is_some_and(is_known) {
            if self.need.is_some() {
                // It was meant for the message before.
                self.passphrase = SecretInput::default();
            }
            let subject = self.input.subject();
            let (paths, source) = (shared.paths.clone(), self.input.source());
            let task = Task::spawn(ui.ctx(), move || {
                inspect(&paths, &source).map_err(|error| format!("{error:#}"))
            });
            self.need = Some((subject, task));
        }
        if let Some((_, task)) = &mut self.need {
            task.poll();
        }
    }

    fn start(&mut self, ui: &Ui, shared: &Shared) {
        let accepted = self.weak.take();
        let Some((_, Task::Done(Ok(need)))) = &self.need else {
            return;
        };
        self.opened.clear();
        self.is_check = matches!(need, Need::Check);
        self.subject = (
            self.input.subject(),
            self.data.path.clone(),
            self.more.chosen(),
        );
        let (paths, source) = (shared.paths.clone(), self.input.source());
        self.work = Some(match need {
            Need::Check => {
                let file = (self.input.is_file && !self.data.is_empty()).then(|| self.data.path());
                let more = self.more.files();
                Task::spawn(ui.ctx(), move || {
                    check(&paths, &source, file, more, accepted)
                })
            }
            Need::Decrypt(own) => {
                let own = own.clone();
                let passphrase =
                    (own.private == PrivatePart::Encrypted).then(|| self.passphrase.take());
                let (replace, more) = (self.replace, self.more.files());
                Task::action(ui.ctx(), move || {
                    decrypt(
                        &paths,
                        &own,
                        passphrase.as_ref(),
                        &source,
                        replace,
                        more,
                        accepted,
                    )
                })
            }
        });
    }

    fn show_result(&mut self, ui: &mut Ui, shared: &Shared) {
        if self.opened.get().is_none() {
            return;
        }
        section_gap(ui);
        let Some(opened) = self.opened.show(ui) else {
            return;
        };
        reports(ui, opened.reports.as_deref().unwrap_or_default());
        if let Some(problem) = &opened.system_problem {
            warning(ui, problem);
        }
        warnings(ui, &opened.outdated);
        if opened.is_unprotected {
            warning(ui, NO_PROTECTION);
        }
        if let Some(file) = &opened.file {
            ui.label(format!("Saved as {}.", file.display()));
        }
        let Some(contents) = &opened.contents else {
            return;
        };
        if let Some(text) = &contents.text {
            secret_box(ui, "Contents of the message", text);
        } else {
            description(ui, "The contents are no text. You can save them.");
        }
        let label = "Save the contents as";
        self.target
            .show_for(ui, label, "/path/to/file", Browse::NewFile, shared);
        let mut is_cleared = false;
        ui.horizontal_wrapped(|ui| {
            let ready = !self.target.is_empty() && self.saving.is_none();
            if ui.add_enabled(ready, egui::Button::new("Save")).clicked() {
                let (data, paths) = (Arc::clone(&contents.data), shared.paths.clone());
                let file = self.target.path();
                self.saving = Some(Task::action(ui.ctx(), move || {
                    save(&paths, &data, &file).map_err(|error| format!("{error:#}"))
                }));
            }
            is_cleared = ui.button("Clear").clicked();
        });
        if is_cleared {
            self.opened.clear();
        }
    }
}

/// Saves the contents of a message for the user alone.
fn save(paths: &Paths, data: &[u8], file: &Path) -> Result<String> {
    write_file(file, false, Access::Private, |output| {
        Ok(output.write_all(data)?)
    })?;
    activity::record(
        paths,
        "Saved the contents of a message",
        &file.display().to_string(),
    );
    Ok(format!("Saved {}.", file.display()))
}
