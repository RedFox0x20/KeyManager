//! Decrypting messages and checking signatures.

use super::fields::{Sha1Choice, reports, warning};
use crate::activity;
use crate::gui::pages::Shared;
use crate::gui::pages::parts::{FileField, Input, Source, Subject, collect, output_box};
use crate::gui::widgets::{SecretInput, primary_button};
use crate::gui::worker::Task;
use crate::messages::{printable_lines, write_file};
use crate::smime::{
    Checked, NO_PROTECTION, Report, Sealed, Stored, forged, trusted, verify, verify_or_read,
    without_extension,
};
use anyhow::{Context as _, Result, bail};
use egui::Ui;
use km_core::outdated::Outdated;
use km_platform::fs::Access;
use km_platform::paths::Paths;
use km_x509::cms::{CmsError, Kind, kind, mail};
use km_x509::sha1::Sha1;
use km_x509::store::PrivatePart;
use secrecy::SecretString;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Shown in place of contents that cannot be shown.
const NO_TEXT: &str =
    "The contents are no text. `keymanager smime verify --output FILE` saves them.";

/// What can be done with a message.
enum Need {
    Check,
    /// Decrypt it with this certificate.
    Decrypt(Box<Stored>),
}

struct Opened {
    /// `None` if the message was encrypted but not signed.
    reports: Option<Vec<Report>>,
    text: Option<Zeroizing<String>>,
    file: Option<PathBuf>,
    is_unprotected: bool,
    /// Set if the encryption is no longer secure.
    outdated: Option<Outdated>,
    /// Why authorities of the system are missing.
    system_problem: Option<String>,
}

#[derive(Default)]
pub struct Open {
    input: Input,
    data: FileField,
    need: Option<(Subject, Task<Result<Need, String>>)>,
    passphrase: SecretInput,
    replace: bool,
    sha1: Sha1Choice,
    work: Option<Task<Result<Opened>>>,
    /// What the result is about: the message, and the path of the signed file.
    subject: (Subject, String),
    opened: Option<Opened>,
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

fn check(paths: &Paths, source: &Source, file: Option<PathBuf>, sha1: Sha1) -> Result<Opened> {
    let trusted = trusted(paths, &[], &[])?;
    let message = load(source)?;
    let read = |file: &Path| {
        std::fs::read(file).with_context(|| format!("cannot read {}", file.display()))
    };
    let checked = if let Some(file) = file {
        verify(&message, Some(&read(&file)?), &trusted, sha1)?
    } else {
        let read_signed = || {
            let Source::File(path) = source else {
                return Err(CmsError::ContentNeeded.into());
            };
            let file = without_extension(path).filter(|file| file.is_file());
            read(&file.context("Choose the signed file.")?)
        };
        verify_or_read(&message, read_signed, &trusted, sha1)?
    };
    let Checked { reports, contents } = checked;
    // Contents that were changed could deceive the reader.
    let contents = contents.filter(|_| forged(&reports).is_none());
    let text = contents.map(|data| match std::str::from_utf8(&data) {
        Ok(text) => Zeroizing::new(text.to_owned()),
        Err(_) => Zeroizing::new(NO_TEXT.to_owned()),
    });
    Ok(Opened {
        reports: Some(reports),
        text,
        file: None,
        is_unprotected: false,
        outdated: None,
        system_problem: trusted.system_problem,
    })
}

fn decrypt(
    paths: &Paths,
    own: &Stored,
    passphrase: Option<&SecretString>,
    source: &Source,
    replace: bool,
    sha1: Sha1,
) -> Result<Opened> {
    let sealed = Sealed::read(&load(source)?)?;
    let opened = sealed.open(own, passphrase, true, sha1, paths)?;
    if let Some(report) = opened.reports.as_deref().and_then(forged) {
        if report.needs_sha1 {
            // The user can still decide to accept it.
            return Ok(Opened {
                reports: opened.reports,
                text: None,
                file: None,
                is_unprotected: !sealed.is_authenticated(),
                outdated: sealed.outdated(),
                system_problem: opened.system_problem,
            });
        }
        bail!("{} The contents are not shown.", report.summary);
    }
    let mut text = None;
    let mut file = None;
    match source {
        Source::Text(_) => {
            let contents = std::str::from_utf8(&opened.contents)
                .context("The contents are no text. Open the message as a file.")?;
            text = Some(Zeroizing::new(contents.to_owned()));
        }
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
        text,
        file,
        is_unprotected: !sealed.is_authenticated(),
        outdated: sealed.outdated(),
        system_problem: opened.system_problem,
    })
}

/// Whether the only reason for the last result was SHA-1.
fn needs_sha1(opened: Option<&Opened>) -> bool {
    let reports = opened.and_then(|opened| opened.reports.as_deref());
    reports.is_some_and(|reports| reports.iter().any(|report| report.needs_sha1))
}

impl Open {
    /// Looks again for the right certificate.
    pub fn refresh(&mut self) {
        self.need = None;
    }

    pub fn choose(&mut self, path: &Path) {
        self.input.choose(path);
        self.data.path.clear();
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        if let Some(opened) = collect(&mut self.work, shared) {
            self.opened = Some(opened);
        }
        self.input.show(ui, "Message or signature to open", shared);
        if self.input.is_empty() {
            self.need = None;
            self.opened = None;
            return;
        }
        let current = (self.input.subject(), self.data.path.clone());
        if current != self.subject {
            // The result would seem to be about the new choice.
            self.work = None;
            self.opened = None;
            self.sha1 = Sha1Choice::default();
        }
        self.inspect(ui, shared);
        let need = match &self.need {
            Some((_, Task::Done(Ok(need)))) => need,
            Some((_, Task::Done(Err(error)))) => {
                ui.colored_label(ui.visuals().warn_fg_color, printable_lines(error));
                return;
            }
            Some((_, Task::Failed)) => {
                ui.label("The message could not be read.");
                return;
            }
            _ => {
                ui.spinner();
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
                ui.add_space(4.0);
                if needs_sha1(self.opened.as_ref()) {
                    self.sha1.show(ui);
                }
                primary_button(ui, "Check", idle)
            }
            Need::Decrypt(own) => {
                ui.label(format!("Encrypted for your certificate {}.", own.name));
                let locked = own.private == PrivatePart::Encrypted;
                if locked {
                    self.passphrase
                        .show(ui, &format!("Passphrase of {}", own.name));
                }
                if self.input.is_file {
                    let text = "Replace the decrypted file if there is one";
                    ui.checkbox(&mut self.replace, text);
                }
                ui.add_space(4.0);
                if needs_sha1(self.opened.as_ref()) {
                    self.sha1.show(ui);
                }
                let ready = idle && (!locked || !self.passphrase.is_empty());
                primary_button(ui, "Decrypt", ready)
            }
        };
        if start {
            self.start(ui, shared);
        }
        if self.work.is_some() {
            ui.spinner();
        }
        self.show_result(ui, shared);
    }

    fn inspect(&mut self, ui: &Ui, shared: &Shared) {
        let subject = self.input.subject();
        if self.need.as_ref().is_none_or(|(old, _)| *old != subject) {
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
        let sha1 = self.sha1.take();
        let Some((_, Task::Done(Ok(need)))) = &self.need else {
            return;
        };
        self.opened = None;
        self.subject = (self.input.subject(), self.data.path.clone());
        let (paths, source) = (shared.paths.clone(), self.input.source());
        self.work = Some(match need {
            Need::Check => {
                let file = (self.input.is_file && !self.data.is_empty()).then(|| self.data.path());
                Task::spawn(ui.ctx(), move || check(&paths, &source, file, sha1))
            }
            Need::Decrypt(own) => {
                let own = own.clone();
                let passphrase =
                    (own.private == PrivatePart::Encrypted).then(|| self.passphrase.take());
                let replace = self.replace;
                Task::spawn(ui.ctx(), move || {
                    decrypt(&paths, &own, passphrase.as_ref(), &source, replace, sha1)
                })
            }
        });
    }

    fn show_result(&self, ui: &mut Ui, shared: &mut Shared) {
        let Some(opened) = &self.opened else { return };
        ui.add_space(8.0);
        reports(ui, opened.reports.as_deref().unwrap_or_default());
        if let Some(problem) = &opened.system_problem {
            warning(ui, problem);
        }
        if let Some(outdated) = &opened.outdated {
            warning(ui, &outdated.to_string());
        }
        if opened.is_unprotected {
            warning(ui, NO_PROTECTION);
        }
        if let Some(file) = &opened.file {
            ui.label(format!("Saved as {}.", file.display()));
        }
        if let Some(text) = &opened.text {
            output_box(ui, "Contents of the message", text, shared);
        }
    }
}
