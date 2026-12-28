//! Signing and encrypting.

use super::fields::{CertificateField, label, warning};
use crate::activity;
use crate::gui::pages::Shared;
use crate::gui::pages::parts::{FileField, Input, Source, collect, output_box};
use crate::gui::widgets::primary_button;
use crate::gui::worker::Task;
use crate::messages::{with_extension, write_file};
use crate::smime::{NO_PROTECTION, Stored, encrypt, extension, recipient, sign, signer};
use anyhow::{Context as _, Result};
use egui::Ui;
use km_platform::fs::Access;
use km_platform::paths::Paths;
use km_x509::cms::{Cipher, Placement, Recipient, mail::Format};
use secrecy::SecretString;
use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

enum Output {
    Text(String),
    File(PathBuf),
}

struct Created {
    output: Output,
    warnings: Vec<String>,
}

#[derive(Default)]
pub struct Create {
    input: Input,
    signer: CertificateField,
    /// Names of stored certificates.
    recipients: BTreeSet<String>,
    other: FileField,
    for_old_software: bool,
    as_mail: bool,
    replace: bool,
    work: Option<Task<Result<Created>>>,
    text: Option<String>,
    warnings: Vec<String>,
}

struct Job {
    paths: Paths,
    source: Source,
    signer: Option<(String, Option<SecretString>)>,
    recipients: Vec<String>,
    cipher: Cipher,
    as_mail: bool,
    replace: bool,
}

impl Job {
    fn run(self) -> Result<Created> {
        let mut warnings = Vec::new();
        let mut recipients = Vec::new();
        for name in &self.recipients {
            let (recipient, about) = recipient(&self.paths, name)?;
            recipients.push(recipient);
            warnings.extend(about);
        }
        let signer = match &self.signer {
            Some((name, passphrase)) => Some(signer(&self.paths, name, passphrase.as_ref())?),
            None => None,
        };
        let format = match (&self.source, self.as_mail) {
            (_, true) => Format::Mail,
            (Source::Text(_), false) => Format::Pem,
            (Source::File(_), false) => Format::Der,
        };
        let data = match &self.source {
            Source::Text(text) => Zeroizing::new(text.as_bytes().to_vec()),
            Source::File(file) => Zeroizing::new(
                std::fs::read(file).with_context(|| format!("cannot read {}", file.display()))?,
            ),
        };
        let is_text = matches!(self.source, Source::Text(_));
        // Text without a file would be lost if it were not in the message.
        let placement = if is_text && !self.as_mail {
            Placement::Attached
        } else {
            Placement::Detached
        };
        let message = match (&recipients[..], &signer) {
            ([], Some(signer)) => sign(signer, &data, placement, format)?,
            _ => encrypt(&recipients, signer.as_ref(), &data, self.cipher, format)?,
        };
        let is_detached = recipients.is_empty() && placement == Placement::Detached;
        let output = match &self.source {
            Source::Text(_) => Output::Text(String::from_utf8(message)?),
            Source::File(file) => {
                let path = with_extension(file, extension(format, is_detached));
                self.save(&path, &message)?;
                Output::File(path)
            }
        };
        self.record(&recipients);
        Ok(Created { output, warnings })
    }

    fn save(&self, path: &Path, message: &[u8]) -> Result<()> {
        write_file(path, self.replace, Access::Default, |output| {
            Ok(output.write_all(message)?)
        })
    }

    fn record(&self, recipients: &[Recipient]) {
        if let Some((name, _)) = &self.signer {
            activity::record(&self.paths, "Signed with a certificate", name);
        }
        for recipient in recipients {
            let name = &recipient.certificate().name;
            activity::record(
                &self.paths,
                "Encrypted for the owner of a certificate",
                name,
            );
        }
    }
}

impl Create {
    pub fn choose(&mut self, path: &Path) {
        self.input.choose(path);
    }

    pub fn show(&mut self, ui: &mut Ui, certificates: &[Stored], shared: &mut Shared) {
        if let Some(created) = collect(&mut self.work, shared) {
            self.warnings = created.warnings;
            match created.output {
                Output::Text(text) => self.text = Some(text),
                Output::File(path) => {
                    let text = format!("Saved the result as {}.", path.display());
                    shared.notices.success(text);
                }
            }
        }
        self.input.show(ui, "Text or file to protect", shared);
        let own: Vec<_> = certificates.iter().filter(|c| c.can_sign()).collect();
        self.signer
            .show_choice(ui, "Sign with", &own, Some("Do not sign"));
        let unlocked = self
            .signer
            .show_passphrase(ui, "Passphrase of the signing key");
        self.show_recipients(ui, certificates, shared);
        let encrypts = !self.recipients.is_empty() || !self.other.is_empty();
        if encrypts {
            let text = "For software that knows nothing newer than AES-CBC";
            ui.checkbox(&mut self.for_old_software, text);
            if self.for_old_software {
                warning(ui, NO_PROTECTION);
            }
        }
        ui.checkbox(&mut self.as_mail, "Make a mail out of it");
        if self.input.is_file {
            let text = "Replace the result file if there is one";
            ui.checkbox(&mut self.replace, text);
        }
        ui.add_space(4.0);
        let signs = self.signer.chosen.is_some();
        let action = match (signs, encrypts) {
            (true, true) => "Sign and encrypt",
            (_, true) => "Encrypt",
            _ => "Sign",
        };
        let ready =
            (signs || encrypts) && unlocked && !self.input.is_empty() && self.work.is_none();
        ui.horizontal(|ui| {
            if primary_button(ui, action, ready) {
                self.start(ui, shared);
            }
            if self.work.is_some() {
                ui.spinner();
            }
        });
        for text in &self.warnings {
            warning(ui, text);
        }
        if let Some(text) = &self.text {
            output_box(ui, "Protected message", text, shared);
        }
    }

    fn show_recipients(&mut self, ui: &mut Ui, certificates: &[Stored], shared: &Shared) {
        // Certificates that disappeared must not count.
        self.recipients
            .retain(|name| certificates.iter().any(|c| c.name == *name));
        let suitable: Vec<_> = certificates.iter().filter(|c| can_receive(c)).collect();
        if !suitable.is_empty() {
            ui.label("Encrypt for");
        }
        for stored in &suitable {
            let mut chosen = self.recipients.contains(&stored.name);
            if ui.checkbox(&mut chosen, label(stored)).changed() {
                if chosen {
                    self.recipients.insert(stored.name.clone());
                } else {
                    self.recipients.remove(&stored.name);
                }
            }
        }
        let hint = "Certificate that the person sent you";
        self.other
            .show(ui, "Certificate file of a recipient", hint, shared);
    }

    fn start(&mut self, ui: &Ui, shared: &Shared) {
        self.text = None;
        self.warnings.clear();
        let mut recipients: Vec<_> = self.recipients.iter().cloned().collect();
        if !self.other.is_empty() {
            recipients.push(self.other.path().display().to_string());
        }
        let passphrase = self.signer.take_passphrase();
        let job = Job {
            paths: shared.paths.clone(),
            source: self.input.source(),
            signer: self.signer.chosen.clone().map(|name| (name, passphrase)),
            recipients,
            cipher: if self.for_old_software {
                Cipher::Older
            } else {
                Cipher::Authenticated
            },
            as_mail: self.as_mail,
            replace: self.replace,
        };
        self.work = Some(Task::spawn(ui.ctx(), move || job.run()));
    }
}

/// Whether a stored certificate has a key that others can encrypt for.
fn can_receive(stored: &Stored) -> bool {
    !stored.certificate.is_authority && Recipient::new(stored.certificate.clone()).is_ok()
}
