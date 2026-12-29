//! Signing and encrypting.

use super::fields::{CertificateField, label, warning};
use crate::gui::pages::Shared;
use crate::gui::pages::parts::{FileField, Input, Source, Subject, collect, output_box};
use crate::gui::widgets::primary_button;
use crate::gui::worker::Task;
use crate::messages::{with_extension, write_file};
use crate::smime::{
    NO_PROTECTION, Stored, encrypt, extension, recipient, record_protected, sign, signer,
};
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

/// Everything that a protected text depends on.
#[derive(Default, PartialEq, Eq)]
struct Question {
    input: Subject,
    signer: Option<String>,
    recipients: Vec<String>,
    for_old_software: bool,
    as_mail: bool,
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
    /// What the text is the answer to.
    asked: Question,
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
        let signer = self.signer.as_ref().map(|(name, _)| name.as_str());
        record_protected(&self.paths, signer, &recipients);
        Ok(Created { output, warnings })
    }

    fn save(&self, path: &Path, message: &[u8]) -> Result<()> {
        write_file(path, self.replace, Access::Default, |output| {
            Ok(output.write_all(message)?)
        })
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
        if self.text.is_some() && self.asked != self.question() {
            // The text would seem to be for the new recipients.
            self.text = None;
            self.warnings.clear();
        }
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

    /// Names of stored certificates, and the file.
    fn all_recipients(&self) -> Vec<String> {
        let mut recipients: Vec<_> = self.recipients.iter().cloned().collect();
        if !self.other.is_empty() {
            let file = self.other.path();
            // The name of a file alone could be that of a stored certificate.
            let file = std::path::absolute(&file).unwrap_or(file);
            recipients.push(file.display().to_string());
        }
        recipients
    }

    fn question(&self) -> Question {
        Question {
            input: self.input.subject(),
            signer: self.signer.chosen.clone(),
            recipients: self.all_recipients(),
            for_old_software: self.for_old_software,
            as_mail: self.as_mail,
        }
    }

    fn start(&mut self, ui: &Ui, shared: &Shared) {
        self.text = None;
        self.warnings.clear();
        self.asked = self.question();
        let passphrase = self.signer.take_passphrase();
        let job = Job {
            paths: shared.paths.clone(),
            source: self.input.source(),
            signer: self.signer.chosen.clone().map(|name| (name, passphrase)),
            recipients: self.all_recipients(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::pages::{Page, Pages};
    use crate::smime::store;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use km_core::activity::Log;
    use km_core::algorithm::CertAlgorithm;
    use km_core::settings::Settings;
    use km_x509::issue::{Template, Usage, now};
    use km_x509::manage::{NewKey, create_certificate};

    fn wait(harness: &mut Harness<'_, Pages>, done: impl Fn(&Harness<'_, Pages>) -> bool) {
        for _ in 0..1000 {
            harness.run_steps(1);
            if done(harness) {
                harness.run_steps(3);
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("this did not happen in time");
    }

    #[test]
    fn a_message_disappears_when_the_recipients_change() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        for name in ["alice", "bob"] {
            let key = NewKey {
                name,
                algorithm: CertAlgorithm::EcdsaP256,
                passphrase: None,
            };
            let template = Template {
                names: vec![format!("{name}@example.org").parse().unwrap()],
                usages: vec![Usage::Email],
                not_after: now() + 86_400,
                ..Template::default()
            };
            create_certificate(&store(&paths), &key, None, &template).unwrap();
        }
        let mut harness = Harness::builder()
            .with_size([1100.0, 2000.0])
            .with_max_steps(200)
            .with_context_setup(crate::gui::theme::install_fonts)
            .build_ui_state(
                |ui, pages: &mut Pages| pages.show(ui, Page::Smime),
                Pages::new(paths.clone(), Settings::default()),
            );
        wait(&mut harness, |h| {
            h.query_by_label_contains("bob (").is_some()
        });
        harness
            .state_mut()
            .smime
            .create
            .input
            .text
            .push_str("hello");
        harness.get_by_label_contains("alice (").click();
        harness.run_steps(3);
        harness.get_by_label("Encrypt").click();
        wait(&mut harness, |h| h.state().smime.create.text.is_some());
        assert_ne!(harness.state().smime.create.warnings.len(), 0);

        harness.get_by_label_contains("bob (").click();
        harness.run_steps(3);
        assert!(harness.state().smime.create.text.is_none());
        assert_eq!(harness.state().smime.create.warnings.len(), 0);

        // Everyone is in one entry, as on the command line.
        harness.get_by_label("Encrypt").click();
        wait(&mut harness, |h| h.state().smime.create.text.is_some());
        let entries = Log::new(paths.activity_log()).entries().unwrap();
        let subjects: Vec<_> = entries.iter().map(|entry| entry.subject.as_str()).collect();
        let both = "alice@example.org, bob@example.org";
        assert!(
            subjects.contains(&both) && subjects.len() == 2,
            "{subjects:?}"
        );
    }

    #[test]
    fn the_file_of_a_recipient_is_never_a_stored_name() {
        let mut create = Create::default();
        create.other.path = "bob".to_owned();
        let [file] = &create.all_recipients()[..] else {
            panic!("there must be one recipient");
        };
        assert!(Path::new(file).is_absolute(), "{file}");
    }
}
