//! Signing and encrypting.

use super::fields::{CertificateField, label, warning};
use crate::gui::pages::Shared;
use crate::gui::pages::parts::{FileField, Input, Source, Subject, collect, output_box};
use crate::gui::widgets::{item_title, primary_button, working};
use crate::gui::worker::Task;
use crate::messages::{printable_lines, with_extension, write_file};
use crate::smime::{
    NO_PROTECTION, Stored, encrypt, extension, recipient, record_protected, sign, signer,
};
use anyhow::{Context as _, Result};
use egui::Ui;
use km_platform::fs::Access;
use km_platform::paths::Paths;
use km_x509::cms::{Cipher, Placement, Recipient, mail::Format};
use secrecy::SecretString;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

enum Output {
    Text(String),
    File(PathBuf),
}

struct Created {
    output: Output,
    /// What the user should know about each recipient.
    warnings: Vec<(String, Vec<String>)>,
}

/// Everything that a protected text depends on, apart from the text itself.
#[derive(Default, PartialEq, Eq)]
struct Question {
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
    asked: (Subject, Question),
    text: Option<String>,
    /// What the user should know about each chosen recipient.
    checks: BTreeMap<String, Task<Result<Vec<String>, String>>>,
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
            warnings.push((name.clone(), about));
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

    /// Checks the recipients again, since others may be trusted now.
    pub fn refresh(&mut self) {
        self.checks.clear();
    }

    /// Takes the result of work that has ended.
    pub fn collect(&mut self, shared: &mut Shared) {
        if let Some(created) = collect(&mut self.work, shared) {
            // The newest state counts.
            let newest = created.warnings.into_iter();
            self.checks
                .extend(newest.map(|(name, about)| (name, Task::Done(Ok(about)))));
            match created.output {
                Output::Text(text) => self.text = Some(text),
                Output::File(path) => {
                    let text = format!("Saved the result as {}.", path.display());
                    shared.notices.success(text);
                }
            }
        }
    }

    pub fn show(&mut self, ui: &mut Ui, certificates: &[Stored], shared: &mut Shared) {
        self.input.show(ui, "Text or file to protect", shared);
        let own: Vec<_> = certificates.iter().filter(|c| c.can_sign()).collect();
        self.signer
            .show_choice(ui, "Sign with", &own, Some("Do not sign"));
        let unlocked = self
            .signer
            .show_passphrase(ui, "Password of the signing key");
        self.show_recipients(ui, certificates, shared);
        self.show_checks(ui, &shared.paths);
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
        let signs = self.signer.chosen.is_some();
        let action = match (signs, encrypts) {
            (true, true) => "Sign and encrypt",
            (_, true) => "Encrypt",
            _ => "Sign",
        };
        let ready =
            (signs || encrypts) && unlocked && !self.input.is_empty() && self.work.is_none();
        ui.horizontal_wrapped(|ui| {
            if primary_button(ui, action, ready) {
                self.start(ui, shared);
            }
            if self.work.is_some() {
                working(ui, "Creating the message");
            }
        });
        if self.text.is_some()
            && !(self.input.is_about(&self.asked.0) && self.asked.1 == self.question())
        {
            // The text would seem to be for the new recipients.
            self.text = None;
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
            item_title(ui, "Encrypt for");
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

    /// Tells what the user should know about the recipients before encrypting. The
    /// check reads files, so it runs in the background.
    fn show_checks(&mut self, ui: &mut Ui, paths: &Paths) {
        let chosen = self.all_recipients();
        self.checks.retain(|name, _| chosen.contains(name));
        for name in chosen {
            let check = self.checks.entry(name.clone()).or_insert_with(|| {
                let paths = paths.clone();
                Task::spawn(ui.ctx(), move || match recipient(&paths, &name) {
                    Ok((_, warnings)) => Ok(warnings),
                    Err(error) => Err(format!("{error:#}")),
                })
            });
            check.poll();
            match check {
                Task::Running(_) => {
                    working(ui, "Checking the certificates");
                }
                Task::Done(Ok(warnings)) => warnings.iter().for_each(|text| warning(ui, text)),
                Task::Done(Err(error)) => warning(ui, &printable_lines(error)),
                Task::Failed => warning(ui, "A certificate could not be checked."),
            }
        }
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
            signer: self.signer.chosen.clone(),
            recipients: self.all_recipients(),
            for_old_software: self.for_old_software,
            as_mail: self.as_mail,
        }
    }

    fn start(&mut self, ui: &Ui, shared: &Shared) {
        self.text = None;
        self.asked = (self.input.subject(), self.question());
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
        self.work = Some(Task::action(ui.ctx(), move || job.run()));
    }
}

/// Whether a stored certificate has a key that others can encrypt for.
fn can_receive(stored: &Stored) -> bool {
    !stored.certificate.is_authority && Recipient::new(stored.certificate.clone()).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::pages::Page;
    use crate::gui::pages::testing::{open, wait};
    use crate::smime::{store, trust};
    use egui_kittest::kittest::Queryable;
    use km_core::activity::Log;
    use km_core::algorithm::CertAlgorithm;
    use km_x509::chain::Certificate;
    use km_x509::issue::{Template, Usage, now};
    use km_x509::manage::{NewKey, create_certificate};

    /// Makes a certificate that signs itself, and its key.
    fn certify(paths: &Paths, name: &str) {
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
        create_certificate(&store(paths), &key, None, &template).unwrap();
    }

    #[test]
    fn recipients_are_judged_before_encrypting() {
        let dir = tempfile::tempdir().unwrap();
        let theirs = Paths::below(&dir.path().join("theirs"));
        let paths = Paths::below(&dir.path().join("own"));
        certify(&theirs, "eve");
        certify(&paths, "alice");
        let chain = store(&theirs).get("eve").unwrap().chain;
        store(&paths).add("eve", &chain, None, None).unwrap();

        let mut harness = open(Page::Smime, paths.clone());
        wait(&mut harness, |h| {
            h.query_by_label_contains("eve (").is_some()
        });
        let doubt = "No authority that you trust vouches for the certificate of eve@example.org";
        harness.get_by_label_contains("alice (").click();
        wait(&mut harness, |h| {
            h.query_by_label_contains("key of alice@example.org")
                .is_some()
        });
        assert!(harness.query_by_label_contains(doubt).is_none());
        harness.get_by_label_contains("eve (").click();
        wait(&mut harness, |h| h.query_by_label_contains(doubt).is_some());
        assert!(harness.state().smime.create.work.is_none());

        // Not any more once the user trusts it.
        let certificate = Certificate::read_all(chain.as_bytes()).unwrap().remove(0);
        trust(&paths, &certificate).unwrap();
        harness.state_mut().opened(Page::Smime);
        wait(&mut harness, |h| {
            h.query_by_label_contains("key of eve@example.org")
                .is_some()
        });
        assert!(harness.query_by_label_contains(doubt).is_none());
    }

    #[test]
    fn a_message_disappears_when_the_recipients_change() {
        // What the checks tell moves the button, so a click before that could miss.
        let is_checked = |h: &egui_kittest::Harness<'_, crate::gui::pages::Pages>| {
            let mut checks = h.state().smime.create.checks.values();
            checks.all(|check| matches!(check, Task::Done(_)))
        };
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        certify(&paths, "alice");
        certify(&paths, "bob");
        let mut harness = open(Page::Smime, paths.clone());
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
        wait(&mut harness, is_checked);
        harness.get_by_label("Encrypt").click();
        wait(&mut harness, |h| h.state().smime.create.text.is_some());

        harness.get_by_label_contains("bob (").click();
        harness.run_steps(3);
        assert!(harness.state().smime.create.text.is_none());

        // Everyone is in one entry, as on the command line.
        wait(&mut harness, is_checked);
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
