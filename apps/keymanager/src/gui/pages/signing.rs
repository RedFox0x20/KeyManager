//! Making and checking signatures.

use super::parts::{
    FileField, Finding, Input, KeyList, Keys, SignerField, SigningKey, Source, Subject, collect,
    outdated_notes, output_box, reports,
};
use super::smime::WeakChoice;
use super::{Page, Shared};
use crate::activity::record;
use crate::cards;
use crate::gui::card_pin::Unlock;
use crate::gui::commands::Intent;
use crate::gui::widgets::{
    card, columns, page_header, primary_button, scroll_to_card, section_gap, working,
};
use crate::gui::worker::Task;
use crate::messages::{
    DEFAULT_NAMESPACE, KnownKeys, Report, with_extension, without_extension, write_file,
};
use crate::{outdated_pgp, through_gnupg};
use anyhow::{Context as _, Result, bail};
use egui::Ui;
use km_core::outdated::Outdated;
use km_pgp::gnupg::{Form, GnupgKey};
use km_pgp::message::{self, Kind, Sealed, detect};
use km_platform::fs::Access;
use km_platform::paths::Paths;
use km_ssh::signature as ssh_signature;
use km_x509::weak::Weak;
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};

enum Signed {
    Text(String),
    File(PathBuf),
}

struct Verified {
    reports: Vec<Report>,
    /// The signed text, if it came together with the signature.
    text: Option<String>,
}

/// Names the text that came with a signature. A wrong signature says nothing
/// about what was signed.
fn text_label(reports: &[Report]) -> &'static str {
    if reports.iter().any(|report| report.intact) {
        "This is what was signed"
    } else {
        "Text of the message"
    }
}

const SIGN: &str = "Sign";
const CHECK: &str = "Check a signature";

#[derive(Default)]
pub struct Signing {
    keys: KeyList,
    input: Input,
    signer: SignerField,
    replace: bool,
    work: Option<Task<Result<Signed>>>,
    /// What the signed text is the answer to.
    asked: (Subject, Option<SigningKey>),
    signed: Option<String>,
    check: Input,
    data: FileField,
    checking: Option<Task<Result<Verified>>>,
    /// What is or was checked: the signature, and the path of the signed file.
    checked: (Subject, String),
    verified: Finding<Verified>,
    weak: WeakChoice,
}

/// Signs text or a file. The signature of a file goes to a file next to it.
fn sign(
    paths: &Paths,
    key: &SigningKey,
    unlock: Unlock,
    source: &Source,
    replace: bool,
) -> Result<Signed> {
    let save = |file: &Path, extension, signature: String| {
        let path = with_extension(file, extension);
        write_file(&path, replace, Access::Default, |output| {
            Ok(output.write_all(signature.as_bytes())?)
        })?;
        Ok(Signed::File(path))
    };
    let open = |file: &Path| {
        let opened = File::open(file).with_context(|| format!("cannot read {}", file.display()))?;
        anyhow::Ok(BufReader::new(opened))
    };
    match key {
        SigningKey::Ssh(name) => {
            let key =
                km_ssh::store::KeyStore::new(paths.ssh()).load(name, unlock.passphrase.as_ref())?;
            let sign = |data: &mut dyn std::io::Read| {
                cards::sign_ssh(&key, DEFAULT_NAMESPACE, data, cards::window_prompts)
            };
            match source {
                Source::Text(text) => Ok(Signed::Text(sign(&mut text.as_bytes())?)),
                Source::File(file) => save(file, "sig", sign(&mut open(file)?)?),
            }
        }
        SigningKey::Pgp(id) => {
            let signer = unlock.signer(paths, id)?;
            match source {
                Source::Text(text) => Ok(Signed::Text(message::sign_text(&signer, text)?)),
                Source::File(file) => save(file, "asc", message::sign(&signer, open(file)?)?),
            }
        }
    }
}

/// Like [`sign`], with a key that only GnuPG has.
fn sign_with_gnupg(
    paths: &Paths,
    key: &GnupgKey,
    unlock: &Unlock,
    source: &Source,
    replace: bool,
) -> Result<Signed> {
    let gnupg = through_gnupg::required(paths)?;
    let passphrase = unlock.passphrase.as_ref();
    let sign =
        |form, data: &mut (dyn Read + Send)| gnupg.sign(&key.fingerprint, form, passphrase, data);
    match source {
        Source::Text(text) => {
            let signed = sign(Form::ClearText, &mut text.as_bytes())?;
            Ok(Signed::Text(signed))
        }
        Source::File(file) => {
            let mut data =
                File::open(file).with_context(|| format!("cannot read {}", file.display()))?;
            let signature = sign(Form::Separate, &mut data)?;
            let path = with_extension(file, "asc");
            write_file(&path, replace, Access::Default, |output| {
                Ok(output.write_all(signature.as_bytes())?)
            })?;
            Ok(Signed::File(path))
        }
    }
}

/// Checks a text or file that contains its signature.
fn verify_enveloped(known: &KnownKeys, data: &[u8]) -> Result<Verified> {
    match detect(data) {
        Some(Kind::SignedText) => {
            let (reports, text) = known.verify_text(std::str::from_utf8(data)?)?;
            Ok(Verified {
                reports,
                text: Some(text),
            })
        }
        Some(Kind::Message) => {
            if Sealed::read(data)?.is_encrypted() {
                bail!("This message is encrypted. Open it on the page Encrypt & decrypt.");
            }
            let mut text = Vec::new();
            let reports = known.open_signed(data, &mut text)?;
            Ok(Verified {
                reports,
                text: String::from_utf8(text).ok(),
            })
        }
        Some(Kind::Signature) => {
            bail!("This is a signature without the signed data. Choose both files under File.")
        }
        _ if ssh_signature::is_signature(data) => {
            bail!("SSH signatures do not contain the signed data. Choose both files under File.")
        }
        _ => bail!("There is no signature that this program can read."),
    }
}

fn verify(paths: &Paths, source: &Source, data: Option<PathBuf>, sha1: bool) -> Result<Verified> {
    let known = KnownKeys::load(paths, None)?.accept_sha1(sha1);
    let file = match source {
        Source::Text(text) => return verify_enveloped(&known, text.trim_start().as_bytes()),
        Source::File(file) => file,
    };
    let signature =
        std::fs::read(file).with_context(|| format!("cannot read {}", file.display()))?;
    if matches!(
        detect(&signature),
        Some(Kind::SignedText | Kind::Message | Kind::Key)
    ) {
        return verify_enveloped(&known, &signature);
    }
    let data = data
        .or_else(|| without_extension(file))
        .context("Choose the signed file.")?;
    let reports = known
        .verify(&signature, DEFAULT_NAMESPACE, || {
            File::open(&data).map(BufReader::new)
        })
        .with_context(|| format!("cannot check {}", data.display()))?;
    Ok(Verified {
        reports,
        text: None,
    })
}

/// What is outdated about the chosen key.
fn outdated(keys: &Keys, signer: &SignerField) -> Vec<Outdated> {
    if let Some(key) = &signer.in_gnupg {
        return through_gnupg::outdated(key);
    }
    let Some(SigningKey::Pgp(id)) = &signer.chosen else {
        return Vec::new();
    };
    let key = keys.pgp.iter().find(|key| key.info.fingerprint == *id);
    key.map_or_default(outdated_pgp::of_key)
}

impl Signing {
    /// Called when the page opens, since keys may have changed.
    pub fn refresh(&mut self) {
        self.keys.refresh();
        self.verified.page_opened();
    }

    /// Takes the results of work that has ended.
    pub fn collect(&mut self, shared: &mut Shared) {
        match collect(&mut self.work, shared) {
            Some(Signed::Text(text)) => self.signed = Some(text),
            Some(Signed::File(path)) => {
                let text = format!("Saved the signature as {}.", path.display());
                shared.notices.success(text);
            }
            None => {}
        }
        if let Some(verified) = collect(&mut self.checking, shared) {
            self.verified.set(verified);
        }
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(
            ui,
            "Sign & verify",
            "Prove where a text or file comes from.",
        );
        if let Some(request) = shared.take_request(Page::Signing) {
            let checks = request.intent == Intent::Verify;
            scroll_to_card(ui, if checks { CHECK } else { SIGN });
            if let Some(path) = request.file {
                if checks {
                    self.check.choose(&path);
                    self.data.path.clear();
                } else {
                    self.input.choose(&path);
                }
            }
        }
        columns(ui, 2, 380.0, |ui, index| {
            if index == 0 {
                card(ui, SIGN, |ui| self.sign_card(ui, shared));
            } else {
                card(ui, CHECK, |ui| self.check_card(ui, shared));
            }
        });
    }

    fn sign_card(&mut self, ui: &mut Ui, shared: &mut Shared) {
        self.input.show(ui, "Text or file to sign", shared);
        let Some(keys) = self.keys.show(ui, &shared.paths) else {
            return;
        };
        self.signer.with_gnupg = true;
        let ready = self.signer.show(ui, &keys, None, true);
        outdated_notes(ui, outdated(&keys, &self.signer));
        if self.input.is_file {
            let text = "Replace the signature file if there is one";
            ui.checkbox(&mut self.replace, text);
        }
        let ready = ready && !self.input.is_empty() && self.work.is_none();
        ui.horizontal_wrapped(|ui| {
            if primary_button(ui, "Sign", ready)
                && let Some(key) = self.signer.chosen.clone()
            {
                self.signed = None;
                self.asked = (self.input.subject(), Some(key.clone()));
                let paths = shared.paths.clone();
                let unlock = self.signer.take_unlock(ui.ctx());
                let (source, replace) = (self.input.source(), self.replace);
                let in_gnupg = self.signer.in_gnupg.clone();
                self.work = Some(Task::action(ui.ctx(), move || {
                    let signed = match in_gnupg {
                        Some(key) => sign_with_gnupg(&paths, &key, &unlock, &source, replace)?,
                        None => sign(&paths, &key, unlock, &source, replace)?,
                    };
                    record(&paths, "Signed", &source.describe());
                    Ok(signed)
                }));
            }
            if self.work.is_some() {
                working(ui, "Signing");
                self.signer.card.light.show(ui);
            }
        });
        let (subject, signer) = &self.asked;
        if self.signed.is_some() && !(self.input.is_about(subject) && *signer == self.signer.chosen)
        {
            // The signature would seem to be for the new text, or by the new key.
            self.signed = None;
        }
        if let Some(text) = &self.signed {
            output_box(ui, "Signed", text, shared);
        }
    }

    fn check_card(&mut self, ui: &mut Ui, shared: &mut Shared) {
        self.check.show(ui, "Signed text or signature file", shared);
        if self.check.is_file {
            let usual = without_extension(&self.check.file.path());
            let usual = usual.map(|path| path.display().to_string());
            let hint = usual.unwrap_or_else(|| "Not needed if the signature is inside".to_owned());
            self.data.show(ui, "Signed file", &hint, shared);
        }
        if !(self.check.is_about(&self.checked.0) && self.data.path == self.checked.1) {
            // The result would seem to be about the new choice.
            self.checking = None;
            self.verified.clear();
            self.weak = WeakChoice::default();
        }
        let ready = !self.check.is_empty() && self.checking.is_none();
        ui.horizontal_wrapped(|ui| {
            if primary_button(ui, "Check", ready) {
                self.verified.clear();
                self.checked = (self.check.subject(), self.data.path.clone());
                let paths = shared.paths.clone();
                let source = self.check.source();
                let data = (!self.data.is_empty()).then(|| self.data.path());
                let sha1 = self.weak.take().sha1;
                let work = move || verify(&paths, &source, data, sha1);
                self.checking = Some(Task::spawn(ui.ctx(), work));
            }
            if self.checking.is_some() {
                working(ui, "Checking the signature");
            }
        });
        if self.verified.get().is_some() {
            section_gap(ui);
        }
        if let Some(verified) = self.verified.show(ui) {
            reports(ui, &verified.reports);
            if verified.reports.iter().any(|report| report.needs_sha1) {
                self.weak.show(ui, Weak::SHA1);
            }
            if let Some(text) = &verified.text {
                output_box(ui, text_label(&verified.reports), text, shared);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::text_label;
    use crate::gui::pages::Page;
    use crate::gui::pages::testing::{open, wait};
    use crate::messages::{Outcome, Report, Standing};
    use egui_kittest::kittest::Queryable;
    use km_core::algorithm::PgpProfile;
    use km_pgp::store::KeyStore;
    use km_platform::paths::Paths;

    #[test]
    fn only_an_intact_signature_tells_what_was_signed() {
        let report = |intact| Report {
            outcome: Outcome::Invalid,
            trust: Standing::Unknown,
            summary: String::new(),
            key: None,
            created: None,
            intact,
            by_gnupg: false,
            needs_sha1: false,
            warnings: Vec::new(),
        };
        assert_eq!(text_label(&[report(true)]), "This is what was signed");
        assert_eq!(text_label(&[report(false)]), "Text of the message");
        assert_eq!(text_label(&[]), "Text of the message");
    }

    #[test]
    fn results_are_noticed_while_another_page_is_open() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let store = KeyStore::new(paths.openpgp());
        let profile = PgpProfile::GnupgCompatible;
        store.generate(profile, "Me", None, None).unwrap();
        let file = dir.path().join("letter");
        std::fs::write(&file, "hello").unwrap();
        let mut harness = open(Page::Signing, paths);
        harness.state_mut().signing.input.choose(&file);
        wait(&mut harness, |h| h.state().signing.signer.chosen.is_some());
        let button = egui::Role::Button;
        harness.get_by_role_and_label(button, "Sign").click();
        harness.step();
        let pages = harness.state_mut();
        assert!(pages.signing.work.is_some());
        // The page is not shown any more.
        let has_ended = (0..500).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(10));
            pages.collect();
            pages.signing.work.is_none()
        });
        assert!(has_ended);
        harness.run_steps(3);
        assert!(
            harness
                .query_by_label_contains("Saved the signature")
                .is_some()
        );
    }

    #[test]
    fn signed_text_disappears_when_the_text_changes() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let store = KeyStore::new(paths.openpgp());
        let profile = PgpProfile::GnupgCompatible;
        store.generate(profile, "Me", None, None).unwrap();
        let mut harness = open(Page::Signing, paths);
        harness.state_mut().signing.input.text.push_str("hello");
        let button = egui::Role::Button;
        wait(&mut harness, |h| h.state().signing.signer.chosen.is_some());
        harness.get_by_role_and_label(button, "Sign").click();
        wait(&mut harness, |h| h.state().signing.signed.is_some());
        harness.state_mut().signing.input.text.push('!');
        harness.run_steps(3);
        assert!(harness.state().signing.signed.is_none());
    }
}
