//! Encrypting for people or with a password, and decrypting.

use super::parts::{
    Finding, Input, KeyList, Keys, SignerField, SigningKey, Source, Subject, collect,
    gnupg_passphrase, outdated_notes, output_box, recipient_box, reports, secret_box,
    unverified_notes,
};
use super::{Page, Shared};
use crate::activity::record;
use crate::agent_keys::InAgent;
use crate::cards::{self, OnCard};
use crate::contacts::{Advice, open_book};
use crate::gui::card_pin::{CardPin, Unlock};
use crate::gui::commands::Intent;
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    SecretInput, callout, card, columns, description, field_width, labelled, page_header,
    primary_button, scroll_to_card, search_field, section_gap, strength_badge, working,
};
use crate::gui::worker::Task;
use crate::messages::{
    KnownKeys, Report, forged, keys_for, printable, with_extension, without_extension, write_file,
};
use crate::{outdated_pgp, through_gnupg};
use anyhow::{Context as _, Result, bail};
use egui::Ui;
use km_core::algorithm::Strength;
use km_pgp::PublicKey;
use km_pgp::gnupg::GnupgKey;
use km_pgp::info::{Status, is_elgamal, now};
use km_pgp::message::{self, MessageError, Options, Recipient, Sealed};
use km_pgp::store::{KeyEntry, KeyStore, SecretPart};
use km_platform::fs::Access;
use km_platform::paths::Paths;
use secrecy::SecretString;
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufReader, Write};
use std::path::PathBuf;
use zeroize::Zeroizing;

const ENCRYPT: &str = "Encrypt";
const DECRYPT: &str = "Decrypt";
/// What to know before combining a password with recipients.
const NOT_ONLY_PASSWORD: &str = "The chosen people can open it with their keys, without the \
    password. If everybody shall need the password, choose nobody.";

enum Output {
    Text(Zeroizing<String>),
    File(PathBuf),
}

struct Decrypted {
    output: Output,
    reports: Vec<Report>,
}

/// A key that may open a message, and the card that holds it.
struct Candidate {
    entry: KeyEntry,
    place: Option<OnCard>,
    /// Whether the agent opens the message without the passphrase.
    in_agent: bool,
}

/// What a message needs to be opened.
enum Need {
    /// One of these keys; several if the message does not say which one.
    Key(Vec<Candidate>),
    /// This key, which only GnuPG has.
    Gnupg(GnupgKey),
    Password,
}

struct Found {
    need: Need,
    /// Whether the password of the message opens it too, or instead.
    takes_password: bool,
}

/// Everything that an encrypted text depends on, apart from the text itself.
#[derive(Default, PartialEq, Eq)]
struct Question {
    recipients: BTreeSet<String>,
    with_password: bool,
    /// Whether another password was typed since. The used one is forgotten.
    has_password: bool,
    for_gnupg: bool,
    signer: Option<SigningKey>,
}

#[derive(Default)]
// Each one is a checkbox, and every combination is valid.
#[expect(clippy::struct_excessive_bools, reason = "independent choices")]
pub struct Encryption {
    keys: KeyList,
    input: Input,
    recipients: BTreeSet<String>,
    search: String,
    with_password: bool,
    password: SecretInput,
    repeat: SecretInput,
    for_gnupg: bool,
    signer: SignerField,
    replace: bool,
    encrypting: Option<Task<Result<Output>>>,
    /// What the encrypted text is the answer to.
    asked: (Subject, Question),
    encrypted: Option<Zeroizing<String>>,
    sealed: Input,
    need: Option<(Subject, Task<Result<Found, String>>)>,
    /// Whether to open the message with its password, although a key is here.
    prefers_password: bool,
    /// Which of several keys to try.
    candidate: usize,
    secret: SecretInput,
    card: CardPin,
    replace_opened: bool,
    decrypting: Option<Task<Result<Decrypted>>>,
    /// The message that is or was decrypted.
    opened: Subject,
    decrypted: Finding<Decrypted>,
}

struct Job {
    paths: Paths,
    recipients: Vec<String>,
    password: Option<SecretString>,
    signer: Option<String>,
    /// The signing key, if only GnuPG has it.
    in_gnupg: Option<GnupgKey>,
    unlock: Unlock,
    for_gnupg: bool,
    replace: bool,
    source: Source,
}

/// Lets GnuPG sign with a key that only it has, and encrypt.
fn encrypt_with_gnupg(
    job: &Job,
    signer: &GnupgKey,
    recipients: &[Recipient],
    public_keys: &[PublicKey],
) -> Result<Output> {
    through_gnupg::check_encryption(signer.name(), recipients, job.password.is_some())?;
    let gnupg = through_gnupg::required(&job.paths)?;
    let passphrase = job.unlock.passphrase.as_ref();
    let id = &signer.fingerprint;
    match &job.source {
        Source::Text(text) => {
            let mut output = Vec::new();
            let input = text.as_bytes();
            gnupg.encrypt_signed(id, public_keys, true, passphrase, input, &mut output)?;
            Ok(Output::Text(String::from_utf8(output)?.into()))
        }
        Source::File(file) => {
            let input =
                File::open(file).with_context(|| format!("cannot read {}", file.display()))?;
            let path = with_extension(file, "pgp");
            write_file(&path, job.replace, Access::Default, |output| {
                Ok(gnupg.encrypt_signed(id, public_keys, false, passphrase, input, output)?)
            })?;
            Ok(Output::File(path))
        }
    }
}

fn encrypt(job: Job) -> Result<Output> {
    let keys = KeyStore::new(job.paths.openpgp());
    let contacts = open_book(&job.paths)?;
    let recipients = job.recipients.iter().map(|id| {
        // The user may have rejected it since the list was read.
        Advice::for_pgp(&contacts, &keys.find(id)?).note()?;
        let key = keys.public_key(id)?;
        Ok((Recipient::new(&key)?, key))
    });
    let (recipients, public_keys): (Vec<_>, Vec<_>) =
        recipients.collect::<Result<Vec<_>>>()?.into_iter().unzip();
    if let Some(key) = &job.in_gnupg {
        return encrypt_with_gnupg(&job, key, &recipients, &public_keys);
    }
    let signer = match &job.signer {
        Some(id) => Some(job.unlock.signer(&job.paths, id)?),
        None => None,
    };
    let mut options = Options {
        recipients,
        passwords: job.password.into_iter().collect(),
        signer,
        armor: false,
        for_gnupg: job.for_gnupg,
    };
    match &job.source {
        Source::Text(text) => {
            options.armor = true;
            let mut output = Vec::new();
            message::encrypt(&options, text.as_bytes(), &mut output)?;
            Ok(Output::Text(String::from_utf8(output)?.into()))
        }
        Source::File(file) => {
            let input =
                File::open(file).with_context(|| format!("cannot read {}", file.display()))?;
            let path = with_extension(file, "pgp");
            write_file(&path, job.replace, Access::Default, |output| {
                Ok(message::encrypt(&options, BufReader::new(input), output)?)
            })?;
            Ok(Output::File(path))
        }
    }
}

fn read(source: &Source) -> Result<Sealed<'_>> {
    let sealed = match source {
        Source::Text(text) => Sealed::read(text.trim_start().as_bytes())?,
        Source::File(file) => {
            let input =
                File::open(file).with_context(|| format!("cannot read {}", file.display()))?;
            Sealed::read(BufReader::new(input))?
        }
    };
    if !sealed.is_encrypted() {
        bail!("this is only signed; check it on the page Sign & verify");
    }
    Ok(sealed)
}

fn find_need(paths: &Paths, source: &Source) -> Result<Found> {
    let sealed = read(source)?;
    Ok(Found {
        need: need_of(paths, &sealed)?,
        takes_password: sealed.accepts_password(),
    })
}

fn need_of(paths: &Paths, sealed: &Sealed<'_>) -> Result<Need> {
    let store = KeyStore::new(paths.openpgp());
    let in_agent = InAgent::find(paths);
    let candidates = keys_for(sealed, &store)?.into_iter().map(|entry| {
        let place = cards::opening_card(sealed, &store, &entry)?;
        // Where the message does not say for whom it is, the agent is not asked.
        let named = store.public_key(&entry.info.fingerprint)?;
        let in_agent = in_agent.opening.contains(&entry.info.fingerprint)
            && !sealed.packets_for(&named).is_empty();
        Ok(Candidate {
            entry,
            place,
            in_agent,
        })
    });
    let candidates = candidates.collect::<Result<Vec<_>>>()?;
    if !candidates.is_empty() {
        Ok(Need::Key(candidates))
    } else if let Some(key) = through_gnupg::opener(paths, sealed)? {
        Ok(Need::Gnupg(key))
    } else if sealed.accepts_password() {
        Ok(Need::Password)
    } else {
        let missing = anyhow::anyhow!("you do not have a key that opens this message");
        Err(through_gnupg::explain_missing(missing))
    }
}

/// What opens a message.
enum With {
    Key(String),
    Gnupg,
    Password,
}

/// Lets GnuPG open a message.
fn open_with_gnupg(
    known: &KnownKeys,
    source: &Source,
    passphrase: Option<&SecretString>,
    mut output: &mut dyn Write,
) -> Result<Vec<Report>> {
    match source {
        Source::Text(text) => known.open_with_gnupg(passphrase, text.as_bytes(), &mut output),
        Source::File(file) => {
            let input =
                File::open(file).with_context(|| format!("cannot read {}", file.display()))?;
            known.open_with_gnupg(passphrase, input, &mut output)
        }
    }
}

/// Opens a message with a key, or with a password if there is no key.
fn decrypt(
    paths: &Paths,
    source: &Source,
    with: &With,
    unlock: Unlock,
    replace: bool,
) -> Result<Decrypted> {
    let known = KnownKeys::load(paths, None)?;
    let sealed = read(source)?;
    let (openers, passwords) = match with {
        With::Key(id) => (vec![unlock.opener(paths, id, &sealed)?], Vec::new()),
        With::Gnupg | With::Password => (Vec::new(), unlock.passphrase.into_iter().collect()),
    };
    let open_here = |mut output: &mut dyn Write| {
        known
            .open(sealed, &openers, &passwords, &mut output)
            .map_err(|error| match error.downcast_ref() {
                Some(MessageError::CannotOpen) if matches!(with, With::Password) => {
                    anyhow::anyhow!("the password is wrong")
                }
                _ => error,
            })
    };
    let open = |output: &mut dyn Write| -> Result<Vec<Report>> {
        let reports = match with {
            With::Gnupg => open_with_gnupg(&known, source, passwords.first(), output)?,
            With::Key(_) | With::Password => open_here(output)?,
        };
        if let Some(report) = forged(&reports) {
            bail!("{} The contents are not shown.", report.summary);
        }
        Ok(reports)
    };
    match source {
        Source::Text(_) => {
            let mut output = Zeroizing::new(Vec::new());
            let reports = open(&mut *output)?;
            let text = std::str::from_utf8(&output)
                .context("the message contains no text; save it as a file and open that")?;
            Ok(Decrypted {
                output: Output::Text(text.to_owned().into()),
                reports,
            })
        }
        Source::File(file) => {
            let path = without_extension(file).unwrap_or_else(|| with_extension(file, "decrypted"));
            let reports = write_file(&path, replace, Access::Private, |output| open(output))?;
            Ok(Decrypted {
                output: Output::File(path),
                reports,
            })
        }
    }
}

fn can_receive(key: &KeyEntry) -> bool {
    key.info.status(now()) == Status::Valid
        && key.info.subkeys.iter().any(|subkey| {
            let can_encrypt = subkey.encrypts && !is_elgamal(subkey.algorithm_number);
            can_encrypt && !subkey.revoked && subkey.expires.is_none_or(|time| time > now())
        })
}

fn choose_key(ui: &mut Ui, entries: &[Candidate], chosen: &mut usize) {
    let label = |Candidate { entry, .. }: &Candidate| {
        let id = &entry.info.fingerprint;
        format!(
            "{} ({})",
            printable(entry.info.name()),
            &id[..id.len().min(8)]
        )
    };
    labelled(ui, "Decrypt with", |ui| {
        let field = egui::ComboBox::from_id_salt("decryption-key")
            .selected_text(entries.get(*chosen).map_or_default(label));
        let field = field.width(field_width(ui)).truncate();
        let field = field.show_ui(ui, |ui| {
            for (index, entry) in entries.iter().enumerate() {
                ui.selectable_value(chosen, index, label(entry));
            }
        });
        field.response
    });
}

impl Encryption {
    /// Called when the page opens, since keys may have changed.
    pub fn refresh(&mut self) {
        self.keys.refresh();
        self.need = None;
        self.decrypted.page_opened();
    }

    /// Takes the results of work that has ended.
    pub fn collect(&mut self, shared: &mut Shared) {
        match collect(&mut self.encrypting, shared) {
            Some(Output::Text(text)) => self.encrypted = Some(text),
            Some(Output::File(path)) => {
                let text = format!("Saved the encrypted file as {}.", path.display());
                shared.notices.success(text);
            }
            None => {}
        }
        if let Some(decrypted) = collect(&mut self.decrypting, shared) {
            if let Output::File(path) = &decrypted.output {
                let text = format!("Saved the decrypted file as {}.", path.display());
                shared.notices.success(text);
            }
            self.decrypted.set(decrypted);
        }
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(
            ui,
            "Encrypt & decrypt",
            "Make a text or file readable only for chosen people or with a password.",
        );
        if let Some(request) = shared.take_request(Page::Encryption) {
            let decrypts = request.intent == Intent::Decrypt;
            scroll_to_card(ui, if decrypts { DECRYPT } else { ENCRYPT });
            if let Some(path) = request.file {
                let input = if decrypts {
                    &mut self.sealed
                } else {
                    &mut self.input
                };
                input.choose(&path);
            }
        }
        columns(ui, 2, 380.0, |ui, index| {
            if index == 0 {
                card(ui, ENCRYPT, |ui| self.encrypt_card(ui, shared));
            } else {
                card(ui, DECRYPT, |ui| self.decrypt_card(ui, shared));
            }
        });
    }

    fn recipient_list(&mut self, ui: &mut Ui, keys: &Keys) {
        let people: Vec<_> = keys.pgp.iter().filter(|key| can_receive(key)).collect();
        let advice = |id: &str| keys.advice.get(id).unwrap_or(&Advice::Fine);
        // Forget keys that were deleted or rejected, or have expired in the
        // meantime.
        self.recipients.retain(|id| {
            !matches!(advice(id), Advice::Rejected(_))
                && people.iter().any(|key| key.info.fingerprint == *id)
        });
        ui.label("Who can read it");
        if people.is_empty() {
            let text =
                "There is no key yet. Import keys on the page OpenPGP keys, or use a password.";
            description(ui, text);
            return;
        }
        if people.len() > 6 {
            ui.horizontal(|ui| search_field(ui, &mut self.search));
        }
        let search = self.search.to_lowercase();
        egui::ScrollArea::vertical()
            .id_salt("recipients")
            .max_height(180.0)
            .show(ui, |ui| {
                for key in people {
                    let id = &key.info.fingerprint;
                    let mut chosen = self.recipients.contains(id);
                    let name = printable(key.info.name());
                    // Chosen people stay visible, whatever is searched for.
                    if !chosen && !name.to_lowercase().contains(&search) {
                        continue;
                    }
                    ui.horizontal_wrapped(|ui| {
                        if recipient_box(ui, &mut chosen, &name, key.own, advice(id))
                            .on_hover_text(id)
                            .changed()
                        {
                            if chosen {
                                self.recipients.insert(id.clone());
                            } else {
                                self.recipients.remove(id);
                            }
                        }
                        if let Some(strength) = key.info.strength {
                            strength_badge(ui, strength);
                        }
                    });
                }
            });
        unverified_notes(ui, self.recipients.iter().map(|id| advice(id)));
        for key in &keys.pgp {
            if self.recipients.contains(&key.info.fingerprint) {
                outdated_notes(ui, outdated_pgp::of_key(key));
            }
        }
        let weak = keys.pgp.iter().any(|key| {
            self.recipients.contains(&key.info.fingerprint)
                && !key.info.strength.is_some_and(Strength::is_quantum_safe)
        });
        if weak {
            let text = "Not post-quantum: a chosen key is classical. Someone who records the \
                        message now could read it with a future quantum computer.";
            callout(ui, Tone::Warning, text);
        }
    }

    /// Explains why encryption cannot start yet.
    fn problem(&self) -> Option<&'static str> {
        if self.input.is_empty() {
            Some("Enter a text or choose a file.")
        } else if self.recipients.is_empty() && !self.with_password {
            Some("Choose who can read it, or use a password.")
        } else if self.with_password && self.password.is_empty() {
            Some("Enter a password.")
        } else if self.with_password && !self.password.matches(&self.repeat) {
            Some("The passwords do not match.")
        } else {
            None
        }
    }

    fn encrypt_card(&mut self, ui: &mut Ui, shared: &mut Shared) {
        self.input.show(ui, "Text or file to encrypt", shared);
        let Some(keys) = self.keys.show(ui, &shared.paths) else {
            return;
        };
        self.recipient_list(ui, &keys);
        ui.checkbox(&mut self.with_password, "Can be opened with a password");
        if self.with_password {
            self.password.show(ui, "Password");
            self.repeat.show(ui, "Repeat the password");
            let text = "Readable with GnuPG 2.4 (weaker protection against guessing)";
            ui.checkbox(&mut self.for_gnupg, text);
            if !self.recipients.is_empty() {
                callout(ui, Tone::Info, NOT_ONLY_PASSWORD);
            }
        }
        self.signer.with_gnupg = true;
        let ready = self.signer.show(ui, &keys, Some("Do not sign"), false);
        if let Some(key) = &self.signer.in_gnupg {
            outdated_notes(ui, through_gnupg::outdated(key));
        }
        if self.input.is_file {
            let text = "Replace the encrypted file if there is one";
            ui.checkbox(&mut self.replace, text);
        }
        let problem = self.problem();
        ui.horizontal_wrapped(|ui| {
            let ready = ready && problem.is_none() && self.encrypting.is_none();
            if primary_button(ui, "Encrypt", ready) {
                self.start_encrypting(ui, shared);
            } else if self.encrypting.is_some() {
                working(ui, "Encrypting");
                self.signer.card.light.show(ui);
            } else if let Some(problem) = problem {
                description(ui, problem);
            } else if !ready {
                description(ui, "Unlock the signing key.");
            }
        });
        if self.encrypted.is_some()
            && !(self.input.is_about(&self.asked.0) && self.asked.1 == self.question())
        {
            // The text would seem to be for the new recipients.
            self.encrypted = None;
        }
        if let Some(text) = &self.encrypted {
            output_box(ui, "Encrypted", text, shared);
        }
    }

    fn question(&self) -> Question {
        Question {
            recipients: self.recipients.clone(),
            with_password: self.with_password,
            has_password: !self.password.is_empty(),
            for_gnupg: self.for_gnupg,
            signer: self.signer.chosen.clone(),
        }
    }

    fn start_encrypting(&mut self, ui: &Ui, shared: &Shared) {
        self.encrypted = None;
        let signer = match &self.signer.chosen {
            Some(SigningKey::Pgp(id)) => Some(id.clone()),
            _ => None,
        };
        self.repeat = SecretInput::default();
        let job = Job {
            paths: shared.paths.clone(),
            recipients: self.recipients.iter().cloned().collect(),
            password: self.with_password.then(|| self.password.take()),
            signer,
            in_gnupg: self.signer.in_gnupg.clone(),
            unlock: self.signer.take_unlock(ui.ctx()),
            for_gnupg: self.with_password && self.for_gnupg,
            replace: self.replace,
            source: self.input.source(),
        };
        // The password was taken out above.
        self.asked = (self.input.subject(), self.question());
        self.encrypting = Some(Task::action(ui.ctx(), move || {
            let (paths, subject) = (job.paths.clone(), job.source.describe());
            let output = encrypt(job)?;
            record(&paths, "Encrypted", &subject);
            Ok(output)
        }));
    }

    /// Finds out what the message needs whenever the user changes it.
    fn update_need(&mut self, ui: &Ui, paths: &Paths) {
        if !self.sealed.is_about(&self.opened) {
            // The result would seem to be about the new message.
            self.decrypted.clear();
        }
        if self.sealed.is_empty() {
            self.need = None;
        } else if self
            .need
            .as_ref()
            .is_none_or(|(old, _)| !self.sealed.is_about(old))
        {
            let subject = self.sealed.subject();
            let (paths, source) = (paths.clone(), self.sealed.source());
            let task = Task::spawn(ui.ctx(), move || {
                find_need(&paths, &source).map_err(|error| format!("{error:#}"))
            });
            self.need = Some((subject, task));
            self.candidate = 0;
            // They were meant for the message before.
            self.secret = SecretInput::default();
            self.prefers_password = false;
        }
        if let Some((_, task)) = &mut self.need {
            task.poll();
        }
    }

    /// Lets the user choose between a key and the password if both open the message.
    /// Returns whether to ask for the password.
    fn password_choice(&mut self, ui: &mut Ui) -> bool {
        let Some((_, Task::Done(Ok(found)))) = &self.need else {
            return false;
        };
        if matches!(found.need, Need::Password) {
            return true;
        }
        if !found.takes_password {
            return false;
        }
        let text = "You have a key that opens this message, so its password is not needed.";
        description(ui, text);
        let text = "Use the password instead";
        if ui.checkbox(&mut self.prefers_password, text).changed() {
            // It was meant for the other one.
            self.secret = SecretInput::default();
        }
        self.prefers_password
    }

    fn decrypt_card(&mut self, ui: &mut Ui, shared: &mut Shared) {
        self.sealed.show(ui, "Encrypted text or file", shared);
        self.update_need(ui, &shared.paths);
        let mut with = With::Password;
        let mut on_card = None;
        let mut needs_secret = true;
        let mut ready = false;
        let asks_for_password = self.password_choice(ui);
        match self.need.as_ref().map(|(_, task)| task) {
            _ if asks_for_password => {
                self.secret.show(ui, "Password of the message");
                ready = !self.secret.is_empty();
            }
            // The password is asked for above.
            None
            | Some(Task::Done(Ok(Found {
                need: Need::Password,
                ..
            }))) => {}
            Some(Task::Running(_)) => {
                working(ui, "Reading the message");
            }
            Some(Task::Failed) => {
                callout(ui, Tone::Error, "The message could not be read.");
            }
            Some(Task::Done(Err(problem))) => {
                callout(ui, Tone::Warning, problem);
            }
            Some(Task::Done(Ok(Found {
                need: Need::Key(entries),
                ..
            }))) => {
                if entries.len() > 1 {
                    let text =
                        "The message does not say which key opens it. Try one after another.";
                    description(ui, text);
                    let before = self.candidate;
                    choose_key(ui, entries, &mut self.candidate);
                    if self.candidate != before {
                        // It was meant for the other key.
                        self.secret = SecretInput::default();
                    }
                }
                let Some(Candidate {
                    entry,
                    place,
                    in_agent,
                }) = entries.get(self.candidate)
                else {
                    return;
                };
                with = With::Key(entry.info.fingerprint.clone());
                outdated_notes(ui, outdated_pgp::of_key(entry));
                let name = printable(entry.info.name());
                if let Some(found) = place.as_ref().filter(|_| !in_agent) {
                    ui.label(format!("Opens with the key of {name}."));
                    needs_secret = false;
                    ready = self.card.show(ui, &found.card);
                    on_card = Some(found.clone());
                } else if entry.secret == SecretPart::Encrypted && !in_agent {
                    self.secret.show(ui, &format!("Password of {name}"));
                    ready = !self.secret.is_empty();
                } else {
                    ui.label(format!("Opens with the key of {name}."));
                    needs_secret = false;
                    ready = true;
                }
            }
            Some(Task::Done(Ok(Found {
                need: Need::Gnupg(key),
                ..
            }))) => {
                gnupg_passphrase(ui, key, &mut self.secret);
                outdated_notes(ui, through_gnupg::outdated(key));
                with = With::Gnupg;
                ready = true;
            }
        }
        if self.sealed.is_file {
            let text = "Replace the decrypted file if there is one";
            ui.checkbox(&mut self.replace_opened, text);
        }
        ui.horizontal_wrapped(|ui| {
            if primary_button(ui, "Decrypt", ready && self.decrypting.is_none()) {
                let is_typed = !self.secret.is_empty();
                let secret = self.secret.take();
                let unlock = Unlock {
                    // One that was typed for something else would not fit.
                    passphrase: (needs_secret && is_typed).then_some(secret),
                    card: on_card.map(|place| self.card.take(ui.ctx(), place)),
                };
                self.start_decrypting(ui, &shared.paths, with, unlock);
            }
            if self.decrypting.is_some() {
                working(ui, "Decrypting");
                self.card.light.show(ui);
            }
        });
        self.show_decrypted(ui);
    }

    fn start_decrypting(&mut self, ui: &Ui, paths: &Paths, with: With, unlock: Unlock) {
        self.decrypted.clear();
        self.opened = self.sealed.subject();
        let (paths, source) = (paths.clone(), self.sealed.source());
        let replace = self.replace_opened;
        self.decrypting = Some(Task::action(ui.ctx(), move || {
            let decrypted = decrypt(&paths, &source, &with, unlock, replace)?;
            record(&paths, "Decrypted", &source.describe());
            Ok(decrypted)
        }));
    }

    fn show_decrypted(&mut self, ui: &mut Ui) {
        if self.decrypted.get().is_none() {
            return;
        }
        section_gap(ui);
        let Some(decrypted) = self.decrypted.show(ui) else {
            return;
        };
        reports(ui, &decrypted.reports);
        match &decrypted.output {
            Output::Text(text) => secret_box(ui, "Decrypted", text),
            Output::File(path) => {
                ui.label(format!("Saved as {}", path.display()));
            }
        }
        if ui.button("Clear").clicked() {
            self.decrypted.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Output;
    use crate::contacts::{self, read_candidates};
    use crate::files::age_keys;
    use crate::gui::pages::testing::{open, wait};
    use crate::gui::pages::{Page, Pages};
    use crate::gui::widgets::SecretInput;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT, Queryable};
    use km_core::algorithm::PgpProfile;
    use km_discovery::contacts::Trust;
    use km_files::age::Algorithm;
    use km_pgp::message::{self, Options, Recipient};
    use km_pgp::store::KeyStore;
    use km_platform::paths::Paths;

    #[test]
    fn encrypted_text_disappears_when_the_recipients_or_the_text_change() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let store = KeyStore::new(paths.openpgp());
        for name in ["Alice", "Bob"] {
            let profile = PgpProfile::GnupgCompatible;
            store.generate(profile, name, None, None).unwrap();
        }
        let mut harness = open(Page::Encryption, paths);
        let label = |name| format!("{name} (you)");
        wait(&mut harness, |h| h.query_by_label(&label("Bob")).is_some());
        harness.state_mut().encryption.input.text.push_str("hello");
        harness.get_by_label(&label("Alice")).click();
        harness.run_steps(3);
        let encrypt = |harness: &mut Harness<'_, Pages>| {
            harness
                .get_by_role_and_label(egui::Role::Button, "Encrypt")
                .click();
            wait(harness, |h| h.state().encryption.encrypted.is_some());
        };
        encrypt(&mut harness);
        harness.get_by_label(&label("Bob")).click();
        harness.run_steps(3);
        assert!(harness.state().encryption.encrypted.is_none());

        encrypt(&mut harness);
        harness.state_mut().encryption.input.text.push('!');
        harness.run_steps(3);
        assert!(harness.state().encryption.encrypted.is_none());
    }

    /// Encrypts "hello" for these people and with a password.
    fn with_password(paths: &Paths, recipients: &[String]) -> String {
        let store = KeyStore::new(paths.openpgp());
        let recipients = recipients.iter();
        let options = Options {
            recipients: recipients
                .map(|id| Recipient::new(&store.public_key(id).unwrap()).unwrap())
                .collect(),
            passwords: vec!["right".into()],
            armor: true,
            ..Options::default()
        };
        let mut output = Vec::new();
        message::encrypt(&options, &b"hello"[..], &mut output).unwrap();
        String::from_utf8(output).unwrap()
    }

    #[test]
    fn user_learns_when_a_key_opens_a_message_without_its_password() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let store = KeyStore::new(paths.openpgp());
        let key = store.generate(PgpProfile::GnupgCompatible, "Me", None, None);
        let id = key.unwrap().info.fingerprint;
        let button = |h: &Harness<'_, Pages>| {
            let button = h.get_by_role_and_label(egui::Role::Button, "Decrypt");
            !button.accesskit_node().is_disabled()
        };
        let field = "Password of the message";
        let choice = "Use the password instead";

        // Only the password opens it, although there is a key.
        let mut harness = open(Page::Encryption, paths.clone());
        harness.state_mut().encryption.sealed.text = with_password(&paths, &[]).into();
        wait(&mut harness, |h| h.query_by_label(field).is_some());
        assert!(!button(&harness));
        assert!(harness.query_by_label(choice).is_none());

        // The key opens it too, and the user can choose.
        harness.state_mut().encryption.sealed.text = with_password(&paths, &[id]).into();
        wait(&mut harness, |h| h.query_by_label(choice).is_some());
        assert!(button(&harness));
        assert!(harness.query_by_label(field).is_none());
        harness.get_by_label(choice).click();
        harness.run_steps(3);
        assert!(!button(&harness));
        for (password, text) in [("wrong", None), ("right", Some("hello"))] {
            harness.state_mut().encryption.secret = SecretInput::typed(password);
            harness.run_steps(3);
            harness
                .get_by_role_and_label(egui::Role::Button, "Decrypt")
                .click();
            harness.run_steps(1);
            wait(&mut harness, |h| h.state().encryption.decrypting.is_none());
            let decrypted = harness.state().encryption.decrypted.get();
            let shown = decrypted.map(|decrypted| match &decrypted.output {
                Output::Text(text) => text.as_str(),
                Output::File(_) => "a file",
            });
            assert_eq!(shown, text);
        }
    }

    #[test]
    fn passphrase_for_another_message_is_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = open(Page::Encryption, Paths::below(dir.path()));
        harness.state_mut().encryption.sealed.text.push('a');
        harness.run_steps(3);
        harness.state_mut().encryption.secret = SecretInput::typed("secret");
        harness.run_steps(3);
        assert!(!harness.state().encryption.secret.is_empty());
        harness.state_mut().encryption.sealed.text.push('b');
        harness.run_steps(3);
        assert!(harness.state().encryption.secret.is_empty());
    }

    /// Someone whose OpenPGP key and age key are here, but nothing else of whom.
    fn meet(paths: &Paths, name: &str) -> [String; 2] {
        let dir = tempfile::tempdir().unwrap();
        let theirs = Paths::below(dir.path());
        let store = KeyStore::new(theirs.openpgp());
        let key = store
            .generate(PgpProfile::GnupgCompatible, name, None, None)
            .unwrap();
        let id = key.info.fingerprint;
        let public = store.export_public(&id).unwrap();
        KeyStore::new(paths.openpgp())
            .import(public.as_bytes())
            .unwrap();
        let key = age_keys(&theirs)
            .generate("key", Algorithm::X25519, None)
            .unwrap();
        let recipient = key.recipient.to_string();
        age_keys(paths).import(name, &recipient, None).unwrap();
        let found = read_candidates(format!("{public}\n{recipient}\n").as_bytes(), "file").unwrap();
        contacts::add(paths, name, &[], &found, &[]).unwrap();
        [id, recipient]
    }

    #[test]
    fn unverified_recipients_are_named_and_rejected_ones_cannot_be_chosen() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        meet(&paths, "Anna");
        for (name, trust) in [("Ben", Trust::Verified), ("Clara", Trust::Rejected)] {
            for id in meet(&paths, name) {
                contacts::set_trust(&paths, name, &id, trust).unwrap();
            }
        }
        for page in [Page::Encryption, Page::Files] {
            let mut harness = open(page, paths.clone());
            let checkbox = egui::Role::CheckBox;
            wait(&mut harness, |h| {
                h.query_by_role_and_label(checkbox, "Anna").is_some()
            });
            let note = "is theirs. If it is somebody else's";
            assert!(harness.query_by_label_contains(note).is_none());
            harness.get_by_role_and_label(checkbox, "Ben").click();
            harness.run_steps(3);
            assert!(harness.query_by_label_contains(note).is_none());
            harness.get_by_role_and_label(checkbox, "Anna").click();
            harness.run_steps(3);
            assert!(
                harness
                    .query_by_label_contains("key of Anna is theirs")
                    .is_some()
            );
            let rejected = harness.get_by_role_and_label(checkbox, "Clara (rejected)");
            assert!(rejected.accesskit_node().is_disabled());
        }
    }
}
