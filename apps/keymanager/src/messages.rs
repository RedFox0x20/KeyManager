//! What the command line and the graphical interface have in common when they
//! sign, check, encrypt and decrypt.

use crate::contacts::open_book;
use crate::own::{PGP_HINT, SSH_HINT, is_own_ssh};
use crate::{cards, dates, through_gnupg};
use anyhow::{Context as _, Result};
use km_core::algorithm::Strength;
use km_core::outdated::Outdated;
use km_discovery::contacts::{Book, Kind, Trust};
use km_pgp::PublicKey;
use km_pgp::gnupg::{Belief, Gnupg, Judged};
use km_pgp::info::{KeyInfo, Status, key_id, now};
use km_pgp::message::{self, Opener, Recipient, SHA1, Verdict, broken_hash};
use km_pgp::store::{KeyEntry, KeyStore, SecretPart};
use km_platform::fs::{Access, Existing, Staged};
use km_platform::paths::Paths;
use km_ssh::signature::{self as ssh_signature, AllowedSigners, FILE_NAMESPACE};
use km_ssh::store::PrivatePart;
use serde::Serialize;
use std::fmt::Write as _;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Whether a character controls the terminal, or changes the order in which the
/// text around it is shown. The second kind can disguise a name or an address.
fn is_harmful(c: char) -> bool {
    c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Keeps text from others from controlling the terminal, or from looking like
/// something else.
pub fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if is_harmful(c) { '\u{fffd}' } else { c })
        .collect()
}

/// Like [`printable`], for text that may have several lines.
pub fn printable_lines(text: &str) -> String {
    clean_lines(text).collect()
}

/// The characters of [`printable_lines`], for secrets that must not be copied to
/// ordinary memory.
pub fn clean_lines(text: &str) -> impl Iterator<Item = char> {
    let is_kept = |c: char| matches!(c, '\n' | '\t') || !is_harmful(c);
    text.char_indices()
        .filter(|&(at, c)| c != '\r' || !text[at + 1..].starts_with('\n'))
        .map(move |(_, c)| if is_kept(c) { c } else { '\u{fffd}' })
}

/// Contents from others in a form that a terminal may show, or `None` if they are
/// not text. They end with a line break, so that whatever we say next has a line of
/// its own, and cannot look like a part of them.
pub fn for_terminal(contents: &[u8]) -> Option<Zeroizing<String>> {
    let text = std::str::from_utf8(contents).ok()?;
    if text.contains('\0') {
        return None;
    }
    let size: usize = clean_lines(text).map(char::len_utf8).sum();
    // Large enough at once, since the contents can be secret.
    let mut clean = Zeroizing::new(String::with_capacity(size + 1));
    clean.extend(clean_lines(text));
    if !clean.is_empty() && !clean.ends_with('\n') {
        clean.push('\n');
    }
    Some(clean)
}

/// Shows a line on standard error. If nobody reads that any more, there is nothing to
/// tell, and what the command does goes on.
pub fn tell(text: &str) {
    ask(&format!("{text}\n"));
}

/// Like [`tell`], without a line break, for a question.
pub fn ask(text: &str) {
    let mut stderr = io::stderr().lock();
    let _ = stderr
        .write_all(text.as_bytes())
        .and_then(|()| stderr.flush());
}

/// Writes to standard output. The buffer of the standard library would keep
/// copies of secrets, so this goes around it where that is possible.
pub fn write_stdout(bytes: &[u8]) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    // What is already there comes first.
    stdout.flush()?;
    #[cfg(unix)]
    {
        use std::os::fd::AsFd as _;
        std::fs::File::from(stdout.as_fd().try_clone_to_owned()?).write_all(bytes)
    }
    // Consoles of Windows need the conversion that the standard library does.
    #[cfg(not(unix))]
    {
        stdout.write_all(bytes)?;
        stdout.flush()
    }
}

/// Room that a read always gets. With at least this much, the buffers of the
/// standard library pass the data through and keep no copy.
const SPARE: usize = 8 * 1024;

/// Reads a secret to its end. A buffer that grows by itself would leave copies
/// in memory, so each one is wiped here when the next larger one replaces it.
pub fn read_secret(mut input: impl Read) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(vec![0; 8 * SPARE]);
    let mut length = 0;
    loop {
        if data.len() - length < SPARE {
            let mut larger = Zeroizing::new(vec![0; 2 * data.len()]);
            larger[..length].copy_from_slice(&data[..length]);
            data = larger;
        }
        match input.read(&mut data[length..]) {
            Ok(0) => break,
            Ok(count) => length += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    data.truncate(length);
    Ok(data)
}

/// Like [`read_secret`], for text.
pub fn read_secret_text(input: impl Read) -> io::Result<Zeroizing<String>> {
    let mut data = read_secret(input)?;
    match String::from_utf8(std::mem::take(&mut *data)) {
        Ok(text) => Ok(Zeroizing::new(text)),
        Err(error) => {
            let problem = error.utf8_error();
            drop(Zeroizing::new(error.into_bytes()));
            Err(io::Error::new(io::ErrorKind::InvalidData, problem))
        }
    }
}

/// One word for a shell, whatever it contains.
pub fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// What a signature means for the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    /// Genuine, and made with a trusted key: one's own, one that the user
    /// verified, or one in the list of allowed signers.
    Valid,
    /// Genuine, but nobody confirmed whose key it is.
    // Scripts know both kinds of doubt by this name. Two more fields of the JSON
    // output tell them apart.
    #[serde(rename = "unknown-key")]
    Unconfirmed,
    /// The key is not here, or not in the list that has to be used.
    UnknownKey,
    /// Not to be relied on.
    Invalid,
}

/// Why the key of a signature is trusted or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Standing {
    Own,
    /// The user compared the fingerprint with the owner.
    Verified,
    /// In the list of allowed signers.
    Allowed,
    /// Known, but nobody confirmed whose key it is.
    Unverified,
    /// The user decided against the key.
    Rejected,
    /// The key is not here.
    Unknown,
}

/// The result of checking a signature, in words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub outcome: Outcome,
    pub trust: Standing,
    pub summary: String,
    /// Fingerprint or ID of the key.
    pub key: Option<String>,
    /// Time in seconds since 1970, according to the signer.
    pub created: Option<u64>,
    /// Whether the signature fits the contents. It may still be worthless, for
    /// example because the key was revoked.
    #[serde(skip)]
    pub intact: bool,
    /// Whether GnuPG checked it, and not this program.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub by_gnupg: bool,
    /// Whether it was refused only because of SHA-1, which the user can accept.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub needs_sha1: bool,
    /// What the result relies on although it is outdated.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<Outdated>,
}

impl Report {
    /// The key and the time below the summary.
    pub fn details(&self) -> String {
        let mut text = String::new();
        if let Some(key) = &self.key {
            let _ = write!(text, "Key {key}");
        }
        if let Some(created) = self.created {
            let gap = if text.is_empty() { "" } else { ", " };
            let _ = write!(text, "{gap}signed on {}", dates::format(created));
        }
        text
    }
}

/// Combines several signatures: one wrong signature spoils the result, and one
/// from a known key is enough.
pub fn overall(reports: &[Report]) -> Outcome {
    let has = |outcome| reports.iter().any(|report| report.outcome == outcome);
    if reports.is_empty() || has(Outcome::Invalid) {
        Outcome::Invalid
    } else if has(Outcome::Valid) {
        Outcome::Valid
    } else if has(Outcome::Unconfirmed) {
        Outcome::Unconfirmed
    } else {
        Outcome::UnknownKey
    }
}

/// The signature because of which a decrypted message must be withheld.
///
/// One by a key that was revoked later, or that has expired, is no such reason:
/// the owner could never read the message again.
pub fn forged(reports: &[Report]) -> Option<&Report> {
    reports
        .iter()
        .find(|report| report.outcome == Outcome::Invalid && !report.intact)
}

/// Whom a key belongs to according to the contacts, and its trust.
pub fn contact_of(contacts: &Book, kind: Kind, id: &str) -> Option<(String, Trust)> {
    let (contact, key) = contacts.owner(kind, id)?;
    Some((printable(&contact.name), key.trust))
}

/// Whose OpenPGP key it is. The name on a key can be anything, so the one that the
/// user chose for the contact comes first.
pub fn name_of(contacts: &Book, info: &KeyInfo) -> String {
    contact_of(contacts, Kind::OpenPgp, &info.fingerprint)
        .map_or_else(|| printable(info.name()), |(name, _)| name)
}

/// A note about a key that somebody else seems to have revoked for the owner.
pub fn other_revocation(info: &KeyInfo) -> Option<String> {
    // Nothing is left to doubt if the owner did it too.
    let revoker = info
        .revoked_by
        .as_ref()
        .filter(|_| info.revoked.is_none())?;
    Some(format!(
        "The key seems to be revoked by somebody whom its owner allowed to do so (key {revoker}). \
         This cannot be checked here, so ask the owner."
    ))
}

/// What to say about a signature with a condition that nobody here understands.
fn describe_conditional() -> (Outcome, String) {
    let text = "Cannot be checked: the signer attached a condition that this program does not \
                know.";
    (Outcome::UnknownKey, text.to_owned())
}

/// Describes an intact signature by a key that is here.
fn describe_valid(trust: Standing, name: &str) -> (Outcome, String) {
    match trust {
        Standing::Own | Standing::Allowed => {
            (Outcome::Valid, format!("Valid signature by {name}."))
        }
        Standing::Verified => {
            let text = format!("Valid signature by {name}, whose key you verified.");
            (Outcome::Valid, text)
        }
        Standing::Unverified | Standing::Unknown => {
            let text = format!(
                "Valid signature by {name}, but you have not verified that the key is theirs."
            );
            (Outcome::Unconfirmed, text)
        }
        Standing::Rejected => {
            let text = format!(
                "WARNING: made with a key of {name} that you rejected. Do not rely on this \
                 signature."
            );
            (Outcome::Invalid, text)
        }
    }
}

/// Describes a signature with a broken hash algorithm that the user did not accept.
fn describe_weak(hash: u8, name: &str) -> (Outcome, String) {
    let hash = broken_hash(hash).unwrap_or("a broken hash algorithm");
    let text = format!(
        "REFUSED: the signature seems to be by {name}, but it uses {hash}. Others can forge such \
         signatures. Ask for a new one with SHA-256."
    );
    (Outcome::Invalid, text)
}

/// Describes a signature that is worth nothing.
fn describe_worthless(verdict: &Verdict, name: &str) -> (Outcome, String) {
    let text = match verdict {
        Verdict::Revoked => {
            format!("The key of {name} was revoked. Do not rely on this signature.")
        }
        Verdict::Expired => {
            format!("The signature by {name}, or the key when it signed, had expired.")
        }
        _ => format!("WRONG signature. {name} did not sign this, or it was changed."),
    };
    (Outcome::Invalid, text)
}

/// The warning for a signature that counts only because the user accepts SHA-1.
fn sha1_warning(accepted: bool) -> Vec<Outdated> {
    let warning = accepted.then(|| Outdated::sha1("this file or message"));
    warning.into_iter().collect()
}

fn is_intact(verdict: &Verdict) -> bool {
    matches!(
        verdict,
        Verdict::Valid | Verdict::Revoked | Verdict::Expired | Verdict::Weak
    )
}

/// Whether GnuPG and this program talk about the same signature.
fn is_same_signature(checked: &message::Checked, judged: &Judged) -> bool {
    let issuer = checked.details.issuer.as_deref();
    let is_same_key = issuer.is_some_and(|id| key_id(id) == key_id(&judged.signed_with));
    // Nobody can date a wrong signature.
    is_same_key && (judged.created.is_none() || judged.created == checked.details.created)
}

/// Whether two programs read the same signed text. They treat the ends of lines
/// differently, which a signature does not cover.
fn is_same_text(one: &str, other: &str) -> bool {
    let lines = |text: &str| -> Vec<String> {
        let lines = text.trim_end().lines();
        lines.map(|line| line.trim_end().to_owned()).collect()
    };
    lines(one) == lines(other)
}

/// The keys that signatures are compared with.
pub struct KnownKeys {
    pgp: Vec<PublicKey>,
    /// Fingerprints of the user's own OpenPGP keys.
    own: Vec<String>,
    /// Those of keys whose secret half is here although nobody confirmed that
    /// they are the user's.
    unclaimed: Vec<String>,
    paths: Paths,
    contacts: Book,
    /// Whether verified contacts may sign with SSH. They may not when the user
    /// named a list of signers.
    contacts_sign: bool,
    ssh: km_ssh::store::KeyStore,
    /// People allowed to sign, with the file that says so.
    allowed: AllowedSigners,
    /// Whether the user accepts OpenPGP signatures with SHA-1 this time.
    accept_sha1: bool,
}

/// The usual place of the list for SSH signatures.
pub fn allowed_signers_file(paths: &Paths) -> PathBuf {
    paths.ssh().join("allowed_signers")
}

impl KnownKeys {
    /// Reads all keys. `allowed_signers` replaces the usual list of people whose
    /// SSH signatures are accepted.
    pub fn load(paths: &Paths, allowed_signers: Option<&Path>) -> Result<Self> {
        let store = KeyStore::new(paths.openpgp());
        let (mut pgp, mut own, mut unclaimed) = (Vec::new(), Vec::new(), Vec::new());
        for key in store.list()?.keys {
            pgp.push(store.public_key(&key.info.fingerprint)?);
            if key.own {
                own.push(key.info.fingerprint);
            } else if key.has_secret() {
                unclaimed.push(key.info.fingerprint);
            }
        }
        let usual = allowed_signers_file(paths);
        let file = allowed_signers.unwrap_or(&usual);
        let allowed = match std::fs::read_to_string(file) {
            Ok(text) => AllowedSigners::parse(&text),
            Err(error) if error.kind() == io::ErrorKind::NotFound && allowed_signers.is_none() => {
                AllowedSigners::default()
            }
            Err(error) => {
                return Err(error).with_context(|| format!("cannot read {}", file.display()));
            }
        };
        Ok(Self {
            pgp,
            own,
            unclaimed,
            paths: paths.clone(),
            contacts: open_book(paths)?,
            contacts_sign: allowed_signers.is_none(),
            ssh: km_ssh::store::KeyStore::new(paths.ssh()),
            allowed,
            accept_sha1: false,
        })
    }

    /// Accepts OpenPGP signatures with SHA-1. Only for one check that the user
    /// started, because somebody has to say so each time.
    #[must_use]
    pub const fn accept_sha1(mut self, accept: bool) -> Self {
        self.accept_sha1 = accept;
        self
    }

    /// Whether a refused signature counts because the user said so.
    fn accepts(&self, verdict: &Verdict, hash: u8) -> bool {
        self.accept_sha1 && *verdict == Verdict::Weak && hash == SHA1
    }

    /// Whom a key belongs to according to the contacts, and its trust.
    fn contact(&self, kind: Kind, id: &str) -> Option<(String, Trust)> {
        contact_of(&self.contacts, kind, id)
    }

    /// Describes signatures. For those by keys that are not here, `ask` lets GnuPG
    /// check the same data.
    fn describe_all(
        &self,
        checked: &[message::Checked],
        ask: impl FnOnce(&Gnupg) -> Option<Vec<Judged>>,
    ) -> Vec<Report> {
        let is_unknown = |c: &message::Checked| c.verdict == Verdict::UnknownKey;
        let judged = if checked.iter().any(is_unknown) {
            through_gnupg::gnupg(&self.paths).and_then(|gnupg| ask(&gnupg))
        } else {
            None
        };
        let judged = judged.unwrap_or_default();
        let reports = checked.iter().map(|checked| {
            let mut judged = judged.iter();
            let found = judged.find(|judged| is_same_signature(checked, judged));
            match found.filter(|_| is_unknown(checked)) {
                Some(judged) if judged.verdict != Verdict::UnknownKey => {
                    self.describe_judged(judged)
                }
                _ => self.describe_pgp(checked),
            }
        });
        reports.collect()
    }

    /// Describes what GnuPG found out about a signature.
    fn describe_judged(&self, judged: &Judged) -> Report {
        let contact = self.contact(Kind::OpenPgp, &judged.key);
        let decided_here = match &contact {
            Some((_, Trust::Rejected)) => Some(Standing::Rejected),
            Some((_, Trust::Verified)) => Some(Standing::Verified),
            _ => None,
        };
        let trust = if judged.verdict == Verdict::UnknownKey {
            Standing::Unknown
        } else {
            decided_here.unwrap_or(match judged.belief {
                Belief::Rejected => Standing::Rejected,
                Belief::Confirmed => Standing::Verified,
                Belief::Unconfirmed => Standing::Unverified,
            })
        };
        let name = match contact {
            Some((name, _)) => name,
            None => printable(&judged.name),
        };
        let hash = judged.hash.unwrap_or_default();
        let accepted = self.accepts(&judged.verdict, hash);
        let (outcome, summary) = match judged.verdict {
            Verdict::Valid => describe_valid(trust, &name),
            Verdict::Weak if accepted => describe_valid(trust, &name),
            Verdict::Weak => describe_weak(hash, &name),
            Verdict::UnknownKey => {
                let text = "Cannot be checked: GnuPG does not have the key of the signer.";
                (Outcome::UnknownKey, text.to_owned())
            }
            Verdict::UnknownCondition => describe_conditional(),
            Verdict::Revoked | Verdict::Expired | Verdict::Invalid => {
                describe_worthless(&judged.verdict, &name)
            }
        };
        Report {
            outcome,
            trust,
            summary: summary + " Checked by GnuPG.",
            key: (!judged.key.is_empty()).then(|| judged.key.clone()),
            created: judged.created,
            intact: is_intact(&judged.verdict),
            by_gnupg: true,
            needs_sha1: judged.verdict == Verdict::Weak && hash == SHA1 && !accepted,
            warnings: sha1_warning(accepted),
        }
    }

    fn describe_pgp(&self, checked: &message::Checked) -> Report {
        let info = checked.signer.as_ref();
        let id = info.map_or("", |info| &info.fingerprint);
        let contact = self.contact(Kind::OpenPgp, id);
        let trust = match &contact {
            _ if info.is_none() || checked.verdict == Verdict::UnknownCondition => {
                Standing::Unknown
            }
            Some((_, Trust::Rejected)) => Standing::Rejected,
            _ if self.own.iter().any(|own| own == id) => Standing::Own,
            Some((_, Trust::Verified)) => Standing::Verified,
            _ => Standing::Unverified,
        };
        let name = info.map_or_else(String::new, |info| name_of(&self.contacts, info));
        let hash = checked.details.hash_algorithm;
        let accepted = self.accepts(&checked.verdict, hash);
        let (outcome, summary) = match checked.verdict {
            Verdict::Weak if !accepted => describe_weak(hash, &name),
            Verdict::Valid | Verdict::Weak => {
                let expired = info.is_some_and(|i| i.status(now()) == Status::Expired);
                let note = if expired {
                    " The key has expired since."
                } else {
                    ""
                };
                let (outcome, text) = describe_valid(trust, &name);
                let is_unclaimed = self.unclaimed.iter().any(|key| key == id);
                let hint = if trust == Standing::Unverified && is_unclaimed {
                    format!(" {PGP_HINT}")
                } else {
                    String::new()
                };
                let revocation = info.and_then(other_revocation);
                let revocation = revocation.map_or_else(String::new, |note| format!(" {note}"));
                (outcome, text + note + &hint + &revocation)
            }
            Verdict::UnknownKey => {
                let text =
                    "Cannot be checked: the key of the signer is not among your OpenPGP keys.";
                (Outcome::UnknownKey, text.to_owned())
            }
            Verdict::UnknownCondition => describe_conditional(),
            Verdict::Revoked | Verdict::Expired | Verdict::Invalid => {
                describe_worthless(&checked.verdict, &name)
            }
        };
        Report {
            outcome,
            trust,
            summary,
            key: info
                .map(|info| info.fingerprint.clone())
                .or_else(|| checked.details.issuer.clone()),
            created: checked.details.created,
            intact: is_intact(&checked.verdict),
            by_gnupg: false,
            needs_sha1: checked.verdict == Verdict::Weak && hash == SHA1 && !accepted,
            warnings: sha1_warning(accepted),
        }
    }

    fn describe_ssh(&self, checked: &ssh_signature::Checked, expected: &str) -> Result<Report> {
        let names = self.allowed.names(checked);
        let here = self
            .ssh
            .list()?
            .into_iter()
            // The public keys of others can be in the same folder.
            .filter(|key| key.private != PrivatePart::Missing)
            .find(|key| key.fingerprint == checked.fingerprint);
        let is_own = is_own_ssh(&self.paths, &checked.fingerprint);
        let is_unconfirmed = here.is_some() && !is_own;
        let contact = self.contact(Kind::Ssh, &checked.fingerprint);
        let (trust, name) = match (contact, names.first(), here) {
            (Some((name, Trust::Rejected)), ..) => (Standing::Rejected, name),
            (_, Some(name), _) => (Standing::Allowed, printable(name)),
            (_, _, Some(key)) if is_own => {
                let name = format!("your SSH key {}", printable(&key.name));
                (Standing::Own, name)
            }
            (Some((name, Trust::Verified)), ..) if self.contacts_sign => (Standing::Verified, name),
            (Some((name, _)), ..) => (Standing::Unverified, name),
            (None, _, Some(key)) => {
                let name = format!("the SSH key {}", printable(&key.name));
                (Standing::Unverified, name)
            }
            _ => (Standing::Unknown, String::new()),
        };
        let (outcome, summary) = if !checked.valid && checked.namespace != expected {
            let made_for = printable(&checked.namespace);
            let text = format!("Made for the purpose `{made_for}`, not `{expected}`.");
            (Outcome::Invalid, text)
        } else if !checked.valid {
            let text = "WRONG signature. This was changed, or another file was signed.";
            (Outcome::Invalid, text.to_owned())
        } else if trust == Standing::Unknown {
            let text = "Intact, but the key is neither yours nor in your list of allowed signers.";
            (Outcome::UnknownKey, text.to_owned())
        } else {
            let (outcome, text) = if trust == Standing::Unverified && is_unconfirmed {
                let text = format!("Valid signature by {name}, but it is not verified. {SSH_HINT}");
                (Outcome::Unconfirmed, text)
            } else {
                describe_valid(trust, &name)
            };
            // The user named the only signers that count.
            let is_unlisted = outcome == Outcome::Unconfirmed && !self.contacts_sign;
            let outcome = if is_unlisted {
                Outcome::UnknownKey
            } else {
                outcome
            };
            (outcome, text)
        };
        Ok(Report {
            outcome,
            trust,
            summary,
            key: Some(checked.fingerprint.clone()),
            created: None,
            intact: checked.valid,
            by_gnupg: false,
            needs_sha1: false,
            warnings: Vec::new(),
        })
    }

    /// Checks a signature that is separate from the data. `open` starts to read
    /// the data from the beginning.
    pub fn verify<R: Read + Send>(
        &self,
        signature: &[u8],
        namespace: &str,
        open: impl Fn() -> io::Result<R>,
    ) -> Result<Vec<Report>> {
        if ssh_signature::is_signature(signature) {
            let data = open().context("cannot read the signed data")?;
            let checked = ssh_signature::verify(signature, namespace, data)?;
            return Ok(vec![self.describe_ssh(&checked, namespace)?]);
        }
        let checked = message::verify(signature, &open, &self.pgp)?;
        Ok(self.describe_all(&checked, |gnupg| gnupg.verify(signature, open().ok()?).ok()))
    }

    /// Checks readable text with a signature below it. Returns the text.
    pub fn verify_text(&self, text: &str) -> Result<(Vec<Report>, String)> {
        let (checked, contents) = message::verify_text(text, &self.pgp)?;
        let reports = self.describe_all(&checked, |gnupg| {
            let (judged, seen) = gnupg.open_signed(text.as_bytes()).ok()?;
            let seen = std::str::from_utf8(&seen).ok()?;
            is_same_text(seen, &contents).then_some(judged)
        });
        Ok((reports, contents))
    }

    /// Reads a message that is signed and not encrypted. Writes its contents, which
    /// must be discarded when this fails.
    pub fn open_signed(&self, message: &[u8], output: &mut Vec<u8>) -> Result<Vec<Report>> {
        let sealed = message::Sealed::read(message)?;
        let checked = sealed.open(&[], &[], &self.pgp, output)?;
        Ok(self.describe_all(&checked, |gnupg| {
            let (judged, seen) = gnupg.open_signed(message).ok()?;
            // Otherwise, the two programs do not agree about what was signed.
            (*seen == *output).then_some(judged)
        }))
    }

    /// Lets GnuPG open a message with a key that only it has. The output must be
    /// discarded when this fails.
    pub fn open_with_gnupg(
        &self,
        passphrase: Option<&secrecy::SecretString>,
        message: impl Read + Send,
        output: &mut impl Write,
    ) -> Result<Vec<Report>> {
        let gnupg = through_gnupg::required(&self.paths)?;
        let judged = gnupg.decrypt(passphrase, message, output)?;
        Ok(judged.iter().map(|j| self.describe_judged(j)).collect())
    }

    /// Opens a message and checks the signatures in it. The output must be
    /// discarded when this fails.
    pub fn open(
        &self,
        sealed: message::Sealed<'_>,
        openers: &[message::Opener],
        passwords: &[secrecy::SecretString],
        output: &mut impl Write,
    ) -> Result<Vec<Report>> {
        let checked = sealed.open(openers, passwords, &self.pgp, output)?;
        Ok(checked.iter().map(|c| self.describe_pgp(c)).collect())
    }
}

/// Finds the stored keys that may open a message.
///
/// Several keys are returned only if the message hides who receives it. Then
/// they need their passphrases to find out.
pub fn keys_for(sealed: &message::Sealed<'_>, keys: &KeyStore) -> Result<Vec<KeyEntry>> {
    let mut locked = Vec::new();
    let mut open = None;
    let mut on_card = None;
    for entry in keys.list()?.keys {
        if let Some(place) = cards::opening_card(sealed, keys, &entry)? {
            let id = &entry.info.fingerprint;
            if sealed
                .named_parts(&keys.public_key(id)?)
                .contains(&place.part)
            {
                on_card.get_or_insert(entry);
            } else {
                locked.push(entry);
            }
            continue;
        }
        if entry.secret == SecretPart::Missing {
            continue;
        }
        let key = keys.secret_key(&entry.info.fingerprint)?;
        if sealed.names(&key) {
            return Ok(vec![entry]);
        }
        if !sealed.is_for(&key) {
            continue;
        }
        if entry.secret == SecretPart::Encrypted {
            locked.push(entry);
        } else if open.is_none()
            && Opener::new(key, None).is_ok_and(|opener| sealed.opens_with(&opener))
        {
            open = Some(entry);
        }
    }
    // A key that is here is less work than a card.
    Ok(open.or(on_card).map_or(locked, |entry| vec![entry]))
}

/// Whether a key can sign now, with a secret that is stored here.
pub fn can_sign(key: &KeyEntry) -> bool {
    key.secret != SecretPart::Missing && key.info.status(now()) == Status::Valid
}

/// Whether a key can sign now, perhaps with a card.
pub fn can_sign_somehow(key: &KeyEntry) -> bool {
    can_sign(key) || (!key.on_card.is_empty() && key.info.status(now()) == Status::Valid)
}

/// Purpose of SSH signatures when the user does not name one.
pub const DEFAULT_NAMESPACE: &str = FILE_NAMESPACE;

/// Names the recipients whose keys a quantum computer could break.
pub fn quantum_warning(recipients: &[Recipient]) -> Option<String> {
    let weak: Vec<_> = recipients
        .iter()
        .filter(|recipient| !recipient.strength().is_some_and(Strength::is_quantum_safe))
        .map(|recipient| printable(recipient.name()))
        .collect();
    (!weak.is_empty()).then(|| {
        format!(
            "Not post-quantum, because of the key of {}. Someone who records this message now \
             could read it with a future quantum computer.",
            weak.join(", ")
        )
    })
}

/// Appends an extension to the whole file name.
pub fn with_extension(path: &Path, extension: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".");
    name.push(extension);
    PathBuf::from(name)
}

/// Removes the extension that signing or encrypting added.
pub fn without_extension(path: &Path) -> Option<PathBuf> {
    let extension = path.extension()?.to_str()?.to_ascii_lowercase();
    matches!(extension.as_str(), "asc" | "gpg" | "pgp" | "sig").then(|| path.with_extension(""))
}

/// Writes a file that appears only when `write` succeeds.
pub fn write_file<T>(
    path: &Path,
    replace: bool,
    access: Access,
    write: impl FnOnce(&mut BufWriter<Staged>) -> Result<T>,
) -> Result<T> {
    let existing = if replace {
        Existing::Replace
    } else {
        Existing::Keep
    };
    let mut output = BufWriter::new(Staged::new(path, existing, access)?);
    let result = write(&mut output)?;
    let staged = output
        .into_inner()
        .map_err(std::io::IntoInnerError::into_error)
        .with_context(|| format!("cannot write {}", path.display()))?;
    staged.commit()?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Gives a few bytes at a time, as a pipe does.
    struct Pipe<'a>(&'a [u8]);

    impl Read for Pipe<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            // With less room, the standard library keeps a copy of its own.
            assert!(buffer.len() >= 8 * 1024, "{}", buffer.len());
            let room = buffer.len().min(5000);
            self.0.read(&mut buffer[..room])
        }
    }

    #[test]
    fn long_secret_is_read_completely_and_with_enough_room() {
        for length in [0, 1, 64 * 1024 - 1, 64 * 1024, 300_000] {
            let text = "0123456789".repeat(length / 10 + 1);
            let text = &text[..length];
            assert_eq!(
                read_secret(Pipe(text.as_bytes())).unwrap()[..],
                *text.as_bytes()
            );
            assert_eq!(*read_secret_text(Pipe(text.as_bytes())).unwrap(), text);
        }
        let error = read_secret_text(&b"\xff"[..]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn text_from_others_cannot_control_the_terminal() {
        assert_eq!(printable("a\u{1b}[2J\n"), "a\u{fffd}[2J\u{fffd}");
        let lines = "one\r\n\ttwo\rthree\u{1b}]0;\u{7}\u{9b}\n";
        let expected = "one\n\ttwo\u{fffd}three\u{fffd}]0;\u{fffd}\u{fffd}\n";
        assert_eq!(printable_lines(lines), expected);
        // Shown as "Annaexe.txt", without the replacement.
        assert_eq!(printable("Anna\u{202e}txt.exe"), "Anna\u{fffd}txt.exe");
        assert_eq!(printable_lines("a\u{2067}b\n"), "a\u{fffd}b\n");
        // Text that runs from right to left needs none of these characters.
        assert_eq!(printable("אנה"), "אנה");
    }

    #[test]
    fn quoted_text_is_one_word_for_the_shell() {
        assert_eq!(shell_quote("/a b/it's"), r"'/a b/it'\''s'");
    }

    fn report(outcome: Outcome) -> Report {
        Report {
            outcome,
            trust: Standing::Unknown,
            summary: String::new(),
            key: None,
            created: None,
            intact: outcome != Outcome::Invalid,
            by_gnupg: false,
            needs_sha1: false,
            warnings: Vec::new(),
        }
    }

    #[test]
    fn one_wrong_signature_spoils_the_result() {
        use Outcome::{Invalid, Unconfirmed, UnknownKey, Valid};
        let all = |outcomes: &[Outcome]| {
            overall(&outcomes.iter().copied().map(report).collect::<Vec<_>>())
        };
        assert_eq!(all(&[]), Invalid);
        assert_eq!(all(&[Valid, Invalid]), Invalid);
        assert_eq!(all(&[UnknownKey, Valid]), Valid);
        assert_eq!(all(&[Unconfirmed, Valid]), Valid);
        assert_eq!(all(&[Unconfirmed, Invalid]), Invalid);
        assert_eq!(all(&[UnknownKey, Unconfirmed]), Unconfirmed);
        assert_eq!(all(&[UnknownKey]), UnknownKey);
    }

    #[test]
    fn only_the_ends_of_lines_may_differ_between_two_programs() {
        assert!(is_same_text("one  \r\ntwo\n", "one\ntwo"));
        assert!(!is_same_text("one\ntwo\n", "one\n\ntwo\n"));
        assert!(!is_same_text("one\ntwo\n", "one\ntwo\nthree\n"));
        assert!(!is_same_text(" one\n", "one\n"));
    }

    #[test]
    fn extensions_are_added_and_removed_again() {
        let path = Path::new("dir/report.tar.gz");
        let signed = with_extension(path, "sig");
        assert_eq!(signed, Path::new("dir/report.tar.gz.sig"));
        assert_eq!(without_extension(&signed).as_deref(), Some(path));
        assert_eq!(without_extension(path), None);
    }
}
