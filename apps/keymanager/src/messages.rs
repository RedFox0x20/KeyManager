//! What the command line and the graphical interface have in common when they
//! sign, check, encrypt and decrypt.

use crate::dates;
use anyhow::{Context as _, Result};
use km_core::algorithm::Strength;
use km_pgp::PublicKey;
use km_pgp::info::{Status, now};
use km_pgp::message::{self, Opener, Recipient, Verdict};
use km_pgp::store::{KeyEntry, KeyStore, SecretPart};
use km_platform::fs::{Access, Existing, Staged};
use km_platform::paths::Paths;
use km_ssh::signature::{self as ssh_signature, AllowedSigners, FILE_NAMESPACE};
use km_ssh::store::PrivatePart;
use serde::Serialize;
use std::fmt::Write as _;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

/// Keeps text from others from controlling the terminal.
pub fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

/// What a signature means for the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    /// Genuine, and made with a key that is known here.
    Valid,
    /// Made with a key that is not known here.
    UnknownKey,
    /// Not to be relied on.
    Invalid,
}

/// The result of checking a signature, in words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub outcome: Outcome,
    pub summary: String,
    /// Fingerprint or ID of the key.
    pub key: Option<String>,
    /// Time in seconds since 1970, according to the signer.
    pub created: Option<u64>,
    /// Whether the signature fits the contents. It may still be worthless, for
    /// example because the key was revoked.
    #[serde(skip)]
    pub intact: bool,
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

fn describe_pgp(checked: &message::Checked) -> Report {
    let info = checked.signer.as_ref();
    let name = info.map_or_else(String::new, |info| printable(info.name()));
    let (outcome, summary) = match checked.verdict {
        Verdict::Valid => {
            let expired = info.is_some_and(|i| i.status(now()) == Status::Expired);
            let note = if expired {
                " The key has expired since."
            } else {
                ""
            };
            (Outcome::Valid, format!("Valid signature by {name}.{note}"))
        }
        Verdict::UnknownKey => {
            let text = "Cannot be checked: the key of the signer is not among your OpenPGP keys.";
            (Outcome::UnknownKey, text.to_owned())
        }
        Verdict::Revoked => {
            let text = format!("The key of {name} was revoked. Do not rely on this signature.");
            (Outcome::Invalid, text)
        }
        Verdict::Expired => {
            let text = format!("The signature by {name}, or the key when it signed, had expired.");
            (Outcome::Invalid, text)
        }
        Verdict::Invalid => {
            let text = format!("WRONG signature. {name} did not sign this, or it was changed.");
            (Outcome::Invalid, text)
        }
    };
    Report {
        outcome,
        summary,
        key: info
            .map(|info| info.fingerprint.clone())
            .or_else(|| checked.issuer.clone()),
        created: checked.created,
        intact: matches!(
            checked.verdict,
            Verdict::Valid | Verdict::Revoked | Verdict::Expired
        ),
    }
}

/// The keys that signatures are compared with.
pub struct KnownKeys {
    pgp: Vec<PublicKey>,
    ssh: km_ssh::store::KeyStore,
    /// People allowed to sign, with the file that says so.
    allowed: AllowedSigners,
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
        let mut pgp = Vec::new();
        for key in store.list()?.keys {
            pgp.push(store.public_key(&key.info.fingerprint)?);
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
            ssh: km_ssh::store::KeyStore::new(paths.ssh()),
            allowed,
        })
    }

    fn describe_ssh(&self, checked: &ssh_signature::Checked, expected: &str) -> Result<Report> {
        let names = self.allowed.names(checked);
        let own = self
            .ssh
            .list()?
            .into_iter()
            // The public keys of others can be in the same folder.
            .filter(|key| key.private != PrivatePart::Missing)
            .find(|key| key.fingerprint == checked.fingerprint);
        let (outcome, summary) = if !checked.valid && checked.namespace != expected {
            let made_for = printable(&checked.namespace);
            let text = format!("Made for the purpose `{made_for}`, not `{expected}`.");
            (Outcome::Invalid, text)
        } else if !checked.valid {
            let text = "WRONG signature. This was changed, or another file was signed.";
            (Outcome::Invalid, text.to_owned())
        } else if let Some(name) = names.first() {
            let text = format!("Valid signature by {}.", printable(name));
            (Outcome::Valid, text)
        } else if let Some(key) = own {
            let text = format!("Valid signature by your SSH key {}.", printable(&key.name));
            (Outcome::Valid, text)
        } else {
            let text = "Intact, but the key is neither yours nor in your list of allowed signers.";
            (Outcome::UnknownKey, text.to_owned())
        };
        Ok(Report {
            outcome,
            summary,
            key: Some(checked.fingerprint.clone()),
            created: None,
            intact: checked.valid,
        })
    }

    /// Checks a signature that is separate from the data. `open` starts to read
    /// the data from the beginning.
    pub fn verify<R: Read>(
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
        let checked = message::verify(signature, open, &self.pgp)?;
        Ok(checked.iter().map(describe_pgp).collect())
    }

    /// Checks readable text with a signature below it. Returns the text.
    pub fn verify_text(&self, text: &str) -> Result<(Vec<Report>, String)> {
        let (checked, text) = message::verify_text(text, &self.pgp)?;
        Ok((checked.iter().map(describe_pgp).collect(), text))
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
        Ok(checked.iter().map(describe_pgp).collect())
    }
}

/// Finds the stored keys that may open a message.
///
/// Several keys are returned only if the message hides who receives it. Then
/// they need their passphrases to find out.
pub fn keys_for(sealed: &message::Sealed<'_>, keys: &KeyStore) -> Result<Vec<KeyEntry>> {
    let mut locked = Vec::new();
    let mut open = None;
    for entry in keys.list()?.keys {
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
    Ok(open.map_or(locked, |entry| vec![entry]))
}

/// Whether a key can sign now.
pub fn can_sign(key: &KeyEntry) -> bool {
    key.secret != SecretPart::Missing && key.info.status(now()) == Status::Valid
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
        .map_err(|error| error.into_error())
        .with_context(|| format!("cannot write {}", path.display()))?;
    staged.commit()?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(outcome: Outcome) -> Report {
        Report {
            outcome,
            summary: String::new(),
            key: None,
            created: None,
            intact: outcome != Outcome::Invalid,
        }
    }

    #[test]
    fn one_wrong_signature_spoils_the_result() {
        use Outcome::{Invalid, UnknownKey, Valid};
        let all = |outcomes: &[Outcome]| {
            overall(&outcomes.iter().copied().map(report).collect::<Vec<_>>())
        };
        assert_eq!(all(&[]), Invalid);
        assert_eq!(all(&[Valid, Invalid]), Invalid);
        assert_eq!(all(&[UnknownKey, Valid]), Valid);
        assert_eq!(all(&[UnknownKey]), UnknownKey);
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
