//! Warnings about old algorithms and formats, in the same words everywhere.

use serde::Serialize;
use std::fmt;

/// RSA keys with fewer bits than this should be replaced in the next years. NIST
/// wants them gone by 2030.
const AGING_RSA: usize = 3072;
/// RSA keys with fewer bits than this can be broken with a large effort.
const WEAK_RSA: usize = 2048;

/// What to use instead of an old key. Authorities want Ed25519 gone as well, only later.
const REPLACE_KEY: &str =
    "Replace it with a post-quantum key, or with Ed25519 until your programs can use one.";

/// How urgent it is to replace something.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Urgency {
    /// Nobody can break it yet, but it will not last.
    Aging,
    /// It is broken, or can be broken with enough effort.
    Insecure,
}

/// Something that still works here, but that the user should replace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Outdated {
    /// How urgent it is.
    pub urgency: Urgency,
    /// What is old, as a sentence.
    pub what: String,
    /// What to use instead, as a sentence.
    pub advice: String,
    /// The command that does it, if there is one.
    pub command: Option<String>,
}

impl Outdated {
    fn new(urgency: Urgency, what: impl Into<String>, advice: impl Into<String>) -> Self {
        Self {
            urgency,
            what: what.into(),
            advice: advice.into(),
            command: None,
        }
    }

    /// Names the command that replaces it.
    #[must_use]
    pub fn with_command(mut self, command: impl Into<String>) -> Self {
        self.command = Some(command.into());
        self
    }

    /// An RSA key, if it is too short.
    #[must_use]
    pub fn rsa(bits: usize) -> Option<Self> {
        let advice = REPLACE_KEY;
        if bits < WEAK_RSA {
            let what = format!("This RSA key has only {bits} bits and can be broken.");
            Some(Self::new(Urgency::Insecure, what, advice))
        } else if bits < AGING_RSA {
            let what = format!("This RSA key has {bits} bits, which is too short for the future.");
            Some(Self::new(Urgency::Aging, what, advice))
        } else {
            None
        }
    }

    /// A DSA key.
    #[must_use]
    pub fn dsa() -> Self {
        Self::new(
            Urgency::Insecure,
            "This is a DSA key. DSA is no longer secure, and most programs refuse it.",
            REPLACE_KEY,
        )
    }

    /// An `ElGamal` key.
    #[must_use]
    pub fn elgamal() -> Self {
        Self::new(
            Urgency::Insecure,
            "This key encrypts with ElGamal, which current standards no longer allow.",
            "Create a new key, and encrypt again what you want to keep.",
        )
    }

    /// A key on a curve that few programs support.
    #[must_use]
    pub fn rare_curve(curve: &str) -> Self {
        Self::new(
            Urgency::Aging,
            format!("This key uses the curve {curve}, which few OpenPGP programs support."),
            REPLACE_KEY,
        )
    }

    /// A key file whose passphrase is badly protected.
    #[must_use]
    pub fn key_file() -> Self {
        Self::new(
            Urgency::Insecure,
            "The file of this key has an old format, in which the password is easy to guess.",
            "Convert the file.",
        )
    }

    /// A message that is encrypted with triple DES.
    #[must_use]
    pub fn triple_des() -> Self {
        Self::new(
            Urgency::Insecure,
            "This was encrypted with 3DES, which is no longer secure.",
            "Ask the sender to use AES, and encrypt again what you want to keep.",
        )
    }

    /// A signature with SHA-1. `subject` names what it is on.
    #[must_use]
    pub fn sha1(subject: &str) -> Self {
        Self::new(
            Urgency::Insecure,
            format!("The signature on {subject} uses SHA-1. Others can forge such signatures."),
            "Ask for a new one with SHA-256.",
        )
    }

    /// A key file in an old format that is not dangerous by itself.
    #[must_use]
    pub fn key_format() -> Self {
        Self::new(
            Urgency::Aging,
            "The file of this key has a format that OpenSSH no longer writes.",
            "Convert the file.",
        )
    }

    /// A login to an SSH server that accepts only SHA-1 from RSA keys.
    #[must_use]
    pub fn sha1_login() -> Self {
        Self::new(
            Urgency::Insecure,
            "An SSH server accepts this RSA key only with SHA-1, which is broken.",
            "Update the server, or log in with an Ed25519 key.",
        )
    }

    /// A signature with SHA-1 that `gpg` asked for, since the key is one of the
    /// oldest DSA keys.
    #[must_use]
    pub fn sha1_dsa() -> Self {
        Self::new(
            Urgency::Insecure,
            "By default, `gpg` signs with this old DSA key only with SHA-1. Others can forge such \
             signatures.",
            "Replace the key.",
        )
        .with_command("keymanager pgp generate")
    }

    /// The old file of a key that was imported. Our own copy is well protected.
    #[must_use]
    pub fn imported_key_file(file: &str) -> Self {
        Self::new(
            Urgency::Insecure,
            format!("The password in {file} is easy to guess, because of its old format."),
            "The key is stored safely here now, so delete that file when everything works.",
        )
    }

    /// The RSA key in a certificate, if it is too short. Public authorities still
    /// issue certificates for 2048 bits, so those are not mentioned.
    #[must_use]
    pub fn rsa_certificate(name: &str, bits: usize) -> Option<Self> {
        (bits < WEAK_RSA).then(|| {
            Self::new(
                Urgency::Insecure,
                format!("The RSA key of {name} has only {bits} bits and can be broken."),
                "Replace the certificate by one with a new key.",
            )
        })
    }
}

impl fmt::Display for Outdated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let word = match self.urgency {
            Urgency::Insecure => "outdated and insecure",
            Urgency::Aging => "outdated",
        };
        write!(f, "WARNING: {word}. {} {}", self.what, self.advice)?;
        if let Some(command) = &self.command {
            write!(f, " Use `{command}`.")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_rsa_keys_are_more_urgent() {
        let urgency = |bits| Outdated::rsa(bits).map(|found| found.urgency);
        assert_eq!(urgency(1024), Some(Urgency::Insecure));
        assert_eq!(urgency(2048), Some(Urgency::Aging));
        assert_eq!(urgency(3072), None);
    }

    #[test]
    fn text_starts_with_the_warning_and_ends_with_the_command() {
        let text = Outdated::key_file()
            .with_command("keymanager ssh convert id")
            .to_string();
        assert!(text.starts_with("WARNING: outdated and insecure. "));
        assert!(text.ends_with(" Use `keymanager ssh convert id`."));
    }
}
