//! Signatures made with SSH keys, in the format of `ssh-keygen -Y`.

use crate::key::KeyError;
use crate::store::{algorithm_name, strength};
use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::fmt::strtime;
use jiff::tz::TimeZone;
use km_core::algorithm::Strength;
use sha2::{Digest, Sha256, Sha512};
use ssh_key::authorized_keys::ConfigOpts;
use ssh_key::encoding::{Decode as _, PemDecoder};
use ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey, SshSig};
use std::io::{self, Read};

/// Purpose that `ssh-keygen` recommends for files.
pub const FILE_NAMESPACE: &str = "file";

const HEADER: &str = "-----BEGIN SSH SIGNATURE-----";

/// A signature could not be made or read.
#[derive(Debug, thiserror::Error)]
pub enum SignatureError {
    /// The input is something else.
    #[error("this is not an SSH signature")]
    Unrecognized,
    /// The signature is by a certificate, not by a plain key.
    #[error("signatures by SSH certificates are not supported, so this one was not checked")]
    Certificate,
    /// The purpose of a signature cannot be empty.
    #[error("the purpose of the signature is empty")]
    EmptyNamespace,
    /// The key itself is at fault.
    #[error(transparent)]
    Key(#[from] KeyError),
    /// The data could not be read.
    #[error("cannot read the data: {0}")]
    Io(#[from] io::Error),
}

fn digest(algorithm: HashAlg, mut data: impl Read) -> io::Result<Vec<u8>> {
    fn hash<D: Digest>(data: &mut impl Read) -> io::Result<Vec<u8>> {
        let mut hasher = D::new();
        let mut buffer = vec![0; 64 * 1024];
        loop {
            match data.read(&mut buffer) {
                Ok(0) => return Ok(hasher.finalize().to_vec()),
                Ok(size) => hasher.update(&buffer[..size]),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
    }
    match algorithm {
        HashAlg::Sha256 => hash::<Sha256>(&mut data),
        HashAlg::Sha512 => hash::<Sha512>(&mut data),
        _ => Err(io::ErrorKind::Unsupported.into()),
    }
}

/// Signs data. The `namespace` states the purpose, so that a signature for one
/// purpose cannot be used for another.
///
/// # Errors
/// Fails when the data cannot be read or the key is locked.
pub fn sign(key: &PrivateKey, namespace: &str, data: impl Read) -> Result<String, SignatureError> {
    if namespace.is_empty() {
        return Err(SignatureError::EmptyNamespace);
    }
    let digest = digest(HashAlg::Sha512, data)?;
    let signature = key
        .sign_prehash(namespace, HashAlg::Sha512, &digest)
        .and_then(|signature| signature.to_pem(LineEnding::LF))
        .map_err(KeyError::from)?;
    Ok(signature)
}

/// Whether a file starts like an SSH signature.
#[must_use]
pub fn is_signature(start: &[u8]) -> bool {
    start.trim_ascii_start().starts_with(HEADER.as_bytes())
}

/// Result of checking a signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// Whether the key in the signature signed this data for this purpose. It
    /// says nothing about who has the key.
    pub valid: bool,
    /// The purpose stated in the signature.
    pub namespace: String,
    /// The key in the signature, as one line.
    pub public_key: String,
    /// SHA-256 fingerprint of that key.
    pub fingerprint: String,
    /// Algorithm of that key.
    pub algorithm: String,
    /// Resistance to quantum computers, or `None` for an unknown algorithm.
    pub strength: Option<Strength>,
}

/// Whether a certificate stands where the key usually is. The library does not read
/// all kinds of them there, so this looks only at the name of the kind.
fn is_by_certificate(signature: &[u8]) -> bool {
    let kind = || -> ssh_key::encoding::Result<String> {
        let mut reader = PemDecoder::from_pem(signature)?;
        // The word `SSHSIG`, the version, and the length of the key.
        reader.read(&mut [0; 6])?;
        u32::decode(&mut reader)?;
        u32::decode(&mut reader)?;
        String::decode(&mut reader)
    };
    kind().is_ok_and(|kind| kind.contains("-cert"))
}

/// Checks a signature over data that was made for the purpose `namespace`.
///
/// # Errors
/// Fails when the signature or the data cannot be read, or a certificate signed. A
/// wrong signature is not an error.
pub fn verify(
    signature: &[u8],
    namespace: &str,
    data: impl Read,
) -> Result<Checked, SignatureError> {
    let signature = signature.trim_ascii_start();
    if is_by_certificate(signature) {
        return Err(SignatureError::Certificate);
    }
    let signature = SshSig::from_pem(signature).map_err(|_| SignatureError::Unrecognized)?;
    let key = PublicKey::from(signature.public_key().clone());
    let digest = digest(signature.hash_alg(), data)?;
    let valid = key.verify_prehash(namespace, &digest, &signature).is_ok();
    let algorithm = key.algorithm();
    Ok(Checked {
        valid,
        namespace: signature.namespace().to_owned(),
        public_key: key.to_openssh().map_err(KeyError::from)?,
        fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
        algorithm: algorithm_name(&algorithm),
        strength: strength(&algorithm),
    })
}

/// People whose signatures are accepted, from a file as `ssh-keygen` reads it
/// after `-f`.
#[derive(Debug, Clone, Default)]
pub struct AllowedSigners(Vec<Signer>);

#[derive(Debug, Clone)]
struct Signer {
    principals: String,
    namespaces: Option<String>,
    after: Option<Timestamp>,
    before: Option<Timestamp>,
    key: PublicKey,
}

/// Splits off the first word. Spaces inside quotation marks do not end it.
fn first_word(line: &str) -> (&str, &str) {
    let mut quoted = false;
    let end = line.find(|c: char| {
        quoted ^= c == '"';
        !quoted && c.is_ascii_whitespace()
    });
    let (word, rest) = line.split_at(end.unwrap_or(line.len()));
    (word, rest.trim_start())
}

/// Reads `YYYYMMDD[HHMM[SS]][Z]`, in local time without the `Z`.
fn parse_time(text: &str) -> Option<Timestamp> {
    let (digits, zone) = match text.strip_suffix('Z') {
        Some(digits) => (digits, TimeZone::UTC),
        None => (text, TimeZone::system()),
    };
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let full = match digits.len() {
        8 => format!("{digits}000000"),
        12 => format!("{digits}00"),
        14 => digits.to_owned(),
        _ => return None,
    };
    let time: DateTime = strtime::parse("%Y%m%d%H%M%S", full)
        .ok()?
        .to_datetime()
        .ok()?;
    Some(time.to_zoned_datetime(zone).ok()?.timestamp())
}

impl Signer {
    /// Reads a line. Returns `None` when any part of it is not understood,
    /// since ignoring a restriction would accept too much.
    fn parse(line: &str) -> Option<Self> {
        let (principals, rest) = first_word(line);
        let mut signer = Self {
            principals: principals.trim_matches('"').to_owned(),
            namespaces: None,
            after: None,
            before: None,
            key: PublicKey::from_openssh(rest)
                .or_else(|_| PublicKey::from_openssh(first_word(rest).1))
                .ok()?,
        };
        if PublicKey::from_openssh(rest).is_ok() {
            return Some(signer);
        }
        for option in ConfigOpts::new(first_word(rest).0).ok()?.iter() {
            let (name, value) = option.split_once('=')?;
            let value = value.trim_matches('"');
            match name.to_ascii_lowercase().as_str() {
                "namespaces" => signer.namespaces = Some(value.to_owned()),
                "valid-after" => signer.after = Some(parse_time(value)?),
                "valid-before" => signer.before = Some(parse_time(value)?),
                // Notably `cert-authority`, which is about another key.
                _ => return None,
            }
        }
        Some(signer)
    }
}

/// Matches a name against a pattern with `*` and `?`.
fn matches(mut pattern: &[u8], mut name: &[u8]) -> bool {
    // What follows the last star, and the part of the name where it was tried.
    let mut after_star = None;
    loop {
        match (pattern, name) {
            ([], []) => return true,
            ([b'*', rest @ ..], _) => {
                pattern = rest;
                after_star = Some((rest, name));
            }
            ([p, rest @ ..], [n, others @ ..]) if *p == b'?' || p == n => {
                (pattern, name) = (rest, others);
            }
            _ => match after_star {
                // The star takes one more letter. Earlier stars never need to.
                Some((rest, [_, others @ ..])) => {
                    (pattern, name) = (rest, others);
                    after_star = Some((rest, others));
                }
                _ => return false,
            },
        }
    }
}

/// Matches a name against a list. An entry after `!` excludes the name.
fn matches_list(list: &str, name: &str) -> bool {
    let mut found = false;
    for pattern in list.split(',') {
        let (excluded, pattern) = match pattern.strip_prefix('!') {
            Some(pattern) => (true, pattern),
            None => (false, pattern),
        };
        if matches(pattern.as_bytes(), name.as_bytes()) {
            if excluded {
                return false;
            }
            found = true;
        }
    }
    found
}

impl AllowedSigners {
    /// Reads the text of the file. Lines that are not understood accept nobody.
    pub fn parse(text: &str) -> Self {
        let lines = text.lines().map(str::trim);
        let lines = lines.filter(|line| !line.is_empty() && !line.starts_with('#'));
        Self(lines.filter_map(Signer::parse).collect())
    }

    /// Names of the people who may sign with the key of a signature.
    #[must_use]
    pub fn names(&self, checked: &Checked) -> Vec<&str> {
        self.names_at(checked, Timestamp::now())
    }

    fn names_at(&self, checked: &Checked, now: Timestamp) -> Vec<&str> {
        let Ok(key) = PublicKey::from_openssh(&checked.public_key) else {
            return Vec::new();
        };
        self.0
            .iter()
            .filter(|signer| signer.key.key_data() == key.key_data())
            .filter(|signer| {
                signer
                    .namespaces
                    .as_ref()
                    .is_none_or(|list| matches_list(list, &checked.namespace))
            })
            .filter(|signer| signer.after.is_none_or(|time| time <= now))
            .filter(|signer| signer.before.is_none_or(|time| now < time))
            .map(|signer| signer.principals.as_str())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::generate;
    use km_core::algorithm::SshAlgorithm;

    fn signed(namespace: &str) -> (Checked, String) {
        let key = generate(SshAlgorithm::Ed25519, "", None).unwrap();
        let signature = sign(&key, namespace, &b"hello"[..]).unwrap();
        let checked = verify(signature.as_bytes(), namespace, &b"hello"[..]).unwrap();
        assert!(checked.valid);
        let public_key = checked.public_key.clone();
        (checked, public_key)
    }

    #[test]
    fn signature_is_bound_to_data_and_purpose() {
        let key = generate(SshAlgorithm::default(), "", None).unwrap();
        let signature = sign(&key, "file", &b"hello"[..]).unwrap();
        assert!(is_signature(signature.as_bytes()));
        let valid =
            |namespace, data: &[u8]| verify(signature.as_bytes(), namespace, data).unwrap().valid;
        assert!(valid("file", b"hello"));
        assert!(!valid("file", b"changed"));
        assert!(!valid("git", b"hello"));
    }

    #[test]
    fn allowed_signers_are_found_by_key_and_purpose() {
        let (checked, key) = signed("file");
        let allows = |line: &str| {
            let list = AllowedSigners::parse(&line.replace("KEY", &key));
            list.names(&checked).join(";")
        };
        assert_eq!(
            allows("# comment\n\nme@example.org KEY note"),
            "me@example.org"
        );
        assert_eq!(allows("me namespaces=\"git,fi*\" KEY"), "me");
        assert_eq!(allows("me namespaces=\"git\" KEY"), "");
        assert_eq!(allows("me namespaces=\"*,!file\" KEY"), "");
        assert_eq!(allows("me cert-authority KEY"), "");
        assert_eq!(allows("me future-option=\"1\" KEY"), "");
        let (_, other) = signed("file");
        assert_eq!(allows(&format!("me {other}")), "");
    }

    #[test]
    fn patterns_match_like_in_openssh() {
        for (pattern, name, expected) in [
            ("", "", true),
            ("", "a", false),
            ("*", "", true),
            ("**", "ab", true),
            ("a", "ab", false),
            ("?", "", false),
            ("?*", "a", true),
            ("a*c", "abcbc", true),
            ("a*c", "abcb", false),
            ("*ab*b", "aabab", true),
            ("*a?c*e", "xabdabde", false),
            ("*a?c*e", "xabdabcde", true),
            ("file*", "fil", false),
        ] {
            let found = matches(pattern.as_bytes(), name.as_bytes());
            assert_eq!(found, expected, "{pattern} {name}");
        }
        // One call per letter would exhaust the stack, and trying all ways to divide
        // the name would take for ever.
        let name = "a".repeat(200_000);
        assert!(matches(b"*b", format!("{name}b").as_bytes()));
        let name = "a".repeat(2000);
        assert!(!matches(
            "*a".repeat(20).as_bytes(),
            format!("{name}b").as_bytes()
        ));
    }

    #[test]
    fn allowed_signers_respect_dates() {
        let (checked, key) = signed("file");
        let allows = |options: &str| {
            !AllowedSigners::parse(&format!("me {options} {key}"))
                .names(&checked)
                .is_empty()
        };
        assert!(allows(
            "valid-after=\"20200101\",valid-before=\"29990101Z\""
        ));
        assert!(!allows("valid-after=\"29990101\""));
        assert!(!allows("valid-before=\"202001011200Z\""));
        assert!(!allows("valid-before=\"never\""));
    }
}
