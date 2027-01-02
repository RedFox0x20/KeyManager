//! Keys and signatures in the format of minisign.
//!
//! Minisign 2 added post-quantum keys. They are a choice and not the default,
//! because minisign 0.12 and older cannot read them.

use crate::error::Error;
use crate::shelf::{Listing, PrivatePart, Shelf};
use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest as _};
use jiff::Timestamp;
use km_core::algorithm::{Family, Strength};
use minisign::{ErrorKind, KeyAlgorithm, KeyPair, PError, SecretKeyBox, SignatureBox};
use secrecy::{ExposeSecret, SecretString};
use std::fmt::{self, Write as _};
use std::io::{Read, Seek};
use std::path::PathBuf;
use zeroize::Zeroizing;

const PRIVATE_COMMENT: &str = "minisign encrypted secret key";
const SIGNATURE_COMMENT: &str = "signature from minisign secret key";

fn id(number: &[u8]) -> String {
    // Shown with the last byte first, as minisign does.
    number.iter().rev().fold(String::new(), |mut text, byte| {
        // Writing to a string cannot fail.
        let _ = write!(text, "{byte:02X}");
        text
    })
}

/// Kinds of minisign keys.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// Ed25519.
    #[default]
    Ed25519,
    /// SLH-DSA-SHA2-128s.
    SlhDsa,
}

impl Algorithm {
    /// Every kind, with the default first.
    pub const ALL: &[Self] = &[Self::Ed25519, Self::SlhDsa];

    /// Stable name for the command line and JSON output.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::SlhDsa => "slh-dsa-128s",
        }
    }

    /// Name shown to the user.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ed25519 => "Ed25519",
            Self::SlhDsa => "SLH-DSA-128s",
        }
    }

    /// Resistance to quantum computers.
    #[must_use]
    pub const fn strength(self) -> Strength {
        match self {
            Self::Ed25519 => Strength::Classical,
            Self::SlhDsa => Strength::PostQuantum,
        }
    }

    /// Which kind of classical algorithm this is, if it is one.
    #[must_use]
    pub const fn family(self) -> Option<Family> {
        match self {
            Self::Ed25519 => Some(Family::SmallCurve),
            Self::SlhDsa => None,
        }
    }

    /// The most important part of [`Self::note`], in a few words.
    #[must_use]
    pub const fn brief(self) -> &'static str {
        match self {
            Self::Ed25519 => "Works with minisign 0.12 and older",
            Self::SlhDsa => "Needs minisign 2",
        }
    }

    /// One sentence that helps the user choose.
    #[must_use]
    pub const fn note(self) -> &'static str {
        match self {
            Self::Ed25519 => {
                "Not post-quantum, but the only kind that minisign 0.12 and older can read."
            }
            Self::SlhDsa => "Needs minisign 2: version 0.12 and older cannot read it.",
        }
    }

    /// Usual extension of the signatures.
    #[must_use]
    pub fn extension(self) -> &'static str {
        KeyAlgorithm::from(self)
            .signature_suffix()
            .trim_start_matches('.')
    }
}

impl From<KeyAlgorithm> for Algorithm {
    fn from(algorithm: KeyAlgorithm) -> Self {
        match algorithm {
            KeyAlgorithm::Ed25519 => Self::Ed25519,
            KeyAlgorithm::SlhDsa => Self::SlhDsa,
        }
    }
}

impl From<Algorithm> for KeyAlgorithm {
    fn from(algorithm: Algorithm) -> Self {
        match algorithm {
            Algorithm::Ed25519 => Self::Ed25519,
            Algorithm::SlhDsa => Self::SlhDsa,
        }
    }
}

/// A public key.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(minisign::PublicKey);

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.id())
    }
}

impl PublicKey {
    /// Reads a key, with or without the comment above it.
    ///
    /// # Errors
    /// Fails when the text is something else.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let mut lines = text.trim().lines();
        let line = lines.next_back().unwrap_or_default();
        minisign::PublicKey::from_base64(line)
            .map(Self)
            .map_err(|_| Error::Unrecognized("a public key of minisign"))
    }

    /// Short number that signatures refer to. It proves nothing.
    #[must_use]
    pub fn id(&self) -> String {
        id(self.0.keynum())
    }

    /// The key in one line.
    #[must_use]
    pub fn line(&self) -> String {
        self.0.to_base64()
    }

    /// The kind of key.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.0.algorithm().into()
    }

    /// The contents of a public key file.
    #[must_use]
    pub fn text(&self) -> String {
        let comment = format!("untrusted comment: minisign public key {}", self.id());
        format!("{comment}\n{}\n", self.line())
    }
}

/// A private key that is ready for use.
pub struct PrivateKey(minisign::SecretKey);

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey(..)")
    }
}

/// Explains failures of the library.
fn failed(error: &PError) -> Error {
    Error::Minisign(error.to_string())
}

impl PrivateKey {
    /// The kind of key.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.0.algorithm().into()
    }

    /// Signs data. `comment` is signed too; without one, it has the time and
    /// the name of the file.
    ///
    /// # Errors
    /// Fails when the data cannot be read or the comment has several lines.
    pub fn sign(
        &self,
        data: impl Read,
        file: Option<&str>,
        comment: Option<&str>,
    ) -> Result<String, Error> {
        let comment = comment.map_or_else(
            || {
                let mut comment = format!("timestamp:{}", Timestamp::now().as_second());
                if let Some(file) = file {
                    comment.push_str("\tfile:");
                    comment.extend(file.chars().filter(|c| !c.is_control()));
                }
                comment
            },
            str::to_owned,
        );
        let signature =
            minisign::sign(None, &self.0, data, Some(&comment), Some(SIGNATURE_COMMENT));
        Ok(signature.map_err(|e| failed(&e))?.into_string())
    }
}

/// A signature, not checked yet.
#[derive(Clone)]
pub struct Signature(SignatureBox);

/// Whether a file starts like a signature or key of minisign.
#[must_use]
pub fn is_signature(start: &[u8]) -> bool {
    start.starts_with(b"untrusted comment: ")
}

impl Signature {
    /// Reads a signature.
    ///
    /// # Errors
    /// Fails when the text is something else.
    pub fn parse(text: &str) -> Result<Self, Error> {
        SignatureBox::from_string(text)
            .map(Self)
            .map_err(|_| Error::Unrecognized("a signature of minisign"))
    }

    /// Number of the key that signed, according to the signature.
    #[must_use]
    pub fn key_id(&self) -> String {
        id(self.0.keynum())
    }

    /// The comment of the signer. Only a valid signature proves it.
    #[must_use]
    pub fn trusted_comment(&self) -> String {
        self.0.trusted_comment().unwrap_or_default()
    }

    /// The time in the usual form of the comment, in seconds since 1970.
    #[must_use]
    pub fn created(&self) -> Option<u64> {
        let comment = self.trusted_comment();
        let time = comment.strip_prefix("timestamp:")?;
        time.split('\t').next()?.parse().ok()
    }

    /// Whether this key signed this data and the trusted comment.
    ///
    /// # Errors
    /// Fails when the data cannot be read. A wrong signature is not an error.
    pub fn verify(&self, key: &PublicKey, data: impl Read + Seek) -> Result<bool, Error> {
        match minisign::verify(&key.0, &self.0, data, true, false, true) {
            Ok(()) => Ok(true),
            Err(error) if matches!(error.kind(), ErrorKind::Verify) => Ok(false),
            Err(error) => Err(failed(&error)),
        }
    }
}

/// A stored key.
#[derive(Debug, Clone)]
pub struct Entry {
    /// Name that the user chose.
    pub name: String,
    /// The public key.
    pub key: PublicKey,
    /// Protection of the private key.
    pub private: PrivatePart,
}

/// The stored keys, in the files that minisign itself uses.
#[derive(Debug, Clone)]
pub struct Keys(Shelf);

/// Whether the text of a key file is a private key.
#[must_use]
pub fn is_private(text: &str) -> bool {
    let line = text.trim().lines().next_back().unwrap_or_default();
    // Private keys are more than twice as long as public ones.
    is_signature(text.as_bytes()) && line.len() > 200
}

fn unprotected(text: &str) -> Result<minisign::SecretKey, PError> {
    SecretKeyBox::from(text.to_owned()).into_unencrypted_secret_key()
}

/// Whether the text of a key file is a private key with a passphrase.
#[must_use]
pub fn is_protected(text: &str) -> bool {
    is_private(text) && unprotected(text).is_err()
}

fn unlock(text: &str, passphrase: Option<&SecretString>) -> Result<PrivateKey, Error> {
    if let Ok(key) = unprotected(text) {
        return Ok(PrivateKey(key));
    }
    let passphrase = passphrase.ok_or(Error::PassphraseNeeded)?;
    // Without one, the library would ask in the terminal.
    let passphrase = passphrase.expose_secret().to_owned();
    SecretKeyBox::from(text.to_owned())
        .into_secret_key(Some(passphrase))
        .map(PrivateKey)
        .map_err(|error| {
            if error.to_string().starts_with("Wrong password") {
                Error::WrongPassphrase
            } else {
                failed(&error)
            }
        })
}

/// Where the parts of a private key are in its binary form: the kind of key, the
/// protection with its salt and costs, and then what the passphrase protects, which
/// are the number of the key, the key itself and a checksum over all but the
/// protection.
const KIND_END: usize = 2;
const SECRET_START: usize = 54;
const CHECKSUM_START: usize = 126;

/// Gives a key another passphrase, or none.
///
/// The library protects only the keys that it generates. The protection is a
/// stream of bytes that depends on nothing but the passphrase, salt and costs, and
/// is combined with the secret by XOR. So a new key that nobody keeps gives a
/// fresh salt and the stream for it.
fn protect(
    key: &minisign::SecretKey,
    passphrase: Option<&SecretString>,
) -> Result<minisign::SecretKey, Error> {
    let algorithm = key.algorithm();
    let (locked, open) = if let Some(passphrase) = passphrase {
        let passphrase = || Some(passphrase.expose_secret().to_owned());
        let pair = KeyPair::generate_encrypted_keypair(algorithm, passphrase());
        let locked = pair.map_err(|e| failed(&e))?.sk;
        let text = locked.to_box(None).map_err(|e| failed(&e))?;
        let open = text.into_secret_key(passphrase());
        (locked, open.map_err(|e| failed(&e))?)
    } else {
        let pair = KeyPair::generate_unencrypted_keypair(algorithm);
        let key = pair.map_err(|e| failed(&e))?.sk;
        (key.clone(), key)
    };
    let bytes = |key: &minisign::SecretKey| Zeroizing::new(key.to_bytes());
    let (mut secret, mut new, open) = (bytes(key), bytes(&locked), bytes(&open));
    let (parts, checksum) = secret
        .split_at_mut_checked(CHECKSUM_START)
        .ok_or(Error::Damaged)?;
    if checksum.iter().all(|&byte| byte == 0) {
        // Minisign 0.12 leaves it out if there is no passphrase, but a key with one
        // needs it.
        let hash = Blake2b::<U32>::new()
            .chain_update(&parts[..KIND_END])
            .chain_update(&parts[SECRET_START..]);
        checksum.copy_from_slice(&hash.finalize());
    }
    for ((new, open), secret) in new.iter_mut().zip(&*open).zip(&*secret).skip(SECRET_START) {
        *new ^= open ^ secret;
    }
    minisign::SecretKey::from_bytes(&new).map_err(|e| failed(&e))
}

impl Keys {
    /// Uses the keys in `dir`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self(Shelf::new(dir.into()))
    }

    /// Lists all keys, sorted by name. Files that hold no key are left out.
    ///
    /// # Errors
    /// Fails when the directory exists but cannot be read.
    pub fn list(&self) -> Result<Vec<Entry>, Error> {
        Ok(self.listing()?.keys)
    }

    /// Like [`Self::list`], but also names the keys that cannot be used.
    ///
    /// # Errors
    /// Fails when the directory exists but cannot be read.
    pub fn listing(&self) -> Result<Listing<Entry>, Error> {
        self.0.listing(|name| self.get(name))
    }

    /// The file with the private key, which exists only for one's own keys.
    ///
    /// # Errors
    /// Fails when the name is unusable.
    pub fn private_path(&self, name: &str) -> Result<PathBuf, Error> {
        self.0.private_path(name)
    }

    /// Finds a key by name.
    ///
    /// # Errors
    /// Fails when there is none.
    pub fn get(&self, name: &str) -> Result<Entry, Error> {
        let key = PublicKey::parse(&self.0.public(name)?)?;
        let private = match self.0.private(name)? {
            None => PrivatePart::Missing,
            Some(text) if is_protected(&text) => PrivatePart::Encrypted,
            Some(_) => PrivatePart::Unencrypted,
        };
        Ok(Entry {
            name: name.to_owned(),
            key,
            private,
        })
    }

    /// Fails early, before slow work or questions.
    ///
    /// # Errors
    /// Fails when the name is unusable or taken.
    pub fn check_free(&self, name: &str) -> Result<(), Error> {
        self.0.check_free(name)
    }

    /// Creates a key.
    ///
    /// # Errors
    /// Fails when the name is taken or the passphrase is empty.
    pub fn generate(
        &self,
        name: &str,
        algorithm: Algorithm,
        passphrase: Option<&SecretString>,
    ) -> Result<Entry, Error> {
        self.check_free(name)?;
        let algorithm = algorithm.into();
        let pair = match passphrase.map(ExposeSecret::expose_secret) {
            Some("") => return Err(Error::EmptyPassphrase),
            Some(passphrase) => {
                KeyPair::generate_encrypted_keypair(algorithm, Some(passphrase.to_owned()))
            }
            None => KeyPair::generate_unencrypted_keypair(algorithm),
        }
        .map_err(|e| failed(&e))?;
        let private = pair.sk.to_box(Some(PRIVATE_COMMENT));
        let private = Zeroizing::new(private.map_err(|e| failed(&e))?.into_string());
        self.0
            .save(name, &PublicKey(pair.pk).text(), Some(&private))?;
        self.get(name)
    }

    /// Stores a key from a file: the public key of someone else, or a private
    /// key. A passphrase must open the private key; it cannot be added here.
    ///
    /// # Errors
    /// Fails when the name is taken, the text holds no key, or the passphrase
    /// does not fit.
    pub fn import(
        &self,
        name: &str,
        text: &str,
        passphrase: Option<&SecretString>,
    ) -> Result<Entry, Error> {
        self.check_free(name)?;
        if is_private(text) {
            let key = unlock(text, passphrase)?.0;
            let public = minisign::PublicKey::from_secret_key(&key).map_err(|e| failed(&e))?;
            self.0.save(name, &PublicKey(public).text(), Some(text))?;
        } else {
            self.0.save(name, &PublicKey::parse(text)?.text(), None)?;
        }
        self.get(name)
    }

    /// Reads a private key, decrypting it if necessary.
    ///
    /// # Errors
    /// Fails when the passphrase is missing or wrong.
    pub fn load(&self, name: &str, passphrase: Option<&SecretString>) -> Result<PrivateKey, Error> {
        unlock(&self.export_private(name)?, passphrase)
    }

    /// Changes, adds or removes the passphrase of a private key. `old` is ignored if
    /// the key has none.
    ///
    /// # Errors
    /// Fails when the old passphrase is missing or wrong, or the new one is empty.
    /// The file then stays as it is.
    pub fn change_passphrase(
        &self,
        name: &str,
        old: Option<&SecretString>,
        new: Option<&SecretString>,
    ) -> Result<Entry, Error> {
        if new.is_some_and(|new| new.expose_secret().is_empty()) {
            return Err(Error::EmptyPassphrase);
        }
        let public = self.get(name)?.key;
        let check = |text: &str, passphrase| {
            let key = unlock(text, passphrase)?.0;
            let found = minisign::PublicKey::from_secret_key(&key).map_err(|e| failed(&e))?;
            let is_same = PublicKey(found) == public;
            is_same.then_some(key).ok_or(Error::Damaged)
        };
        self.0.change_private(
            name,
            |text| {
                let key = protect(&check(text, old)?, new)?;
                let comment = text.lines().next().unwrap_or_default();
                let comment = comment.strip_prefix("untrusted comment: ");
                let text = key.to_box(comment.or(Some(PRIVATE_COMMENT)));
                Ok(Zeroizing::new(text.map_err(|e| failed(&e))?.into_string()))
            },
            |text| check(text, new).map(drop),
        )?;
        self.get(name)
    }

    /// The private key as it is stored, still encrypted if it has a passphrase.
    ///
    /// # Errors
    /// Fails when only the public key is here.
    pub fn export_private(&self, name: &str) -> Result<Zeroizing<String>, Error> {
        self.get(name)?;
        self.0
            .private(name)?
            .ok_or_else(|| Error::NoPrivateKey(name.to_owned()))
    }

    /// Deletes a key. This cannot be undone.
    ///
    /// # Errors
    /// Fails when there is none or it cannot be removed.
    pub fn delete(&self, name: &str) -> Result<(), Error> {
        self.0.delete(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn signature_covers_data_and_comment(algorithm: Algorithm) {
        let dir = tempfile::tempdir().unwrap();
        let keys = Keys::new(dir.path());
        let me = keys.generate("me", algorithm, None).unwrap();
        let other = keys.generate("other", algorithm, None).unwrap();
        assert_eq!(me.key.algorithm(), algorithm);
        let key = keys.load("me", None).unwrap();
        let text = key.sign(&b"hello"[..], Some("a\nb"), None).unwrap();
        let signature = Signature::parse(&text).unwrap();
        assert_eq!(signature.key_id(), me.key.id());
        assert!(signature.created().is_some());
        assert!(signature.trusted_comment().ends_with("\tfile:ab"));
        let valid = |text: &str, key: &Entry, data: &'static [u8]| {
            let signature = Signature::parse(text).unwrap();
            signature.verify(&key.key, Cursor::new(data)).unwrap()
        };
        assert!(valid(&text, &me, b"hello"));
        assert!(!valid(&text, &me, b"hellO"));
        assert!(!valid(&text, &other, b"hello"));
        assert!(!valid(&text.replace("file:ab", "file:ac"), &me, b"hello"));
        assert!(key.sign(&b""[..], None, Some("two\nlines")).is_err());
        assert!(Signature::parse("hello").is_err());
    }

    #[test]
    fn ed25519_signature_covers_data_and_comment() {
        signature_covers_data_and_comment(Algorithm::Ed25519);
    }

    #[test]
    fn slh_dsa_signature_covers_data_and_comment() {
        signature_covers_data_and_comment(Algorithm::SlhDsa);
    }

    #[test]
    fn changed_slh_dsa_signature_is_never_valid() {
        let dir = tempfile::tempdir().unwrap();
        let keys = Keys::new(dir.path());
        let me = keys.generate("me", Algorithm::SlhDsa, None).unwrap();
        let key = keys.load("me", None).unwrap();
        let text = key.sign(&b"hello"[..], None, None).unwrap();
        let start = text.find('\n').unwrap() + 1;
        let end = start + text[start..].find('\n').unwrap();
        // The algorithm, the key number, and places all over the signature.
        let places = [0, 5, 20, 5_000].map(|place| start + place);
        for place in places.into_iter().chain([end - 5]) {
            let mut changed = text.clone().into_bytes();
            changed[place] = if changed[place] == b'A' { b'B' } else { b'A' };
            let changed = String::from_utf8(changed).unwrap();
            let valid = Signature::parse(&changed)
                .and_then(|signature| signature.verify(&me.key, Cursor::new(b"hello")));
            assert!(!matches!(valid, Ok(true)), "changed at {place}");
        }
        let shorter = format!("{}{}", &text[..end - 8], &text[end..]);
        assert!(Signature::parse(&shorter).is_err());
    }

    fn protected_key_needs_its_passphrase(algorithm: Algorithm) {
        let dir = tempfile::tempdir().unwrap();
        let keys = Keys::new(dir.path());
        let (right, wrong) = (SecretString::from("right"), SecretString::from("wrong"));
        let entry = keys.generate("me", algorithm, Some(&right)).unwrap();
        assert_eq!(entry.private, PrivatePart::Encrypted);
        assert!(matches!(
            keys.load("me", None),
            Err(Error::PassphraseNeeded)
        ));
        assert!(matches!(
            keys.load("me", Some(&wrong)),
            Err(Error::WrongPassphrase)
        ));
        let text = keys.export_private("me").unwrap();
        assert!(keys.import("copy", &text, Some(&wrong)).is_err());
        let copy = keys.import("copy", &text, Some(&right)).unwrap();
        assert_eq!(copy.key, entry.key);
        let public = keys.import("public", &entry.key.line(), None).unwrap();
        assert_eq!(public.private, PrivatePart::Missing);
        assert!(keys.import("nothing", "hello", None).is_err());
        let empty = SecretString::from("");
        assert!(matches!(
            keys.generate("empty", algorithm, Some(&empty)),
            Err(Error::EmptyPassphrase)
        ));
    }

    #[test]
    fn protected_ed25519_key_needs_its_passphrase() {
        protected_key_needs_its_passphrase(Algorithm::Ed25519);
    }

    #[test]
    fn protected_slh_dsa_key_needs_its_passphrase() {
        protected_key_needs_its_passphrase(Algorithm::SlhDsa);
    }

    fn passphrase_is_added_changed_and_removed(algorithm: Algorithm) {
        let dir = tempfile::tempdir().unwrap();
        let keys = Keys::new(dir.path());
        let (first, second) = (SecretString::from("first"), SecretString::from("second"));
        let entry = keys.generate("me", algorithm, None).unwrap();
        let original = keys.export_private("me").unwrap();
        let file = dir.path().join("me.key");
        // The comment is the user's.
        let own = original.replacen(PRIVATE_COMMENT, "my key", 1);
        std::fs::write(&file, &own).unwrap();
        for (old, new, expected) in [
            (None, Some(&first), PrivatePart::Encrypted),
            (Some(&first), Some(&second), PrivatePart::Encrypted),
        ] {
            let changed = keys.change_passphrase("me", old, new).unwrap();
            assert_eq!((changed.private, &changed.key), (expected, &entry.key));
            let key = keys.load("me", new).unwrap();
            let signature = key.sign(&b"hello"[..], None, None).unwrap();
            let signature = Signature::parse(&signature).unwrap();
            assert!(signature.verify(&entry.key, Cursor::new(b"hello")).unwrap());
        }
        let before = keys.export_private("me").unwrap();
        assert!(before.starts_with("untrusted comment: my key\n"));
        let change = |old, new| keys.change_passphrase("me", old, new).unwrap_err();
        assert!(matches!(change(Some(&first), None), Error::WrongPassphrase));
        assert!(matches!(change(None, None), Error::PassphraseNeeded));
        let empty = SecretString::from("");
        assert!(matches!(
            change(Some(&second), Some(&empty)),
            Error::EmptyPassphrase
        ));
        assert_eq!(keys.export_private("me").unwrap(), before);
        keys.change_passphrase("me", Some(&second), None).unwrap();
        assert_eq!(*keys.export_private("me").unwrap(), own);
        // A file that belongs to another key is not touched.
        keys.generate("other", algorithm, None).unwrap();
        std::fs::copy(dir.path().join("other.key"), &file).unwrap();
        let error = change(None, Some(&first));
        assert!(matches!(error, Error::Damaged), "{error}");
    }

    #[test]
    fn passphrase_of_an_ed25519_key_is_changed() {
        passphrase_is_added_changed_and_removed(Algorithm::Ed25519);
    }

    #[test]
    fn passphrase_of_an_slh_dsa_key_is_changed() {
        passphrase_is_added_changed_and_removed(Algorithm::SlhDsa);
    }

    #[test]
    fn same_passphrase_never_protects_two_keys_in_the_same_way() {
        let dir = tempfile::tempdir().unwrap();
        let keys = Keys::new(dir.path());
        let passphrase = SecretString::from("same");
        keys.generate("me", Algorithm::Ed25519, None).unwrap();
        let mut seen = Vec::new();
        for old in [None, Some(&passphrase)] {
            keys.change_passphrase("me", old, Some(&passphrase))
                .unwrap();
            seen.push(keys.export_private("me").unwrap());
        }
        assert_ne!(seen[0], seen[1]);
    }

    /// As `minisign -W` of version 0.12 writes it.
    #[test]
    fn key_without_a_checksum_gets_a_passphrase() {
        use base64ct::{Base64, Encoding as _};
        let dir = tempfile::tempdir().unwrap();
        let keys = Keys::new(dir.path());
        keys.generate("me", Algorithm::Ed25519, None).unwrap();
        let text = keys.export_private("me").unwrap();
        let (comment, line) = text.trim_end().split_once('\n').unwrap();
        let mut bytes = Base64::decode_vec(line).unwrap();
        bytes[CHECKSUM_START..].fill(0);
        let text = format!("{comment}\n{}\n", Base64::encode_string(&bytes));
        std::fs::write(dir.path().join("me.key"), text).unwrap();
        let passphrase = SecretString::from("first");
        keys.change_passphrase("me", None, Some(&passphrase))
            .unwrap();
        keys.load("me", Some(&passphrase)).unwrap();
    }
}
