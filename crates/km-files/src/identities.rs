//! Stored keys for age: one's own, and the public keys of other people.

use crate::age::{Algorithm, Audience, Identity, Opener, Recipient, Sealed, encrypt, is_encrypted};
use crate::error::Error;
use crate::shelf::{Listing, PrivatePart, Shelf};
use jiff::Timestamp;
use secrecy::{ExposeSecret, SecretString};
use std::path::PathBuf;
use zeroize::Zeroizing;

/// A stored key.
#[derive(Debug, Clone)]
pub struct Entry {
    /// Name that the user chose.
    pub name: String,
    /// The public key.
    pub recipient: Recipient,
    /// Protection of the private key.
    pub private: PrivatePart,
}

impl Entry {
    /// The kind of key.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.recipient.algorithm()
    }
}

/// The stored keys. Private keys are in the format that `age -i` reads.
#[derive(Debug, Clone)]
pub struct Identities(Shelf);

/// Encrypts the text of a private key, if there is a passphrase.
fn protect(
    text: Zeroizing<String>,
    passphrase: Option<&SecretString>,
) -> Result<Zeroizing<String>, Error> {
    let Some(passphrase) = passphrase else {
        return Ok(text);
    };
    let mut output = Vec::new();
    let audience = Audience::Password(passphrase.clone());
    encrypt(&audience, true, text.as_bytes(), &mut output)?;
    String::from_utf8(output)
        .map(Zeroizing::new)
        .map_err(|_| Error::Damaged)
}

/// The text of a private key without its protection.
fn open(text: &str, passphrase: Option<&SecretString>) -> Result<Zeroizing<String>, Error> {
    if !is_encrypted(text.as_bytes()) {
        return Ok(Zeroizing::new(text.to_owned()));
    }
    let sealed = Sealed::read(text.trim_start().as_bytes())?;
    if !sealed.needs_password() {
        return Err(Error::Unrecognized("a private key of age"));
    }
    let passphrase = passphrase.ok_or(Error::PassphraseNeeded)?;
    let mut plain = Zeroizing::new(Vec::with_capacity(4096));
    sealed.open(&Opener::Password(passphrase.clone()), &mut *plain)?;
    let plain = std::str::from_utf8(&plain);
    let plain = plain.map_err(|_| Error::Unrecognized("a private key of age"))?;
    Ok(Zeroizing::new(plain.to_owned()))
}

/// Reads a private key, decrypting it if necessary.
fn unlock(text: &str, passphrase: Option<&SecretString>) -> Result<Identity, Error> {
    Identity::parse(&open(text, passphrase)?)
}

fn describe(identity: &Identity) -> Zeroizing<String> {
    let head = format!(
        "# created: {}\n# public key: {}\n",
        Timestamp::now().strftime("%Y-%m-%dT%H:%M:%SZ"),
        identity.recipient(),
    );
    // Text that grows would leave a copy of the key in memory.
    Zeroizing::new([&head, identity.to_text().expose_secret(), "\n"].concat())
}

impl Identities {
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
        let recipient = Recipient::parse(&self.0.public(name)?)?;
        let private = match self.0.private(name)? {
            None => PrivatePart::Missing,
            Some(text) if is_encrypted(text.as_bytes()) => PrivatePart::Encrypted,
            Some(_) => PrivatePart::Unencrypted,
        };
        Ok(Entry {
            name: name.to_owned(),
            recipient,
            private,
        })
    }

    /// Finds a public key: a stored one by its name, or the one that `text`
    /// itself is.
    ///
    /// # Errors
    /// Fails when it is neither.
    pub fn recipient(&self, text: &str) -> Result<Recipient, Error> {
        match self.get(text) {
            Ok(entry) => Ok(entry.recipient),
            // Post-quantum keys are too long for a name.
            Err(Error::NotFound(_) | Error::InvalidName(_)) if text.starts_with("age1") => {
                Recipient::parse(text)
            }
            Err(error) => Err(error),
        }
    }

    fn save(
        &self,
        name: &str,
        identity: &Identity,
        passphrase: Option<&SecretString>,
    ) -> Result<Entry, Error> {
        let private = protect(describe(identity), passphrase)?;
        let public = format!("{}\n", identity.recipient());
        self.0.save(name, &public, Some(&private))?;
        self.get(name)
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
        self.save(name, &Identity::generate(algorithm), passphrase)
    }

    /// Stores a key from a file: the public key of someone else, or a private
    /// key. `passphrase` opens a private key that is encrypted, and protects
    /// it here.
    ///
    /// # Errors
    /// Fails when the name is taken, the text holds no single key, or the
    /// passphrase does not fit.
    pub fn import(
        &self,
        name: &str,
        text: &str,
        passphrase: Option<&SecretString>,
    ) -> Result<Entry, Error> {
        self.check_free(name)?;
        if is_private(text) {
            return self.save(name, &unlock(text, passphrase)?, passphrase);
        }
        let recipients = Recipient::parse_all(text)?;
        let [recipient] = &recipients[..] else {
            return Err(Error::SeveralKeys(recipients.len()));
        };
        self.0.save(name, &format!("{recipient}\n"), None)?;
        self.get(name)
    }

    /// Reads a private key, decrypting it if necessary.
    ///
    /// # Errors
    /// Fails when the passphrase is missing or wrong.
    pub fn load(&self, name: &str, passphrase: Option<&SecretString>) -> Result<Identity, Error> {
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
        let public = self.get(name)?.recipient.to_string();
        let check = |text: &str, passphrase| {
            let identity = unlock(text, passphrase)?;
            let is_same = identity.recipient().to_string() == public;
            is_same.then_some(()).ok_or(Error::Damaged)
        };
        self.0.change_private(
            name,
            |text| {
                // The text stays the same, with the comments in it.
                let plain = open(text, old)?;
                check(&plain, None)?;
                protect(plain, new)
            },
            |text| check(text, new),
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

/// Whether the text of a key file holds a private key, encrypted or not.
#[must_use]
pub fn is_private(text: &str) -> bool {
    is_encrypted(text.as_bytes()) || text.contains("AGE-SECRET-KEY-")
}

/// Whether the text of a key file is encrypted.
#[must_use]
pub fn is_protected(text: &str) -> bool {
    is_encrypted(text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Identities) {
        let dir = tempfile::tempdir().unwrap();
        let store = Identities::new(dir.path().join("age"));
        (dir, store)
    }

    #[test]
    fn protected_key_needs_its_passphrase() {
        let (_dir, store) = store();
        let (right, wrong) = (SecretString::from("right"), SecretString::from("wrong"));
        let entry = store
            .generate("me", Algorithm::default(), Some(&right))
            .unwrap();
        assert_eq!(entry.private, PrivatePart::Encrypted);
        assert!(matches!(
            store.load("me", None),
            Err(Error::PassphraseNeeded)
        ));
        assert!(matches!(
            store.load("me", Some(&wrong)),
            Err(Error::WrongPassphrase)
        ));
        let identity = store.load("me", Some(&right)).unwrap();
        assert_eq!(
            identity.recipient().to_string(),
            entry.recipient.to_string()
        );
        let empty = SecretString::from("");
        assert!(
            store
                .generate("other", Algorithm::X25519, Some(&empty))
                .is_err()
        );
        assert_eq!(store.list().unwrap().len(), 1);
    }

    #[test]
    fn passphrase_is_added_changed_and_removed() {
        let (dir, store) = store();
        let (first, second) = (SecretString::from("first"), SecretString::from("second"));
        for (algorithm, name) in [(Algorithm::Hybrid, "new"), (Algorithm::X25519, "old")] {
            let entry = store.generate(name, algorithm, None).unwrap();
            let public = entry.recipient.to_string();
            let original = store.export_private(name).unwrap();
            let check = |old, new: Option<&SecretString>, expected| {
                let entry = store.change_passphrase(name, old, new).unwrap();
                assert_eq!(entry.private, expected);
                let identity = store.load(name, new).unwrap();
                assert_eq!(identity.recipient().to_string(), public);
            };
            check(None, Some(&first), PrivatePart::Encrypted);
            check(Some(&first), Some(&second), PrivatePart::Encrypted);
            assert!(store.load(name, Some(&first)).is_err());

            let before = store.export_private(name).unwrap();
            let empty = SecretString::from("");
            let change = |old, new| store.change_passphrase(name, old, new).unwrap_err();
            assert!(matches!(change(Some(&first), None), Error::WrongPassphrase));
            assert!(matches!(change(None, None), Error::PassphraseNeeded));
            assert!(matches!(
                change(Some(&second), Some(&empty)),
                Error::EmptyPassphrase
            ));
            assert_eq!(store.export_private(name).unwrap(), before);

            store.change_passphrase(name, Some(&second), None).unwrap();
            // Also the comments.
            assert_eq!(store.export_private(name).unwrap(), original);
        }
        let public = store.get("old").unwrap().recipient.to_string();
        store.import("friend", &public, None).unwrap();
        let error = store.change_passphrase("friend", None, None).unwrap_err();
        assert!(matches!(error, Error::NoPrivateKey(_)));
        // A file that belongs to another key is not touched.
        let folder = dir.path().join("age");
        std::fs::copy(folder.join("new.key"), folder.join("old.key")).unwrap();
        let error = store
            .change_passphrase("old", None, Some(&first))
            .unwrap_err();
        assert!(matches!(error, Error::Damaged), "{error}");
        assert_eq!(store.get("old").unwrap().private, PrivatePart::Unencrypted);
    }

    #[test]
    fn keys_are_imported_from_private_and_public_files() {
        let (_a, mine) = store();
        let (_b, other) = store();
        mine.generate("me", Algorithm::X25519, None).unwrap();
        let private = mine.export_private("me").unwrap();
        let public = mine.get("me").unwrap().recipient.to_string();
        let entry = other.import("copy", &private, None).unwrap();
        assert_eq!(entry.private, PrivatePart::Unencrypted);
        let entry = other.import("friend", &public, None).unwrap();
        assert_eq!(entry.private, PrivatePart::Missing);
        assert!(matches!(
            other.load("friend", None),
            Err(Error::NoPrivateKey(_))
        ));
        assert_eq!(other.recipient("friend").unwrap().to_string(), public);
        assert_eq!(other.recipient(&public).unwrap().to_string(), public);
        assert!(matches!(
            other.import("friend", &public, None),
            Err(Error::Exists(_))
        ));
        assert!(matches!(
            other.import("two", &format!("{public}\n{public}"), None),
            Err(Error::SeveralKeys(2))
        ));
        assert!(other.import("none", "hello", None).is_err());
    }
}
