//! Certificates with their private keys, one directory for each.

use km_legacy::{Description, LegacyError};
use km_platform::batch::{Batch, BatchError};
use km_platform::fs::{Access, Existing, Staged, WriteError, create_private_dir, write_private};
use pkcs8::der::pem::LineEnding;
use pkcs8::{PrivateKeyInfoRef, SecretDocument};
use secrecy::{ExposeSecret, SecretString};
use std::fs::File;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const CERTIFICATE: &str = "certificate.pem";
/// Backups leave out files with such names.
const LOCK: &str = ".keymanager-lock";
/// Names of the files that are only locked. They always stay, and hold nothing.
pub const LOCKS: [&str; 2] = [LOCK, crate::authorities::LOCK];
/// Name of the file with the private key.
pub const KEY: &str = "key.pem";
const PLAIN: &str = "PRIVATE KEY";
const ENCRYPTED: &str = "ENCRYPTED PRIVATE KEY";

/// An operation on the stored certificates failed.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The name cannot be used for a directory.
    #[error("`{0}` is not a usable name; use letters, digits and . _ - only")]
    InvalidName(String),
    /// Nothing has this name.
    #[error("there is no certificate named `{0}`")]
    NotFound(String),
    /// The name belongs to another certificate.
    #[error("there is already something named `{0}`")]
    NameTaken(String),
    /// The private key is not here.
    #[error("`{0}` has no private key here")]
    NoPrivateKey(String),
    /// An empty passphrase would leave the key unprotected by accident.
    #[error("the passphrase is empty")]
    EmptyPassphrase,
    /// The key is encrypted and no passphrase was given.
    #[error("the key needs a passphrase")]
    PassphraseNeeded,
    /// The passphrase does not match.
    #[error("the passphrase is wrong")]
    WrongPassphrase,
    /// The key is in a format that cannot be read.
    #[error("the private key cannot be read: {0}")]
    Key(String),
    /// A file could not be written.
    #[error(transparent)]
    Write(#[from] WriteError),
    /// Files that belong together could not be written.
    #[error(transparent)]
    Together(#[from] BatchError),
    /// A file could not be read or removed.
    #[error("cannot access {path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
}

/// Protection of a private key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivatePart {
    /// Only the certificate is here.
    Missing,
    /// Protected by a passphrase.
    Encrypted,
    /// Readable by anyone who obtains the file.
    Unencrypted,
}

/// A stored certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Name of its directory.
    pub name: String,
    /// The certificate, followed by those of its issuers, as PEM. The root is
    /// left out, unless this is the root. It is empty while a request waits for
    /// its certificate.
    pub chain: String,
    /// Protection of the private key.
    pub private: PrivatePart,
}

/// The stored certificates. Each has a directory with `certificate.pem` and
/// `key.pem`; other modules can keep more files there.
#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
}

fn io_error(path: &Path) -> impl FnOnce(io::Error) -> StoreError {
    let path = path.to_owned();
    move |source| StoreError::Io { path, source }
}

/// Checks a name for a new certificate.
///
/// # Errors
/// Fails when the name could lead out of the directory or confuse programs.
pub fn check_name(name: &str) -> Result<(), StoreError> {
    let plain = |c: char| c.is_ascii_alphanumeric() || "._-".contains(c);
    if name.is_empty()
        || name.len() > 100
        || name.starts_with(['.', '-'])
        || !name.chars().all(plain)
    {
        return Err(StoreError::InvalidName(name.to_owned()));
    }
    Ok(())
}

impl Store {
    /// Uses the certificates in `dir`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Directory of a certificate, which need not exist.
    ///
    /// # Errors
    /// Fails when the name is unusable.
    pub fn directory(&self, name: &str) -> Result<PathBuf, StoreError> {
        check_name(name)?;
        Ok(self.dir.join(name))
    }

    /// Lists everything, sorted by name. An entry whose files cannot be read has
    /// no certificate and no key, so that nobody overlooks it.
    ///
    /// # Errors
    /// Fails when the directory exists but cannot be read.
    pub fn list(&self) -> Result<Vec<Entry>, StoreError> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(io_error(&self.dir)(e)),
        };
        let mut names: Vec<_> = entries
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter(|name| check_name(name).is_ok())
            .collect();
        names.sort_unstable();
        Ok(names
            .iter()
            .filter_map(|name| match self.get(name) {
                Ok(entry) => Some(entry),
                Err(StoreError::NotFound(_)) => None,
                // Files between the directories do not belong to the store.
                Err(_) => self.dir.join(name).is_dir().then(|| Entry {
                    name: name.clone(),
                    chain: String::new(),
                    private: PrivatePart::Missing,
                }),
            })
            .collect())
    }

    /// Finds a certificate by name.
    ///
    /// # Errors
    /// Fails when there is none.
    pub fn get(&self, name: &str) -> Result<Entry, StoreError> {
        let chain = self.read(name, CERTIFICATE)?;
        let key = self.read(name, KEY)?.map(Zeroizing::new);
        if chain.is_none() && key.is_none() {
            return Err(StoreError::NotFound(name.to_owned()));
        }
        let private = match key {
            None => PrivatePart::Missing,
            Some(key) if describe_key(&key).is_some_and(|key| key.encrypted) => {
                PrivatePart::Encrypted
            }
            Some(_) => PrivatePart::Unencrypted,
        };
        Ok(Entry {
            name: name.to_owned(),
            chain: chain.unwrap_or_default(),
            private,
        })
    }

    /// Makes sure that a name can be used for something new.
    ///
    /// # Errors
    /// Fails when it is unusable or taken.
    pub fn check_free(&self, name: &str) -> Result<(), StoreError> {
        match self.get(name) {
            Err(StoreError::NotFound(_)) => Ok(()),
            Ok(_) => Err(StoreError::NameTaken(name.to_owned())),
            Err(error) => Err(error),
        }
    }

    /// Keeps other processes from changing anything until the result is dropped.
    /// The functions of this type that change more than one file take the lock
    /// themselves.
    ///
    /// # Errors
    /// Fails when the directory cannot be written.
    pub fn lock(&self) -> Result<File, StoreError> {
        create_private_dir(&self.dir).map_err(io_error(&self.dir))?;
        let path = self.dir.join(LOCK);
        km_platform::fs::lock(&path).map_err(io_error(&path))
    }

    /// Stores a new certificate, followed by those of its issuers, as PEM, and
    /// its private key in PKCS#8 form if it is here.
    ///
    /// # Errors
    /// Fails when the name is taken or the passphrase is empty.
    pub fn add(
        &self,
        name: &str,
        chain: &str,
        key: Option<&[u8]>,
        passphrase: Option<&SecretString>,
    ) -> Result<(), StoreError> {
        let _lock = self.lock()?;
        self.add_locked(name, chain, key, passphrase)
    }

    /// Like [`Self::add`], for a caller that holds the lock.
    pub(crate) fn add_locked(
        &self,
        name: &str,
        chain: &str,
        key: Option<&[u8]>,
        passphrase: Option<&SecretString>,
    ) -> Result<(), StoreError> {
        self.check_free(name)?;
        let key = key.map(|key| encrypt_key(key, passphrase)).transpose()?;
        self.write_together(name, key.as_ref(), Existing::Keep, chain)
    }

    /// Writes a key that is already protected and its certificate, both or neither.
    fn write_together(
        &self,
        name: &str,
        key: Option<&Zeroizing<String>>,
        existing: Existing,
        chain: &str,
    ) -> Result<(), StoreError> {
        let mut batch = Batch::default();
        self.prepare(&mut batch, name, key, existing, chain)?;
        Ok(batch.commit()?)
    }

    fn prepare(
        &self,
        batch: &mut Batch,
        name: &str,
        key: Option<&Zeroizing<String>>,
        existing: Existing,
        chain: &str,
    ) -> Result<(), StoreError> {
        let directory = self.directory(name)?;
        batch.create_dir(&directory, None)?;
        if let Some(key) = key {
            batch.write(&directory.join(KEY), key.as_bytes(), existing, None)?;
        }
        let certificate = directory.join(CERTIFICATE);
        batch.write(&certificate, chain.as_bytes(), Existing::Replace, None)?;
        Ok(())
    }

    /// Removes a new file after the rest could not be stored. Otherwise a key
    /// would take the name although it is of no use.
    pub(crate) fn discard(&self, name: &str, file: &str) {
        if let Ok(directory) = self.directory(name) {
            // The first error is the one to report.
            let _ = std::fs::remove_file(directory.join(file));
        }
    }

    /// Stores a new private key in PKCS#8 form.
    ///
    /// # Errors
    /// Fails when the name is taken or the passphrase is empty.
    pub fn save_key(
        &self,
        name: &str,
        key: &[u8],
        passphrase: Option<&SecretString>,
    ) -> Result<(), StoreError> {
        let directory = self.directory(name)?;
        let pem = encrypt_key(key, passphrase)?;
        create_private_dir(&directory).map_err(io_error(&directory))?;
        let file = directory.join(KEY);
        Ok(write_private(&file, pem.as_bytes(), Existing::Keep)?)
    }

    /// Replaces a private key and its certificate, as for a renewal.
    ///
    /// # Errors
    /// Fails when there is no such certificate any more, or a file cannot be
    /// written. Both are as before then.
    pub fn replace(
        &self,
        name: &str,
        key: &[u8],
        passphrase: Option<&SecretString>,
        chain: &str,
    ) -> Result<(), StoreError> {
        let _lock = self.lock()?;
        self.get(name)?;
        let key = encrypt_key(key, passphrase)?;
        self.write_together(name, Some(&key), Existing::Replace, chain)
    }

    /// Like [`Self::replace`], but keeps the old key and its certificate under a similar
    /// name, which is returned. The old key keeps its passphrase.
    ///
    /// # Errors
    /// Fails as [`Self::replace`] does. Nothing is changed then.
    pub fn replace_and_keep(
        &self,
        name: &str,
        key: &[u8],
        passphrase: Option<&SecretString>,
        chain: &str,
    ) -> Result<String, StoreError> {
        let _lock = self.lock()?;
        let old = self.get(name)?;
        let old_key = self.read(name, KEY)?.map(Zeroizing::new);
        let old_key = old_key.ok_or_else(|| StoreError::NoPrivateKey(name.to_owned()))?;
        // Leaves room for the rest, as names have a limit.
        let start: String = name.chars().take(90).collect();
        let kept = std::iter::once(format!("{start}-old"))
            .chain((2..100).map(|number| format!("{start}-old-{number}")))
            .find(|kept| self.check_free(kept).is_ok())
            .ok_or_else(|| StoreError::NameTaken(format!("{start}-old")))?;
        let key = encrypt_key(key, passphrase)?;
        let mut batch = Batch::default();
        // First, so that the old key is never missing.
        self.prepare(
            &mut batch,
            &kept,
            Some(&old_key),
            Existing::Keep,
            &old.chain,
        )?;
        self.prepare(&mut batch, name, Some(&key), Existing::Replace, chain)?;
        batch.commit()?;
        Ok(kept)
    }

    /// Reads one of the files kept with a certificate, if it exists.
    ///
    /// # Errors
    /// Fails when it exists but cannot be read.
    pub fn read(&self, name: &str, file: &str) -> Result<Option<String>, StoreError> {
        let path = self.directory(name)?.join(file);
        match std::fs::read_to_string(&path) {
            Ok(text) => Ok(Some(text)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(io_error(&path)(error)),
        }
    }

    /// Writes a file that is kept with a certificate, for its owner only.
    ///
    /// # Errors
    /// Fails when it cannot be written.
    pub fn write(&self, name: &str, file: &str, text: &str) -> Result<(), StoreError> {
        let directory = self.directory(name)?;
        create_private_dir(&directory).map_err(io_error(&directory))?;
        let path = directory.join(file);
        Ok(write_private(&path, text.as_bytes(), Existing::Replace)?)
    }

    /// Stores a certificate, followed by those of its issuers, as PEM. It
    /// replaces an earlier one of this name.
    ///
    /// # Errors
    /// Fails when the file cannot be written.
    pub fn save_chain(&self, name: &str, chain: &str) -> Result<(), StoreError> {
        let directory = self.directory(name)?;
        create_private_dir(&directory).map_err(io_error(&directory))?;
        let file = directory.join(CERTIFICATE);
        Ok(write_private(&file, chain.as_bytes(), Existing::Replace)?)
    }

    /// Reads a private key in PKCS#8 form, decrypting it if necessary.
    ///
    /// # Errors
    /// Fails when the passphrase is missing or wrong.
    pub fn load_key(
        &self,
        name: &str,
        passphrase: Option<&SecretString>,
    ) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let entry = self.get(name)?;
        if entry.private == PrivatePart::Missing {
            return Err(StoreError::NoPrivateKey(name.to_owned()));
        }
        let file = self.directory(name)?.join(KEY);
        let text = std::fs::read_to_string(&file).map_err(io_error(&file))?;
        decrypt_key(&Zeroizing::new(text), passphrase)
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
    ) -> Result<Entry, StoreError> {
        // Says whether the key is here, before the lock creates the folder.
        self.get(name)?;
        let _lock = self.lock()?;
        let key = self.load_key(name, old)?;
        let pem = encrypt_key(&key, new)?;
        let path = self.directory(name)?.join(KEY);
        let mut file = Staged::new(&path, Existing::Replace, Access::Private)?;
        file.write_all(pem.as_bytes()).map_err(io_error(&path))?;
        file.flush().map_err(io_error(&path))?;
        // Read again from the disk. The only copy of a key is at stake.
        let written = std::fs::read_to_string(file.temporary_path()).map(Zeroizing::new);
        if decrypt_key(&written.map_err(io_error(&path))?, new)? != key {
            return Err(StoreError::Key("the new file is damaged".to_owned()));
        }
        file.commit()?;
        self.get(name)
    }

    /// Deletes a certificate with its private key. This cannot be undone.
    ///
    /// # Errors
    /// Fails when there is none or it cannot be removed.
    pub fn delete(&self, name: &str) -> Result<(), StoreError> {
        let _lock = self.lock()?;
        self.get(name)?;
        let directory = self.directory(name)?;
        std::fs::remove_dir_all(&directory).map_err(io_error(&directory))
    }
}

/// Writes a private key as PEM text in PKCS#8 form, encrypted if there is a
/// passphrase.
///
/// # Errors
/// Fails when the passphrase is empty or the key is in another format.
pub fn encrypt_key(
    key: &[u8],
    passphrase: Option<&SecretString>,
) -> Result<Zeroizing<String>, StoreError> {
    let wrong = |error: pkcs8::Error| StoreError::Key(error.to_string());
    let info = PrivateKeyInfoRef::try_from(key).map_err(wrong)?;
    match passphrase.map(ExposeSecret::expose_secret) {
        Some("") => return Err(StoreError::EmptyPassphrase),
        Some(passphrase) => info
            .encrypt_with_rng(&mut rand::rng(), passphrase)
            .map_err(wrong)?
            .to_pem(ENCRYPTED, LineEnding::LF),
        None => SecretDocument::try_from(key)
            .and_then(|document| document.to_pem(PLAIN, LineEnding::LF)),
    }
    .map_err(|error| StoreError::Key(error.to_string()))
}

/// Finds out how a private key in PEM text is protected, without its
/// passphrase. `None` means that there is no such key.
#[must_use]
pub fn describe_key(pem: &str) -> Option<Description> {
    km_legacy::describe(pem)
}

/// Reads a private key from PEM text and returns it in PKCS#8 form. The text can
/// also have one of the older formats of OpenSSL.
///
/// # Errors
/// Fails when it is something else, or the passphrase is missing or wrong.
pub fn decrypt_key(
    pem: &str,
    passphrase: Option<&SecretString>,
) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    match km_legacy::read_private_key(pem, passphrase) {
        Ok(key) => Ok(key.pkcs8),
        Err(LegacyError::PassphraseNeeded) => Err(StoreError::PassphraseNeeded),
        Err(LegacyError::WrongPassphrase) => Err(StoreError::WrongPassphrase),
        Err(LegacyError::NotFound) => {
            Err(StoreError::Key("there is none in PEM format".to_owned()))
        }
        Err(LegacyError::Dsa) => Err(StoreError::Key(
            "DSA is insecure and not supported; ask for a certificate with a new key".to_owned(),
        )),
        Err(error) => Err(StoreError::Key(error.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::generate_key;
    use km_core::algorithm::CertAlgorithm;

    #[test]
    fn stored_key_needs_its_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (right, wrong) = (SecretString::from("secret"), SecretString::from("guess"));
        for (number, &algorithm) in CertAlgorithm::SIGNING.iter().enumerate() {
            let name = format!("key{number}");
            let key = generate_key(algorithm).unwrap().serialize_der();
            store.save_key(&name, &key, Some(&right)).unwrap();
            assert_eq!(store.get(&name).unwrap().private, PrivatePart::Encrypted);
            assert_eq!(*store.load_key(&name, Some(&right)).unwrap(), key);
            assert!(matches!(
                store.load_key(&name, Some(&wrong)),
                Err(StoreError::WrongPassphrase)
            ));
            assert!(matches!(
                store.load_key(&name, None),
                Err(StoreError::PassphraseNeeded)
            ));
            assert!(store.save_key(&name, &key, None).is_err());
        }
    }

    #[test]
    fn a_passphrase_can_be_changed_added_and_removed() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (first, second) = (SecretString::from("first"), SecretString::from("second"));
        let key = generate_key(CertAlgorithm::EcdsaP256)
            .unwrap()
            .serialize_der();
        store.add("web", "chain", Some(&key), Some(&first)).unwrap();

        let empty = SecretString::from("");
        for (old, new) in [
            (None, Some(&second)),
            (Some(&second), Some(&second)),
            (Some(&first), Some(&empty)),
        ] {
            assert!(store.change_passphrase("web", old, new).is_err());
            assert_eq!(*store.load_key("web", Some(&first)).unwrap(), key);
        }

        let change = |old, new| store.change_passphrase("web", old, new).unwrap();
        let entry = change(Some(&first), Some(&second));
        assert_eq!(entry.private, PrivatePart::Encrypted);
        assert_eq!(entry.chain, "chain");
        assert!(store.load_key("web", Some(&first)).is_err());
        assert_eq!(*store.load_key("web", Some(&second)).unwrap(), key);
        assert_eq!(
            change(Some(&second), None).private,
            PrivatePart::Unencrypted
        );
        assert_eq!(*store.load_key("web", None).unwrap(), key);
        assert_eq!(change(None, Some(&first)).private, PrivatePart::Encrypted);
        assert_eq!(*store.load_key("web", Some(&first)).unwrap(), key);

        store.add("foreign", "chain", None, None).unwrap();
        assert!(matches!(
            store.change_passphrase("foreign", None, Some(&first)),
            Err(StoreError::NoPrivateKey(_))
        ));
        assert!(matches!(
            store.change_passphrase("other", None, Some(&first)),
            Err(StoreError::NotFound(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_renewal_does_not_touch_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let new_key = || {
            generate_key(CertAlgorithm::EcdsaP256)
                .unwrap()
                .serialize_der()
        };
        let old = new_key();
        store.save_key("web", &old, None).unwrap();
        // Leads nowhere, so that the certificate cannot be written.
        let link = dir.path().join("web/certificate.pem");
        std::os::unix::fs::symlink("missing/file", link).unwrap();
        let file = dir.path().join("web").join(KEY);
        let long_ago = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_hours(9);
        let key = File::options().write(true).open(&file).unwrap();
        key.set_modified(long_ago).unwrap();
        assert!(store.replace("web", &new_key(), None, "chain").is_err());
        assert_eq!(*store.load_key("web", None).unwrap(), old);
        // Not even for a moment, since a program that starts then would get a key
        // that does not fit its certificate.
        let modified = file.metadata().unwrap().modified().unwrap();
        assert_eq!(modified, long_ago);
    }

    #[cfg(unix)]
    #[test]
    fn a_key_without_its_certificate_does_not_stay_behind() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        std::fs::create_dir(dir.path().join("web")).unwrap();
        // Leads nowhere, so that the certificate cannot be written.
        let link = dir.path().join("web/certificate.pem");
        std::os::unix::fs::symlink("missing/file", link).unwrap();
        let key = generate_key(CertAlgorithm::EcdsaP256)
            .unwrap()
            .serialize_der();
        assert!(store.add("web", "chain", Some(&key), None).is_err());
        assert!(store.check_free("web").is_ok());
    }

    #[test]
    fn a_taken_name_is_not_free() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        assert!(store.check_free("web").is_ok());
        store.save_chain("web", "certificate").unwrap();
        assert!(matches!(
            store.check_free("web"),
            Err(StoreError::NameTaken(_))
        ));
    }

    #[test]
    fn names_cannot_leave_the_directory() {
        for name in ["", "..", "a/b", "-x", ".hidden", "a b"] {
            assert!(check_name(name).is_err(), "{name}");
        }
    }
}
