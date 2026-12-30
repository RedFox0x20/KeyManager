//! The SSH keys in the user's `~/.ssh` directory.

use crate::authority::{Certificate, certificate_path};
use crate::config_file::{back_up, backups_of};
use crate::key::{self, KeyError};
use km_core::algorithm::{SshAlgorithm, Strength};
use km_platform::fs::{Existing, WriteError, create_private_dir, write_private};
use secrecy::SecretString;
use ssh_key::private::KeypairData;
use ssh_key::public::KeyData;
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, LineEnding, PrivateKey, PublicKey};
use std::io;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Larger files are never keys, so listing does not read them.
const MAX_KEY_SIZE: u64 = 64 * 1024;

/// Files in `~/.ssh` that have another purpose.
const RESERVED: [&str; 7] = [
    "authorized_keys",
    "authorized_keys2",
    "config",
    "environment",
    "keymanager.conf",
    "known_hosts",
    "rc",
];

/// An operation on the key directory failed.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The name cannot be used as a file name for a key.
    #[error("`{name}` is not a usable key name: {reason}")]
    InvalidName {
        /// The rejected name.
        name: String,
        /// What is wrong with it.
        reason: &'static str,
    },
    /// No key has this name.
    #[error("there is no key named `{0}`")]
    NotFound(String),
    /// Only the public half is present.
    #[error("`{0}` has no private key here")]
    NoPrivateKey(String),
    /// Without the public file, an encrypted key in an older format tells nothing.
    #[error(
        "`{0}` is encrypted in an old format and `{0}.pub` is missing, so it has to be converted \
         first"
    )]
    Locked(String),
    /// The key itself is at fault.
    #[error(transparent)]
    Key(#[from] KeyError),
    /// A file could not be written.
    #[error(transparent)]
    Write(#[from] WriteError),
    /// A file could not be read or removed.
    #[error("cannot access {path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
}

impl StoreError {
    fn io(path: &Path) -> impl FnOnce(io::Error) -> Self {
        let path = path.to_owned();
        move |source| Self::Io { path, source }
    }
}

/// A key in the directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEntry {
    /// File name of the private key.
    pub name: String,
    /// Path of the private key, which may not exist.
    pub path: PathBuf,
    /// Algorithm name as used by OpenSSH.
    pub algorithm: String,
    /// Resistance to quantum computers, or `None` for an unknown algorithm.
    pub strength: Option<Strength>,
    /// SHA-256 fingerprint.
    pub fingerprint: String,
    /// Comment stored with the public key.
    pub comment: String,
    /// The public key as one line.
    pub public_key: String,
    /// Protection of the private key.
    pub private: PrivatePart,
    /// The hardware that the key needs, if any.
    pub security_key: Option<SecurityKey>,
}

/// Properties of a key that works only together with a FIDO2 security key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityKey {
    /// What the key is for, normally `ssh:`.
    pub application: String,
    /// Whether it needs a touch, or `None` while the file is locked.
    pub touch: Option<bool>,
    /// Whether it needs the PIN each time, or `None` while the file is locked.
    pub pin: Option<bool>,
}

/// Bits in the private key file, as defined by OpenSSH.
const NEEDS_TOUCH: u8 = 0x01;
const NEEDS_PIN: u8 = 0x04;

fn security_key(public: &PublicKey, private: Option<&PrivateKey>) -> Option<SecurityKey> {
    let application = match public.key_data() {
        KeyData::SkEd25519(key) => key.application(),
        KeyData::SkEcdsaSha2NistP256(key) => key.application(),
        _ => return None,
    };
    let flags = private.and_then(|key| match key.key_data() {
        KeypairData::SkEd25519(key) => Some(key.flags()),
        KeypairData::SkEcdsaSha2NistP256(key) => Some(key.flags()),
        _ => None,
    });
    Some(SecurityKey {
        application: application.to_owned(),
        touch: flags.map(|flags| flags & NEEDS_TOUCH != 0),
        pin: flags.map(|flags| flags & NEEDS_PIN != 0),
    })
}

/// State of the private half of a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivatePart {
    /// Only the public key is here.
    Missing,
    /// Protected by a passphrase.
    Encrypted,
    /// Readable by anyone who obtains the file.
    Unencrypted,
    /// In an older format, which protects the passphrase badly. It can be used, and
    /// [`KeyStore::convert`] gives it the current one.
    OldFormat {
        /// Whether it is protected by a passphrase.
        encrypted: bool,
    },
    /// Damaged, or of a kind that SSH no longer uses.
    Unsupported,
}

impl PrivatePart {
    /// Whether the passphrase is needed to use the key.
    #[must_use]
    pub const fn is_encrypted(self) -> bool {
        matches!(self, Self::Encrypted | Self::OldFormat { encrypted: true })
    }

    /// Whether the key can be read here, perhaps with its passphrase.
    #[must_use]
    pub const fn is_usable(self) -> bool {
        !matches!(self, Self::Missing | Self::Unsupported)
    }

    /// Whether [`KeyStore::convert`] has something to do.
    #[must_use]
    pub const fn is_old(self) -> bool {
        matches!(self, Self::OldFormat { .. })
    }
}

/// Finds out how a private key is stored, and reads it as far as that is possible
/// without its passphrase.
fn inspect(text: &str) -> (PrivatePart, Option<PrivateKey>) {
    match PrivateKey::from_openssh(text) {
        Ok(key) if key.is_encrypted() => (PrivatePart::Encrypted, Some(key)),
        Ok(key) => (PrivatePart::Unencrypted, Some(key)),
        Err(_) => match key::unlock(text.as_bytes(), None) {
            Ok(key) => (PrivatePart::OldFormat { encrypted: false }, Some(key)),
            Err(KeyError::PassphraseNeeded) => (PrivatePart::OldFormat { encrypted: true }, None),
            Err(_) => (PrivatePart::Unsupported, None),
        },
    }
}

/// Rates an algorithm, including ones this application does not create.
pub(crate) fn strength(algorithm: &Algorithm) -> Option<Strength> {
    match algorithm {
        Algorithm::MlDsa44Ed25519 => Some(Strength::Hybrid),
        Algorithm::Other(_) => None,
        _ => Some(Strength::Classical),
    }
}

/// Name that `ssh-keygen -l` users recognise.
pub(crate) fn algorithm_name(algorithm: &Algorithm) -> String {
    match algorithm {
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        } => "ECDSA P-256".to_owned(),
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        } => "ECDSA P-384".to_owned(),
        Algorithm::Ed25519 => "Ed25519".to_owned(),
        Algorithm::MlDsa44Ed25519 => "ML-DSA-44 + Ed25519".to_owned(),
        Algorithm::Rsa { .. } => "RSA".to_owned(),
        Algorithm::SkEd25519 => "Ed25519 on a security key".to_owned(),
        Algorithm::SkEcdsaSha2NistP256 => "ECDSA P-256 on a security key".to_owned(),
        other => other.as_str().to_owned(),
    }
}

/// Checks a name that must work everywhere without quotes, such as that of an
/// authority.
///
/// # Errors
/// Explains what is wrong with the name.
pub fn check_name(name: &str) -> Result<(), StoreError> {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "._-@+".contains(c);
    let reason = "use only letters, digits and . _ - @ +";
    check(name, |name| (!name.chars().all(is_plain)).then_some(reason))
}

/// Checks a name for a new key file, which may have spaces inside.
///
/// # Errors
/// Explains what is wrong with the name.
pub fn check_new_name(name: &str) -> Result<(), StoreError> {
    let is_allowed = |c: char| c.is_ascii_alphanumeric() || "._-@+ ".contains(c);
    check(name, |name| {
        if name.trim() != name {
            Some("it must not start or end with a space")
        } else if name.chars().all(is_allowed) {
            None
        } else {
            Some("use only letters, digits, spaces and . _ - @ +")
        }
    })
}

/// Checks the name of a key that is there already. Other programs allow more than
/// this one does for new keys.
///
/// # Errors
/// Explains what is wrong with the name.
pub fn check_existing_name(name: &str) -> Result<(), StoreError> {
    // On Windows, a colon names a drive or a hidden part of a file.
    let leaves = |c: char| c == '/' || (cfg!(windows) && ['\\', ':'].contains(&c));
    check(name, |name| {
        if name.contains(leaves) {
            Some("it must be the name of a file, not a path")
        } else if name.contains(char::is_control) {
            Some("it contains control characters")
        } else {
            None
        }
    })
}

/// What all names have in common. `letters` finds what is wrong with the rest.
fn check(name: &str, letters: impl Fn(&str) -> Option<&'static str>) -> Result<(), StoreError> {
    let reason = if name.is_empty() {
        "it is empty"
    } else if name.starts_with(['.', '-']) {
        "it must not start with a dot or a dash"
    } else if let Some(reason) = letters(name) {
        reason
    } else if name.to_ascii_lowercase().ends_with(".pub") {
        "the .pub file is created automatically"
    } else if RESERVED.contains(&name) {
        "OpenSSH uses this file for something else"
    } else {
        return Ok(());
    };
    Err(StoreError::InvalidName {
        name: name.to_owned(),
        reason,
    })
}

/// The keys in one directory.
#[derive(Debug, Clone)]
pub struct KeyStore {
    dir: PathBuf,
}

impl KeyStore {
    /// Uses the keys in `dir`, normally `~/.ssh`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn private_path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn public_path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.pub"))
    }

    /// Lists all keys, sorted by name. Files that are not keys are ignored.
    ///
    /// # Errors
    /// Fails when the directory exists but cannot be read.
    pub fn list(&self) -> Result<Vec<KeyEntry>, StoreError> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(StoreError::io(&self.dir)(e)),
        };
        let mut names: Vec<String> = entries
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            // Among them are our own files that are not complete yet.
            .filter(|name| !name.starts_with('.'))
            .map(|name| name.strip_suffix(".pub").map(str::to_owned).unwrap_or(name))
            .collect();
        names.sort_unstable();
        names.dedup();
        Ok(names.iter().filter_map(|name| self.entry(name)).collect())
    }

    /// Finds a key by name.
    ///
    /// # Errors
    /// Fails when there is no such key.
    pub fn get(&self, name: &str) -> Result<KeyEntry, StoreError> {
        check_existing_name(name)?;
        self.entry(name).ok_or_else(|| {
            let name = name.to_owned();
            match self.private_text(&name).map(|text| inspect(&text)) {
                None => StoreError::NotFound(name),
                Some((PrivatePart::OldFormat { .. }, _)) => StoreError::Locked(name),
                Some(_) => self.unreadable(&name),
            }
        })
    }

    /// Why a private key cannot be read at all.
    fn unreadable(&self, name: &str) -> StoreError {
        match self.load(name, None) {
            Err(error) => error,
            // Somebody repaired it just now.
            Ok(_) => StoreError::NotFound(name.to_owned()),
        }
    }

    /// The file of a private key, if it is one.
    fn private_text(&self, name: &str) -> Option<Zeroizing<String>> {
        read_small(&self.private_path(name))
            .map(Zeroizing::new)
            .filter(|text| is_private_key(text))
    }

    /// Protection of a private key. This also works for those that
    /// [`Self::list`] cannot show.
    ///
    /// # Errors
    /// Fails when there is no such key.
    pub fn private_part(&self, name: &str) -> Result<PrivatePart, StoreError> {
        check_existing_name(name)?;
        match self.private_text(name) {
            Some(text) => Ok(inspect(&text).0),
            None => self.get(name).map(|key| key.private),
        }
    }

    fn entry(&self, name: &str) -> Option<KeyEntry> {
        let path = self.private_path(name);
        let (private, parsed) = self
            .private_text(name)
            .map_or((PrivatePart::Missing, None), |text| inspect(&text));
        // An encrypted private key hides its comment, so prefer the .pub file.
        // It counts only if both belong together.
        let own = parsed.as_ref().map(|key| key.public_key().clone());
        let public = read_small(&self.public_path(name))
            .and_then(|text| PublicKey::from_openssh(text.trim()).ok())
            .filter(|public| {
                own.as_ref()
                    .is_none_or(|own| own.key_data() == public.key_data())
            })
            .or(own)?;
        let algorithm = public.algorithm();
        Some(KeyEntry {
            name: name.to_owned(),
            path,
            algorithm: algorithm_name(&algorithm),
            strength: strength(&algorithm),
            fingerprint: public.fingerprint(HashAlg::Sha256).to_string(),
            comment: public.comment().to_string(),
            security_key: security_key(&public, parsed.as_ref()),
            public_key: public.to_openssh().ok()?,
            private,
        })
    }

    /// Creates a key pair and stores both files.
    ///
    /// # Errors
    /// Fails when the name is unusable or taken; existing files stay as they are.
    pub fn generate(
        &self,
        name: &str,
        algorithm: SshAlgorithm,
        comment: &str,
        passphrase: Option<&SecretString>,
    ) -> Result<KeyEntry, StoreError> {
        self.check_new(name)?;
        self.save_new(
            name,
            &key::generate(algorithm, comment, passphrase)?,
            comment,
        )
    }

    /// Stores a key that was made elsewhere.
    ///
    /// # Errors
    /// Fails when the name is unusable or taken, or the passphrase is empty.
    pub fn add(
        &self,
        name: &str,
        key: PrivateKey,
        comment: &str,
        passphrase: Option<&SecretString>,
    ) -> Result<KeyEntry, StoreError> {
        self.check_new(name)?;
        self.save_new(name, &key::protect(key, passphrase)?, comment)
    }

    /// Checks that a new key can have this name.
    ///
    /// # Errors
    /// Fails when the name is unusable or taken.
    pub fn check_new(&self, name: &str) -> Result<(), StoreError> {
        check_new_name(name)?;
        self.check_free(name)
    }

    /// Copies a private key from elsewhere into the directory. One in an older
    /// format gets the current format on the way, with the same passphrase. Only
    /// this needs the passphrase.
    ///
    /// # Errors
    /// Fails when the file is not a private key for SSH, a passphrase that is
    /// needed is missing or wrong, or the name is unusable or taken.
    pub fn import(
        &self,
        source: &Path,
        name: &str,
        passphrase: Option<&SecretString>,
    ) -> Result<KeyEntry, StoreError> {
        self.check_new(name)?;
        let text = std::fs::read(source).map(Zeroizing::new);
        let text = text.map_err(StoreError::io(source))?;
        let key = key::current(&text, passphrase)?;
        // An encrypted key hides its comment; a public key next to it does not.
        let mut public_path = source.as_os_str().to_owned();
        public_path.push(".pub");
        let comment = read_small(Path::new(&public_path))
            .and_then(|text| PublicKey::from_openssh(text.trim()).ok())
            .filter(|public| public.key_data() == key.public_key().key_data())
            .map_or_else(
                || key.comment().to_string(),
                |public| public.comment().to_string(),
            );
        self.save_new(name, &key, &comment)
    }

    fn check_free(&self, name: &str) -> Result<(), StoreError> {
        for path in [self.private_path(name), self.public_path(name)] {
            // Also refuses dangling links, which `exists` would overlook.
            if path.symlink_metadata().is_ok() {
                return Err(WriteError::Exists(path).into());
            }
        }
        Ok(())
    }

    fn save_new(
        &self,
        name: &str,
        key: &PrivateKey,
        comment: &str,
    ) -> Result<KeyEntry, StoreError> {
        create_private_dir(&self.dir).map_err(StoreError::io(&self.dir))?;
        let private = key.to_openssh(LineEnding::LF).map_err(KeyError::from)?;
        let public = public_line(key, comment)?;
        let path = self.private_path(name);
        write_private(&path, private.as_bytes(), Existing::Keep)?;
        if let Err(error) =
            write_private(&self.public_path(name), public.as_bytes(), Existing::Keep)
        {
            // Half a key pair would only block the next attempt.
            let _ = std::fs::remove_file(&path);
            return Err(error.into());
        }
        self.get(name)
    }

    /// Reads a private key, decrypting it if necessary.
    ///
    /// # Errors
    /// Fails when the passphrase is missing or wrong.
    pub fn load(
        &self,
        name: &str,
        passphrase: Option<&SecretString>,
    ) -> Result<PrivateKey, StoreError> {
        check_existing_name(name)?;
        self.unlock(name, &self.existing_text(name)?, passphrase)
    }

    fn existing_text(&self, name: &str) -> Result<Zeroizing<String>, StoreError> {
        self.private_text(name)
            .ok_or_else(|| match self.entry(name) {
                Some(_) => StoreError::NoPrivateKey(name.to_owned()),
                None => StoreError::NotFound(name.to_owned()),
            })
    }

    fn unlock(
        &self,
        name: &str,
        text: &str,
        passphrase: Option<&SecretString>,
    ) -> Result<PrivateKey, StoreError> {
        let mut key = key::unlock(text.as_bytes(), passphrase)?;
        if key.comment().as_bytes().is_empty()
            // Older formats have no comment, but the public file does.
            && let Some(text) = read_small(&self.public_path(name))
            && let Ok(public) = PublicKey::from_openssh(text.trim())
            && public.key_data() == key.public_key().key_data()
        {
            key.set_comment(public.comment().clone());
        }
        Ok(key)
    }

    /// Changes, adds or removes the passphrase of a key. One in an older format
    /// gets the current format, and the result is where the original is kept.
    ///
    /// # Errors
    /// Fails when the old passphrase is wrong; the file stays as it is.
    pub fn change_passphrase(
        &self,
        name: &str,
        old: Option<&SecretString>,
        new: Option<&SecretString>,
    ) -> Result<Option<PathBuf>, StoreError> {
        check_existing_name(name)?;
        let original = self.existing_text(name)?;
        let key = self.unlock(name, &original, old)?;
        let comment = key.comment().to_string();
        let key = key::protect(key, new)?;
        let text = key.to_openssh(LineEnding::LF).map_err(KeyError::from)?;
        let mut kept = None;
        if key::is_old(original.as_bytes()) {
            // First, so that the key is never lost, whatever happens later.
            kept = Some(back_up(&self.backups(), name, original.as_bytes())?);
            let public = self.public_path(name);
            if public.symlink_metadata().is_err() {
                let line = public_line(&key, &comment)?;
                write_private(&public, line.as_bytes(), Existing::Keep)?;
            }
        }
        write_private(&self.private_path(name), text.as_bytes(), Existing::Replace)?;
        Ok(kept)
    }

    /// Gives a key in an older format the current one, with the same passphrase, and
    /// writes its public file if that is missing. The result is where the original
    /// is kept, or `None` if there was nothing to do.
    ///
    /// # Errors
    /// Fails when the passphrase is missing or wrong, or a file cannot be written.
    /// The key stays as it is then.
    pub fn convert(
        &self,
        name: &str,
        passphrase: Option<&SecretString>,
    ) -> Result<Option<PathBuf>, StoreError> {
        match self.private_part(name)? {
            PrivatePart::OldFormat { encrypted } => {
                let passphrase = passphrase.filter(|_| encrypted);
                self.change_passphrase(name, passphrase, passphrase)
            }
            PrivatePart::Encrypted | PrivatePart::Unencrypted => Ok(None),
            PrivatePart::Missing => Err(StoreError::NoPrivateKey(name.to_owned())),
            PrivatePart::Unsupported => Err(self.unreadable(name)),
        }
    }

    fn backups(&self) -> PathBuf {
        self.dir.join("backups")
    }

    /// The files that were kept when a key was converted, newest first. Their
    /// protection is still the old one.
    #[must_use]
    pub fn originals(&self, name: &str) -> Vec<PathBuf> {
        backups_of(&self.backups(), name)
    }

    /// Deletes both files of a key and its certificate. This cannot be undone.
    ///
    /// Of a link, only the link itself is deleted. The result is the file with
    /// the key that is left then.
    ///
    /// # Errors
    /// Fails when there is no such key or a file cannot be removed. It can be
    /// tried again then.
    pub fn delete(&self, name: &str) -> Result<Option<PathBuf>, StoreError> {
        let key = self.get(name)?;
        let (certificate, target) = (key.certificate(), key.link_target());
        remove_file(&key.path)?;
        // Before the public key, without which the key is not found again.
        if let Some(certificate) = certificate {
            remove_file(&certificate)?;
        }
        remove_file(&self.public_path(name))?;
        Ok(target)
    }

    /// Takes back a key that was just stored. A certificate stays, because it
    /// was there before.
    ///
    /// # Errors
    /// Fails when a file cannot be removed.
    pub fn discard(&self, key: &KeyEntry) -> Result<(), StoreError> {
        remove_file(&key.path)?;
        remove_file(&self.public_path(&key.name))
    }
}

impl KeyEntry {
    /// The certificate for this key that OpenSSH finds next to it.
    #[must_use]
    pub fn certificate(&self) -> Option<PathBuf> {
        let path = certificate_path(&self.path);
        // Another key can have a name that ends in the same way.
        let certificate = Certificate::parse(&read_small(&path)?).ok()?;
        (certificate.fingerprint == self.fingerprint).then_some(path)
    }

    /// The file with the key, if there is only a link to it here.
    #[must_use]
    pub fn link_target(&self) -> Option<PathBuf> {
        let mut path = self.path.clone();
        if path.symlink_metadata().is_err() {
            path = path.with_file_name(format!("{}.pub", self.name));
        }
        let is_link = path.symlink_metadata().ok()?.is_symlink();
        is_link.then(|| path.canonicalize().ok())?
    }
}

/// The contents of the public file.
fn public_line(key: &PrivateKey, comment: &str) -> Result<String, StoreError> {
    let mut public = key.public_key().clone();
    public.set_comment(comment);
    let mut line = public.to_openssh().map_err(KeyError::from)?;
    line.push('\n');
    Ok(line)
}

/// Removes a file or a link, which may be missing.
fn remove_file(path: &Path) -> Result<(), StoreError> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(StoreError::io(path)(error)),
        _ => Ok(()),
    }
}

pub(crate) fn read_small(path: &Path) -> Option<String> {
    let metadata = path.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > MAX_KEY_SIZE {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

/// Whether the text of a file is a private key in any of the formats that ssh
/// reads, by its first line.
#[must_use]
pub fn is_private_key(text: &str) -> bool {
    let first = text.trim_start().lines().next().unwrap_or_default();
    if first.starts_with("-----BEGIN EC PARAMETERS-----") {
        // OpenSSL writes them in front of the key, and ssh skips them.
        return km_legacy::describe(text).is_some();
    }
    first.starts_with("-----BEGIN ") && first.contains("PRIVATE KEY-----")
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: SshAlgorithm = SshAlgorithm::Ed25519;

    fn store() -> (tempfile::TempDir, KeyStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::new(dir.path().join("ssh"));
        (dir, store)
    }

    fn secret(text: &str) -> SecretString {
        SecretString::from(text)
    }

    #[test]
    fn list_is_empty_when_the_directory_is_missing() {
        assert_eq!(store().1.list().unwrap(), []);
    }

    #[test]
    fn list_shows_a_generated_key() {
        let (_dir, store) = store();
        let key = store.generate("work", FAST, "me@work", None).unwrap();
        assert_eq!(store.list().unwrap(), [key]);
    }

    #[test]
    fn list_ignores_files_that_are_not_keys() {
        let (_dir, store) = store();
        store.generate("work", FAST, "", None).unwrap();
        std::fs::write(
            store.dir.join("known_hosts"),
            "example.org ssh-ed25519 AAAA",
        )
        .unwrap();
        std::fs::write(store.dir.join("notes.txt"), "hello").unwrap();
        // As it exists for a moment while a key is written.
        std::fs::copy(store.dir.join("work"), store.dir.join(".keymanager-x")).unwrap();
        assert_eq!(store.list().unwrap().len(), 1);
    }

    #[test]
    fn list_shows_a_public_key_without_its_private_half() {
        let (_dir, store) = store();
        store.generate("work", FAST, "", None).unwrap();
        std::fs::remove_file(store.dir.join("work")).unwrap();
        assert_eq!(store.list().unwrap()[0].private, PrivatePart::Missing);
    }

    #[test]
    fn list_ignores_a_public_file_that_belongs_to_another_key() {
        let (_dir, store) = store();
        let mine = store.generate("mine", FAST, "", None).unwrap();
        store.generate("other", FAST, "", None).unwrap();
        std::fs::copy(store.dir.join("other.pub"), store.dir.join("mine.pub")).unwrap();
        assert_eq!(store.get("mine").unwrap().fingerprint, mine.fingerprint);
    }

    #[cfg(unix)]
    #[test]
    fn new_passphrase_protects_the_key_behind_a_link() {
        let (dir, store) = store();
        store.generate("work", FAST, "", None).unwrap();
        let real = dir.path().join("real");
        std::fs::rename(store.dir.join("work"), &real).unwrap();
        std::os::unix::fs::symlink(&real, store.dir.join("work")).unwrap();
        store
            .change_passphrase("work", None, Some(&secret("pw")))
            .unwrap();
        let text = std::fs::read(&real).unwrap();
        assert!(PrivateKey::from_openssh(&text).unwrap().is_encrypted());
    }

    #[test]
    fn generate_does_not_replace_an_existing_key() {
        let (_dir, store) = store();
        let first = store.generate("work", FAST, "", None).unwrap();
        assert!(store.generate("work", FAST, "", None).is_err());
        assert_eq!(store.get("work").unwrap(), first);
    }

    #[test]
    fn generate_leaves_an_orphaned_public_key_alone() {
        let (_dir, store) = store();
        std::fs::create_dir(&store.dir).unwrap();
        std::fs::write(store.dir.join("work.pub"), "precious").unwrap();
        assert!(store.generate("work", FAST, "", None).is_err());
        assert!(!store.dir.join("work").exists());
    }

    #[test]
    fn names_that_leave_the_directory_or_look_like_options_are_rejected() {
        for name in [
            "",
            "../x",
            "a/b",
            "a\\b",
            "-oProxyCommand",
            ".x",
            "config",
            "a.pub",
            "a b",
        ] {
            assert!(check_name(name).is_err(), "accepted {name:?}");
        }
    }

    #[test]
    fn existing_keys_may_have_more_names_than_new_ones() {
        for name in ["my key", "schlüssel", "a'b"] {
            assert!(check_existing_name(name).is_ok(), "refused {name:?}");
        }
        for name in [
            "", "../x", "a/b", "-x key", ".x", "config", "a b.pub", "a\nb",
        ] {
            assert!(check_existing_name(name).is_err(), "accepted {name:?}");
        }
        assert!(check_new_name("my key").is_ok());
        for name in [" a", "a ", "schlüssel", "a'b", "a/b"] {
            assert!(check_new_name(name).is_err(), "accepted {name:?}");
        }
    }

    #[test]
    fn passphrase_of_a_current_key_leaves_no_copy_behind() {
        let (_dir, store) = store();
        store.generate("my key", FAST, "", None).unwrap();
        let kept = store.change_passphrase("my key", None, Some(&secret("pw")));
        assert_eq!(kept.unwrap(), None);
        assert_eq!(store.convert("my key", None).unwrap(), None);
        assert_eq!(store.originals("my key"), Vec::<PathBuf>::new());
    }

    #[test]
    fn change_passphrase_makes_the_new_one_work() {
        let (_dir, store) = store();
        store.generate("k", FAST, "", Some(&secret("old"))).unwrap();
        store
            .change_passphrase("k", Some(&secret("old")), Some(&secret("new")))
            .unwrap();
        assert!(store.load("k", Some(&secret("new"))).is_ok());
    }

    #[test]
    fn change_passphrase_with_a_wrong_one_leaves_the_file_unchanged() {
        let (_dir, store) = store();
        store.generate("k", FAST, "", Some(&secret("old"))).unwrap();
        let before = std::fs::read(store.dir.join("k")).unwrap();
        let error = store
            .change_passphrase("k", Some(&secret("bad")), None)
            .unwrap_err();
        assert!(
            matches!(error, StoreError::Key(KeyError::WrongPassphrase)),
            "{error}"
        );
        assert_eq!(std::fs::read(store.dir.join("k")).unwrap(), before);
    }

    #[test]
    fn load_asks_for_a_missing_passphrase() {
        let (_dir, store) = store();
        store.generate("k", FAST, "", Some(&secret("pw"))).unwrap();
        let error = store.load("k", None).unwrap_err();
        assert!(
            matches!(error, StoreError::Key(KeyError::PassphraseNeeded)),
            "{error}"
        );
    }

    #[test]
    fn import_keeps_the_key_identical() {
        let (dir, store) = store();
        let key = store.generate("a", FAST, "c", None).unwrap();
        let source = dir.path().join("elsewhere");
        std::fs::copy(&key.path, &source).unwrap();
        let imported = store.import(&source, "b", None).unwrap();
        assert_eq!(imported.public_key, key.public_key);
    }

    #[test]
    fn encrypted_keys_keep_their_comment() {
        let (dir, store) = store();
        let key = store
            .generate("a", FAST, "me@work", Some(&secret("pw")))
            .unwrap();
        let source = dir.path().join("elsewhere");
        std::fs::copy(&key.path, &source).unwrap();
        std::fs::copy(store.public_path("a"), dir.path().join("elsewhere.pub")).unwrap();
        let imported = store.import(&source, "b", None).unwrap();
        assert_eq!([key.comment, imported.comment], ["me@work", "me@work"]);
    }

    #[test]
    fn delete_removes_both_files() {
        let (_dir, store) = store();
        store.generate("k", FAST, "", None).unwrap();
        assert_eq!(store.delete("k").unwrap(), None);
        assert_eq!(std::fs::read_dir(&store.dir).unwrap().count(), 0);
    }

    /// Puts a certificate for a key next to it.
    fn certify(key: &KeyEntry, dir: &Path) -> PathBuf {
        use crate::authority::{Authorities, Kind, Request};
        let authorities = Authorities::new(dir.join("ca"));
        authorities.create("ca", FAST, None).unwrap();
        let request = Request {
            kind: Kind::User,
            key_id: "me".to_owned(),
            principals: vec!["me".to_owned()],
            valid_after: 1000,
            valid_before: 2000,
            force_command: None,
            source_addresses: Vec::new(),
            extensions: Vec::new(),
        };
        let issued = authorities.issue("ca", None, &key.public_key, &request);
        let path = certificate_path(&key.path);
        std::fs::write(&path, issued.unwrap().text).unwrap();
        path
    }

    #[test]
    fn delete_removes_the_certificate_of_the_key() {
        let (dir, store) = store();
        let key = store.generate("k", FAST, "", None).unwrap();
        let certificate = certify(&key, dir.path());
        store.discard(&key).unwrap();
        assert!(certificate.exists());

        // This one is for the key that is gone.
        store.generate("k", FAST, "", None).unwrap();
        store.delete("k").unwrap();
        assert!(certificate.exists());
        std::fs::remove_file(&certificate).unwrap();

        let key = store.generate("k", FAST, "", None).unwrap();
        std::fs::remove_dir_all(dir.path().join("ca")).unwrap();
        certify(&key, dir.path());
        store.delete("k").unwrap();
        assert_eq!(std::fs::read_dir(&store.dir).unwrap().count(), 0);

        // And this one is no certificate, but another key.
        store.generate("k-cert", FAST, "", None).unwrap();
        store.generate("k", FAST, "", None).unwrap();
        store.delete("k").unwrap();
        store.get("k-cert").unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn delete_tells_where_a_linked_key_still_is() {
        let (dir, store) = store();
        let elsewhere = KeyStore::new(dir.path().join("usb"));
        let real = elsewhere.generate("real", FAST, "", None).unwrap();
        std::fs::create_dir(&store.dir).unwrap();
        std::os::unix::fs::symlink(&real.path, store.private_path("k")).unwrap();
        let left = store.delete("k").unwrap().unwrap();
        assert_eq!(left, real.path.canonicalize().unwrap());
        assert_eq!(elsewhere.get("real").unwrap(), real);
        assert_eq!(std::fs::read_dir(&store.dir).unwrap().count(), 0);
    }
}
