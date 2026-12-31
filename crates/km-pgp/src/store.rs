//! The application's own OpenPGP keys, one file for each key.

use crate::card::{self, CardId, CardPart};
use crate::certificate::address;
use crate::edit::{self, Reason, SecretHalf, SecretPacket};
use crate::gnupg::{Gnupg, GnupgError};
use crate::info::{KeyInfo, Seconds, inspect};
use crate::key::{self, KeyError};
use crate::login::login_keys;
use crate::transfer::{self, merge, to_public};
use km_core::algorithm::PgpProfile;
use km_platform::fs::{
    Access, Existing, Staged, WriteError, create_private_dir, lock, write_private,
};
use km_platform::tools::find_program;
use pgp::composed::{ArmorOptions, PublicOrSecret, SignedPublicKey, SignedSecretKey};
use pgp::crypto::ecc_curve::ECCCurve;
use pgp::packet::SignatureType;
use pgp::types::{KeyDetails as _, Password, PublicParams};
use secrecy::SecretString;
use std::fmt;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

const SECRET: &str = ".key.asc";
const PUBLIC: &str = ".pub.asc";
/// Folder with one file for each key that belongs to the user, named after its
/// fingerprint.
const OWN: &str = "own";
/// Folder with the secret keys that an import replaced.
const REPLACED: &str = "replaced";
/// Folder with what is left of deleted keys that were revoked, so that an old copy
/// of one does not count as valid again.
const REVOKED: &str = "revoked";
/// Taken from reading a key until the changed one is written.
const LOCK: &str = ".lock";

/// An operation on the stored keys failed.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// No key matches.
    #[error("no OpenPGP key matches `{0}`")]
    NotFound(String),
    /// Several keys match, and choosing one could pick the wrong person.
    #[error("several keys match `{query}`; use one of these fingerprints: {}", .matches.join(", "))]
    Ambiguous {
        /// What was searched for.
        query: String,
        /// The fingerprints of the matching keys.
        matches: Vec<String>,
    },
    /// The operation needs the secret key.
    #[error("only the public part of {0} is here")]
    NoSecretKey(String),
    /// The key has no subkey for logging in.
    #[error("the key has no valid subkey that logs in over SSH")]
    NoLogin,
    /// The input holds nothing usable.
    #[error("there is no usable OpenPGP key in this file")]
    NothingToImport,
    /// Without such a signature, nobody can tell what belongs to the key.
    #[error("the key has no valid signature of its own")]
    Unproven,
    /// Only keys that were created here have one.
    #[error("no revocation was prepared for this key")]
    NoPreparedRevocation,
    /// A revocation belongs to a key that is not here, or is not genuine.
    #[error("the revocation does not belong to any stored key")]
    UnknownRevocation,
    /// The key has a format that GnuPG does not know.
    #[error(
        "GnuPG 2.4 cannot use keys in the current OpenPGP format, which post-quantum keys need"
    )]
    NotForGnupg,
    /// Nothing can be done with the key here, but `GnuPG` knows the curve.
    #[error(
        "this key uses the curve {curve}, which only GnuPG can use. {first} the file with `gpg \
         --import FILE`. `keymanager sign`, `verify` and `decrypt` then let GnuPG do the work. Few \
         programs support this curve, so a new key is better"
    )]
    OnlyGnupg {
        /// Name of the curve.
        curve: &'static str,
        /// What to do first.
        first: &'static str,
    },
    /// Without this file, a revoked key could look valid.
    #[error(
        "{0} is damaged. It says that this key was revoked before you deleted it. Delete the file \
         only if you know that the key is valid"
    )]
    DamagedRecord(PathBuf),
    /// GnuPG failed.
    #[error(transparent)]
    Gnupg(#[from] GnupgError),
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

impl From<pgp::errors::Error> for StoreError {
    fn from(error: pgp::errors::Error) -> Self {
        Self::Key(error.into())
    }
}

impl StoreError {
    fn io(path: &Path) -> impl FnOnce(io::Error) -> Self {
        let path = path.to_owned();
        move |source| Self::Io { path, source }
    }

    fn only_gnupg(curve: &'static str) -> Self {
        let first = if find_program("gpg").is_some() {
            "Give it"
        } else {
            "GnuPG is not installed. Install it, and give it"
        };
        Self::OnlyGnupg { curve, first }
    }

    /// Finds the real reason why the library could not read a key.
    fn unreadable(error: pgp::errors::Error) -> Self {
        let text = error.to_string();
        match foreign_curve(|curve| text.contains(&format!("{curve:?}"))) {
            // Only messages about curves name one.
            Some(curve) if text.contains("curve") => Self::only_gnupg(curve),
            _ => error.into(),
        }
    }

    /// Whether the cause is in one key, so that others may still work.
    const fn concerns_one_key(&self) -> bool {
        !matches!(self, Self::Write(_) | Self::Io { .. })
    }
}

/// State of the secret half of a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretPart {
    /// Only the public key is here.
    Missing,
    /// At least one part needs a passphrase. See [`KeyEntry::partly_open`] for
    /// whether all of them do.
    Encrypted,
    /// Readable by anyone who obtains the file.
    Unencrypted,
}

/// A stored key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEntry {
    /// What the key says about itself.
    pub info: KeyInfo,
    /// Protection of the secret key. Tells whether to ask for a passphrase.
    pub secret: SecretPart,
    /// Whether some secret parts have no passphrase although others have one.
    /// Such keys are no longer imported, but may be here already.
    pub partly_open: bool,
    /// Whether only secret subkeys are here. Changing names, dates or subkeys
    /// needs the primary key, which some people keep offline.
    pub offline_primary: bool,
    /// Parts whose secret is on a smart card.
    pub on_card: Vec<CardPart>,
    /// Whether the key belongs to the user. Having the secret proves nothing:
    /// anyone can send a file with one. So this is recorded when a key is
    /// created here, when a card holds it, or when the user says so.
    pub own: bool,
}

impl KeyEntry {
    /// Whether a secret is here, or on a card that this key names.
    #[must_use]
    pub const fn has_secret(&self) -> bool {
        !matches!(self.secret, SecretPart::Missing) || !self.on_card.is_empty()
    }

    /// Whether the secret primary key is on this computer. Without it, names, dates
    /// and subkeys cannot change here.
    #[must_use]
    pub const fn has_primary(&self) -> bool {
        !matches!(self.secret, SecretPart::Missing) && !self.offline_primary
    }

    /// Whether every secret part that is here needs a passphrase, so that a
    /// copy of the file is useless without it.
    #[must_use]
    pub const fn is_protected(&self) -> bool {
        matches!(self.secret, SecretPart::Encrypted) && !self.partly_open
    }
}

/// All stored keys.
#[derive(Debug, Clone, Default)]
pub struct Listing {
    /// Own keys first, then sorted by name.
    pub keys: Vec<KeyEntry>,
    /// Files that should hold a key but could not be read.
    pub damaged: Vec<PathBuf>,
}

/// Result of reading a file with keys.
#[derive(Debug)]
pub struct Import {
    /// Keys that are stored now, at least one.
    pub keys: Vec<Imported>,
    /// Keys that could not be used.
    pub skipped: Vec<Skipped>,
}

/// A key that was not imported.
#[derive(Debug)]
pub struct Skipped {
    /// Which key it is, if that much could be read.
    pub fingerprint: Option<String>,
    /// What is wrong with it.
    pub reason: StoreError,
}

impl fmt::Display for Skipped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.fingerprint {
            Some(fingerprint) => write!(f, "skipped {fingerprint}: {}", self.reason),
            None => write!(f, "skipped a part of the file: {}", self.reason),
        }
    }
}

/// An imported key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Imported {
    /// The key as it is now stored.
    pub key: KeyEntry,
    /// Whether the key was not here before.
    pub new: bool,
    /// The previous secret key, if the secret parts and the passphrase of the
    /// file took its place. Nobody can tell without the passphrase whether
    /// those parts are genuine, so the way back has to stay open.
    pub replaced: Option<PathBuf>,
}

/// The keys in one directory.
#[derive(Debug, Clone)]
pub struct KeyStore {
    dir: PathBuf,
}

/// Whether the secret of the part with this fingerprint is in the key, and not on
/// a card or elsewhere.
pub fn is_part_here(key: &SignedSecretKey, part: &str) -> bool {
    edit::secret_packet(key, part).is_some()
}

/// An older copy of a key with what is known here, see [`update_older`].
#[derive(Debug)]
pub struct Updated {
    /// The key as text.
    pub text: zeroize::Zeroizing<String>,
    /// Whether a secret part that is here, or its passphrase, is not in it.
    pub replaces_secret: bool,
}

/// Adds what is known here to an older copy of the same key, for example one
/// from a backup. Most of all, a revocation must not get lost. `here` are the files
/// of the key, of which there can be two. The result is `None` if the older copy
/// says nothing new.
///
/// The secret parts are those of the older copy, with its passphrase. Only if it
/// lacks some of them, those that are here stay.
///
/// # Errors
/// Fails when a file cannot be read or holds another key.
pub fn update_older(older: &[u8], here: &[&[u8]]) -> Result<Option<Updated>, StoreError> {
    let read = |data: &[u8]| {
        let contents = transfer::read(data);
        let key = contents.keys.into_iter().next();
        key.ok_or_else(|| match contents.problems.into_iter().next() {
            Some(problem) => StoreError::unreadable(problem),
            None => StoreError::NothingToImport,
        })
    };
    let id = |key: &PublicOrSecret| crate::info::hex(&to_public(key).primary_key);
    let older = read(older)?;
    let mut ours: Option<PublicOrSecret> = None;
    for data in here {
        let key = read(data)?;
        if id(&key) != id(&older) {
            return Err(StoreError::NotFound(id(&older)));
        }
        ours = Some(match ours {
            Some(first) => merge(first, key)?.key,
            None => key,
        });
    }
    let Some(ours) = ours else {
        return Err(StoreError::NothingToImport);
    };
    let merged = match merge(older.clone(), ours.clone()) {
        // One key cannot have two passphrases, and each has a part that the other lacks.
        Err(KeyError::MixedProtection) => {
            let public = PublicOrSecret::Public(to_public(&ours));
            merge(older, public)?
        }
        result => result?,
    };
    if merged.key == ours {
        return Ok(None);
    }
    let text = merged.key.to_armored_string(ArmorOptions::default())?;
    Ok(Some(Updated {
        text: zeroize::Zeroizing::new(text),
        replaces_secret: !has_same_secrets(&ours, &merged.key),
    }))
}

/// The public parts of a key that were revoked, together with the primary key, or
/// `None` if there are none. Names are left out: the user wants them gone.
fn revoked_parts(key: &PublicOrSecret) -> Option<SignedPublicKey> {
    let mut key = to_public(key);
    let is_revocation = |signature: &pgp::packet::Signature| {
        signature.typ() == Some(SignatureType::SubkeyRevocation)
    };
    key.public_subkeys
        .retain(|subkey| subkey.signatures.iter().any(is_revocation));
    key.details.direct_signatures.clear();
    key.details.users.clear();
    key.details.user_attributes.clear();
    let is_revoked =
        !key.details.revocation_signatures.is_empty() || !key.public_subkeys.is_empty();
    is_revoked.then_some(key)
}

/// Whether all secret parts of the first key are in the second one, with the same
/// protection.
fn has_same_secrets(first: &PublicOrSecret, second: &PublicOrSecret) -> bool {
    let PublicOrSecret::Secret(first) = first else {
        return true;
    };
    let PublicOrSecret::Secret(second) = second else {
        return edit::secret_halves(first).next().is_none();
    };
    let mut subkeys = first.secret_subkeys.iter();
    (!first.primary_key.is_here() || first.primary_key == second.primary_key)
        && subkeys.all(|subkey| {
            let mut others = second.secret_subkeys.iter();
            !subkey.key.is_here() || others.any(|other| other.key == subkey.key)
        })
}

/// Whether some secret parts have a passphrase and others have none.
fn is_partly_open(key: &PublicOrSecret) -> bool {
    matches!(key, PublicOrSecret::Secret(key) if edit::has_locked(key) && edit::has_open(key))
}

/// Names a curve that `GnuPG` can use and the library cannot, at least not for
/// everything.
fn foreign_curve(is_it: impl Fn(&ECCCurve) -> bool) -> Option<&'static str> {
    let curves = [
        (ECCCurve::Secp256k1, "secp256k1"),
        (ECCCurve::BrainpoolP512r1, "brainpoolP512r1"),
    ];
    let mut curves = curves.into_iter();
    curves.find_map(|(curve, name)| is_it(&curve).then_some(name))
}

/// The curve of a primary key whose signatures the library cannot check, at least
/// not reliably.
fn key_curve(key: &PublicOrSecret) -> Option<&'static str> {
    match to_public(key).primary_key.public_params() {
        PublicParams::ECDSA(params) => foreign_curve(|foreign| *foreign == params.curve()),
        _ => None,
    }
}

fn describe(key: &PublicOrSecret) -> Option<KeyEntry> {
    let secret = match key {
        PublicOrSecret::Secret(key) if edit::has_locked(key) => SecretPart::Encrypted,
        PublicOrSecret::Secret(key) if edit::has_open(key) => SecretPart::Unencrypted,
        _ => SecretPart::Missing,
    };
    let offline_primary = secret != SecretPart::Missing
        && matches!(key, PublicOrSecret::Secret(key) if !key.primary_key.is_here());
    let on_card = match key {
        PublicOrSecret::Secret(key) => card::parts(key),
        PublicOrSecret::Public(_) => Vec::new(),
    };
    let info = inspect(&to_public(key))?;
    Some(KeyEntry {
        info,
        secret,
        partly_open: is_partly_open(key),
        offline_primary,
        on_card,
        own: false,
    })
}

/// Makes sure that a file holds this key, and that the passphrase opens all of it.
fn opens_with(
    file: &[u8],
    fingerprint: &str,
    passphrase: Option<&SecretString>,
) -> Result<(), StoreError> {
    let keys = transfer::read(file).keys;
    let key = keys.into_iter().find_map(|key| match key {
        PublicOrSecret::Secret(key) => Some(key),
        PublicOrSecret::Public(_) => None,
    });
    let mut key = key.ok_or(StoreError::Unproven)?;
    if !format!("{:X}", key.fingerprint()).eq_ignore_ascii_case(fingerprint) {
        return Err(StoreError::Unproven);
    }
    Ok(edit::change_passphrase(&mut key, passphrase, None)?)
}

impl KeyStore {
    /// Uses the keys in a directory that belongs to this application.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn path(&self, fingerprint: &str, suffix: &str) -> PathBuf {
        self.dir.join(format!("{fingerprint}{suffix}"))
    }

    /// Where the revocation for a new key is kept.
    #[must_use]
    pub fn revocation_path(&self, fingerprint: &str) -> PathBuf {
        self.dir
            .join("revocation")
            .join(format!("{fingerprint}.asc"))
    }

    /// What is left of a deleted key that was revoked.
    fn revoked_path(&self, fingerprint: &str) -> PathBuf {
        self.dir.join(REVOKED).join(format!("{fingerprint}.asc"))
    }

    /// Adds the revocation of an earlier copy that was deleted here.
    fn with_record(
        &self,
        fingerprint: &str,
        key: PublicOrSecret,
    ) -> Result<PublicOrSecret, StoreError> {
        let path = self.revoked_path(fingerprint);
        let record = match Self::load_file(&path) {
            Ok(None) if !path.exists() => return Ok(key),
            Ok(Some(record)) => record,
            Err(error @ StoreError::Io { .. }) => return Err(error),
            Ok(None) | Err(_) => return Err(StoreError::DamagedRecord(path)),
        };
        if crate::info::hex(&to_public(&record).primary_key) != fingerprint {
            return Err(StoreError::DamagedRecord(path));
        }
        Ok(merge(key, record)?.key)
    }

    fn lock(&self) -> Result<std::fs::File, StoreError> {
        let path = self.dir.join(LOCK);
        lock(&path).map_err(StoreError::io(&path))
    }

    fn describe(&self, key: &PublicOrSecret) -> Option<KeyEntry> {
        let mut entry = describe(key)?;
        let id = &entry.info.fingerprint;
        // Versions without the record prepared a revocation for the keys that
        // they created, and for no others.
        entry.own = entry.has_secret()
            && (self.dir.join(OWN).join(id).is_file() || self.revocation_path(id).is_file());
        Some(entry)
    }

    fn record_own(&self, fingerprint: &str) -> Result<(), StoreError> {
        let dir = self.dir.join(OWN);
        create_private_dir(&dir).map_err(StoreError::io(&dir))?;
        match write_private(&dir.join(fingerprint), b"", Existing::Keep) {
            Ok(()) | Err(WriteError::Exists(_)) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Records that a key belongs to the user, who has to confirm this.
    ///
    /// # Errors
    /// Fails when its secret is not here.
    pub fn claim(&self, fingerprint: &str) -> Result<KeyEntry, StoreError> {
        let key = self.load(fingerprint)?;
        let entry = describe(&key).ok_or(StoreError::Unproven)?;
        if !entry.has_secret() {
            return Err(StoreError::NoSecretKey(fingerprint.to_owned()));
        }
        self.record_own(fingerprint)?;
        self.describe(&key).ok_or(StoreError::Unproven)
    }

    fn load_file(path: &Path) -> Result<Option<PublicOrSecret>, StoreError> {
        let data = match std::fs::read(path) {
            Ok(data) => zeroize::Zeroizing::new(data),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(StoreError::io(path)(e)),
        };
        let contents = transfer::read(&data);
        match (
            contents.keys.into_iter().next(),
            contents.problems.into_iter().next(),
        ) {
            (None, Some(problem)) => Err(problem.into()),
            (key, _) => Ok(key),
        }
    }

    fn load(&self, fingerprint: &str) -> Result<PublicOrSecret, StoreError> {
        let public = self.path(fingerprint, PUBLIC);
        match Self::load_file(&self.path(fingerprint, SECRET))? {
            Some(key) => Ok(Self::with_public(key, &public)),
            None => Self::load_file(&public)?
                .ok_or_else(|| StoreError::NotFound(fingerprint.to_owned())),
        }
    }

    /// Adds what the public file of the same key knows, if there is one.
    /// Copying files by hand can leave both.
    fn with_public(key: PublicOrSecret, public: &Path) -> PublicOrSecret {
        let id = |key: &PublicOrSecret| crate::info::hex(&to_public(key).primary_key);
        match Self::load_file(public) {
            Ok(Some(other @ PublicOrSecret::Public(_))) if id(&other) == id(&key) => {
                merge(key.clone(), other).map_or(key, |merged| merged.key)
            }
            _ => key,
        }
    }

    fn save(&self, key: &PublicOrSecret) -> Result<KeyEntry, StoreError> {
        self.save_checked(key, |_| Ok(()))
    }

    /// Like [`Self::save`], but the old file stays unless `check` accepts what the
    /// new one says.
    fn save_checked(
        &self,
        key: &PublicOrSecret,
        check: impl FnOnce(&[u8]) -> Result<(), StoreError>,
    ) -> Result<KeyEntry, StoreError> {
        let entry = self.describe(key).ok_or(StoreError::Unproven)?;
        create_private_dir(&self.dir).map_err(StoreError::io(&self.dir))?;
        let text = zeroize::Zeroizing::new(key.to_armored_string(ArmorOptions::default())?);
        let public_file = self.path(&entry.info.fingerprint, PUBLIC);
        let is_public = matches!(key, PublicOrSecret::Public(_));
        let suffix = if is_public { PUBLIC } else { SECRET };
        let path = self.path(&entry.info.fingerprint, suffix);
        let mut file = Staged::new(&path, Existing::Replace, Access::Private)?;
        file.write_all(text.as_bytes())
            .and_then(|()| file.flush())
            .map_err(StoreError::io(&path))?;
        let written = std::fs::read(file.temporary_path()).map(zeroize::Zeroizing::new);
        check(&written.map_err(StoreError::io(&path))?)?;
        file.commit()?;
        if !is_public && public_file.exists() {
            // The new file holds everything that was in this one.
            std::fs::remove_file(&public_file).map_err(StoreError::io(&public_file))?;
        }
        Ok(entry)
    }

    /// Lists all keys.
    ///
    /// # Errors
    /// Fails when the directory exists but cannot be read.
    pub fn list(&self) -> Result<Listing, StoreError> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Listing::default()),
            Err(e) => return Err(StoreError::io(&self.dir)(e)),
        };
        let mut listing = Listing::default();
        for path in entries.filter_map(|entry| Some(entry.ok()?.path())) {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if !name.ends_with(SECRET) && !name.ends_with(PUBLIC) {
                continue;
            }
            if let Some(id) = name.strip_suffix(PUBLIC)
                && self.path(id, SECRET).is_file()
            {
                // Read together with the secret half.
                continue;
            }
            let key = Self::load_file(&path).ok().flatten();
            let key = key.map(|key| match name.strip_suffix(SECRET) {
                Some(id) => Self::with_public(key, &self.path(id, PUBLIC)),
                None => key,
            });
            match key.as_ref().and_then(|key| self.describe(key)) {
                Some(entry) => listing.keys.push(entry),
                None => listing.damaged.push(path),
            }
        }
        listing.keys.sort_by_cached_key(|key| {
            let name = key.info.name().to_lowercase();
            (
                key.secret == SecretPart::Missing,
                name,
                key.info.fingerprint.clone(),
            )
        });
        Ok(listing)
    }

    /// Finds all keys with a fingerprint, key ID or a part of their name.
    ///
    /// # Errors
    /// Fails when the folder cannot be read.
    pub fn find_all(&self, query: &str) -> Result<Vec<KeyEntry>, StoreError> {
        let text = query.trim().to_lowercase();
        self.search(query, |name| {
            !text.is_empty() && name.to_lowercase().contains(&text)
        })
    }

    /// Finds all keys that a program can mean with a query. Nobody looks at the
    /// result, so a part of a name or address is not enough: `ann@example.org`
    /// must not find `joann@example.org`.
    ///
    /// These find a key: a fingerprint or key ID, a whole mail address, also as
    /// `<address>`, whole words of the name, a complete user ID, and `=` before
    /// a user ID that must be the same in every letter. Other notations of `GnuPG`
    /// find nothing.
    ///
    /// # Errors
    /// Fails when the folder cannot be read.
    pub fn find_all_exact(&self, query: &str) -> Result<Vec<KeyEntry>, StoreError> {
        self.search(query, |name| is_named(name, query.trim()))
    }

    /// The names in use because of which [`Self::find_all_exact`] finds a key, or
    /// `None` if the query is a fingerprint or key ID.
    #[must_use]
    pub fn names_for<'a>(info: &'a KeyInfo, query: &str) -> Option<Vec<&'a str>> {
        if key_digits(query).is_some() {
            return None;
        }
        let names = info.user_ids.iter().filter(|user| !user.revoked);
        let names = names.map(|user| user.name.as_str());
        Some(names.filter(|name| is_named(name, query.trim())).collect())
    }

    /// Finds keys by fingerprint or key ID if the query is one, and otherwise by
    /// the names that are in use.
    fn search(
        &self,
        query: &str,
        fits: impl Fn(&str) -> bool,
    ) -> Result<Vec<KeyEntry>, StoreError> {
        let mut keys = self.list()?.keys;
        let digits = key_digits(query);
        keys.retain(|key| {
            let info = &key.info;
            if let Some(digits) = &digits {
                let ids = info.subkeys.iter().map(|subkey| &subkey.fingerprint);
                return ids
                    .chain([&info.fingerprint])
                    .any(|id| is_key_id(id, digits));
            }
            let mut names = info.user_ids.iter().filter(|user| !user.revoked);
            names.any(|user| fits(&user.name))
        });
        Ok(keys)
    }

    /// Finds one key by fingerprint, key ID or a part of its name.
    ///
    /// # Errors
    /// Fails when no key or more than one key matches.
    pub fn find(&self, query: &str) -> Result<KeyEntry, StoreError> {
        Self::only_one(query, self.find_all(query)?)
    }

    /// Finds the one key that a program means, see [`Self::find_all_exact`].
    ///
    /// # Errors
    /// Fails when no key or more than one key matches.
    pub fn find_exact(&self, query: &str) -> Result<KeyEntry, StoreError> {
        Self::only_one(query, self.find_all_exact(query)?)
    }

    fn only_one(query: &str, mut matches: Vec<KeyEntry>) -> Result<KeyEntry, StoreError> {
        match matches.pop() {
            None => Err(StoreError::NotFound(query.to_owned())),
            Some(key) if matches.is_empty() => Ok(key),
            Some(key) => {
                matches.push(key);
                Err(StoreError::Ambiguous {
                    query: query.to_owned(),
                    matches: matches
                        .into_iter()
                        .map(|key| key.info.fingerprint)
                        .collect(),
                })
            }
        }
    }

    /// Creates a key, together with a revocation for emergencies.
    ///
    /// # Errors
    /// Fails when the name, date or passphrase is unusable.
    pub fn generate(
        &self,
        profile: PgpProfile,
        user_id: &str,
        expires: Option<Seconds>,
        passphrase: Option<&SecretString>,
    ) -> Result<KeyEntry, StoreError> {
        let mut key = key::generate(profile, user_id, passphrase)?;
        let password = edit::unlock(&key, passphrase)?;
        if expires.is_some() {
            edit::set_expiry(&mut key, &password, expires)?;
        }
        let revocation = edit::revocation(&key, &password, Reason::Unspecified, "")?;
        let revocation = edit::revocation_certificate(&key, revocation)?;
        let entry = self.save(&PublicOrSecret::Secret(key))?;
        let path = self.revocation_path(&entry.info.fingerprint);
        if let Some(dir) = path.parent() {
            create_private_dir(dir).map_err(StoreError::io(dir))?;
        }
        write_private(&path, revocation.as_bytes(), Existing::Keep)?;
        self.claim(&entry.info.fingerprint)
    }

    /// Adds keys and revocations from a file, or updates the ones already here.
    /// A new secret key does not count as the user's own until [`Self::claim`].
    ///
    /// # Errors
    /// Fails when nothing in the file is usable, or a file cannot be written.
    /// Keys that could be imported before an error stay.
    pub fn import(&self, data: &[u8]) -> Result<Import, StoreError> {
        let contents = transfer::read(data);
        let _lock = self.lock()?;
        let mut keys = Vec::new();
        let mut skipped: Vec<_> = contents
            .problems
            .into_iter()
            .map(|problem| Skipped {
                fingerprint: None,
                reason: StoreError::unreadable(problem),
            })
            .collect();
        let own = contents.keys.into_iter().map(|key| {
            let fingerprint = crate::info::hex(&to_public(&key).primary_key);
            let is_new = !self.path(&fingerprint, SECRET).exists()
                && !self.path(&fingerprint, PUBLIC).exists();
            // Earlier versions took some of these keys, which still get news.
            let result = match key_curve(&key).filter(|_| is_new) {
                Some(curve) => Err(StoreError::only_gnupg(curve)),
                None => self.import_key(&fingerprint, key),
            };
            (Some(fingerprint), result)
        });
        let revocations = contents.revocations.iter().map(|revocation| {
            let result = self.revoke_with(revocation).map(|key| Imported {
                key,
                new: false,
                replaced: None,
            });
            (None, result)
        });
        for (fingerprint, result) in own.chain(revocations) {
            match result {
                Ok(key) => keys.push(key),
                Err(reason) if reason.concerns_one_key() => skipped.push(Skipped {
                    fingerprint,
                    reason,
                }),
                Err(error) => return Err(error),
            }
        }
        if keys.is_empty() {
            let first = skipped.into_iter().next();
            return Err(first.map_or(StoreError::NothingToImport, |first| first.reason));
        }
        Ok(Import { keys, skipped })
    }

    fn import_key(&self, fingerprint: &str, key: PublicOrSecret) -> Result<Imported, StoreError> {
        // The key may consist of a revocation only, so check it after combining
        // it with what is known.
        let mut known = false;
        let (key, new, new_protection) = match self.load(fingerprint) {
            Ok(old) => {
                known = is_partly_open(&old);
                let merged = merge(old, key)?;
                (merged.key, false, merged.new_protection)
            }
            Err(StoreError::NotFound(_)) => (self.with_record(fingerprint, key)?, true, false),
            Err(error) => return Err(error),
        };
        // A key that is already like this must still accept news, such as a
        // revocation.
        if is_partly_open(&key) && !known {
            return Err(KeyError::PartlyProtected.into());
        }
        let replaced = new_protection.then(|| self.keep_replaced(fingerprint));
        let replaced = replaced.transpose()?;
        Ok(Imported {
            key: self.save(&key)?,
            new,
            replaced,
        })
    }

    /// Copies the secret key as it is, before another one takes its place.
    fn keep_replaced(&self, fingerprint: &str) -> Result<PathBuf, StoreError> {
        let path = self.path(fingerprint, SECRET);
        let data = std::fs::read(&path).map(zeroize::Zeroizing::new);
        let data = data.map_err(StoreError::io(&path))?;
        let dir = self.dir.join(REPLACED);
        create_private_dir(&dir).map_err(StoreError::io(&dir))?;
        let mut number = 1_u32;
        loop {
            let copy = dir.join(format!("{fingerprint}-{number}.asc"));
            match write_private(&copy, &data, Existing::Keep) {
                Ok(()) => return Ok(copy),
                Err(WriteError::Exists(_)) => number += 1,
                Err(error) => return Err(error.into()),
            }
        }
    }

    /// The secret keys that imports replaced, see [`Imported::replaced`].
    ///
    /// # Errors
    /// Fails when the folder exists but cannot be read.
    pub fn replaced_copies(&self, fingerprint: &str) -> Result<Vec<PathBuf>, StoreError> {
        let dir = self.dir.join(REPLACED);
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(StoreError::io(&dir)(e)),
        };
        let mut copies = Vec::new();
        for entry in entries {
            let entry = entry.map_err(StoreError::io(&dir))?;
            let name = entry.file_name();
            let rest = name.to_str().and_then(|n| n.strip_prefix(fingerprint));
            if rest.is_some_and(|rest| rest.starts_with('-')) {
                copies.push(entry.path());
            }
        }
        copies.sort();
        Ok(copies)
    }

    fn revoke_with(&self, revocation: &pgp::packet::Signature) -> Result<KeyEntry, StoreError> {
        for entry in self.list()?.keys {
            let mut key = self.load(&entry.info.fingerprint)?;
            if revocation.verify_key(&to_public(&key).primary_key).is_err() {
                continue;
            }
            let details = match &mut key {
                PublicOrSecret::Public(key) => &mut key.details,
                PublicOrSecret::Secret(key) => &mut key.details,
            };
            if !details.revocation_signatures.contains(revocation) {
                details.revocation_signatures.push(revocation.clone());
            }
            return self.save(&key);
        }
        Err(StoreError::UnknownRevocation)
    }

    /// Withdraws a key with the revocation that was prepared when it was created.
    /// This needs neither the passphrase nor the secret key, and gives no reason.
    ///
    /// # Errors
    /// Fails when there is no such revocation, or it does not fit the key.
    pub fn revoke_prepared(&self, fingerprint: &str) -> Result<KeyEntry, StoreError> {
        let _lock = self.lock()?;
        let primary = self.public_key(fingerprint)?.primary_key;
        let path = self.revocation_path(fingerprint);
        let data = match std::fs::read(&path) {
            Ok(data) => data,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(StoreError::NoPreparedRevocation);
            }
            Err(error) => return Err(StoreError::io(&path)(error)),
        };
        let contents = transfer::read(&data);
        // Keys in the current format come with it, as the standard demands.
        let with_key = contents.keys.iter().map(to_public);
        let with_key = with_key.flat_map(|key| key.details.revocation_signatures);
        let mut found = contents.revocations.into_iter().chain(with_key);
        let revocation = found.find(|signature| {
            signature.typ() == Some(SignatureType::KeyRevocation)
                && signature.verify_key(&primary).is_ok()
        });
        self.revoke_with(&revocation.ok_or(StoreError::UnknownRevocation)?)
    }

    /// The public key, for others.
    ///
    /// # Errors
    /// Fails when there is no such key.
    pub fn public_key(&self, fingerprint: &str) -> Result<SignedPublicKey, StoreError> {
        Ok(to_public(&self.load(fingerprint)?))
    }

    /// The secret key, still protected by its passphrase.
    ///
    /// # Errors
    /// Fails when only the public key is here.
    pub fn secret_key(&self, fingerprint: &str) -> Result<SignedSecretKey, StoreError> {
        match self.load(fingerprint)? {
            PublicOrSecret::Secret(key) if edit::secret_halves(&key).next().is_some() => Ok(key),
            _ => Err(StoreError::NoSecretKey(fingerprint.to_owned())),
        }
    }

    /// The public key as text.
    ///
    /// # Errors
    /// Fails when there is no such key.
    pub fn export_public(&self, fingerprint: &str) -> Result<String, StoreError> {
        let key = self.public_key(fingerprint)?;
        Ok(key.to_armored_string(ArmorOptions::default())?)
    }

    /// Writes the subkeys that log in as lines for `authorized_keys`.
    ///
    /// # Errors
    /// Fails when the key is not here or has no such subkey.
    pub fn export_login(&self, fingerprint: &str) -> Result<String, StoreError> {
        let logins = login_keys(&self.public_key(fingerprint)?);
        let lines = logins
            .iter()
            .filter_map(|login| login.key.to_openssh().ok());
        let text: String = lines.map(|line| line + "\n").collect();
        if text.is_empty() {
            return Err(StoreError::NoLogin);
        }
        Ok(text)
    }

    /// The secret key as text, still protected by its passphrase.
    ///
    /// # Errors
    /// Fails when only the public key is here.
    pub fn export_secret(&self, fingerprint: &str) -> Result<SecretString, StoreError> {
        let key = self.secret_key(fingerprint)?;
        let text = key.to_armored_string(ArmorOptions::default())?;
        Ok(SecretString::from(text))
    }

    /// Changes, adds or removes the passphrase.
    ///
    /// # Errors
    /// Fails when the old passphrase is wrong; the file stays as it is.
    pub fn change_passphrase(
        &self,
        fingerprint: &str,
        old: Option<&SecretString>,
        new: Option<&SecretString>,
    ) -> Result<KeyEntry, StoreError> {
        let _lock = self.lock()?;
        let mut key = self.secret_key(fingerprint)?;
        edit::change_passphrase(&mut key, old, new)?;
        let secret = PublicOrSecret::Secret(key);
        // Read again from the disk. The only copy of a key is at stake.
        self.save_checked(&secret, |written| opens_with(written, fingerprint, new))
    }

    /// Changes a key with one of the functions in [`edit`] and stores it.
    ///
    /// # Errors
    /// Fails when the passphrase is wrong or the change fails; the file stays
    /// as it is.
    pub fn edit(
        &self,
        fingerprint: &str,
        passphrase: Option<&SecretString>,
        change: impl FnOnce(&mut SignedSecretKey, &Password) -> Result<(), KeyError>,
    ) -> Result<KeyEntry, StoreError> {
        let _lock = self.lock()?;
        let mut key = self.secret_key(fingerprint)?;
        let password = edit::unlock_primary(&key, passphrase)?;
        change(&mut key, &password)?;
        self.save(&PublicOrSecret::Secret(key))
    }

    /// Withdraws a key for good. Others learn about it when they get the
    /// public key again.
    ///
    /// # Errors
    /// Fails when the passphrase is wrong.
    pub fn revoke(
        &self,
        fingerprint: &str,
        passphrase: Option<&SecretString>,
        reason: Reason,
        explanation: &str,
    ) -> Result<KeyEntry, StoreError> {
        self.edit(fingerprint, passphrase, |key, password| {
            edit::revoke(key, password, reason, explanation)
        })
    }

    /// Notes that a card holds the secret of some parts of a key. A secret that
    /// is here as well stays. This also proves that the key is the user's own,
    /// unless the card has just an encryption subkey.
    ///
    /// # Errors
    /// Fails when there is no such key.
    pub fn link_card(
        &self,
        fingerprint: &str,
        card: &CardId,
        parts: &[String],
    ) -> Result<KeyEntry, StoreError> {
        self.mark_card(fingerprint, card, parts, false)
    }

    /// Removes the secret of some parts of a key, because a card holds them now.
    /// This cannot be undone.
    ///
    /// # Errors
    /// Fails when there is no such key.
    pub fn move_to_card(
        &self,
        fingerprint: &str,
        card: &CardId,
        parts: &[String],
    ) -> Result<KeyEntry, StoreError> {
        self.mark_card(fingerprint, card, parts, true)
    }

    fn mark_card(
        &self,
        fingerprint: &str,
        card: &CardId,
        parts: &[String],
        replace: bool,
    ) -> Result<KeyEntry, StoreError> {
        let _lock = self.lock()?;
        let mut key = match self.load(fingerprint)? {
            PublicOrSecret::Secret(key) => key,
            PublicOrSecret::Public(key) => card::without_secrets(key)?,
        };
        card::mark(&mut key, card, parts, replace)?;
        // Anyone can add an encryption subkey of the user to another key, so
        // finding that one on the card proves nothing.
        let entry = self.describe(&PublicOrSecret::Secret(key.clone()));
        let proven = entry.is_some_and(|entry| {
            let mut subkeys = entry.info.subkeys.iter();
            parts.contains(&entry.info.fingerprint)
                || subkeys.any(|subkey| subkey.signs && parts.contains(&subkey.fingerprint))
        });
        // A secret that was here and goes to the card needs no other proof.
        if replace || proven {
            self.record_own(fingerprint)?;
        }
        self.save(&PublicOrSecret::Secret(key))
    }

    /// One part of a secret key, still protected by its passphrase.
    ///
    /// # Errors
    /// Fails when the secret of this part is not here.
    pub fn secret_part(&self, fingerprint: &str, part: &str) -> Result<SecretPacket, StoreError> {
        let key = self.secret_key(fingerprint)?;
        edit::secret_packet(&key, part).ok_or_else(|| StoreError::NoSecretKey(part.to_owned()))
    }

    /// Copies a key to GnuPG.
    ///
    /// # Errors
    /// Fails when GnuPG cannot use this kind of key or reports an error.
    pub fn copy_to_gnupg(
        &self,
        gnupg: &Gnupg,
        key: &KeyEntry,
        secret: bool,
    ) -> Result<(), StoreError> {
        let id = &key.info.fingerprint;
        // GnuPG skips such keys, some versions even without an error.
        if key.info.version != 4 {
            return Err(StoreError::NotForGnupg);
        }
        if secret {
            let text = self.export_secret(id)?;
            gnupg.import(secrecy::ExposeSecret::expose_secret(&text).as_bytes())?;
        } else {
            gnupg.import(self.export_public(id)?.as_bytes())?;
        }
        Ok(())
    }

    /// Deletes a key, with all copies of its secret that [`Self::import`] kept.
    /// The prepared revocation stays, because it is still useful for copies of the
    /// public key elsewhere. If the key was revoked, that is remembered too.
    ///
    /// # Errors
    /// Fails when there is no such key or a file cannot be removed.
    pub fn delete(&self, fingerprint: &str) -> Result<(), StoreError> {
        let _lock = self.lock()?;
        let mut found = false;
        // A damaged key can be deleted too, but says nothing any more.
        let key = self.load(fingerprint).ok();
        if let Some(record) = key.as_ref().and_then(revoked_parts) {
            let folder = self.dir.join(REVOKED);
            create_private_dir(&folder).map_err(StoreError::io(&folder))?;
            let text = record.to_armored_string(ArmorOptions::default())?;
            let path = self.revoked_path(fingerprint);
            write_private(&path, text.as_bytes(), Existing::Replace)?;
        }
        // First, so that nobody takes a key for deleted whose secret is left.
        for copy in self.replaced_copies(fingerprint)? {
            std::fs::remove_file(&copy).map_err(StoreError::io(&copy))?;
        }
        for suffix in [SECRET, PUBLIC] {
            let path = self.path(fingerprint, suffix);
            match std::fs::remove_file(&path) {
                Ok(()) => found = true,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(StoreError::io(&path)(e)),
            }
        }
        if found {
            let own = self.dir.join(OWN).join(fingerprint);
            match std::fs::remove_file(&own) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(StoreError::io(&own)(e)),
                _ => Ok(()),
            }
        } else {
            Err(StoreError::NotFound(fingerprint.to_owned()))
        }
    }
}

/// The digits of a fingerprint or key ID, if the query is one.
pub(crate) fn key_digits(query: &str) -> Option<String> {
    let digits: String = query.split_whitespace().collect();
    let digits = digits.trim_start_matches("0x").to_uppercase();
    let is_id = digits.len() >= 16 && digits.bytes().all(|b| b.is_ascii_hexdigit());
    is_id.then_some(digits)
}

/// Whether `GnuPG` reads a query as something other than a name. Anyone can put
/// such a text into the name of a key.
fn is_notation(query: &str) -> bool {
    // An ID with `!` stands for exactly this subkey, and short IDs are easy to
    // forge. Neither is supported.
    let id = query.strip_suffix('!').unwrap_or(query);
    let digits = id.strip_prefix("0x").unwrap_or(id);
    let is_short_id = digits.len() >= 8 && digits.bytes().all(|b| b.is_ascii_hexdigit());
    is_short_id
        || key_digits(id).is_some()
        || query.starts_with(['.', '@', '*', '+', '#', '&', '/', ':', '^'])
}

/// Whether a query names this user ID, and not only a part of a word in it.
fn is_named(user_id: &str, query: &str) -> bool {
    if let Some(exact) = query.strip_prefix('=') {
        return user_id == exact;
    }
    if query.is_empty() || is_notation(query) {
        return false;
    }
    // Only ASCII, because other letters can look like those of an address.
    if user_id.eq_ignore_ascii_case(query) {
        return true;
    }
    let own_address = address(user_id);
    if query.contains('@') {
        let inner = query.strip_prefix('<').and_then(|q| q.strip_suffix('>'));
        let wanted = inner.unwrap_or(query);
        return own_address.is_some_and(|own| own.eq_ignore_ascii_case(wanted));
    }
    let name = match own_address {
        Some(_) => user_id.rsplit_once('<').map_or("", |(name, _)| name),
        None => user_id,
    };
    let words = |text: &str| -> Vec<String> {
        let text = text.to_lowercase();
        text.split_whitespace().map(str::to_owned).collect()
    };
    let (name, wanted) = (words(name), words(query));
    name.windows(wanted.len()).any(|part| part == wanted)
}

/// Whether `digits` is a fingerprint, or the key ID that is part of it: the end
/// of old fingerprints, and the start of current ones.
pub(crate) fn is_key_id(fingerprint: &str, digits: &str) -> bool {
    if digits.len() == 16 && fingerprint.len() == 64 {
        fingerprint.starts_with(digits)
    } else {
        fingerprint == digits || (digits.len() == 16 && fingerprint.ends_with(digits))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::info::{Status, now};

    const FAST: PgpProfile = PgpProfile::GnupgCompatible;
    const ME: &str = "Me <me@example.org>";
    const YEAR: u64 = 365 * 24 * 60 * 60;

    fn store() -> (tempfile::TempDir, KeyStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::new(dir.path().join("openpgp"));
        (dir, store)
    }

    fn secret(text: &str) -> SecretString {
        SecretString::from(text)
    }

    fn id(entry: &KeyEntry) -> &str {
        &entry.info.fingerprint
    }

    #[test]
    fn list_is_empty_when_the_directory_is_missing() {
        assert_eq!(store().1.list().unwrap().keys, [] as [KeyEntry; 0]);
    }

    #[test]
    fn only_created_and_confirmed_keys_are_the_users_own() {
        let ((_a, mine), (_b, theirs)) = (store(), store());
        let own = mine.generate(FAST, ME, None, None).unwrap();
        assert!(own.own);
        let key = theirs.generate(FAST, "Mallory", None, None).unwrap();
        let text = theirs.export_secret(id(&key)).unwrap();
        let data = secrecy::ExposeSecret::expose_secret(&text).as_bytes();
        let imported = mine.import(data).unwrap().keys.remove(0).key;
        assert!(!imported.own);
        let stored: Vec<_> = mine.list().unwrap().keys.into_iter().collect();
        assert_eq!(stored.iter().filter(|key| key.own).count(), 1);
        assert!(mine.claim(id(&key)).unwrap().own);
        assert!(mine.find("Mallory").unwrap().own);
        // Forgotten together with the key.
        mine.delete(id(&key)).unwrap();
        assert!(!mine.import(data).unwrap().keys[0].key.own);
        mine.delete(id(&key)).unwrap();
        let public = theirs.export_public(id(&key)).unwrap();
        mine.import(public.as_bytes()).unwrap();
        assert!(matches!(
            mine.claim(id(&key)),
            Err(StoreError::NoSecretKey(_))
        ));
    }

    /// Earlier versions kept no record, but prepared a revocation.
    #[test]
    fn keys_created_by_earlier_versions_stay_the_users_own() {
        let (_dir, store) = store();
        let key = store.generate(FAST, ME, None, None).unwrap();
        std::fs::remove_dir_all(store.dir.join(OWN)).unwrap();
        assert!(store.list().unwrap().keys[0].own);
        std::fs::remove_file(store.revocation_path(id(&key))).unwrap();
        assert!(!store.list().unwrap().keys[0].own);
    }

    #[test]
    fn both_files_of_a_key_count_as_one() {
        let (_dir, store) = store();
        let key = store.generate(FAST, ME, None, None).unwrap();
        // A copy that knows a name which the secret file lacks.
        let old = std::fs::read(store.path(id(&key), SECRET)).unwrap();
        let add = |key: &mut _, password: &_| edit::add_user_id(key, password, "Second");
        store.edit(id(&key), None, add).unwrap();
        let public = store.export_public(id(&key)).unwrap();
        std::fs::write(store.path(id(&key), PUBLIC), public).unwrap();
        std::fs::write(store.path(id(&key), SECRET), old).unwrap();
        let keys = store.list().unwrap().keys;
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].secret, SecretPart::Unencrypted);
        assert_eq!(keys[0].info.user_ids.len(), 2);
        assert_eq!(store.find(id(&key)).unwrap(), keys[0]);
        // The next change leaves one file.
        store
            .change_passphrase(id(&key), None, Some(&secret("pw")))
            .unwrap();
        assert!(!store.path(id(&key), PUBLIC).exists());
        assert_eq!(store.list().unwrap().keys[0].info.user_ids.len(), 2);
    }

    #[test]
    fn simultaneous_changes_are_all_kept() {
        let (_dir, store) = store();
        let key = store.generate(FAST, ME, None, None).unwrap();
        std::thread::scope(|scope| {
            for number in 0..8 {
                let (store, key) = (&store, &key);
                scope.spawn(move || {
                    let name = format!("Name {number}");
                    let add = |key: &mut _, password: &_| edit::add_user_id(key, password, &name);
                    store.edit(id(key), None, add).unwrap();
                });
            }
        });
        assert_eq!(store.list().unwrap().keys[0].info.user_ids.len(), 9);
    }

    #[test]
    fn default_key_is_quantum_safe_and_current() {
        let (_dir, store) = store();
        let key = store
            .generate(PgpProfile::default(), ME, Some(now() + YEAR), None)
            .unwrap();
        assert!(key.info.strength.unwrap().is_quantum_safe());
        assert_eq!(key.info.status(now()), Status::Valid);
        assert_eq!(key.info.status(now() + 2 * YEAR), Status::Expired);
        assert_eq!(store.list().unwrap().keys, [key]);
    }

    #[test]
    fn every_edit_works_for_every_quick_profile() {
        // SLH-DSA takes seconds for each signature, and no edit depends on it.
        let is_quick = |profile: &&PgpProfile| **profile != PgpProfile::SlhDsa128MlKem768;
        for &profile in PgpProfile::ALL.iter().filter(is_quick) {
            let (_dir, store) = store();
            let password = secret("pw");
            let key = store.generate(profile, ME, None, Some(&password)).unwrap();
            let expires = now() + YEAR;
            let key = store
                .edit(id(&key), Some(&password), |key, password| {
                    edit::set_expiry(key, password, Some(expires))?;
                    edit::add_user_id(key, password, "Second")?;
                    edit::revoke_user_id(key, password, ME)?;
                    edit::add_encryption_subkey(key, password, Some(expires))
                })
                .unwrap();
            assert_eq!(key.info.expires, Some(expires), "{profile}");
            assert_eq!(key.info.name(), "Second", "{profile}");
            assert!(key.info.user_ids[1].revoked, "{profile}");
            let encrypts = key.info.subkeys.iter().filter(|s| s.encrypts).count();
            assert_eq!(encrypts, 2, "{profile}");
            // The new subkey has the passphrase as well.
            store
                .change_passphrase(id(&key), Some(&password), Some(&secret("new")))
                .unwrap();
        }
    }

    #[test]
    fn expiry_can_be_removed_again() {
        let (_dir, store) = store();
        let key = store.generate(FAST, ME, Some(now() + YEAR), None).unwrap();
        let change = |key: &mut _, password: &_| edit::set_expiry(key, password, None);
        let key = store.edit(id(&key), None, change).unwrap();
        assert_eq!(key.info.expires, None);
    }

    #[test]
    fn expiry_in_the_past_is_refused() {
        let (_dir, store) = store();
        let error = store.generate(FAST, ME, Some(1000), None).unwrap_err();
        assert!(matches!(error, StoreError::Key(KeyError::InvalidExpiry)));
    }

    #[test]
    fn revoked_name_can_be_added_again() {
        let (_dir, store) = store();
        let key = store.generate(FAST, ME, None, None).unwrap();
        let key = store
            .edit(id(&key), None, |key, password| {
                edit::add_user_id(key, password, "Second")?;
                edit::revoke_user_id(key, password, ME)?;
                edit::add_user_id(key, password, ME)
            })
            .unwrap();
        assert!(key.info.user_ids.iter().all(|user| !user.revoked));
    }

    #[test]
    fn last_name_cannot_be_revoked() {
        let (_dir, store) = store();
        let key = store.generate(FAST, ME, None, None).unwrap();
        let revoke = |key: &mut _, password: &_| edit::revoke_user_id(key, password, ME);
        let error = store.edit(id(&key), None, revoke).unwrap_err();
        assert!(matches!(error, StoreError::Key(KeyError::LastUserId)));
    }

    #[test]
    fn wrong_passphrase_leaves_the_file_alone() {
        let (_dir, store) = store();
        let key = store
            .generate(FAST, ME, None, Some(&secret("right")))
            .unwrap();
        let path = store.path(id(&key), SECRET);
        let before = std::fs::read(&path).unwrap();
        for passphrase in [None, Some(secret("wrong"))] {
            let result = store.revoke(id(&key), passphrase.as_ref(), Reason::Retired, "");
            assert!(result.is_err());
        }
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn new_file_replaces_the_old_one_only_if_it_opens() {
        let (_dir, store) = store();
        let (old, new) = (secret("old"), secret("new"));
        let key = store.generate(FAST, ME, None, Some(&old)).unwrap();
        let other = store.generate(FAST, ME, None, Some(&new)).unwrap();
        let path = store.path(id(&key), SECRET);
        let before = std::fs::read(&path).unwrap();
        let count = || std::fs::read_dir(&store.dir).unwrap().count();
        let files = count();
        assert!(opens_with(&before, id(&key), Some(&old)).is_ok());
        assert!(opens_with(&before, id(&key), Some(&new)).is_err());
        assert!(opens_with(&before, id(&key), None).is_err());
        assert!(opens_with(&before, id(&other), Some(&old)).is_err());
        assert!(opens_with(&before[..before.len() / 2], id(&key), Some(&old)).is_err());

        // As if the disk had damaged what was written.
        let secret_key = PublicOrSecret::Secret(store.secret_key(id(&key)).unwrap());
        let damaged = |_: &[u8]| Err(StoreError::Unproven);
        assert!(store.save_checked(&secret_key, damaged).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(count(), files);

        store
            .change_passphrase(id(&key), Some(&old), Some(&new))
            .unwrap();
        let after = std::fs::read(&path).unwrap();
        assert!(opens_with(&after, id(&key), Some(&new)).is_ok());
        assert!(opens_with(&after, id(&key), Some(&old)).is_err());
    }

    #[test]
    fn stored_revocation_revokes_the_key() {
        for profile in [FAST, PgpProfile::default()] {
            let (_dir, store) = store();
            let key = store.generate(profile, ME, None, None).unwrap();
            let revocation = std::fs::read(store.revocation_path(id(&key))).unwrap();
            let imported = store.import(&revocation).unwrap().keys;
            assert_eq!(imported[0].key.info.status(now()), Status::Revoked);
            // The secret key is still there to read old messages.
            assert_eq!(imported[0].key.secret, SecretPart::Unencrypted);
        }
    }

    #[test]
    fn revocation_of_another_key_is_refused() {
        let (_dir, store) = store();
        let (_other_dir, other) = self::store();
        store.generate(FAST, ME, None, None).unwrap();
        let key = other.generate(FAST, ME, None, None).unwrap();
        let revocation = std::fs::read(other.revocation_path(id(&key))).unwrap();
        let error = store.import(&revocation).unwrap_err();
        assert!(matches!(error, StoreError::UnknownRevocation), "{error}");
    }

    #[test]
    fn prepared_revocation_needs_no_passphrase() {
        for profile in [FAST, PgpProfile::default()] {
            let (_dir, store) = store();
            let passphrase = SecretString::from("forgotten");
            let new = || {
                store
                    .generate(profile, ME, None, Some(&passphrase))
                    .unwrap()
            };
            let (key, other) = (new(), new());
            // Neither does the one of another key fit, nor a damaged one.
            let path = store.revocation_path(id(&key));
            let right = std::fs::read(&path).unwrap();
            std::fs::copy(store.revocation_path(id(&other)), &path).unwrap();
            let error = store.revoke_prepared(id(&key)).unwrap_err();
            assert!(matches!(error, StoreError::UnknownRevocation), "{error}");
            std::fs::write(&path, &right[..right.len() / 2]).unwrap();
            assert!(store.revoke_prepared(id(&key)).is_err());
            let states = store.list().unwrap().keys;
            assert!(states.iter().all(|key| key.info.revoked.is_none()));

            std::fs::write(&path, right).unwrap();
            let revoked = store.revoke_prepared(id(&key)).unwrap();
            assert_eq!(revoked.info.status(now()), Status::Revoked);
            // Old messages can still be read.
            assert_eq!(revoked.secret, SecretPart::Encrypted);
            let entry = store.find(id(&other)).unwrap();
            assert_eq!(entry.info.status(now()), Status::Valid);

            std::fs::remove_file(store.revocation_path(id(&other))).unwrap();
            let error = store.revoke_prepared(id(&other)).unwrap_err();
            assert!(matches!(error, StoreError::NoPreparedRevocation), "{error}");
        }
    }

    #[test]
    fn older_copy_learns_what_is_known_here() {
        let (_dir, store) = store();
        let (old, new) = (secret("old"), secret("new"));
        let key = store.generate(FAST, ME, None, Some(&old)).unwrap();
        let id = id(&key);
        let read = || std::fs::read(store.path(id, SECRET)).unwrap();
        let older = read();
        assert!(update_older(&older, &[&older]).unwrap().is_none());

        // Only a revocation is new.
        store
            .revoke(id, Some(&old), Reason::Compromised, "lost")
            .unwrap();
        let revoked = read();
        assert!(update_older(&older, &[&revoked]).unwrap().is_none());
        // Here is just the public half, which knows of it.
        let public = store.export_public(id).unwrap();
        let updated = update_older(&older, &[public.as_bytes()]).unwrap();
        let updated = updated.unwrap();
        assert!(!updated.replaces_secret);
        let state = |text: &str| {
            let key = transfer::read(text.as_bytes()).keys.remove(0);
            let entry = describe(&key).unwrap();
            (entry.info.status(now()), entry.secret)
        };
        let expected = (Status::Revoked, SecretPart::Encrypted);
        assert_eq!(state(&updated.text), expected);

        // The passphrase is that of the older copy, and the other one would be lost.
        store.change_passphrase(id, Some(&old), Some(&new)).unwrap();
        let updated = update_older(&older, &[&read()]).unwrap().unwrap();
        assert!(updated.replaces_secret);
        assert_eq!(state(&updated.text), expected);
        std::fs::write(store.path(id, SECRET), updated.text.as_bytes()).unwrap();
        assert!(store.change_passphrase(id, Some(&old), Some(&new)).is_ok());

        let other = store.generate(FAST, "Other", None, None).unwrap();
        let other = store.export_public(&other.info.fingerprint).unwrap();
        assert!(update_older(&older, &[other.as_bytes()]).is_err());
        assert!(update_older(&older, &[b"damaged"]).is_err());
    }

    /// Other programs can do this.
    fn revoke_first_subkey(key: &mut SignedSecretKey, password: &Password) -> Result<(), KeyError> {
        use pgp::packet::{SignatureConfig, Subpacket, SubpacketData};
        let signer = &key.primary_key;
        let kind = SignatureType::SubkeyRevocation;
        let mut config = SignatureConfig::from_key(&mut rand::rng(), signer, kind)?;
        let created = SubpacketData::SignatureCreationTime(pgp::types::Timestamp::now());
        let issuer = SubpacketData::IssuerFingerprint(signer.fingerprint());
        config.hashed_subpackets = vec![Subpacket::regular(created)?, Subpacket::regular(issuer)?];
        let subkey = &mut key.secret_subkeys[0];
        let public = subkey.key.public_key();
        let revocation =
            config.sign_subkey_binding(signer, signer.public_key(), password, public)?;
        subkey.signatures.push(revocation);
        Ok(())
    }

    #[test]
    fn deleted_key_stays_revoked() {
        for whole_key in [true, false] {
            let (_dir, store) = store();
            let key = store.generate(FAST, ME, None, None).unwrap();
            let id = id(&key);
            let copies = [
                std::fs::read(store.path(id, SECRET)).unwrap(),
                store.export_public(id).unwrap().into_bytes(),
            ];
            store.delete(id).unwrap();
            assert!(!store.revoked_path(id).exists());

            store.import(&copies[0]).unwrap();
            if whole_key {
                store.revoke(id, None, Reason::Compromised, "lost").unwrap();
            } else {
                store.edit(id, None, revoke_first_subkey).unwrap();
            }
            let expected = store.find(id).unwrap().info;
            assert_ne!(expected, key.info);
            store.delete(id).unwrap();
            let record = std::fs::read_to_string(store.revoked_path(id)).unwrap();
            assert!(!record.contains("PRIVATE"));
            let left = transfer::read(record.as_bytes()).keys.remove(0);
            assert_eq!(to_public(&left).details.users, []);

            for copy in &copies {
                let imported = store.import(copy).unwrap().keys.remove(0);
                assert!(imported.new);
                let info = imported.key.info;
                assert_eq!(info.status(now()), expected.status(now()));
                assert_eq!(info.subkeys, expected.subkeys);
                store.delete(id).unwrap();
            }
            std::fs::write(store.revoked_path(id), "").unwrap();
            let error = store.import(&copies[0]).unwrap_err();
            assert!(matches!(error, StoreError::DamagedRecord(_)), "{error}");
            assert_eq!(store.list().unwrap().keys, []);
        }
    }

    #[test]
    fn importing_the_public_key_keeps_the_secret_one() {
        let (_dir, store) = store();
        let key = store.generate(FAST, ME, None, None).unwrap();
        let public = store.export_public(id(&key)).unwrap();
        let imported = store.import(public.as_bytes()).unwrap().keys;
        let expected = Imported {
            key,
            new: false,
            replaced: None,
        };
        assert_eq!(imported, [expected]);
    }

    /// Copies a key to another store, as if by hand to another computer.
    fn copy(from: &KeyStore, to: &KeyStore, id: &str) -> Result<Import, StoreError> {
        let text = from.export_secret(id).unwrap();
        to.import(secrecy::ExposeSecret::expose_secret(&text).as_bytes())
    }

    fn rotate(store: &KeyStore, id: &str, passphrase: &SecretString) {
        let add = |key: &mut _, password: &_| edit::add_encryption_subkey(key, password, None);
        store.edit(id, Some(passphrase), add).unwrap();
    }

    #[test]
    fn imported_subkey_never_leaves_a_key_with_two_passphrases() {
        let (_dir, mine) = store();
        let (_other_dir, theirs) = store();
        let (old, new) = (secret("old"), secret("new"));
        let key = mine.generate(FAST, ME, None, Some(&old)).unwrap();
        copy(&mine, &theirs, id(&key)).unwrap();
        theirs
            .change_passphrase(id(&key), Some(&old), Some(&new))
            .unwrap();
        // Nothing new is in there, so the own passphrase stays.
        let same = copy(&theirs, &mine, id(&key)).unwrap();
        assert_eq!(same.keys[0].replaced, None);
        rotate(&theirs, id(&key), &new);
        let more = copy(&theirs, &mine, id(&key)).unwrap();
        assert!(more.keys[0].replaced.is_some());
        rotate(&mine, id(&key), &new);
        // Now both sides have a subkey that the other one lacks.
        rotate(&theirs, id(&key), &new);
        let error = copy(&theirs, &mine, id(&key)).unwrap_err();
        assert!(
            matches!(error, StoreError::Key(KeyError::MixedProtection)),
            "{error}"
        );
        mine.change_passphrase(id(&key), Some(&new), Some(&old))
            .unwrap();
    }

    #[test]
    fn forged_file_does_not_replace_the_secret_parts() {
        let (_dir, mine) = store();
        let (_other_dir, theirs) = store();
        let (old, new) = (secret("old"), secret("new"));
        let key = mine.generate(FAST, ME, None, Some(&old)).unwrap();
        // Its secret parts could as well be random bytes: nobody can tell.
        copy(&mine, &theirs, id(&key)).unwrap();
        theirs
            .change_passphrase(id(&key), Some(&old), Some(&new))
            .unwrap();
        let other = theirs.generate(FAST, "Other", None, Some(&new)).unwrap();
        let other = theirs.secret_key(id(&other)).unwrap();
        let mut forged = theirs.secret_key(id(&key)).unwrap();
        forged.secret_subkeys.extend(other.secret_subkeys);
        let forged = forged.to_armored_string(ArmorOptions::default()).unwrap();
        let imported = mine.import(forged.as_bytes()).unwrap();
        assert_eq!(imported.keys[0].replaced, None);
        rotate(&mine, id(&key), &old);
    }

    /// A store with an offline primary key, and a file that claims to have it.
    /// Its secret parts have another passphrase, and could be random bytes.
    fn offline_and_forged(
        passphrase: Option<&SecretString>,
    ) -> (tempfile::TempDir, KeyStore, String) {
        let (dir, mine) = store();
        let (_other_dir, theirs) = store();
        let key = theirs.generate(FAST, ME, None, passphrase).unwrap();
        let mut offline = theirs.secret_key(id(&key)).unwrap();
        let empty = card::without_secrets(offline.to_public_key()).unwrap();
        offline.primary_key = empty.primary_key;
        let offline = offline.to_armored_string(ArmorOptions::default()).unwrap();
        let entry = &mine.import(offline.as_bytes()).unwrap().keys[0].key;
        assert!(entry.offline_primary);
        theirs
            .change_passphrase(id(&key), passphrase, Some(&secret("forged")))
            .unwrap();
        let forged = theirs.export_secret(id(&key)).unwrap();
        let forged = secrecy::ExposeSecret::expose_secret(&forged).to_owned();
        (dir, mine, forged)
    }

    #[test]
    fn replaced_secret_key_can_be_restored() {
        for passphrase in [Some(secret("old")), None] {
            let (_dir, mine, forged) = offline_and_forged(passphrase.as_ref());
            let id = mine.list().unwrap().keys.remove(0).info.fingerprint;
            let before = std::fs::read(mine.path(&id, SECRET)).unwrap();
            let imported = mine.import(forged.as_bytes()).unwrap().keys.remove(0);
            let copy = imported.replaced.unwrap();
            assert!(!km_platform::fs::is_exposed(&copy).unwrap());
            assert!(!km_platform::fs::is_exposed(copy.parent().unwrap()).unwrap());
            let kept = std::fs::read(&copy).unwrap();
            assert_eq!(kept, before);
            let listing = mine.list().unwrap();
            assert_eq!((listing.keys.len(), listing.damaged.len()), (1, 0));

            // The key goes with every copy of its secret.
            assert_eq!(mine.replaced_copies(&id).unwrap(), [copy]);
            mine.delete(&id).unwrap();
            assert_eq!(mine.replaced_copies(&id).unwrap(), [] as [PathBuf; 0]);
            mine.import(&kept).unwrap();
            let key = mine.secret_key(&id).unwrap();
            edit::unlock(&key, passphrase.as_ref()).unwrap();
        }
    }

    #[test]
    fn older_copy_of_a_secret_key_is_never_overwritten() {
        let (_dir, mine, forged) = offline_and_forged(Some(&secret("old")));
        let id = mine.list().unwrap().keys.remove(0).info.fingerprint;
        let dir = mine.dir.join(REPLACED);
        create_private_dir(&dir).unwrap();
        let older = dir.join(format!("{id}-1.asc"));
        std::fs::write(&older, "older").unwrap();
        mine.import(forged.as_bytes()).unwrap();
        assert_eq!(std::fs::read(&older).unwrap(), b"older");
        assert_eq!(mine.replaced_copies(&id).unwrap().len(), 2);
    }

    #[test]
    fn secret_key_stays_when_no_copy_can_be_written() {
        let (_dir, mine, forged) = offline_and_forged(Some(&secret("old")));
        let id = mine.list().unwrap().keys.remove(0).info.fingerprint;
        let before = std::fs::read(mine.path(&id, SECRET)).unwrap();
        std::fs::write(mine.dir.join(REPLACED), "in the way").unwrap();
        assert!(mine.import(forged.as_bytes()).is_err());
        assert_eq!(std::fs::read(mine.path(&id, SECRET)).unwrap(), before);
    }

    #[test]
    fn new_expiry_date_includes_subkeys_whose_secret_is_elsewhere() {
        let (_dir, mine) = store();
        let (_other_dir, theirs) = store();
        let key = mine.generate(FAST, ME, None, None).unwrap();
        copy(&mine, &theirs, id(&key)).unwrap();
        let soon = now() + YEAR;
        let add =
            |key: &mut _, password: &_| edit::add_encryption_subkey(key, password, Some(soon));
        theirs.edit(id(&key), None, add).unwrap();
        let public = theirs.export_public(id(&key)).unwrap();
        mine.import(public.as_bytes()).unwrap();
        let later = now() + 2 * YEAR;
        let extend = |key: &mut _, password: &_| edit::set_expiry(key, password, Some(later));
        let key = mine.edit(id(&key), None, extend).unwrap();
        assert_eq!(key.info.subkeys.len(), 2);
        let ends: Vec<_> = key.info.subkeys.iter().filter_map(|s| s.expires).collect();
        assert_eq!(ends, [later]);
    }

    /// The secret key as text, with a passphrase for only the primary key or
    /// only the subkeys.
    fn partly_protected(store: &KeyStore, id: &str, primary: bool) -> String {
        let mut key = store.secret_key(id).unwrap();
        let (mut rng, password) = (rand::rng(), Password::from("pw"));
        if primary {
            key.primary_key.set_password(&mut rng, &password).unwrap();
        } else {
            for subkey in &mut key.secret_subkeys {
                subkey.key.set_password(&mut rng, &password).unwrap();
            }
        }
        key.to_armored_string(ArmorOptions::default()).unwrap()
    }

    #[test]
    fn partly_protected_key_is_not_imported() {
        for primary in [true, false] {
            let ((_a, mine), (_b, theirs)) = (store(), store());
            let key = mine.generate(FAST, ME, None, None).unwrap();
            let text = partly_protected(&mine, id(&key), primary);
            let public = mine.export_public(id(&key)).unwrap();
            // Both as a new key and as an addition to its public half.
            for _ in 0..2 {
                let error = theirs.import(text.as_bytes()).unwrap_err();
                assert!(
                    matches!(error, StoreError::Key(KeyError::PartlyProtected)),
                    "{error}"
                );
                theirs.import(public.as_bytes()).unwrap();
            }
            assert_eq!(theirs.list().unwrap().keys[0].secret, SecretPart::Missing);
        }
    }

    #[test]
    fn stored_key_with_partial_protection_is_shown_and_can_be_repaired() {
        for primary in [true, false] {
            let (_dir, store) = store();
            let key = store.generate(FAST, ME, None, None).unwrap();
            let public = store.export_public(id(&key)).unwrap();
            let text = partly_protected(&store, id(&key), primary);
            std::fs::write(store.path(id(&key), SECRET), text).unwrap();
            let entry = store.find(id(&key)).unwrap();
            // Something needs the passphrase, so the user must be asked.
            assert_eq!(entry.secret, SecretPart::Encrypted);
            assert!(entry.partly_open && !entry.is_protected());
            store.import(public.as_bytes()).unwrap();
            let (old, new) = (secret("pw"), secret("new"));
            let change = |old| store.change_passphrase(id(&key), Some(old), Some(&new));
            assert!(change(&new).is_err());
            let entry = change(&old).unwrap();
            assert!(entry.is_protected());
        }
    }

    #[test]
    fn missing_parts_do_not_count_as_unprotected() {
        let (_dir, store) = store();
        let key = store.generate(FAST, ME, None, Some(&secret("pw"))).unwrap();
        for part in [&key.info.subkeys[0].fingerprint, &key.info.fingerprint] {
            let parts = std::slice::from_ref(part);
            let entry = store.move_to_card(id(&key), &[0; 16], parts).unwrap();
            assert!(!entry.partly_open);
        }
        assert_eq!(store.find(id(&key)).unwrap().secret, SecretPart::Missing);
    }

    #[test]
    fn import_does_not_remove_the_passphrase() {
        let (_dir, mine) = store();
        let (_other_dir, theirs) = store();
        let passphrase = secret("pw");
        let key = mine.generate(FAST, ME, None, Some(&passphrase)).unwrap();
        copy(&mine, &theirs, id(&key)).unwrap();
        rotate(&theirs, id(&key), &passphrase);
        theirs
            .change_passphrase(id(&key), Some(&passphrase), None)
            .unwrap();
        assert!(copy(&theirs, &mine, id(&key)).is_err());
        assert_eq!(mine.list().unwrap().keys[0].secret, SecretPart::Encrypted);
    }

    #[test]
    fn unusable_keys_do_not_stop_the_others() {
        let (_dir, mine) = store();
        let (_other_dir, theirs) = store();
        let mut text = String::new();
        for name in ["Bad", "Damaged", "Good"] {
            let key = mine.generate(FAST, name, None, None).unwrap();
            let mut public = mine.public_key(id(&key)).unwrap();
            if name == "Bad" {
                public.details.users.clear();
            }
            let mut block = public.to_armored_string(ArmorOptions::default()).unwrap();
            if name == "Damaged" {
                block.replace_range(60..80, "!!!!!!!!!!!!!!!!!!!!");
            }
            text += &block;
        }
        let import = theirs.import(text.as_bytes()).unwrap();
        assert_eq!(import.keys.len(), 1);
        assert_eq!(import.keys[0].key.info.name(), "Good");
        assert_eq!(import.skipped.len(), 2, "{:?}", import.skipped);
    }

    #[test]
    fn importing_the_secret_key_replaces_the_public_file() {
        let (_dir, mine) = store();
        let (_other_dir, theirs) = store();
        let key = mine.generate(FAST, ME, None, None).unwrap();
        theirs
            .import(mine.export_public(id(&key)).unwrap().as_bytes())
            .unwrap();
        assert_eq!(theirs.list().unwrap().keys[0].secret, SecretPart::Missing);
        let secret = mine.export_secret(id(&key)).unwrap();
        let text = secrecy::ExposeSecret::expose_secret(&secret);
        theirs.import(text.as_bytes()).unwrap();
        theirs.claim(id(&key)).unwrap();
        assert_eq!(theirs.list().unwrap().keys, [key]);
    }

    #[test]
    fn several_keys_in_one_text_are_all_imported() {
        let (_dir, mine) = store();
        let (_other_dir, theirs) = store();
        let mut text = String::from("Here are my keys:\n");
        for name in ["One", "Two"] {
            let key = mine.generate(FAST, name, None, None).unwrap();
            text += &mine.export_public(id(&key)).unwrap();
        }
        assert_eq!(theirs.import(text.as_bytes()).unwrap().keys.len(), 2);
    }

    #[test]
    fn names_without_a_valid_signature_are_not_shown() {
        let (_dir, store) = store();
        let (_other_dir, other) = self::store();
        let victim = store.generate(FAST, ME, None, None).unwrap();
        let attacker = other.generate(FAST, "Boss", None, None).unwrap();
        let mut forged = store.public_key(id(&victim)).unwrap();
        let foreign = other.public_key(id(&attacker)).unwrap();
        forged.details.users.extend(foreign.details.users);
        forged.public_subkeys.extend(foreign.public_subkeys);
        let info = inspect(&forged).unwrap();
        assert_eq!(info, victim.info);
    }

    #[test]
    fn find_accepts_name_fingerprint_and_key_id() {
        for profile in [FAST, PgpProfile::default()] {
            let (_dir, store) = store();
            let key = store.generate(profile, ME, None, None).unwrap();
            let fingerprint = id(&key).to_owned();
            let key_id = if key.info.version == 6 {
                &fingerprint[..16]
            } else {
                &fingerprint[24..]
            };
            for query in ["ME@example", &fingerprint, key_id, &format!("0x{key_id}")] {
                assert_eq!(store.find(query).unwrap(), key, "{query}");
            }
        }
    }

    #[test]
    fn find_refuses_to_guess() {
        let (_dir, store) = store();
        store.generate(FAST, "Me at home", None, None).unwrap();
        store.generate(FAST, "Me at work", None, None).unwrap();
        let error = store.find("me").unwrap_err();
        assert!(matches!(error, StoreError::Ambiguous { .. }), "{error}");
        assert!(matches!(store.find(""), Err(StoreError::NotFound(_))));
    }

    #[test]
    fn programs_find_keys_by_whole_names_only() {
        const ANN: &str = "Ann Smith (work) <ann@example.org>";
        for query in [
            "ann@example.org",
            "ANN@Example.org",
            "<ann@example.org>",
            "Ann",
            " ann  smith ",
            "Smith",
            "Ann Smith (work) <ann@example.org>",
            "ann smith (work) <ann@example.org>",
            "=Ann Smith (work) <ann@example.org>",
        ] {
            assert!(is_named(ANN, query), "{query}");
        }
        for query in [
            "",
            "=",
            "nn@example.org",
            "ann@example.or",
            "<ann@example.org",
            "example.org",
            "@example.org",
            "An",
            "Ann Smithson",
            "Smith Ann",
            "Smith <ann@example.org>",
            "=ann smith (work) <ann@example.org>",
            "=Ann Smith",
            "*Ann",
            "+Ann",
        ] {
            assert!(!is_named(ANN, query), "{query}");
        }
        assert!(!is_named("Joann <joann@example.org>", "ann@example.org"));
        assert!(!is_named("Joann <joann@example.org>", "Ann"));
        // The address counts, not what looks like one in the name.
        let forged = "ann@example.org <eve@example.org>";
        assert!(!is_named(forged, "ann@example.org"));
        // The first letter of the domain is the sign for kelvin.
        assert!(!is_named("ann@\u{212a}.org", "ann@k.org"));
        assert!(is_named("ann@example.org", "ann@example.org"));
        assert!(!is_named("ann@example.org", "ann"));
    }

    #[test]
    fn notations_for_keys_are_never_names() {
        let id = "0123456789ABCDEF";
        for query in ["DEADBEEF", "0xDEADBEEF", &format!("{id}!"), "&ABCD"] {
            assert!(!is_named(query, query), "{query}");
        }
    }

    #[test]
    fn find_exact_uses_ids_and_names_in_use() {
        let (_dir, store) = store();
        let key = store.generate(FAST, ME, None, None).unwrap();
        let fingerprint = id(&key).to_owned();
        for query in [&fingerprint, &fingerprint[24..], "Me", "me@example.org"] {
            assert_eq!(store.find_exact(query).unwrap(), key, "{query}");
        }
        let not_found = |query: &str| {
            let result = store.find_exact(query);
            assert!(matches!(result, Err(StoreError::NotFound(_))), "{query}");
        };
        not_found(&format!("{fingerprint}!"));
        not_found("e@example.org");

        let add = |key: &mut _, password: &_| edit::add_user_id(key, password, "I <i@x.org>");
        store.edit(&fingerprint, None, add).unwrap();
        let revoke = |key: &mut _, password: &_| edit::revoke_user_id(key, password, ME);
        store.edit(&fingerprint, None, revoke).unwrap();
        assert!(store.find_exact("i@x.org").is_ok());
        not_found("me@example.org");
        not_found(ME);

        store.generate(FAST, "I <i@x.org>", None, None).unwrap();
        let error = store.find_exact("i@x.org").unwrap_err();
        assert!(matches!(error, StoreError::Ambiguous { .. }), "{error}");
    }

    #[test]
    fn damaged_files_are_reported() {
        let (_dir, store) = store();
        store.generate(FAST, ME, None, None).unwrap();
        std::fs::write(store.dir.join("BAD.pub.asc"), "nonsense").unwrap();
        let listing = store.list().unwrap();
        assert_eq!((listing.keys.len(), listing.damaged.len()), (1, 1));
    }

    #[test]
    fn delete_keeps_the_revocation() {
        let (_dir, store) = store();
        let key = store.generate(FAST, ME, None, None).unwrap();
        store.delete(id(&key)).unwrap();
        assert_eq!(store.list().unwrap().keys, [] as [KeyEntry; 0]);
        assert!(store.revocation_path(id(&key)).exists());
    }

    #[cfg(unix)]
    #[test]
    fn key_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, store) = store();
        let key = store.generate(FAST, ME, None, None).unwrap();
        for path in [
            store.path(id(&key), SECRET),
            store.revocation_path(id(&key)),
        ] {
            let mode = path.metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{path:?}");
        }
    }
}
