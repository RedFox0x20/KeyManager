//! Which SSH keys do not belong to the user for certain.
//!
//! Private keys in `~/.ssh` count as the user's own: ssh logs in with them. The
//! exception is a key that this program imported, because somebody may have
//! sent it. Until the user confirms it, one empty file for its fingerprint in
//! the data folder says so. The store of `OpenPGP` keys keeps records itself.

use anyhow::{Context as _, Result};
use km_platform::fs::{Existing, WriteError, create_private_dir, write_private};
use km_platform::paths::Paths;
use km_ssh::store::{KeyEntry, KeyStore, PrivatePart};
use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};

/// What to do about a key that nobody confirmed.
pub const PGP_HINT: &str = "Its secret key is here, but you have not said that it is yours. If it \
                            is, confirm this on the page OpenPGP keys or with `keymanager pgp \
                            claim`.";
pub const SSH_HINT: &str = "Its private key was imported, but you have not said that it is yours. \
                            If it is, confirm this on the page SSH keys or with `keymanager ssh \
                            claim`.";

/// Folder of the records in a backup.
pub const RECORDS: &str = "data/unconfirmed-ssh/";

/// The record for a key. Fingerprints contain slashes.
fn record(paths: &Paths, fingerprint: &str) -> PathBuf {
    let name = fingerprint.replace([':', '+'], "-").replace('/', "_");
    paths.data().join("unconfirmed-ssh").join(name)
}

/// Whether an SSH key whose private part is here counts as the user's own.
pub fn is_own_ssh(paths: &Paths, fingerprint: &str) -> bool {
    // If this cannot be found out, the key is not trusted.
    matches!(record(paths, fingerprint).try_exists(), Ok(false))
}

/// Fingerprints of the user's own SSH keys.
pub fn own_ssh(paths: &Paths) -> Result<BTreeSet<String>> {
    let keys = KeyStore::new(paths.ssh()).list()?.into_iter();
    Ok(keys
        .filter(|key| key.private != PrivatePart::Missing)
        .map(|key| key.fingerprint)
        .filter(|fingerprint| is_own_ssh(paths, fingerprint))
        .collect())
}

/// Copies a private key to the others. It counts as unconfirmed, unless the
/// user has the same key already.
pub fn import_ssh(paths: &Paths, file: &Path, name: &str) -> Result<KeyEntry> {
    let own = own_ssh(paths)?;
    let store = KeyStore::new(paths.ssh());
    let key = store.import(file, name)?;
    if !own.contains(&key.fingerprint)
        && let Err(error) = doubt_ssh(paths, &key)
    {
        // Without the record, the key would be trusted.
        store.discard(&key)?;
        return Err(error);
    }
    Ok(key)
}

/// Records that nobody confirmed an SSH key.
pub fn doubt_ssh(paths: &Paths, key: &KeyEntry) -> Result<()> {
    let file = record(paths, &key.fingerprint);
    let cannot = || format!("cannot record that {} is not confirmed", key.name);
    if let Some(folder) = file.parent() {
        create_private_dir(folder).with_context(cannot)?;
    }
    match write_private(&file, b"", Existing::Keep) {
        Ok(()) | Err(WriteError::Exists(_)) => Ok(()),
        Err(error) => Err(error).with_context(cannot),
    }
}

/// Records that an SSH key belongs to the user.
pub fn claim_ssh(paths: &Paths, fingerprint: &str) -> Result<()> {
    match std::fs::remove_file(record(paths, fingerprint)) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            Err(error).context("cannot record that the key is yours")
        }
        _ => Ok(()),
    }
}

/// Drops the record of a deleted key, unless a copy of the key is left.
pub fn forget_ssh(paths: &Paths, fingerprint: &str) -> Result<()> {
    let keys = KeyStore::new(paths.ssh()).list()?;
    if keys.iter().any(|key| key.fingerprint == fingerprint) {
        return Ok(());
    }
    claim_ssh(paths, fingerprint)
}
