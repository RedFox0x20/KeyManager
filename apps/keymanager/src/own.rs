//! Which SSH keys do not belong to the user for certain.
//!
//! Private keys in `~/.ssh` count as the user's own: ssh logs in with them. The
//! exception is a key that this program imported, because somebody may have
//! sent it. Until the user confirms it, one empty file for its fingerprint in
//! the data folder says so. The store of `OpenPGP` keys keeps records itself.

use anyhow::{Context as _, Result, bail};
use km_platform::fs::{Existing, WriteError, create_private_dir, write_private};
use km_platform::paths::Paths;
use km_ssh::key::{fingerprint, needs_passphrase};
use km_ssh::store::{KeyEntry, KeyStore, PrivatePart, StoreError};
use secrecy::SecretString;
use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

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

fn read(file: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let text = std::fs::read(file).map(Zeroizing::new);
    text.with_context(|| format!("cannot read {}", file.display()))
}

/// Whether [`import_ssh`] needs the passphrase of a key.
pub fn import_needs_passphrase(file: &Path) -> Result<bool> {
    Ok(needs_passphrase(&read(file)?))
}

/// Copies a private key to the others. It counts as unconfirmed, unless the
/// user has the same key already.
pub fn import_ssh(
    paths: &Paths,
    file: &Path,
    name: &str,
    passphrase: Option<&SecretString>,
) -> Result<KeyEntry> {
    let expected = fingerprint(&read(file)?, passphrase).map_err(StoreError::from)?;
    let store = KeyStore::new(paths.ssh());
    let key = with_doubt(paths, std::slice::from_ref(&expected), || {
        Ok(store.import(file, name, passphrase)?)
    })?;
    if key.fingerprint != expected {
        // The doubt is about another key, so this one would be trusted.
        store.discard(&key)?;
        bail!("{} was changed while it was read", file.display());
    }
    Ok(key)
}

/// Runs `write`, which puts private keys with these fingerprints into a file.
/// They count as unconfirmed, except those that are the user's own already.
///
/// A missing record means trust, so the records come first: whatever fails
/// afterwards, no key of a stranger is trusted.
pub fn with_doubt<T>(
    paths: &Paths,
    fingerprints: &[String],
    write: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let own = own_ssh(paths)?;
    let mut added = Vec::new();
    for fingerprint in fingerprints.iter().filter(|f| !own.contains(*f)) {
        if is_own_ssh(paths, fingerprint) {
            added.push(fingerprint);
        }
        doubt_ssh(paths, fingerprint)?;
    }
    let result = write();
    // Records are of use only for keys that ssh uses. Not knowing this, they stay.
    if !added.is_empty()
        && let Ok(keys) = KeyStore::new(paths.ssh()).list()
    {
        let is_here = |fingerprint: &String| {
            let mut keys = keys.iter().filter(|k| k.private != PrivatePart::Missing);
            keys.any(|key| key.fingerprint == *fingerprint)
        };
        for fingerprint in added.into_iter().filter(|f| !is_here(f)) {
            // A record too many does no harm.
            let _ = claim_ssh(paths, fingerprint);
        }
    }
    result
}

/// Records that nobody confirmed an SSH key.
fn doubt_ssh(paths: &Paths, fingerprint: &str) -> Result<()> {
    let file = record(paths, fingerprint);
    let cannot = "cannot record that the key is not confirmed";
    if let Some(folder) = file.parent() {
        create_private_dir(folder).context(cannot)?;
    }
    match write_private(&file, b"", Existing::Keep) {
        Ok(()) | Err(WriteError::Exists(_)) => Ok(()),
        Err(error) => Err(error).context(cannot),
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

#[cfg(test)]
mod tests {
    use super::*;
    use km_core::algorithm::SshAlgorithm;

    /// A key of someone else, and the user's own places.
    fn stranger() -> (tempfile::TempDir, Paths, PathBuf, String) {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::new(dir.path().join("sent"));
        let key = store.generate("id", SshAlgorithm::Ed25519, "", None);
        let key = key.unwrap();
        let paths = Paths::below(&dir.path().join("home"));
        (dir, paths, key.path, key.fingerprint)
    }

    #[test]
    fn a_key_is_doubted_before_it_is_written() {
        let (_dir, paths, file, id) = stranger();
        let store = KeyStore::new(paths.ssh());
        let ids = [id.clone()];
        with_doubt(&paths, &ids, || {
            assert!(!is_own_ssh(&paths, &id));
            Ok(store.import(&file, "id", None)?)
        })
        .unwrap();
        assert!(!is_own_ssh(&paths, &id));
        assert!(own_ssh(&paths).unwrap().is_empty());
    }

    #[test]
    fn a_key_that_was_written_before_an_error_stays_in_doubt() {
        let (_dir, paths, file, id) = stranger();
        let store = KeyStore::new(paths.ssh());
        let ids = [id.clone()];
        let result: Result<()> = with_doubt(&paths, &ids, || {
            store.import(&file, "id", None)?;
            bail!("a later step failed")
        });
        assert!(result.is_err());
        assert!(!is_own_ssh(&paths, &id));
    }

    #[test]
    fn no_record_is_left_without_a_key() {
        let (_dir, paths, _, id) = stranger();
        let ids = [id.clone()];
        let result: Result<()> = with_doubt(&paths, &ids, || bail!("nothing was written"));
        assert!(result.is_err());
        assert!(is_own_ssh(&paths, &id));
    }

    #[test]
    fn importing_a_key_that_is_here_already_raises_no_doubt() {
        let (_dir, paths, file, id) = stranger();
        import_ssh(&paths, &file, "first", None).unwrap();
        assert!(!is_own_ssh(&paths, &id));
        claim_ssh(&paths, &id).unwrap();
        import_ssh(&paths, &file, "second", None).unwrap();
        assert!(is_own_ssh(&paths, &id));
    }
}
