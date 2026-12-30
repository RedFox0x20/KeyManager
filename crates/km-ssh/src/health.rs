//! Facts about key files that decide whether a key is in good shape.

use crate::authority::Certificate;
use crate::store::{KeyEntry, KeyStore, PrivatePart, StoreError, is_private_key, read_small};
use km_core::outdated::Outdated;
use ssh_key::PublicKey;
use std::path::{Path, PathBuf};

/// The file with the public key next to a private key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicFile {
    /// It is there and belongs to the private key.
    Present,
    /// There is none.
    Missing,
    /// It holds another key, or something else.
    Wrong,
}

/// What the files of a key look like.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Files {
    /// Whether others can access the private key. OpenSSH refuses it then.
    pub exposed: bool,
    /// The file with the public key.
    pub public_file: PublicFile,
    /// The certificate that OpenSSH uses together with this key.
    pub certificate: Option<Certificate>,
}

fn beside(path: &Path, ending: &str) -> PathBuf {
    let mut path = path.as_os_str().to_owned();
    path.push(ending);
    path.into()
}

/// Examines the files of a key.
#[must_use]
pub fn examine(key: &KeyEntry) -> Files {
    let listed = PublicKey::from_openssh(&key.public_key).ok();
    let public_path = beside(&key.path, ".pub");
    let public_file = match read_small(&public_path) {
        None => PublicFile::Missing,
        Some(text) => {
            let found = PublicKey::from_openssh(text.trim()).ok();
            let same =
                matches!((&found, &listed), (Some(a), Some(b)) if a.key_data() == b.key_data());
            if same {
                PublicFile::Present
            } else {
                PublicFile::Wrong
            }
        }
    };
    Files {
        exposed: key.private != PrivatePart::Missing
            && km_platform::fs::is_exposed(&key.path).unwrap_or(false),
        public_file,
        certificate: read_small(&beside(&key.path, "-cert.pub"))
            .and_then(|text| Certificate::parse(&text).ok()),
    }
}

/// Writes the public key next to its private key again.
///
/// # Errors
/// Fails when a file is there already or cannot be written.
pub fn restore_public_file(key: &KeyEntry) -> Result<(), StoreError> {
    let line = format!("{}\n", key.public_key);
    let keep = km_platform::fs::Existing::Keep;
    let path = beside(&key.path, ".pub");
    Ok(km_platform::fs::write_private(
        &path,
        line.as_bytes(),
        keep,
    )?)
}

/// What is old about the algorithm of a private key.
#[must_use]
pub fn old_algorithm(key: &KeyEntry) -> Option<Outdated> {
    if key.private == PrivatePart::Missing {
        // Somebody else has to do something about it.
        return None;
    }
    let public = PublicKey::from_openssh(&key.public_key).ok()?;
    let data = public.key_data();
    if data.is_dsa() {
        return Some(Outdated::dsa());
    }
    let bits = data.rsa().map(ssh_key::public::RsaPublicKey::key_size)?;
    Outdated::rsa(bits as usize)
}

/// What is old about the file of a key in an older format.
#[must_use]
pub fn old_file(path: &Path) -> Outdated {
    let described = read_small(path).and_then(|text| km_legacy::describe(&text));
    if described.is_some_and(|key| key.weak) {
        Outdated::key_file()
    } else {
        Outdated::key_format()
    }
}

/// A private key that [`KeyStore::list`] cannot show, since nothing is known about
/// it without its public file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unlisted {
    /// File name of the key.
    pub name: String,
    /// Why it cannot be read. `None` means that it only has to be converted with its
    /// passphrase.
    pub problem: Option<String>,
}

/// Private keys in a directory that [`KeyStore::list`] cannot show.
///
/// # Errors
/// Fails when the directory exists but cannot be read.
pub fn unlisted_keys(directory: &Path) -> Result<Vec<Unlisted>, StoreError> {
    let store = KeyStore::new(directory);
    let listed = store.list()?;
    let Ok(entries) = std::fs::read_dir(directory) else {
        // Missing, or the line above would have failed.
        return Ok(Vec::new());
    };
    let mut names: Vec<_> = entries
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| !name.starts_with('.') && listed.iter().all(|key| key.name != *name))
        .filter(|name| read_small(&directory.join(name)).is_some_and(|text| is_private_key(&text)))
        .collect();
    names.sort_unstable();
    let describe = |name: String| {
        let problem = match store.get(&name) {
            Err(StoreError::Locked(_)) => None,
            Err(error) => Some(error.to_string()),
            // Its public file appeared just now.
            Ok(_) => return None,
        };
        Some(Unlisted { name, problem })
    };
    Ok(names.into_iter().filter_map(describe).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use km_core::algorithm::SshAlgorithm;

    fn key(dir: &Path) -> KeyEntry {
        KeyStore::new(dir)
            .generate("id", SshAlgorithm::Ed25519, "me", None)
            .unwrap()
    }

    #[test]
    fn missing_public_file_is_found_and_restored() {
        let dir = tempfile::tempdir().unwrap();
        let key = key(dir.path());
        assert_eq!(examine(&key).public_file, PublicFile::Present);
        let path = dir.path().join("id.pub");
        std::fs::remove_file(&path).unwrap();
        assert_eq!(examine(&key).public_file, PublicFile::Missing);
        restore_public_file(&key).unwrap();
        assert_eq!(examine(&key).public_file, PublicFile::Present);
        std::fs::write(&path, "something else").unwrap();
        assert_eq!(examine(&key).public_file, PublicFile::Wrong);
        assert!(restore_public_file(&key).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn key_that_others_can_read_is_exposed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let key = key(dir.path());
        assert!(!examine(&key).exposed);
        std::fs::set_permissions(&key.path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(examine(&key).exposed);
    }

    #[test]
    fn old_key_without_public_file_is_not_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        key(dir.path());
        let text = "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n";
        std::fs::write(dir.path().join("old"), text).unwrap();
        let found = unlisted_keys(dir.path()).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "old");
        assert!(found[0].problem.as_ref().unwrap().contains("damaged"));
        let unlisted = unlisted_keys(&dir.path().join("none")).unwrap();
        assert_eq!(unlisted, Vec::<Unlisted>::new());
    }
}
