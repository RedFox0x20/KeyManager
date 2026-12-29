//! Facts about key files that decide whether a key is in good shape.

use crate::authority::Certificate;
use crate::store::{KeyEntry, KeyStore, PrivatePart, StoreError, is_private_key, read_small};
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
    /// Size of an RSA key.
    pub rsa_bits: Option<u32>,
    /// Whether OpenSSH no longer supports the algorithm.
    pub obsolete: bool,
    /// The certificate that OpenSSH uses together with this key.
    pub certificate: Option<Certificate>,
}

fn beside(path: &Path, ending: &str) -> PathBuf {
    let mut path = path.as_os_str().to_owned();
    path.push(ending);
    path.into()
}

/// Examines the files of a key.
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
    let data = listed.as_ref().map(PublicKey::key_data);
    Files {
        exposed: key.private != PrivatePart::Missing
            && km_platform::fs::is_exposed(&key.path).unwrap_or(false),
        public_file,
        rsa_bits: data
            .and_then(|data| data.rsa())
            .map(ssh_key::public::RsaPublicKey::key_size),
        obsolete: data.is_some_and(ssh_key::public::KeyData::is_dsa),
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

/// Private keys in a directory that [`KeyStore::list`] cannot show: their
/// format is old, and without the public file nothing is known about them.
///
/// # Errors
/// Fails when the directory exists but cannot be read.
pub fn unlisted_keys(directory: &Path) -> Result<Vec<String>, StoreError> {
    let listed = KeyStore::new(directory).list()?;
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
    Ok(names)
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
        assert_eq!(unlisted_keys(dir.path()).unwrap(), ["old"]);
        let unlisted = unlisted_keys(&dir.path().join("none")).unwrap();
        assert_eq!(unlisted, Vec::<String>::new());
    }
}
