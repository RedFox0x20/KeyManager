//! The lists of authorities that the user trusts, and does not trust.

use crate::chain::{Certificate, ChainError};
use crate::text::one_line;
use km_platform::fs::{Existing, WriteError, create_private_dir, write_private};
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

/// Backups leave out files with such names.
pub(crate) const LOCK: &str = ".keymanager-authorities";

/// The authorities that the user trusts, kept in one file in PEM format. Another
/// one beside it has those that the user does not trust.
#[derive(Debug, Clone)]
pub struct Authorities {
    file: PathBuf,
    /// Those that the user does not trust, although the system may.
    distrusted: PathBuf,
}

/// Finds the only certificate with a fingerprint or name. The first 8 digits of
/// the fingerprint are enough.
#[must_use]
pub fn find_certificate<'a>(
    list: impl IntoIterator<Item = &'a Certificate>,
    query: &str,
) -> Option<&'a Certificate> {
    let digits: String = query
        .chars()
        .filter(|c| !matches!(c, ':' | ' '))
        .collect::<String>()
        .to_ascii_uppercase();
    let is_fingerprint = digits.len() >= 8 && digits.chars().all(|c| c.is_ascii_hexdigit());
    let mut found = list.into_iter().filter(|certificate| {
        certificate.name == query
            || is_fingerprint && certificate.fingerprint().starts_with(&digits)
    });
    let first = found.next()?;
    // The same one can be in several lists.
    found.all(|other| other == first).then_some(first)
}

/// Returns nothing if there is no such file.
fn read_list(file: &Path) -> Result<Option<Vec<Certificate>>, ChainError> {
    match std::fs::read(file) {
        Ok(text) if text.trim_ascii().is_empty() => Ok(Some(Vec::new())),
        Ok(text) => Certificate::read_all(&text).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(ChainError::Read {
            path: file.to_owned(),
            source,
        }),
    }
}

fn save_list(file: &Path, list: &[Certificate]) -> Result<(), ChainError> {
    let text: String = list.iter().map(Certificate::to_pem).collect();
    Ok(write_private(file, text.as_bytes(), Existing::Replace)?)
}

impl Authorities {
    /// Uses this file, which need not exist.
    pub fn new(file: impl Into<PathBuf>) -> Self {
        let file = file.into();
        Self {
            distrusted: file.with_file_name("distrusted-authorities.pem"),
            file,
        }
    }

    /// The usual place below the data directory of the application.
    #[must_use]
    pub fn below(data: &Path) -> Self {
        Self::new(data.join("trusted-authorities.pem"))
    }

    /// Reads the list.
    ///
    /// # Errors
    /// Fails when the file is damaged or cannot be read.
    pub fn list(&self) -> Result<Vec<Certificate>, ChainError> {
        Ok(read_list(&self.file)?.unwrap_or_default())
    }

    /// Reads the list of those that the user does not trust.
    ///
    /// # Errors
    /// Fails when the file is damaged or cannot be read.
    pub fn distrusted(&self) -> Result<Vec<Certificate>, ChainError> {
        match read_list(&self.distrusted)? {
            // This version never leaves an empty one, and nobody may be trusted again
            // because a file was cut off. Earlier versions left one after the last
            // entry was removed. That looks the same, so only the user can tell.
            Some(list) if list.is_empty() => Err(ChainError::EmptyList(self.distrusted.clone())),
            list => Ok(list.unwrap_or_default()),
        }
    }

    /// Remembers that the user does not trust an authority, even if the system
    /// does.
    ///
    /// # Errors
    /// Fails when a list cannot be changed.
    pub fn distrust(&self, certificate: &Certificate) -> Result<(), ChainError> {
        let _lock = self.lock()?;
        let mut distrusted = self.distrusted()?;
        if !distrusted.contains(certificate) {
            distrusted.push(certificate.clone());
            save_list(&self.distrusted, &distrusted)?;
        }
        // Only now, so that it is never trusted in between.
        let mut list = self.list()?;
        let before = list.len();
        list.retain(|own| !own.is_same_owner(certificate));
        if list.len() < before {
            save_list(&self.file, &list)?;
        }
        Ok(())
    }

    /// Forgets that the user does not trust an authority.
    ///
    /// # Errors
    /// Fails when the list cannot be changed.
    pub fn forgive(&self, certificate: &Certificate) -> Result<(), ChainError> {
        let _lock = self.lock()?;
        self.forget_distrust(certificate)
    }

    /// Needs the lock.
    fn forget_distrust(&self, certificate: &Certificate) -> Result<(), ChainError> {
        let mut list = self.distrusted()?;
        let before = list.len();
        list.retain(|other| !other.is_same_owner(certificate));
        if list.is_empty() && before > 0 {
            std::fs::remove_file(&self.distrusted).map_err(|source| WriteError::Io {
                path: self.distrusted.clone(),
                source,
            })?;
        } else if list.len() < before {
            save_list(&self.distrusted, &list)?;
        }
        Ok(())
    }

    /// Keeps other processes from changing the list at the same time.
    fn lock(&self) -> Result<File, ChainError> {
        let error = |path: &Path, source| ChainError::Read {
            path: path.to_owned(),
            source,
        };
        if let Some(parent) = self.file.parent() {
            create_private_dir(parent).map_err(|source| error(parent, source))?;
        }
        let path = self.file.with_file_name(LOCK);
        km_platform::fs::lock(&path).map_err(|source| error(&path, source))
    }

    /// Trusts a certificate: an authority, or a person or server that signed
    /// its own one. It is no longer distrusted then.
    ///
    /// # Errors
    /// Fails when somebody else signed it and it is no authority, or when the
    /// list cannot be changed.
    pub fn add(&self, certificate: &Certificate) -> Result<(), ChainError> {
        if !certificate.is_authority && !certificate.is_self_issued {
            return Err(ChainError::NoAuthority(one_line(&certificate.name)));
        }
        let _lock = self.lock()?;
        let mut list = self.list()?;
        if !list.contains(certificate) {
            list.push(certificate.clone());
            save_list(&self.file, &list)?;
        }
        self.forget_distrust(certificate)
    }

    /// Takes an authority from the list, by its name or fingerprint. The system
    /// may still trust it. The start of the fingerprint is enough if only one
    /// matches.
    ///
    /// # Errors
    /// Fails when not exactly one matches, or the list cannot be changed.
    pub fn remove(&self, query: &str) -> Result<Certificate, ChainError> {
        let _lock = self.lock()?;
        let mut list = self.list()?;
        let removed = find_certificate(&list, query)
            .cloned()
            .ok_or_else(|| ChainError::NotFound(one_line(query)))?;
        list.retain(|own| *own != removed);
        save_list(&self.file, &list)?;
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn authority() -> Certificate {
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        Certificate::from_der(params.self_signed(&key).unwrap().der()).unwrap()
    }

    #[test]
    fn an_empty_list_of_distrusted_authorities_is_damaged() {
        let folder = tempfile::tempdir().unwrap();
        let lists = Authorities::below(folder.path());
        assert_eq!(lists.distrusted().unwrap(), []);
        let one = authority();
        lists.distrust(&one).unwrap();
        for lost in ["", "\n"] {
            std::fs::write(&lists.distrusted, lost).unwrap();
            let result = lists.distrusted();
            assert!(
                matches!(result, Err(ChainError::EmptyList(_))),
                "{result:?}"
            );
            assert!(lists.add(&one).is_err());
            assert!(lists.distrust(&one).is_err());
        }
    }

    #[test]
    fn the_last_forgiven_authority_takes_the_list_with_it() {
        let folder = tempfile::tempdir().unwrap();
        let lists = Authorities::below(folder.path());
        let [one, other] = [authority(), authority()];
        lists.distrust(&one).unwrap();
        lists.distrust(&other).unwrap();
        lists.forgive(&one).unwrap();
        assert_eq!(lists.distrusted().unwrap(), std::slice::from_ref(&other));
        lists.add(&other).unwrap();
        assert_eq!(lists.distrusted().unwrap(), []);
        assert!(!lists.distrusted.exists());
        lists.forgive(&other).unwrap();
    }
}
