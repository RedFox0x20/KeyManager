//! Named keys in a directory: `NAME.pub` for everyone, `NAME.key` for the owner.

use crate::error::{Error, at};
use km_platform::fs::{Existing, create_private_dir, write_private};
use std::io;
use std::path::PathBuf;
use zeroize::Zeroizing;

/// Protection of a private key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivatePart {
    /// Only the public key is here.
    Missing,
    /// Protected by a passphrase.
    Encrypted,
    /// Readable by anyone who obtains the file.
    Unencrypted,
}

/// Checks a name for a new key.
///
/// # Errors
/// Fails when the name could lead out of the directory or confuse programs.
pub fn check_name(name: &str) -> Result<(), Error> {
    let plain = |c: char| c.is_ascii_alphanumeric() || "._-".contains(c);
    if name.is_empty()
        || name.len() > 100
        || name.starts_with(['.', '-'])
        || !name.chars().all(plain)
    {
        return Err(Error::InvalidName(name.to_owned()));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct Shelf {
    dir: PathBuf,
}

impl Shelf {
    pub const fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn file(&self, name: &str, extension: &str) -> Result<PathBuf, Error> {
        check_name(name)?;
        Ok(self.dir.join(format!("{name}.{extension}")))
    }

    fn read(&self, name: &str, extension: &str) -> Result<Option<Zeroizing<String>>, Error> {
        let path = self.file(name, extension)?;
        match std::fs::read_to_string(&path) {
            Ok(text) => Ok(Some(Zeroizing::new(text))),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(at(&path)(error)),
        }
    }

    /// Names of all keys, sorted.
    pub fn names(&self) -> Result<Vec<String>, Error> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(at(&self.dir)(error)),
        };
        let mut names: Vec<_> = entries
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter_map(|file| Some(file.strip_suffix(".pub")?.to_owned()))
            .filter(|name| check_name(name).is_ok())
            .collect();
        names.sort_unstable();
        Ok(names)
    }

    pub fn public(&self, name: &str) -> Result<Zeroizing<String>, Error> {
        self.read(name, "pub")?
            .ok_or_else(|| Error::NotFound(name.to_owned()))
    }

    /// The private key as stored, or `None` for the key of someone else.
    pub fn private(&self, name: &str) -> Result<Option<Zeroizing<String>>, Error> {
        self.read(name, "key")
    }

    /// Stores a new key.
    pub fn save(&self, name: &str, public: &str, private: Option<&str>) -> Result<(), Error> {
        let (public_file, private_file) = (self.file(name, "pub")?, self.file(name, "key")?);
        if public_file.exists() || private_file.exists() {
            return Err(Error::Exists(name.to_owned()));
        }
        create_private_dir(&self.dir).map_err(at(&self.dir))?;
        if let Some(private) = private {
            write_private(&private_file, private.as_bytes(), Existing::Keep)?;
        }
        let written = write_private(&public_file, public.as_bytes(), Existing::Keep);
        if written.is_err() && private.is_some() {
            // Without its public part the key would be invisible.
            let _ = std::fs::remove_file(&private_file);
        }
        Ok(written?)
    }

    pub fn delete(&self, name: &str) -> Result<(), Error> {
        self.public(name)?;
        for extension in ["key", "pub"] {
            let path = self.file(name, extension)?;
            match std::fs::remove_file(&path) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => {
                    return Err(at(&path)(error));
                }
                _ => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_cannot_leave_the_directory() {
        for name in ["", "..", "a/b", "-x", ".hidden", "a b", "a\\b"] {
            assert!(check_name(name).is_err(), "{name}");
        }
    }

    #[test]
    fn keys_are_kept_until_they_are_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let shelf = Shelf::new(dir.path().join("keys"));
        assert!(shelf.names().unwrap().is_empty());
        shelf.save("b", "public", Some("private")).unwrap();
        shelf.save("a", "other", None).unwrap();
        assert_eq!(shelf.names().unwrap(), ["a", "b"]);
        assert!(shelf.private("a").unwrap().is_none());
        assert!(matches!(shelf.save("b", "x", None), Err(Error::Exists(_))));
        assert_eq!(*shelf.public("b").unwrap(), "public");
        shelf.delete("b").unwrap();
        assert!(matches!(shelf.delete("b"), Err(Error::NotFound(_))));
        assert_eq!(
            std::fs::read_dir(dir.path().join("keys")).unwrap().count(),
            1
        );
    }
}
