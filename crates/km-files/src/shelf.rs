//! Named keys in a directory: `NAME.pub` for everyone, `NAME.key` for the owner.

use crate::error::{Error, at};
use km_platform::fs::{Access, Existing, Staged, create_private_dir, lock, write_private};
use std::io::{self, Write as _};
use std::path::PathBuf;
use zeroize::Zeroizing;

/// Taken from reading a private key until the changed one is written.
const LOCK: &str = ".lock";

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

/// A stored key that cannot be used.
#[derive(Debug)]
pub struct Damaged {
    /// Name of the key.
    pub name: String,
    /// What is wrong with it.
    pub reason: Error,
}

/// All stored keys, sorted by name.
#[derive(Debug)]
pub struct Listing<T> {
    /// Keys that can be used.
    pub keys: Vec<T>,
    /// Files that should hold a key but could not be read.
    pub damaged: Vec<Damaged>,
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

    /// Where the private key is, if it is here.
    pub fn private_path(&self, name: &str) -> Result<PathBuf, Error> {
        self.file(name, "key")
    }

    /// Reads all keys. A private key without its public file is damaged.
    pub fn listing<T>(&self, get: impl Fn(&str) -> Result<T, Error>) -> Result<Listing<T>, Error> {
        let (mut keys, mut damaged) = (Vec::new(), Vec::new());
        for name in self.names()? {
            match get(&name) {
                Ok(key) => keys.push(key),
                Err(Error::NotFound(_)) => damaged.push(Damaged {
                    reason: Error::NoPublicKey(name.clone()),
                    name,
                }),
                Err(reason) => damaged.push(Damaged { name, reason }),
            }
        }
        Ok(Listing { keys, damaged })
    }

    /// Names of all keys, sorted.
    fn names(&self) -> Result<Vec<String>, Error> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(at(&self.dir)(error)),
        };
        let mut names: Vec<_> = entries
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter_map(|file| {
                let name = file.strip_suffix(".pub");
                Some(name.or_else(|| file.strip_suffix(".key"))?.to_owned())
            })
            .filter(|name| check_name(name).is_ok())
            .collect();
        names.sort_unstable();
        names.dedup();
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

    /// Fails when the name is unusable, or a file of a key has it.
    pub fn check_free(&self, name: &str) -> Result<(), Error> {
        for extension in ["pub", "key"] {
            // Also sees links that lead nowhere.
            if self.file(name, extension)?.symlink_metadata().is_ok() {
                return Err(Error::Exists(name.to_owned()));
            }
        }
        Ok(())
    }

    /// Stores a new key.
    pub fn save(&self, name: &str, public: &str, private: Option<&str>) -> Result<(), Error> {
        self.check_free(name)?;
        let (public_file, private_file) = (self.file(name, "pub")?, self.file(name, "key")?);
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

    fn lock(&self) -> Result<std::fs::File, Error> {
        let path = self.dir.join(LOCK);
        lock(&path).map_err(at(&path))
    }

    /// Writes a private key in another form. `change` makes it from the stored
    /// one, and `check` makes sure that the new file still holds the same key. The
    /// old file stays as it is until then.
    pub fn change_private(
        &self,
        name: &str,
        change: impl FnOnce(&str) -> Result<Zeroizing<String>, Error>,
        check: impl FnOnce(&str) -> Result<(), Error>,
    ) -> Result<(), Error> {
        // Says whether the key is here, before the lock creates the folder.
        self.public(name)?;
        let _lock = self.lock()?;
        let old = self
            .private(name)?
            .ok_or_else(|| Error::NoPrivateKey(name.to_owned()))?;
        let new = change(&old)?;
        let path = self.file(name, "key")?;
        let mut file = Staged::new(&path, Existing::Replace, Access::Private)?;
        file.write_all(new.as_bytes()).map_err(at(&path))?;
        file.flush().map_err(at(&path))?;
        // Read again from the disk. The only copy of a key is at stake.
        let written = std::fs::read_to_string(file.temporary_path()).map(Zeroizing::new);
        check(&written.map_err(at(&path))?)?;
        Ok(file.commit()?)
    }

    /// Deletes both files of a key, or the one that is left.
    pub fn delete(&self, name: &str) -> Result<(), Error> {
        if self.check_free(name).is_ok() {
            return Err(Error::NotFound(name.to_owned()));
        }
        // Otherwise a change that runs right now would bring the key back.
        let _lock = self.lock()?;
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
    fn unusable_keys_are_listed_apart() {
        let dir = tempfile::tempdir().unwrap();
        let shelf = Shelf::new(dir.path().join("keys"));
        for name in ["bad", "good", "orphan"] {
            shelf.save(name, name, Some("private")).unwrap();
        }
        std::fs::remove_file(dir.path().join("keys/orphan.pub")).unwrap();
        let listing = shelf.listing(|name| match &**shelf.public(name)? {
            "good" => Ok(()),
            _ => Err(Error::Damaged),
        });
        let listing = listing.unwrap();
        assert_eq!(listing.keys.len(), 1);
        let damaged: Vec<_> = listing.damaged.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(damaged, ["bad", "orphan"]);
        assert!(matches!(listing.damaged[1].reason, Error::NoPublicKey(_)));
    }

    #[test]
    fn name_of_a_private_key_alone_is_taken() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("orphan.key"), "private").unwrap();
        let ages = crate::identities::Identities::new(dir.path());
        assert!(matches!(ages.check_free("orphan"), Err(Error::Exists(_))));
        let keys = crate::minisign::Keys::new(dir.path());
        assert!(matches!(keys.check_free("orphan"), Err(Error::Exists(_))));
        assert!(keys.check_free("other").is_ok());
    }

    #[test]
    fn keys_are_kept_until_they_are_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let shelf = Shelf::new(dir.path().join("keys"));
        assert_eq!(shelf.names().unwrap(), [] as [String; 0]);
        shelf.save("b", "public", Some("private")).unwrap();
        shelf.save("a", "other", None).unwrap();
        assert_eq!(shelf.names().unwrap(), ["a", "b"]);
        assert!(shelf.private("a").unwrap().is_none());
        assert!(matches!(shelf.save("b", "x", None), Err(Error::Exists(_))));
        assert_eq!(*shelf.public("b").unwrap(), "public");
        shelf.delete("b").unwrap();
        assert!(matches!(shelf.delete("b"), Err(Error::NotFound(_))));
        assert_eq!(shelf.names().unwrap(), ["a"]);
        assert!(!dir.path().join("keys/b.key").exists());
    }

    #[test]
    fn changed_key_replaces_the_old_one_only_after_the_check() {
        let dir = tempfile::tempdir().unwrap();
        let shelf = Shelf::new(dir.path().join("keys"));
        shelf.save("me", "public", Some("old")).unwrap();
        shelf.save("friend", "public", None).unwrap();
        let new = |_: &str| Ok(Zeroizing::new("new".to_owned()));
        let refuse = |text: &str| {
            assert_eq!(text, "new");
            assert_eq!(*shelf.private("me").unwrap().unwrap(), "old");
            Err(Error::Damaged)
        };
        assert!(shelf.change_private("me", new, refuse).is_err());
        assert_eq!(*shelf.private("me").unwrap().unwrap(), "old");
        shelf.change_private("me", new, |_| Ok(())).unwrap();
        assert_eq!(*shelf.private("me").unwrap().unwrap(), "new");
        assert!(matches!(
            shelf.change_private("friend", new, |_| Ok(())),
            Err(Error::NoPrivateKey(_))
        ));
        assert!(matches!(
            shelf.change_private("nobody", new, |_| Ok(())),
            Err(Error::NotFound(_))
        ));
        // Nothing half-finished is left behind.
        assert_eq!(shelf.names().unwrap(), ["friend", "me"]);
        let files = std::fs::read_dir(dir.path().join("keys")).unwrap();
        assert_eq!(files.count(), 4);
    }
}
