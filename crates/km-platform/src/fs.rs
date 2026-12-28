//! Files that only their owner may read, written so that a crash or a full
//! disk never leaves a damaged file behind.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// What to do when the target file already exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Existing {
    /// Fail and leave the file alone.
    Keep,
    /// Replace the file.
    Replace,
}

/// A file could not be written.
#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    /// The target exists and replacing it was not requested.
    #[error("{0} already exists")]
    Exists(PathBuf),
    /// The operating system reported an error.
    #[error("cannot write {path}: {source}")]
    Io {
        /// The file being written.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
}

/// Creates a directory, and its parents, that only the owner can open.
///
/// The permissions of a directory that already exists are left alone.
///
/// # Errors
/// Fails when the directory cannot be created.
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)?;
    restrict_to_owner(path)
}

/// Who may read a new file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Only the owner.
    Private,
    /// Everyone whom the user's defaults allow.
    Default,
}

/// Follows a link, so that replacing a file changes the file and not the link.
/// Otherwise the original would stay behind with its old contents.
fn target(path: &Path) -> io::Result<PathBuf> {
    match path.symlink_metadata() {
        Ok(metadata) if metadata.file_type().is_symlink() => path.canonicalize(),
        _ => Ok(path.to_owned()),
    }
}

/// A file that takes its final name only when it is complete.
///
/// If the name is a link and may be replaced, the file it leads to changes.
///
/// Until then the contents are in a temporary file in the same directory, which
/// disappears when this value is dropped.
#[derive(Debug)]
pub struct Staged {
    file: tempfile::NamedTempFile,
    path: PathBuf,
    existing: Existing,
}

impl Staged {
    /// Starts to write a file.
    ///
    /// # Errors
    /// Fails when the file exists and `existing` is [`Existing::Keep`], or when
    /// nothing can be written to its directory.
    pub fn new(path: &Path, existing: Existing, access: Access) -> Result<Self, WriteError> {
        // Checked again at the end; this only avoids work in vain.
        if existing == Existing::Keep && path.symlink_metadata().is_ok() {
            return Err(WriteError::Exists(path.to_owned()));
        }
        let io_error = |source| WriteError::Io {
            path: path.to_owned(),
            source,
        };
        let path = match existing {
            Existing::Replace => &target(path).map_err(io_error)?,
            Existing::Keep => path,
        };
        let directory = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        let mut builder = tempfile::Builder::new();
        builder.prefix(".keymanager-");
        // Created with mode 0600 on Unix unless another one is requested, from
        // which the system removes what the user's defaults do not allow.
        #[cfg(unix)]
        let shared: std::fs::Permissions = std::os::unix::fs::PermissionsExt::from_mode(0o666);
        #[cfg(unix)]
        if access == Access::Default {
            builder.permissions(shared);
        }
        let file = builder.tempfile_in(directory).map_err(io_error)?;
        if access == Access::Private {
            restrict_to_owner(file.path()).map_err(io_error)?;
        }
        Ok(Self {
            file,
            path: path.to_owned(),
            existing,
        })
    }

    /// Gives the file its final name.
    ///
    /// # Errors
    /// Fails when the file exists by now and must stay, or when writing fails.
    /// The previous file is intact in both cases.
    pub fn commit(self) -> Result<(), WriteError> {
        let Self {
            file,
            path,
            existing,
        } = self;
        let io_error = |source| WriteError::Io {
            path: path.clone(),
            source,
        };
        file.as_file().sync_all().map_err(io_error)?;
        match existing {
            Existing::Replace => file.persist(&path).map_err(|e| io_error(e.error))?,
            Existing::Keep => file.persist_noclobber(&path).map_err(|e| {
                if e.error.kind() == io::ErrorKind::AlreadyExists {
                    WriteError::Exists(path.clone())
                } else {
                    io_error(e.error)
                }
            })?,
        };
        Ok(())
    }
}

impl Write for Staged {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.file.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// Writes a file that only the owner can read.
///
/// # Errors
/// Fails when the file exists and `existing` is [`Existing::Keep`], or when
/// writing fails. The previous file is intact in both cases.
pub fn write_private(path: &Path, contents: &[u8], existing: Existing) -> Result<(), WriteError> {
    let mut file = Staged::new(path, existing, Access::Private)?;
    file.write_all(contents).map_err(|source| WriteError::Io {
        path: path.to_owned(),
        source,
    })?;
    file.commit()
}

/// Unix modes are set when a file is created, so nothing is left to do.
#[cfg(not(windows))]
#[expect(clippy::unnecessary_wraps, reason = "the Windows version can fail")]
fn restrict_to_owner(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Removes inherited access rules and grants access to the current user only,
/// which OpenSSH for Windows requires for private keys.
#[cfg(windows)]
fn restrict_to_owner(path: &Path) -> io::Result<()> {
    let user = std::env::var("USERNAME")
        .map_err(|_| io::Error::other("cannot determine the current user"))?;
    let rule = if path.is_dir() {
        format!("{user}:(OI)(CI)F")
    } else {
        format!("{user}:F")
    };
    let output = std::process::Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &rule])
        .output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_private_refuses_to_replace_a_file_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        std::fs::write(&path, "old").unwrap();
        let error = write_private(&path, b"new", Existing::Keep).unwrap_err();
        assert!(matches!(error, WriteError::Exists(_)), "{error}");
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
    }

    #[test]
    fn write_private_replaces_a_file_on_request() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        std::fs::write(&path, "old").unwrap();
        write_private(&path, b"new", Existing::Replace).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
    }

    #[test]
    fn write_private_leaves_no_temporary_file_after_failure() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        std::fs::write(&path, "old").unwrap();
        let _ = write_private(&path, b"new", Existing::Keep);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn write_private_changes_the_file_behind_a_link() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("real")).unwrap();
        let (file, link) = (dir.path().join("real/key"), dir.path().join("key"));
        std::fs::write(&file, "old").unwrap();
        std::os::unix::fs::symlink("real/key", &link).unwrap();
        write_private(&link, b"new", Existing::Replace).unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"new");
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        std::fs::remove_file(&file).unwrap();
        assert!(write_private(&link, b"new", Existing::Replace).is_err());
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
    }

    #[cfg(unix)]
    #[test]
    fn write_private_makes_the_file_readable_by_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        write_private(&path, b"secret", Existing::Keep).unwrap();
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn unfinished_file_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out");
        let mut file = Staged::new(&path, Existing::Keep, Access::Default).unwrap();
        file.write_all(b"half").unwrap();
        drop(file);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn shared_file_gets_the_usual_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mode = |name| {
            dir.path()
                .join(name)
                .metadata()
                .unwrap()
                .permissions()
                .mode()
        };
        std::fs::write(dir.path().join("usual"), "").unwrap();
        let path = dir.path().join("out");
        let file = Staged::new(&path, Existing::Keep, Access::Default).unwrap();
        file.commit().unwrap();
        assert_eq!(mode("out"), mode("usual"));
    }

    #[cfg(unix)]
    #[test]
    fn create_private_dir_makes_the_directory_accessible_by_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a/b");
        create_private_dir(&path).unwrap();
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o700);
    }
}
