//! Files that only their owner may read, written so that a crash or a full
//! disk never leaves a damaged file behind.

use crate::temporary;
#[cfg(windows)]
use crate::windows::restrict_to_owner;
use std::fs::TryLockError;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tempfile::{NamedTempFile, PathPersistError, TempDir, TempPath};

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

/// Start of the names of files that wait for their final name.
pub const TEMPORARY: &str = ".keymanager-";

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
    let missing = path.ancestors().take_while(|folder| !folder.exists());
    let missing: Vec<_> = missing.filter(|p| !p.as_os_str().is_empty()).collect();
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)?;
    for folder in &missing {
        keep_names(folder_of(folder));
    }
    // The outer ones first, so that the rest is out of reach at once.
    let restricted = missing.iter().rev().try_for_each(|f| restrict_to_owner(f));
    if restricted.is_err() {
        // Or else the next call would find a folder that is open to others, and take it.
        for folder in missing {
            // Fails for a folder that someone else uses by now.
            let _ = std::fs::remove_dir(folder);
        }
    }
    restricted
}

/// Creates an empty folder for temporary files that only the owner can open. It
/// disappears with the result.
///
/// Without this, the user's defaults decide who may look into it. Ctrl+C removes it
/// as well, see [`remove_at_signals`](temporary::remove_at_signals), so do not `keep`
/// the result.
///
/// # Errors
/// Fails when the folder cannot be created.
pub fn private_temp_dir(prefix: &str) -> io::Result<TempDir> {
    private_temp_dir_in(&std::env::temp_dir(), prefix)
}

/// The same in a folder of the caller's choice, for example to move the files to
/// their final place on the same disk.
///
/// # Errors
/// Fails when the folder cannot be created.
pub fn private_temp_dir_in(folder: &Path, prefix: &str) -> io::Result<TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(prefix);
    #[cfg(unix)]
    builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
    let dir = temporary::make(|| builder.tempdir_in(folder), TempDir::path)?;
    restrict_to_owner(dir.path())?;
    Ok(dir)
}

/// The folder that contains a file.
pub(crate) fn folder_of(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Makes sure that new names in a folder survive a power failure, which the
/// contents of the files alone do not ensure.
///
/// Some disks cannot do this, and a folder may be closed to its owner. By now, the
/// files have their names, so that is no failure.
pub(crate) fn keep_names(folder: &Path) {
    #[cfg(unix)]
    let _ = std::fs::File::open(folder).and_then(|folder| folder.sync_all());
    // Windows has no such request.
    #[cfg(not(unix))]
    let _ = folder;
}

/// How long to wait for other programs to close a file that is to be replaced.
/// They usually have it open only for a moment, to read it.
const IN_USE: Duration = Duration::from_secs(2);

/// Gives a complete file its final name, in place of the file that has it now.
///
/// Windows refuses this while another program has the old file open, even just to
/// read it. So this tries again for a while.
pub(crate) fn replace(mut new: TempPath, path: &Path) -> Result<(), PathPersistError> {
    let start = Instant::now();
    loop {
        match new.persist(path) {
            Err(error) if is_in_use(&error.error) && start.elapsed() < IN_USE => {
                new = error.path;
                std::thread::sleep(Duration::from_millis(10));
            }
            result => return result,
        }
    }
}

/// Whether another program may have a file open. Windows often reports only that
/// access is denied, which can have other reasons as well.
fn is_in_use(error: &io::Error) -> bool {
    const ACCESS_DENIED: i32 = 5;
    const SHARING_VIOLATION: i32 = 32;
    cfg!(windows)
        && matches!(
            error.raw_os_error(),
            Some(ACCESS_DENIED | SHARING_VIOLATION)
        )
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
    file: NamedTempFile,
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
        let mut builder = tempfile::Builder::new();
        builder.prefix(TEMPORARY);
        // Created with mode 0600 on Unix unless another one is requested, from
        // which the system removes what the user's defaults do not allow.
        #[cfg(unix)]
        let shared: std::fs::Permissions = std::os::unix::fs::PermissionsExt::from_mode(0o666);
        #[cfg(unix)]
        if access == Access::Default {
            builder.permissions(shared);
        }
        let file = temporary::make(|| builder.tempfile_in(folder_of(path)), NamedTempFile::path)
            .map_err(io_error)?;
        if access == Access::Private {
            restrict_to_owner(file.path()).map_err(io_error)?;
        }
        Ok(Self {
            file,
            path: path.to_owned(),
            existing,
        })
    }

    /// Where the contents are until the file gets its final name, to read them
    /// again before that.
    #[must_use]
    pub fn temporary_path(&self) -> &Path {
        self.file.path()
    }

    /// Closes the file without giving it its final name, which is the second
    /// part of the result.
    pub(crate) fn close(self) -> Result<(TempPath, PathBuf), WriteError> {
        let Self { file, path, .. } = self;
        match file.as_file().sync_all() {
            Ok(()) => Ok((file.into_temp_path(), path)),
            Err(source) => Err(WriteError::Io { path, source }),
        }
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
        let _kept = temporary::keep();
        match existing {
            Existing::Replace => {
                replace(file.into_temp_path(), &path).map_err(|e| io_error(e.error))?;
            }
            Existing::Keep => drop(file.persist_noclobber(&path).map_err(|e| {
                if e.error.kind() == io::ErrorKind::AlreadyExists {
                    WriteError::Exists(path.clone())
                } else {
                    io_error(e.error)
                }
            })?),
        }
        keep_names(folder_of(&path));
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

/// Waits until no other process holds this lock, a file that stays empty.
///
/// Hold it from reading a file until the new contents are written, so that no
/// change of another process gets lost. The lock ends when the result is
/// dropped. Locking the same file twice in one thread never returns.
///
/// # Errors
/// Fails when the file cannot be created or locked.
pub fn lock(path: &Path) -> io::Result<std::fs::File> {
    let file = open_lock(path)?;
    file.lock()?;
    Ok(file)
}

/// Like [`lock`], but gives up after this time.
///
/// # Errors
/// As for [`lock`], and with [`io::ErrorKind::TimedOut`] if others still have it.
pub fn lock_within(path: &Path, limit: Duration) -> io::Result<std::fs::File> {
    let file = open_lock(path)?;
    let end = Instant::now() + limit;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::Error(error)) => return Err(error),
            Err(TryLockError::WouldBlock) if Instant::now() >= end => {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(5)),
        }
    }
}

fn open_lock(path: &Path) -> io::Result<std::fs::File> {
    if let Some(parent) = path.parent() {
        create_private_dir(parent)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

/// Whether two paths name the same file, also through links and other
/// spellings. The files need not exist.
#[must_use]
pub fn is_same_file(a: &Path, b: &Path) -> bool {
    let resolve = |path: &Path| {
        let path = std::path::absolute(path).unwrap_or_else(|_| path.to_owned());
        path.canonicalize().unwrap_or_else(|_| {
            // Only the folder exists, or a link that leads to a new file.
            let path = match path.read_link() {
                Ok(target) => path.parent().unwrap_or(&path).join(target),
                Err(_) => path,
            };
            match (path.parent().map(Path::canonicalize), path.file_name()) {
                (Some(Ok(parent)), Some(name)) => parent.join(name),
                _ => path,
            }
        })
    };
    let (a, b) = (resolve(a), resolve(b));
    // Usual disks of these systems ignore the case.
    a == b
        || cfg!(any(windows, target_os = "macos"))
            && a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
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

/// Whether other users of the system can use a file or directory in any way.
///
/// Windows has no such simple answer, so nothing counts as exposed there.
///
/// # Errors
/// Fails when the file is missing or cannot be examined.
pub fn is_exposed(path: &Path) -> io::Result<bool> {
    let metadata = path.metadata()?;
    #[cfg(unix)]
    let exposed = std::os::unix::fs::PermissionsExt::mode(&metadata.permissions()) & 0o077 != 0;
    #[cfg(not(unix))]
    let exposed = {
        let _ = metadata;
        false
    };
    Ok(exposed)
}

/// Makes an existing file or directory accessible to its owner only.
///
/// # Errors
/// Fails when the file belongs to someone else or is on a read-only disk.
pub fn make_private(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Keeps what the owner may do.
        let mode = path.metadata()?.permissions().mode() & 0o700;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    restrict_to_owner(path)
}

/// Unix modes are set when a file is created, so nothing is left to do.
#[cfg(not(windows))]
// The caller is the same on all systems, so both versions need this signature. It
// only looks like a failure that cannot happen here.
#[expect(clippy::unnecessary_wraps, reason = "the Windows version can fail")]
fn restrict_to_owner(_path: &Path) -> io::Result<()> {
    Ok(())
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

    #[cfg(unix)]
    #[test]
    fn file_is_written_to_a_folder_that_cannot_be_read() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("inbox");
        std::fs::create_dir(&folder).unwrap();
        let allow = |mode| std::fs::set_permissions(&folder, PermissionsExt::from_mode(mode));
        // Such a folder cannot be opened, so its names cannot be made permanent.
        allow(0o300).unwrap();
        let written = write_private(&folder.join("key"), b"new", Existing::Keep);
        allow(0o700).unwrap();
        written.unwrap();
        assert_eq!(std::fs::read(folder.join("key")).unwrap(), b"new");
    }

    #[test]
    fn temporary_folder_is_private_and_disappears() {
        let place = tempfile::tempdir().unwrap();
        let folder = private_temp_dir_in(place.path(), "work-").unwrap();
        let path = folder.path().to_owned();
        assert!(path.starts_with(place.path()));
        assert!(!is_exposed(&path).unwrap());
        std::fs::write(path.join("key"), "secret").unwrap();
        drop(folder);
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn make_private_removes_the_access_of_others() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(is_exposed(&path).unwrap());
        make_private(&path).unwrap();
        assert!(!is_exposed(&path).unwrap());
    }

    #[test]
    fn write_private_replaces_a_file_on_request() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        std::fs::write(&path, "old").unwrap();
        write_private(&path, b"new", Existing::Replace).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
    }

    #[cfg(windows)]
    #[test]
    fn write_private_waits_until_a_reader_closes_the_file() {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        std::fs::write(&path, "old").unwrap();
        let mut options = std::fs::OpenOptions::new();
        let reader = options.read(true).share_mode(FILE_SHARE_READ);
        let reader = reader.open(&path).unwrap();
        let reading = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            drop(reader);
        });
        write_private(&path, b"new", Existing::Replace).unwrap();
        reading.join().unwrap();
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
    fn same_file_is_recognised_before_it_exists() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        std::fs::create_dir(path("sub")).unwrap();
        assert!(is_same_file(&path("a"), &path("sub/../a")));
        assert!(!is_same_file(&path("a"), &path("b")));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("sub", path("link")).unwrap();
            std::os::unix::fs::symlink("sub/new", path("new")).unwrap();
            assert!(is_same_file(&path("link/a"), &path("sub/a")));
            assert!(is_same_file(&path("new"), &path("sub/new")));
            std::fs::write(path("sub/new"), "").unwrap();
            assert!(is_same_file(&path("new"), &path("link/new")));
        }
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
