//! Changes to several files that happen together or not at all.

use crate::fs::{
    Access, Existing, Staged, WriteError, create_private_dir, folder_of, keep_names, replace,
};
use crate::temporary;
use std::collections::BTreeSet;
use std::fmt;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use tempfile::TempPath;

/// A file that could not be put back.
#[derive(Debug)]
pub struct Stuck {
    /// The file, which was changed.
    pub path: PathBuf,
    /// Where its old contents are, if there were any.
    pub old: Option<PathBuf>,
}

/// The changes failed.
#[derive(Debug, thiserror::Error)]
pub struct BatchError {
    /// What went wrong.
    #[source]
    pub cause: WriteError,
    /// Files that are changed nevertheless. Empty means that everything is as
    /// it was before.
    pub stuck: Vec<Stuck>,
}

impl fmt::Display for BatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.stuck.is_empty() {
            return write!(f, "nothing was changed: {}", self.cause);
        }
        write!(
            f,
            "{}. Some changes could not be taken back:",
            self.cause.to_string().trim_end_matches('.')
        )?;
        for (index, Stuck { path, old }) in self.stuck.iter().enumerate() {
            let comma = if index == 0 { "" } else { "," };
            write!(f, "{comma} {}", path.display())?;
            match old {
                Some(old) => write!(f, " (its old contents are in {})", old.display())?,
                None => f.write_str(" (new)")?,
            }
        }
        Ok(())
    }
}

impl From<WriteError> for BatchError {
    fn from(cause: WriteError) -> Self {
        Self {
            cause,
            stuck: Vec::new(),
        }
    }
}

fn io_error(path: &Path) -> impl FnOnce(io::Error) -> WriteError {
    let path = path.to_owned();
    move |source| WriteError::Io { path, source }
}

#[derive(Debug)]
enum Change {
    /// Gives a complete file its final name.
    Write {
        path: PathBuf,
        new: TempPath,
        existing: Existing,
    },
    Remove(PathBuf),
}

/// A change that was made, with the old file under another name.
#[derive(Debug)]
struct Done {
    path: PathBuf,
    old: Option<TempPath>,
}

#[derive(Debug)]
struct Folder {
    path: PathBuf,
    mode: Option<u32>,
}

/// Changes that are prepared but not made yet.
///
/// New contents wait in temporary files next to their targets, so a folder that
/// cannot be written or a full disk is noticed before anything changes. New
/// folders are there at once, but disappear when this value is dropped.
///
/// A crash during [`Self::commit`] can leave only some of the changes, because
/// no system renames several files in one step.
#[derive(Debug, Default)]
pub struct Batch {
    folders: Vec<Folder>,
    changes: Vec<Change>,
}

impl Batch {
    /// Creates a folder and its parents if they are missing. On Unix, the
    /// folder gets the permissions `mode` in the end, when all files are there.
    ///
    /// # Errors
    /// Fails when the folder cannot be created.
    pub fn create_dir(&mut self, path: &Path, mode: Option<u32>) -> Result<(), WriteError> {
        if path.is_dir() {
            return Ok(());
        }
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            self.create_dir(parent, None)?;
        }
        // Held meanwhile, so that no signal comes between the two steps.
        let mut kept = temporary::keep();
        create_private_dir(path).map_err(io_error(path))?;
        kept.add_folder(path);
        self.folders.push(Folder {
            path: path.to_owned(),
            mode,
        });
        Ok(())
    }

    /// Prepares a file that only the owner can read, unless `mode` contains
    /// other Unix permissions. Follows a link like [`Staged`].
    ///
    /// # Errors
    /// Fails when the file cannot be written, or exists and must stay.
    pub fn write(
        &mut self,
        path: &Path,
        contents: &[u8],
        existing: Existing,
        mode: Option<u32>,
    ) -> Result<(), WriteError> {
        if path.is_dir() {
            return Err(io_error(path)(io::ErrorKind::IsADirectory.into()));
        }
        let mut file = Staged::new(path, existing, Access::Private)?;
        file.write_all(contents).map_err(io_error(path))?;
        // Closed, since the system limits the number of open files.
        let (new, target) = file.close()?;
        set_mode(&new, mode).map_err(io_error(path))?;
        self.changes.push(Change::Write {
            path: target,
            new,
            existing,
        });
        Ok(())
    }

    /// Plans to remove a file. If it is a link, only the link disappears.
    pub fn remove(&mut self, path: &Path) {
        self.changes.push(Change::Remove(path.to_owned()));
    }

    /// Makes all changes in the order in which they were prepared. If one
    /// fails, those before it are taken back.
    ///
    /// # Errors
    /// Fails when a change cannot be made. The error tells whether everything
    /// is as before.
    pub fn commit(mut self) -> Result<(), BatchError> {
        // Ctrl+C has to wait, or else it could leave only some of the changes. This
        // also protects the old files, which are not among the temporary ones, since
        // each can be the only copy.
        let mut kept = temporary::keep();
        let mut done = Vec::new();
        let changes = std::mem::take(&mut self.changes);
        let result = changes
            .into_iter()
            .try_for_each(|change| make(change, &mut done))
            // Last, because a folder may forbid new files. Inner ones first.
            .and_then(|()| {
                self.folders.iter().rev().try_for_each(|folder| {
                    set_mode(&folder.path, folder.mode).map_err(io_error(&folder.path))
                })
            });
        if let Err(cause) = result {
            for folder in &self.folders {
                // Or else its new files could not be removed.
                let _ = set_mode(&folder.path, folder.mode.map(|_| 0o700));
            }
            let stuck = undo(done);
            return Err(BatchError { cause, stuck });
        }
        // Before the old files disappear.
        let mut folders = BTreeSet::new();
        folders.extend(done.iter().map(|done| folder_of(&done.path)));
        folders.into_iter().for_each(keep_names);
        for folder in self.folders.drain(..) {
            kept.forget_folder(&folder.path);
        }
        // The old files disappear together with `done`.
        Ok(())
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        // The temporary files first, since they are in the folders.
        self.changes.clear();
        for folder in self.folders.iter().rev() {
            // Fails for folders that someone else uses by now.
            let _ = std::fs::remove_dir(&folder.path);
            temporary::keep().forget_folder(&folder.path);
        }
    }
}

fn make(change: Change, done: &mut Vec<Done>) -> Result<(), WriteError> {
    match change {
        Change::Remove(path) => {
            if let Some(old) = set_aside(&path).map_err(io_error(&path))? {
                done.push(Done {
                    path: path.clone(),
                    old: Some(old),
                });
                match std::fs::remove_file(&path) {
                    Err(error) if error.kind() != io::ErrorKind::NotFound => {
                        return Err(io_error(&path)(error));
                    }
                    _ => {}
                }
            }
        }
        Change::Write {
            path,
            new,
            existing: Existing::Keep,
        } => {
            new.persist_noclobber(&path).map_err(|error| {
                if error.error.kind() == io::ErrorKind::AlreadyExists {
                    WriteError::Exists(path.clone())
                } else {
                    io_error(&path)(error.error)
                }
            })?;
            done.push(Done { path, old: None });
        }
        Change::Write {
            path,
            new,
            existing: Existing::Replace,
        } => {
            let old = set_aside(&path).map_err(io_error(&path))?;
            let is_new = old.is_none();
            if !is_new {
                // Before the change, since the old file may have moved already.
                done.push(Done {
                    path: path.clone(),
                    old,
                });
            }
            replace(new, &path).map_err(|e| io_error(&path)(e.error))?;
            if is_new {
                done.push(Done { path, old: None });
            }
        }
    }
    Ok(())
}

/// Gives a file a second name in its folder, where it waits until all changes
/// are made. Returns `None` when there is no file.
fn set_aside(path: &Path) -> io::Result<Option<TempPath>> {
    let is_link = match path.symlink_metadata() {
        Ok(metadata) if metadata.is_dir() => return Err(io::ErrorKind::IsADirectory.into()),
        Ok(metadata) => metadata.is_symlink(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let make = |name: &Path| {
        // With a second name, there is no moment without the file. Some disks
        // have no such names, and some systems would follow a link.
        if !is_link && std::fs::hard_link(path, name).is_ok() {
            return Ok(());
        }
        if name.symlink_metadata().is_ok() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        std::fs::rename(path, name)
    };
    let old = tempfile::Builder::new()
        .prefix(crate::fs::TEMPORARY)
        .make_in(folder_of(path), make)?;
    Ok(Some(old.into_temp_path()))
}

/// Takes changes back, the last one first. Returns those that stay.
fn undo(done: Vec<Done>) -> Vec<Stuck> {
    let mut stuck = Vec::new();
    for Done { path, old } in done.into_iter().rev() {
        match old {
            Some(old) => {
                let name = old.to_path_buf();
                match replace(old, &path) {
                    // If the file was not changed yet, both names belong to it, and
                    // the system leaves both.
                    Ok(()) => {
                        let _ = std::fs::remove_file(name);
                    }
                    Err(error) => {
                        // The only copy, so it must not disappear.
                        let _ = error.path.keep();
                        stuck.push(Stuck {
                            path,
                            old: Some(name),
                        });
                    }
                }
            }
            None => {
                if std::fs::remove_file(&path).is_err() && path.symlink_metadata().is_ok() {
                    stuck.push(Stuck { path, old: None });
                }
            }
        }
    }
    stuck
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: Option<u32>) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let Some(mode) = mode else { return Ok(()) };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & 0o777))
}

/// Files are private to their owner already.
#[cfg(not(unix))]
// The caller is the same on all systems, so both versions need this signature. It
// only looks like a failure that cannot happen here.
#[expect(clippy::unnecessary_wraps, reason = "the Unix version can fail")]
fn set_mode(_path: &Path, _mode: Option<u32>) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// The names of all files and folders, with the contents of the files.
    fn tree(root: &Path) -> BTreeMap<PathBuf, Option<String>> {
        let mut found = BTreeMap::new();
        for entry in std::fs::read_dir(root).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                found.append(&mut tree(&path));
                found.insert(path, None);
            } else {
                let text = std::fs::read_to_string(&path).unwrap();
                found.insert(path, Some(text));
            }
        }
        found
    }

    fn folder() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a"), "old a").unwrap();
        std::fs::write(dir.path().join("b"), "old b").unwrap();
        dir
    }

    /// Replaces `a`, removes `b` and creates `new/c`.
    fn prepare(root: &Path) -> Batch {
        let mut batch = Batch::default();
        batch.create_dir(&root.join("new/deep"), None).unwrap();
        let replace = Existing::Replace;
        batch.write(&root.join("a"), b"a", replace, None).unwrap();
        batch.remove(&root.join("b"));
        batch
            .write(&root.join("new/c"), b"c", Existing::Keep, None)
            .unwrap();
        batch
    }

    #[test]
    fn all_changes_are_made_and_nothing_else_stays() {
        let dir = folder();
        prepare(dir.path()).commit().unwrap();
        let path = |name| dir.path().join(name);
        let expected = BTreeMap::from([
            (path("a"), Some("a".to_owned())),
            (path("new"), None),
            (path("new/c"), Some("c".to_owned())),
            (path("new/deep"), None),
        ]);
        assert_eq!(tree(dir.path()), expected);
    }

    #[test]
    fn dropped_batch_changes_nothing() {
        let dir = folder();
        let before = tree(dir.path());
        drop(prepare(dir.path()));
        assert_eq!(tree(dir.path()), before);
    }

    #[test]
    fn failed_change_takes_the_others_back() {
        let dir = folder();
        let mut batch = prepare(dir.path());
        let late = dir.path().join("late");
        batch.write(&late, b"x", Existing::Keep, None).unwrap();
        // Someone else is faster.
        std::fs::write(&late, "theirs").unwrap();
        let before = BTreeMap::from([
            (dir.path().join("a"), Some("old a".to_owned())),
            (dir.path().join("b"), Some("old b".to_owned())),
            (late.clone(), Some("theirs".to_owned())),
        ]);
        let error = batch.commit().unwrap_err();
        assert!(matches!(error.cause, WriteError::Exists(_)), "{error}");
        assert!(error.stuck.is_empty(), "{error}");
        assert_eq!(tree(dir.path()), before);
    }

    #[test]
    fn failed_replacement_leaves_no_second_copy() {
        let dir = folder();
        let before = tree(dir.path());
        let mut batch = Batch::default();
        let replace = Existing::Replace;
        batch
            .write(&dir.path().join("a"), b"a", replace, None)
            .unwrap();
        // Without the new contents, the change fails after the old file got its
        // second name.
        let Some(Change::Write { new, .. }) = batch.changes.first() else {
            panic!("the change is missing");
        };
        std::fs::remove_file(new).unwrap();
        let error = batch.commit().unwrap_err();
        assert!(error.stuck.is_empty(), "{error}");
        assert_eq!(tree(dir.path()), before);
    }

    #[test]
    fn folder_is_not_replaced_with_a_file() {
        let dir = folder();
        let path = dir.path().join("folder");
        std::fs::create_dir(&path).unwrap();
        let mut batch = Batch::default();
        assert!(batch.write(&path, b"x", Existing::Replace, None).is_err());
        batch.remove(&path);
        assert!(batch.commit().is_err());
        assert!(path.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn folder_that_forbids_new_files_is_filled_first() {
        use std::os::unix::fs::PermissionsExt;
        let dir = folder();
        let path = dir.path().join("closed");
        let mut batch = Batch::default();
        batch.create_dir(&path, Some(0o500)).unwrap();
        let file = path.join("file");
        batch
            .write(&file, b"x", Existing::Keep, Some(0o400))
            .unwrap();
        batch.commit().unwrap();
        let mode = |path: &Path| path.metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&path), mode(&file)), (0o500, 0o400));
        // So that the temporary folder can be removed.
        set_mode(&path, Some(0o700)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn links_are_followed_when_written_and_kept_when_restored() {
        let dir = folder();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink("a", &link).unwrap();
        let mut batch = Batch::default();
        batch.write(&link, b"x", Existing::Replace, None).unwrap();
        batch.commit().unwrap();
        assert_eq!(std::fs::read(dir.path().join("a")).unwrap(), b"x");
        let mut batch = Batch::default();
        batch.remove(&link);
        // Fails, so the link comes back.
        batch.remove(dir.path());
        assert!(batch.commit().unwrap_err().stuck.is_empty());
        assert_eq!(link.read_link().unwrap(), Path::new("a"));
    }

    #[cfg(unix)]
    #[test]
    fn old_contents_survive_when_they_cannot_be_put_back() {
        let dir = folder();
        let path = dir.path().join("a");
        let old = set_aside(&path).unwrap();
        std::fs::write(dir.path().join("new"), "new").unwrap();
        std::fs::rename(dir.path().join("new"), &path).unwrap();
        set_mode(dir.path(), Some(0o500)).unwrap();
        let done = Done {
            path: path.clone(),
            old,
        };
        let stuck = undo(vec![done]);
        set_mode(dir.path(), Some(0o700)).unwrap();
        let copy = stuck[0].old.clone().unwrap();
        assert_eq!(std::fs::read(&copy).unwrap(), b"old a");
        let cause = WriteError::Exists(path);
        let text = BatchError { cause, stuck }.to_string();
        assert!(text.contains(&copy.display().to_string()), "{text}");
    }
}
