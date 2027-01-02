//! Saves configuration files, always after making a backup.

use km_platform::command::Logged as _;
use km_platform::fs::{Existing, WriteError, create_private_dir, private_temp_dir, write_private};
use km_platform::tools::background_command;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use crate::config_tree::Tree;

/// A configuration file could not be read or saved.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Another program manages the file, so edits here would be lost.
    #[error("{0} is read-only or managed by another program, such as home-manager")]
    Managed(PathBuf),
    /// The file is not the one that was opened.
    #[error("{0} was changed by another program since it was opened")]
    ChangedOutside(PathBuf),
    /// OpenSSH does not accept the new contents.
    #[error("OpenSSH rejects the new configuration: {0}")]
    Rejected(String),
    /// The backup failed, so nothing was saved.
    #[error("nothing was saved, because the backup failed: {0}")]
    Backup(#[source] WriteError),
    /// The file could not be written.
    #[error(transparent)]
    Write(#[from] WriteError),
    /// The file could not be read.
    #[error("cannot read {path}: {source}")]
    Read {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
}

/// Result of a successful save.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saved {
    /// Copy of the previous contents, or `None` when the file is new.
    pub backup: Option<PathBuf>,
    /// Whether OpenSSH checked the new contents.
    pub checked: bool,
}

/// A configuration file as it was when it was opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigFile {
    /// Path as the user knows it.
    path: PathBuf,
    /// Contents, or `None` if there was no file.
    original: Option<String>,
    managed: bool,
}

fn read(path: &Path) -> Result<Option<String>, ConfigError> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        // A link to nowhere is not the same as a missing file: writing would
        // replace the link.
        Err(e) if e.kind() == io::ErrorKind::NotFound && path.symlink_metadata().is_err() => {
            Ok(None)
        }
        Err(source) => Err(ConfigError::Read {
            path: path.to_owned(),
            source,
        }),
    }
}

/// Whether the end of a file name is a date as [`back_up`] writes it.
/// The files `config.work` and `config` can have backups in the same folder.
fn is_date(ending: &str) -> bool {
    let is_part = |c: char| c.is_ascii_digit() || matches!(c, '-' | 'T');
    ending.starts_with(|c: char| c.is_ascii_digit()) && ending.chars().all(is_part)
}

/// Copies something to a dated file in the folder `backups`. Backups are never
/// deleted or replaced.
pub(crate) fn back_up(dir: &Path, name: &str, contents: &[u8]) -> Result<PathBuf, WriteError> {
    create_private_dir(dir).map_err(|source| WriteError::Io {
        path: dir.to_owned(),
        source,
    })?;
    let time = jiff::ZonedDateTime::now()
        .strftime("%Y-%m-%dT%H-%M-%S")
        .to_string();
    let mut attempt = 1;
    loop {
        let suffix = if attempt == 1 {
            String::new()
        } else {
            format!("-{attempt:02}")
        };
        let path = dir.join(format!("{name}.{time}{suffix}"));
        match write_private(&path, contents, Existing::Keep) {
            Ok(()) => return Ok(path),
            // Saved twice within a second.
            Err(WriteError::Exists(_)) if attempt < 99 => attempt += 1,
            Err(error) => return Err(error),
        }
    }
}

/// The backups of the file with this name, newest first.
pub(crate) fn backups_of(dir: &Path, name: &str) -> Vec<PathBuf> {
    let prefix = format!("{name}.");
    let mut backups: Vec<_> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_string_lossy().strip_prefix(&prefix).map(is_date))
                .unwrap_or(false)
        })
        .collect();
    // The names contain the date in an order that sorts correctly.
    backups.sort_unstable_by(|a, b| b.cmp(a));
    backups
}

/// Whether the file belongs to a tool that would overwrite our changes.
pub(crate) fn is_managed(path: &Path) -> bool {
    path.canonicalize().is_ok_and(|target| {
        target.starts_with("/nix/store")
            || target
                .metadata()
                .is_ok_and(|metadata| metadata.permissions().readonly())
    })
}

impl ConfigFile {
    /// Reads a file, which does not need to exist.
    ///
    /// # Errors
    /// Fails when the file exists but is unreadable or not UTF-8.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, ConfigError> {
        let path = path.into();
        Ok(Self {
            original: read(&path)?,
            managed: is_managed(&path),
            path,
        })
    }

    /// The path of the file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Contents when the file was opened.
    #[must_use]
    pub fn text(&self) -> &str {
        self.original.as_deref().unwrap_or_default()
    }

    /// Whether the file can only be viewed.
    #[must_use]
    pub const fn is_managed(&self) -> bool {
        self.managed
    }

    fn backup_dir(&self) -> PathBuf {
        self.path.with_file_name("backups")
    }

    fn file_name(&self) -> String {
        self.path
            .file_name()
            .map_or_else(|| "config".to_owned(), |n| n.to_string_lossy().into_owned())
    }

    /// Backups of this file, newest first.
    #[must_use]
    pub fn backups(&self) -> Vec<PathBuf> {
        backups_of(&self.backup_dir(), &self.file_name())
    }

    /// Checks the new contents, backs up the old ones, and saves.
    ///
    /// Call this only when the user asked for it.
    ///
    /// # Errors
    /// Fails when the file is managed elsewhere, changed since it was opened,
    /// is rejected by OpenSSH, or cannot be backed up or written. The file is
    /// unchanged in all these cases.
    pub fn save(&mut self, text: &str) -> Result<Saved, ConfigError> {
        self.save_after(text, check)
    }

    /// Reads the file again, and fails if it is not what was opened.
    fn check_unchanged(&self) -> Result<(), ConfigError> {
        if read(&self.path)? == self.original {
            Ok(())
        } else {
            Err(ConfigError::ChangedOutside(self.path.clone()))
        }
    }

    fn save_after(
        &mut self,
        text: &str,
        check: impl FnOnce(&str) -> Result<bool, ConfigError>,
    ) -> Result<Saved, ConfigError> {
        if self.managed || is_managed(&self.path) {
            return Err(ConfigError::Managed(self.path.clone()));
        }
        self.check_unchanged()?;
        let checked = check(text)?;
        let backup = self
            .original
            .as_ref()
            .map(|contents| back_up(&self.backup_dir(), &self.file_name(), contents.as_bytes()))
            .transpose()
            .map_err(ConfigError::Backup)?;

        // Writes to the target of a link, such as one into a dotfiles folder,
        // instead of replacing the link.
        let target = self
            .path
            .canonicalize()
            .unwrap_or_else(|_| self.path.clone());
        if let Some(dir) = target.parent() {
            create_private_dir(dir).map_err(|source| WriteError::Io {
                path: dir.to_owned(),
                source,
            })?;
        }
        // OpenSSH took a while to check the new contents, and this moment is short.
        self.check_unchanged()?;
        write_private(&target, text.as_bytes(), Existing::Replace)?;
        self.original = Some(text.to_owned());
        Ok(Saved { backup, checked })
    }
}

/// Lets OpenSSH check a configuration without connecting anywhere.
///
/// Returns whether a check took place. It is skipped when OpenSSH is missing,
/// and when the check would run programs named in the file.
///
/// # Errors
/// Fails when OpenSSH rejects the configuration.
pub fn check(text: &str) -> Result<bool, ConfigError> {
    // The check reads the included files as well.
    let base = std::env::home_dir().unwrap_or_default().join(".ssh");
    if Tree::of_text(text, &base).runs_programs() {
        return Ok(false);
    }
    let Ok(folder) = private_temp_dir("km-") else {
        return Ok(false);
    };
    let file = folder.path().join("config");
    if write_private(&file, text.as_bytes(), Existing::Keep).is_err() {
        return Ok(false);
    }
    let output = background_command("ssh")
        .arg("-G")
        .arg("-F")
        .arg(&file)
        .args(["--", "keymanager-check.invalid"])
        .stdin(Stdio::null())
        .logged()
        .discovery()
        .output();
    match output {
        Err(_) => Ok(false),
        Ok(output) if output.status.success() => Ok(true),
        Ok(output) => {
            let name = file.display().to_string();
            let message = String::from_utf8_lossy(&output.stderr).replace(&name, "config");
            Err(ConfigError::Rejected(message.trim().to_owned()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: &str = "Host a\n  User old\n";
    const NEW: &str = "Host a\n  User new\n";

    fn file(contents: &str) -> (tempfile::TempDir, ConfigFile) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        std::fs::write(&path, contents).unwrap();
        let file = ConfigFile::open(path).unwrap();
        (dir, file)
    }

    #[test]
    fn save_backs_up_the_previous_contents() {
        let (_dir, mut file) = file(OLD);
        let backup = file.save(NEW).unwrap().backup.unwrap();
        assert_eq!(std::fs::read_to_string(backup).unwrap(), OLD);
        assert_eq!(std::fs::read_to_string(file.path()).unwrap(), NEW);
    }

    #[test]
    fn every_save_makes_its_own_backup() {
        let (_dir, mut file) = file(OLD);
        for text in [NEW, OLD, NEW] {
            file.save(text).unwrap();
        }
        let backups = file.backups();
        let contents: Vec<_> = backups
            .iter()
            .map(|p| std::fs::read_to_string(p).unwrap())
            .collect();
        assert_eq!(contents, [OLD, NEW, OLD]);
    }

    #[test]
    fn backups_of_a_file_with_a_similar_name_are_told_apart() {
        let (dir, mut file) = file(OLD);
        let other = dir.path().join("config.work");
        std::fs::write(&other, "Host b\n").unwrap();
        ConfigFile::open(other).unwrap().save(NEW).unwrap();
        assert_eq!(file.backups(), Vec::<PathBuf>::new());
        let backup = file.save(NEW).unwrap().backup.unwrap();
        assert_eq!(file.backups(), [backup]);
    }

    #[test]
    fn save_writes_nothing_when_the_backup_fails() {
        let (dir, mut file) = file(OLD);
        // A file where the directory should be makes the backup impossible.
        std::fs::write(dir.path().join("backups"), "").unwrap();
        assert!(matches!(file.save(NEW), Err(ConfigError::Backup(_))));
        assert_eq!(std::fs::read_to_string(file.path()).unwrap(), OLD);
    }

    #[test]
    fn save_refuses_to_overwrite_changes_made_outside() {
        let (_dir, mut file) = file(OLD);
        std::fs::write(file.path(), "Host b\n").unwrap();
        assert!(matches!(
            file.save(NEW),
            Err(ConfigError::ChangedOutside(_))
        ));
        assert_eq!(std::fs::read_to_string(file.path()).unwrap(), "Host b\n");
    }

    #[test]
    fn save_notices_changes_made_during_the_check() {
        let (_dir, mut file) = file(OLD);
        let path = file.path().to_owned();
        let result = file.save_after(NEW, |_| {
            std::fs::write(&path, "Host b\n").unwrap();
            Ok(true)
        });
        assert!(matches!(result, Err(ConfigError::ChangedOutside(_))));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "Host b\n");
    }

    #[test]
    fn save_creates_a_missing_file_without_a_backup() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = ConfigFile::open(dir.path().join("config")).unwrap();
        assert_eq!(file.save(NEW).unwrap().backup, None);
        assert_eq!(std::fs::read_to_string(file.path()).unwrap(), NEW);
    }

    #[test]
    fn save_refuses_a_read_only_file() {
        let (_dir, file) = file(OLD);
        let mut permissions = file.path().metadata().unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(file.path(), permissions).unwrap();
        let mut file = ConfigFile::open(file.path()).unwrap();
        assert!(matches!(file.save(NEW), Err(ConfigError::Managed(_))));
        assert_eq!(std::fs::read_to_string(file.path()).unwrap(), OLD);
    }

    #[cfg(unix)]
    #[test]
    fn save_keeps_a_link_to_a_writable_file() {
        let (dir, file) = file(OLD);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(file.path(), &link).unwrap();
        ConfigFile::open(&link).unwrap().save(NEW).unwrap();
        assert!(link.symlink_metadata().unwrap().is_symlink());
        assert_eq!(std::fs::read_to_string(file.path()).unwrap(), NEW);
    }

    #[cfg(unix)]
    #[test]
    fn open_reports_a_link_to_a_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("config");
        std::os::unix::fs::symlink("/nonexistent/config", &link).unwrap();
        assert!(ConfigFile::open(&link).is_err());
    }
}
