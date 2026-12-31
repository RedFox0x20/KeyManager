//! A record of what the application did, kept on this computer only.
//!
//! Each line of the file is one JSON object. Several processes may write at
//! the same time: they take turns with a lock on a file next to it.

use km_platform::fs::{Existing, WriteError, lock, write_private};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Size at which the older half of the record is dropped.
const MAX_SIZE: u64 = 1024 * 1024;
/// Longer texts are cut off. No name of a key or file needs more.
const MAX_TEXT: usize = 300;

/// The record could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum ActivityError {
    /// A file could not be used.
    #[error("cannot access {path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
    /// The file could not be replaced.
    #[error(transparent)]
    Write(#[from] WriteError),
}

/// Something that the application did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Seconds since 1970.
    pub time: u64,
    /// What was done, such as `Created an SSH key`.
    pub action: String,
    /// What it was done to, such as the name of the key.
    pub subject: String,
}

/// The file with the record.
#[derive(Debug, Clone)]
pub struct Log {
    path: PathBuf,
}

fn io_error(path: &Path) -> impl FnOnce(io::Error) -> ActivityError {
    let path = path.to_owned();
    move |source| ActivityError::Io { path, source }
}

fn shorten(text: &str) -> String {
    match text.char_indices().nth(MAX_TEXT) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}

/// Whether the last line was not written completely, because the computer stopped
/// or the disk was full.
fn ends_within_a_line(file: &mut File) -> io::Result<bool> {
    if file.metadata()?.len() == 0 {
        return Ok(false);
    }
    let mut last = [0];
    file.seek(SeekFrom::End(-1))?;
    file.read_exact(&mut last)?;
    Ok(last != *b"\n")
}

/// The newer half of the text, starting with a whole line.
fn newer_half(text: &str) -> &str {
    let half = text.len() / 2;
    let line = text.as_bytes().iter().skip(half).position(|&b| b == b'\n');
    line.and_then(|line| text.get(half + line + 1..))
        .unwrap_or_default()
}

impl Log {
    /// Uses the record in `path`, which need not exist.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Waits for other processes. The lock ends when the file is closed.
    fn lock(&self) -> Result<File, ActivityError> {
        let path = self.path.with_extension("lock");
        lock(&path).map_err(io_error(&path))
    }

    /// Adds an entry with the current time.
    ///
    /// # Errors
    /// Fails when the file cannot be written.
    pub fn record(&self, action: &str, subject: &str) -> Result<(), ActivityError> {
        self.record_limited(action, subject, MAX_SIZE)
    }

    fn record_limited(&self, action: &str, subject: &str, limit: u64) -> Result<(), ActivityError> {
        let entry = Entry {
            time: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |time| time.as_secs()),
            action: shorten(action),
            subject: shorten(subject),
        };
        let error = io_error(&self.path);
        let mut line = match serde_json::to_vec(&entry) {
            Ok(line) => line,
            Err(source) => return Err(error(source.into())),
        };
        line.push(b'\n');

        let _lock = self.lock()?;
        match write_private(&self.path, b"", Existing::Keep) {
            Ok(()) | Err(WriteError::Exists(_)) => {}
            Err(error) => return Err(error.into()),
        }
        let size = OpenOptions::new()
            .read(true)
            .append(true)
            .open(&self.path)
            .and_then(|mut file| {
                if ends_within_a_line(&mut file)? {
                    line.insert(0, b'\n');
                }
                file.write_all(&line)?;
                Ok(file.metadata()?.len())
            })
            .map_err(error)?;
        if size > limit {
            let text = std::fs::read(&self.path).map_err(io_error(&self.path))?;
            let text = String::from_utf8_lossy(&text);
            write_private(&self.path, newer_half(&text).as_bytes(), Existing::Replace)?;
        }
        Ok(())
    }

    /// All entries, oldest first. Damaged lines are left out.
    ///
    /// # Errors
    /// Fails when the file exists but cannot be read.
    pub fn entries(&self) -> Result<Vec<Entry>, ActivityError> {
        let text = match std::fs::read(&self.path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(io_error(&self.path)(error)),
        };
        let lines = text.split(|&byte| byte == b'\n');
        Ok(lines
            .filter_map(|line| serde_json::from_slice(line).ok())
            .collect())
    }

    /// Deletes all entries.
    ///
    /// # Errors
    /// Fails when the file cannot be removed.
    pub fn clear(&self) -> Result<(), ActivityError> {
        let _lock = self.lock()?;
        match std::fs::remove_file(&self.path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                Err(io_error(&self.path)(error))
            }
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log() -> (tempfile::TempDir, Log) {
        let dir = tempfile::tempdir().unwrap();
        let log = Log::new(dir.path().join("data/activity.jsonl"));
        (dir, log)
    }

    fn subjects(log: &Log) -> Vec<String> {
        let entries = log.entries().unwrap();
        entries.into_iter().map(|entry| entry.subject).collect()
    }

    #[test]
    fn entries_are_returned_in_order() {
        let (_dir, log) = log();
        assert_eq!(log.entries().unwrap(), []);
        log.record("Created a key", "first").unwrap();
        log.record("Created a key", "line\nbreak \"quoted\"")
            .unwrap();
        assert_eq!(subjects(&log), ["first", "line\nbreak \"quoted\""]);
    }

    #[test]
    fn cleared_log_is_empty_and_works_again() {
        let (_dir, log) = log();
        log.clear().unwrap();
        log.record("a", "b").unwrap();
        log.clear().unwrap();
        assert_eq!(log.entries().unwrap(), []);
        log.record("a", "c").unwrap();
        assert_eq!(subjects(&log), ["c"]);
    }

    #[test]
    fn damaged_lines_do_not_hide_the_others() {
        let (_dir, log) = log();
        log.record("a", "one").unwrap();
        let mut file = OpenOptions::new().append(true).open(&log.path).unwrap();
        file.write_all(b"{\"time\": 1, \"act\n\xff\xfe\n").unwrap();
        log.record("a", "two").unwrap();
        assert_eq!(subjects(&log), ["one", "two"]);
    }

    #[test]
    fn entry_after_a_half_written_line_is_not_lost() {
        let (_dir, log) = log();
        log.record("a", "one").unwrap();
        let mut file = OpenOptions::new().append(true).open(&log.path).unwrap();
        file.write_all(b"{\"time\": 1, \"act").unwrap();
        log.record("a", "two").unwrap();
        log.record("a", "three").unwrap();
        assert_eq!(subjects(&log), ["one", "two", "three"]);
        let text = std::fs::read_to_string(&log.path).unwrap();
        assert_eq!(text.lines().count(), 4, "{text}");
    }

    #[test]
    fn old_entries_make_room_for_new_ones() {
        let (_dir, log) = log();
        for number in 0..200 {
            log.record_limited("a", &number.to_string(), 2000).unwrap();
        }
        let kept = subjects(&log);
        assert_eq!(kept.last().unwrap(), "199");
        assert!((10..100).contains(&kept.len()), "{}", kept.len());
        assert!(std::fs::metadata(&log.path).unwrap().len() <= 2000);
    }

    #[test]
    fn long_texts_are_cut_off() {
        let (_dir, log) = log();
        log.record("a", &"é".repeat(5000)).unwrap();
        assert_eq!(subjects(&log)[0].chars().count(), MAX_TEXT + 1);
    }

    #[test]
    fn writers_do_not_lose_or_mix_entries() {
        let (_dir, log) = log();
        std::thread::scope(|scope| {
            for writer in 0..8 {
                let log = &log;
                scope.spawn(move || {
                    for number in 0..50 {
                        log.record("a", &format!("{writer}-{number}")).unwrap();
                    }
                });
            }
        });
        let mut found = subjects(&log);
        found.sort_unstable();
        found.dedup();
        assert_eq!(found.len(), 400);
    }

    #[cfg(unix)]
    #[test]
    fn only_the_owner_can_read_the_log() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, log) = log();
        log.record_limited("a", "b", 1).unwrap();
        log.record("a", "b").unwrap();
        let mode = std::fs::metadata(&log.path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
