//! A record of what the application did, kept on this computer only.
//!
//! It has what the user did, and every program that was started for that.
//!
//! Each line of the file is one JSON object. Several processes may write at
//! the same time: they take turns with a lock on a file next to it.

use km_platform::fs::{Existing, WriteError, lock, lock_within, write_private};
use serde::{Deserialize, Deserializer, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod commands;

pub use commands::record_commands;

/// Size at which the record is cut to half of it, see [`trimmed`].
const MAX_SIZE: u64 = 1024 * 1024;
/// Longer texts are cut off. No name of a key or file needs more.
const MAX_TEXT: usize = 300;
/// The same for commands, in bytes.
const MAX_COMMAND: usize = 16 * 1024;
/// How long to wait for others before a command is left out. It must not stop because
/// another program hangs.
const COMMAND_WAIT: Duration = Duration::from_secs(1);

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

/// What kind of entry it is.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    /// Something that the user did with this application.
    #[default]
    UserAction,
    /// A program that was started to carry something out.
    Command,
    /// A program that was started to find something out.
    Discovery,
}

impl Kind {
    /// All of them, in the order in which to show them.
    pub const ALL: [Self; 3] = [Self::UserAction, Self::Command, Self::Discovery];

    /// Identifies it in the file and in the settings.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::UserAction => "user-action",
            Self::Command => "command",
            Self::Discovery => "discovery",
        }
    }

    /// Name for the user.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::UserAction => "User action",
            Self::Command => "Command",
            Self::Discovery => "Discovery",
        }
    }
}

/// A later version may have more kinds. Its entries stay visible as commands.
fn known_kind<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Kind, D::Error> {
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(serde_json::from_value(value).unwrap_or(Kind::Command))
}

/// Something that the application did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Seconds since 1970.
    pub time: u64,
    /// Earlier versions did not write it, and recorded only actions.
    #[serde(rename = "type", default, deserialize_with = "known_kind")]
    pub kind: Kind,
    /// What was done, such as `Created an SSH key`.
    pub action: String,
    /// What it was done to, such as the name of the key. For a
    /// command, the whole line.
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

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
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

/// Cuts a command off at this many bytes or a little before.
fn shorten_command(line: &str) -> String {
    if line.len() <= MAX_COMMAND {
        return line.to_owned();
    }
    format!("{}…", &line[..line.floor_char_boundary(MAX_COMMAND)])
}

/// The lines that stay if there is only room for this many bytes. Damaged ones go first,
/// then what was looked up, then other commands, each from the oldest on. What the user
/// did goes last, since other parts of the application look for it here.
fn trimmed(text: &[u8], room: usize) -> Vec<u8> {
    let kind = |line: &[u8]| serde_json::from_slice::<Entry>(line).ok().map(|e| e.kind);
    let mut lines: Vec<_> = text
        .split_inclusive(|&byte| byte == b'\n')
        .map(|line| (kind(line), line))
        .collect();
    let mut size = text.len();
    for dropped in [
        None,
        Some(Kind::Discovery),
        Some(Kind::Command),
        Some(Kind::UserAction),
    ] {
        lines.retain(|(kind, line)| {
            let goes = size > room && *kind == dropped;
            if goes {
                size -= line.len();
            }
            !goes
        });
    }
    lines
        .into_iter()
        .flat_map(|(_, line)| line)
        .copied()
        .collect()
}

impl Log {
    /// Uses the record in `path`, which need not exist.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    fn lock_file(&self) -> PathBuf {
        self.path.with_extension("lock")
    }

    /// Waits for other processes. The lock ends when the file is closed.
    fn lock(&self) -> Result<File, ActivityError> {
        let path = self.lock_file();
        lock(&path).map_err(io_error(&path))
    }

    /// Adds an entry with the current time.
    ///
    /// # Errors
    /// Fails when the file cannot be written.
    pub fn record(&self, action: &str, subject: &str) -> Result<(), ActivityError> {
        self.add(
            &Entry {
                time: now(),
                kind: Kind::UserAction,
                action: shorten(action),
                subject: shorten(subject),
            },
            MAX_SIZE,
        )
    }

    /// Adds a program that is about to start, as a line for a shell. It must not contain
    /// secrets.
    ///
    /// # Errors
    /// Fails when the file cannot be written, or another program uses it for too long.
    pub fn record_command(&self, kind: Kind, line: &str) -> Result<(), ActivityError> {
        let action = match kind {
            Kind::Discovery => "Looked something up",
            Kind::UserAction | Kind::Command => "Ran a command",
        };
        self.add(
            &Entry {
                time: now(),
                kind,
                action: action.to_owned(),
                subject: shorten_command(line),
            },
            MAX_SIZE,
        )
    }

    fn add(&self, entry: &Entry, limit: u64) -> Result<(), ActivityError> {
        let error = io_error(&self.path);
        let mut line = match serde_json::to_vec(entry) {
            Ok(line) => line,
            Err(source) => return Err(error(source.into())),
        };
        line.push(b'\n');

        let _lock = match entry.kind {
            Kind::UserAction => self.lock()?,
            Kind::Command | Kind::Discovery => {
                let path = self.lock_file();
                lock_within(&path, COMMAND_WAIT).map_err(io_error(&path))?
            }
        };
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
            // Half of it, so that this is not necessary again soon.
            let room = usize::try_from(limit / 2).unwrap_or(usize::MAX);
            write_private(&self.path, &trimmed(&text, room), Existing::Replace)?;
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

    fn entry(kind: Kind, subject: &str) -> Entry {
        Entry {
            time: 1,
            kind,
            action: "a".to_owned(),
            subject: subject.to_owned(),
        }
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
            log.add(&entry(Kind::UserAction, &number.to_string()), 2000)
                .unwrap();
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
    fn long_commands_are_cut_off_much_later() {
        let (_dir, log) = log();
        log.record_command(Kind::Command, &"é".repeat(5000))
            .unwrap();
        log.record_command(Kind::Command, &format!("x{}", "é".repeat(9000)))
            .unwrap();
        let lengths: Vec<_> = subjects(&log).iter().map(String::len).collect();
        assert_eq!(lengths, [10_000, MAX_COMMAND - 1 + "…".len()]);
    }

    #[test]
    fn lookups_and_commands_make_room_before_user_actions() {
        let (_dir, log) = log();
        for number in 0..10 {
            for (kind, name) in [
                (Kind::UserAction, "user"),
                (Kind::Command, "command"),
                (Kind::Discovery, "lookup"),
            ] {
                let subject = format!("{name}-{number}");
                log.add(&entry(kind, &subject), MAX_SIZE).unwrap();
            }
        }
        let text = std::fs::read(&log.path).unwrap();
        let size = |names: &[&str]| -> usize {
            let lines = std::str::from_utf8(&text).unwrap().split_inclusive('\n');
            lines
                .filter(|line| names.iter().any(|name| line.contains(name)))
                .map(str::len)
                .sum()
        };
        let left = |room| {
            let text = trimmed(&text, room);
            assert!(text.len() <= room);
            let text = String::from_utf8(text).unwrap();
            ["user", "command", "lookup"].map(|name| {
                let lines: Vec<_> = text.lines().filter(|line| line.contains(name)).collect();
                // The newest are still there.
                assert!(
                    lines.last().is_none_or(|line| line.contains("-9")),
                    "{text}"
                );
                lines.len()
            })
        };
        assert_eq!(left(text.len()), [10, 10, 10]);
        assert_eq!(left(text.len() - 1), [10, 10, 9]);
        assert_eq!(left(size(&["user", "command"])), [10, 10, 0]);
        assert_eq!(left(size(&["user", "command-9"])), [10, 1, 0]);
        assert_eq!(left(size(&["user-9"])), [1, 0, 0]);
    }

    #[test]
    fn full_log_is_not_trimmed_at_every_entry() {
        let (_dir, log) = log();
        let mut trims = 0;
        let mut before = 0;
        for number in 0..500 {
            log.add(&entry(Kind::Discovery, &number.to_string()), 4000)
                .unwrap();
            let size = std::fs::metadata(&log.path).unwrap().len();
            trims += usize::from(size < before);
            before = size;
        }
        // About 50 bytes for each, and 2000 for each trim.
        assert!((5..20).contains(&trims), "{trims}");
    }

    #[test]
    fn entries_of_other_versions_are_readable() {
        let (_dir, log) = log();
        log.record("a", "b").unwrap();
        let lines = concat!(
            "{\"time\":1,\"action\":\"a\",\"subject\":\"old\"}\n",
            "{\"time\":1,\"type\":\"discovery\",\"action\":\"a\",\"subject\":\"known\"}\n",
            "{\"time\":1,\"type\":\"dream\",\"action\":\"a\",\"subject\":\"new\"}\n",
            "{\"time\":1,\"type\":{\"x\":1},\"action\":\"a\",\"subject\":\"newer\"}\n",
        );
        std::fs::write(&log.path, lines).unwrap();
        let entries = log.entries().unwrap();
        let kinds: Vec<_> = entries.iter().map(|entry| entry.kind).collect();
        let (user, command, lookup) = (Kind::UserAction, Kind::Command, Kind::Discovery);
        assert_eq!(kinds, [user, lookup, command, command]);
        // What is unknown stays as it is.
        assert_eq!(trimmed(lines.as_bytes(), lines.len()), lines.as_bytes());
    }

    #[test]
    fn kinds_have_fixed_names_in_the_file() {
        let (_dir, log) = log();
        for kind in Kind::ALL {
            log.add(&entry(kind, "b"), MAX_SIZE).unwrap();
        }
        let text = std::fs::read_to_string(&log.path).unwrap();
        for ((line, kind), name) in
            text.lines()
                .zip(Kind::ALL)
                .zip(["user-action", "command", "discovery"])
        {
            assert!(line.contains(&format!("\"type\":\"{name}\"")), "{line}");
            assert_eq!(kind.id(), name);
        }
    }

    #[test]
    fn command_does_not_wait_for_ever() {
        let (_dir, log) = log();
        let _held = log.lock().unwrap();
        assert!(log.record_command(Kind::Command, "x").is_err());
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
        log.add(&entry(Kind::UserAction, "b"), 1).unwrap();
        log.record("a", "b").unwrap();
        let mode = std::fs::metadata(&log.path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
