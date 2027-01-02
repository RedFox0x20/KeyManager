//! Puts every program that this process starts into the record.

use super::{Kind, Log};
use crate::settings::Settings;
use km_platform::command::{Purpose, Started, observe};
use km_platform::paths::Paths;
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};
use std::time::SystemTime;

/// What a file with settings looked like, or `None` if it is not there.
type Stamp = Option<(SystemTime, u64)>;

/// Whether the log is on. Reads the settings again only after a change.
struct Switch {
    paths: Paths,
    files: Vec<PathBuf>,
    known: Mutex<Option<(Vec<Stamp>, bool)>>,
}

impl Switch {
    fn new(paths: Paths) -> Self {
        let mut files = paths.default_settings_files();
        files.push(paths.settings_file());
        Self {
            paths,
            files,
            known: Mutex::new(None),
        }
    }

    fn is_on(&self) -> bool {
        let stamp = |file: &PathBuf| {
            let data = file.metadata().ok()?;
            Some((data.modified().ok()?, data.len()))
        };
        // Before reading, so that a change in between is noticed the next time.
        let stamps: Vec<Stamp> = self.files.iter().map(stamp).collect();
        // Each value is complete, whatever happened to the thread that wrote it.
        let mut known = self.known.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, is_on)) = known.take_if(|(old, _)| *old == stamps) {
            *known = Some((stamps, is_on));
            return is_on;
        }
        // Unreadable settings may say that nothing should be recorded.
        let is_on = Settings::load(&self.paths).is_ok_and(|settings| settings.activity.enabled);
        *known = Some((stamps, is_on));
        is_on
    }
}

/// Records every program from now on that this process starts, unless the log is turned
/// off. A failure to write does not stop anything. Only the first call counts.
pub fn record_commands(paths: Paths) {
    let log = Log::new(paths.activity_log());
    let switch = Switch::new(paths);
    observe(move |started: &Started| {
        if !switch.is_on() {
            return;
        }
        let kind = match started.purpose {
            Purpose::Action => Kind::Command,
            Purpose::Discovery => Kind::Discovery,
        };
        // The program is more important than the note about it.
        let _ = log.record_command(kind, &started.line);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn change_of_the_settings_counts_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let switch = Switch::new(paths.clone());
        assert!(switch.is_on());
        for enabled in [false, true, false] {
            Settings::update(&paths, |settings| settings.activity.enabled = enabled).unwrap();
            assert_eq!(switch.is_on(), enabled);
            assert_eq!(switch.is_on(), enabled);
        }
        std::fs::write(paths.settings_file(), "broken").unwrap();
        assert!(!switch.is_on());
    }
}
