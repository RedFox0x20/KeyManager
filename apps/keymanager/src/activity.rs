//! Remembers what the program did, on this computer only.

use km_core::activity::{Entry, Kind, Log};
use km_core::settings::Settings;
use km_platform::paths::Paths;

/// The action that stands for a backup of all keys.
pub const BACKED_UP: &str = "Created a backup";
/// The action that stands for a key that a server now accepts.
pub const INSTALLED_SSH_KEY: &str = "Installed an SSH key";
/// The action that stands for a host that may log in to this computer.
pub const LET_HOST_IN: &str = "Let a host log in here";
/// The action that stands for a host that may no longer log in to this computer.
pub const SHUT_HOST_OUT: &str = "Stopped a host from logging in here";

/// What the user did, oldest first. Empty if that cannot be read.
pub fn user_actions(paths: &Paths) -> Vec<Entry> {
    let mut entries = Log::new(paths.activity_log()).entries().unwrap_or_default();
    entries.retain(|entry| entry.kind == Kind::UserAction);
    entries
}

/// Notes an action, such as `Created an SSH key`, and what it was done to.
///
/// Never pass secrets or the contents of messages. A failure to write is not
/// reported, since it must not stop the action itself.
pub fn record(paths: &Paths, action: &str, subject: &str) {
    // Unreadable settings may say that nothing should be recorded.
    let enabled = Settings::load(paths).is_ok_and(|s| s.activity.enabled);
    if enabled {
        let _ = Log::new(paths.activity_log()).record(action, subject);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_recorded_once_it_is_turned_off() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        record(&paths, "Created a key", "one");
        Settings::update(&paths, |settings| settings.activity.enabled = false).unwrap();
        record(&paths, "Created a key", "two");
        let entries = Log::new(paths.activity_log()).entries().unwrap();
        assert_eq!(entries.len(), 1);
    }
}
