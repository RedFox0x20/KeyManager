//! The side of the window, which waits for the result.

use super::{DONE, LOCK, RESULT, STARTED};
use km_platform::fs::private_temp_dir;
use std::fs::{File, TryLockError};
use std::io;
use std::path::Path;

/// How far a command in a terminal is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// The terminal has not started it yet.
    Opening,
    Running,
    Done,
    /// It ended for this reason.
    Failed(String),
    /// It was stopped, for example because the user closed the terminal.
    Stopped,
}

/// The side of the window. Dropping it means that nobody waits any more.
#[derive(Debug)]
pub struct Expected(tempfile::TempDir);

impl Expected {
    pub fn new() -> io::Result<Self> {
        let folder = private_temp_dir("km-")?;
        File::create(folder.path().join(LOCK))?;
        Ok(Self(folder))
    }

    /// What the command gets to know where to report.
    pub fn folder(&self) -> &Path {
        self.0.path()
    }

    pub fn state(&self) -> State {
        if let Some(state) = self.result() {
            return state;
        }
        if !self.folder().join(STARTED).exists() {
            return State::Opening;
        }
        let lock = File::open(self.folder().join(LOCK));
        match lock.map(|lock| lock.try_lock()) {
            // It may have ended since we looked for the result.
            Ok(Ok(())) => self.result().unwrap_or(State::Stopped),
            Ok(Err(TryLockError::WouldBlock)) => State::Running,
            Ok(Err(TryLockError::Error(error))) | Err(error) => State::Failed(error.to_string()),
        }
    }

    fn result(&self) -> Option<State> {
        let text = std::fs::read_to_string(self.folder().join(RESULT)).ok()?;
        Some(if text == DONE {
            State::Done
        } else {
            State::Failed(text)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Reporter;

    #[test]
    fn window_learns_how_a_command_ends() {
        for (problem, end) in [
            (None, State::Done),
            (Some("no way"), State::Failed("no way".to_owned())),
        ] {
            let expected = Expected::new().unwrap();
            assert_eq!(expected.state(), State::Opening);
            let reporter = Reporter::start(expected.folder()).unwrap();
            assert_eq!(expected.state(), State::Running);
            reporter.finish(problem);
            assert_eq!(expected.state(), end);
        }
    }

    #[test]
    fn closed_terminal_is_noticed() {
        let expected = Expected::new().unwrap();
        drop(Reporter::start(expected.folder()).unwrap());
        assert_eq!(expected.state(), State::Stopped);
    }

    #[test]
    fn nothing_starts_once_the_window_has_given_up() {
        let expected = Expected::new().unwrap();
        let folder = expected.folder().to_owned();
        drop(expected);
        Reporter::start(&folder).unwrap_err();
    }
}
