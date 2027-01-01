//! How the window learns what became of a command that it started in a terminal.
//!
//! The terminal itself cannot tell: many hand the command to a process that runs already,
//! and end at once. So the command leaves its result in a folder of the window. It holds a
//! lock there while it runs, which the system releases if the user closes the terminal.

use anyhow::{Context as _, Result};
use km_platform::fs::{Existing, write_private};
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

#[cfg(feature = "gui")]
mod window;
#[cfg(feature = "gui")]
pub use window::{Expected, State};

const LOCK: &str = "lock";
/// Exists as soon as the command holds the lock.
const STARTED: &str = "started";
const RESULT: &str = "result";
/// The contents of the result if everything was done. Anything else is the problem.
const DONE: &str = "done";

/// The side of the command.
#[derive(Debug)]
pub struct Reporter {
    folder: PathBuf,
    /// Locked until this is dropped.
    _lock: File,
}

impl Reporter {
    /// Tells the window that the command runs.
    pub fn start(folder: &Path) -> Result<Self> {
        let start = || {
            let lock = File::options().write(true).open(folder.join(LOCK))?;
            lock.lock()?;
            File::create(folder.join(STARTED))?;
            Ok::<_, io::Error>(lock)
        };
        Ok(Self {
            _lock: start().context("the window does not wait for this any more")?,
            folder: folder.to_owned(),
        })
    }

    /// Tells the window how the command ended. `problem` is for the user.
    pub fn finish(self, problem: Option<&str>) {
        let text = problem.unwrap_or(DONE);
        // Nobody may be waiting by now, and the terminal shows the result too.
        let _ = write_private(
            &self.folder.join(RESULT),
            text.as_bytes(),
            Existing::Replace,
        );
    }
}
