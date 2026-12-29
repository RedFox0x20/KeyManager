//! Asks the user in a terminal that belongs to another program.
//!
//! An agent in the background has no terminal of its own. The user names one,
//! for example that of a text console or of a login through SSH.

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::OFlags;
use rustix::termios::{LocalModes, OptionalActions, QueueSelector, tcflush, tcgetattr, tcsetattr};
use std::fs::{File, OpenOptions};
use std::io::{self, IsTerminal as _, Read as _, Write as _};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;

/// Longest answer, which is also the most that a terminal passes on at once.
const LONGEST: usize = 4096;

/// A terminal of the user.
#[derive(Debug)]
pub struct Tty(File);

/// A terminal to open later. Its name goes to another one after it was closed,
/// which must not be mistaken for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chosen {
    path: PathBuf,
    /// Where its file is, and since when. Typing and resizing do not change this.
    identity: [i128; 4],
}

impl Chosen {
    /// Remembers the terminal that has this name now.
    ///
    /// # Errors
    /// Fails like [`Tty::open`].
    pub fn new(path: &Path) -> io::Result<Self> {
        Ok(Self {
            path: path.to_owned(),
            identity: Tty::open(path)?.identity()?,
        })
    }

    /// The name of the terminal.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Opens the terminal.
    ///
    /// # Errors
    /// Fails when it was closed, even if another one has its name.
    pub fn open(&self) -> io::Result<Tty> {
        let terminal = Tty::open(&self.path)?;
        if terminal.identity()? == self.identity {
            Ok(terminal)
        } else {
            let text = "the terminal was closed";
            Err(io::Error::new(io::ErrorKind::NotFound, text))
        }
    }
}

/// Shows what is typed again when it goes out of use.
struct Hidden<'a>(&'a File, rustix::termios::Termios);

impl Drop for Hidden<'_> {
    fn drop(&mut self) {
        // The terminal may be gone, and then nothing has to be restored.
        let _ = tcsetattr(self.0, OptionalActions::Now, &self.1);
    }
}

/// The terminal that this program was started in.
pub fn current() -> Option<PathBuf> {
    let name = |stream: &dyn std::os::fd::AsFd| {
        let name = rustix::termios::ttyname(stream.as_fd(), Vec::new()).ok()?;
        Some(PathBuf::from(name.into_string().ok()?))
    };
    name(&io::stdin())
        .or_else(|| name(&io::stderr()))
        .or_else(|| name(&io::stdout()))
}

impl Tty {
    /// Opens a terminal without making it that of this program.
    ///
    /// # Errors
    /// Fails when it is something else, or belongs to another user.
    pub fn open(path: &Path) -> io::Result<Self> {
        let refuse = |reason: &str| Err(io::Error::new(io::ErrorKind::InvalidInput, reason));
        let metadata = path.symlink_metadata()?;
        // Anything else could block when it is opened.
        if !path.starts_with("/dev") || !metadata.file_type().is_char_device() {
            return refuse("this is not a terminal");
        }
        if metadata.uid() != rustix::process::getuid().as_raw() {
            return refuse("the terminal belongs to another user");
        }
        let flags = i32::try_from((OFlags::NOCTTY | OFlags::NONBLOCK).bits());
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(flags.map_err(io::Error::other)?)
            .open(path)?;
        if !file.is_terminal() {
            return refuse("this is not a terminal");
        }
        Ok(Self(file))
    }

    fn identity(&self) -> io::Result<[i128; 4]> {
        let metadata = self.0.metadata()?;
        Ok([
            metadata.dev().into(),
            metadata.ino().into(),
            metadata.ctime().into(),
            metadata.ctime_nsec().into(),
        ])
    }

    /// Shows a text.
    ///
    /// # Errors
    /// Fails when the terminal is gone.
    pub fn show(&mut self, text: &str) -> io::Result<()> {
        (&self.0).write_all(text.as_bytes())
    }

    /// Shows a text and waits for a line. Returns `None` when no answer comes in
    /// time. What was typed before the question does not count.
    ///
    /// # Errors
    /// Fails when the terminal is gone.
    pub fn ask(
        &mut self,
        text: &str,
        hidden: bool,
        patience: Duration,
    ) -> io::Result<Option<Zeroizing<String>>> {
        let old = tcgetattr(&self.0)?;
        let mut modes = old.clone();
        modes.local_modes |= LocalModes::ICANON | LocalModes::ISIG;
        modes.local_modes.set(LocalModes::ECHO, !hidden);
        modes.local_modes.set(LocalModes::ECHONL, hidden);
        let restore = Hidden(&self.0, old);
        tcsetattr(&self.0, OptionalActions::Now, &modes)?;
        tcflush(&self.0, QueueSelector::IFlush)?;
        (&self.0).write_all(text.as_bytes())?;
        let mut line = Zeroizing::new(vec![0; LONGEST]);
        let ready = {
            let time = Timespec::try_from(patience).map_err(io::Error::other)?;
            poll(&mut [PollFd::new(&self.0, PollFlags::IN)], Some(&time))?
        };
        if ready == 0 {
            (&self.0).write_all(b"\nNo answer came in time.\n")?;
            return Ok(None);
        }
        let length = (&self.0).read(&mut line)?;
        drop(restore);
        let line = std::str::from_utf8(&line[..length]).map_err(io::Error::other)?;
        Ok(line
            .strip_suffix('\n')
            .map(|line| Zeroizing::new(line.to_owned())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_terminals_are_opened() {
        let file = tempfile::NamedTempFile::new().unwrap();
        for path in [
            file.path(),
            Path::new("/dev/null"),
            Path::new("/dev/missing"),
        ] {
            assert!(Tty::open(path).is_err(), "{}", path.display());
        }
    }
}
