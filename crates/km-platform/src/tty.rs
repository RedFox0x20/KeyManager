//! Asks the user in a terminal that belongs to another program.
//!
//! An agent in the background has no terminal of its own. The user names one,
//! for example that of a text console or of a login through SSH.

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::OFlags;
use rustix::termios::{
    InputModes, LocalModes, OptionalActions, QueueSelector, Termios, tcflush, tcgetattr, tcsetattr,
};
use std::fs::{File, OpenOptions};
use std::io::{self, IsTerminal as _, Read as _, Write as _};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Longest answer, which is also the most that a terminal passes on at once.
const LONGEST: usize = 4096;

/// How often to look whether another program has taken the terminal over while a
/// question waits for its answer.
const LOOK: Duration = Duration::from_millis(250);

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
    #[must_use]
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

/// Whether the terminal passes on whole lines. Line editors, such as those of
/// shells, and full-screen programs turn this off while they read.
fn passes_lines(modes: &Termios) -> bool {
    modes.local_modes.contains(LocalModes::ICANON)
}

fn in_use() -> io::Error {
    let text = "another program is reading from the terminal";
    io::Error::new(io::ErrorKind::ResourceBusy, text)
}

/// How the wait for an answer ended.
enum Waited {
    Ready,
    TooLong,
    Withdrawn,
}

/// A question in a terminal. Leaves the terminal as it was when it goes out of
/// use.
struct Question<'a> {
    terminal: &'a File,
    old: Termios,
    /// The local modes that matter while the question is open.
    local: LocalModes,
    /// Whether a whole line was read.
    answered: bool,
}

impl<'a> Question<'a> {
    const WATCHED: LocalModes = LocalModes::ICANON
        .union(LocalModes::ECHO)
        .union(LocalModes::ECHONL);

    /// Prepares the terminal, unless another program is reading there.
    fn open(terminal: &'a File, hidden: bool) -> io::Result<Self> {
        let old = tcgetattr(terminal)?;
        if !passes_lines(&old) {
            return Err(in_use());
        }
        let mut modes = old.clone();
        modes.local_modes |= LocalModes::ISIG;
        modes.local_modes.set(LocalModes::ECHO, !hidden);
        // Without effect when everything is shown. It is set even so, since hardly
        // anything else does that, which tells our modes from those of others.
        modes.local_modes |= LocalModes::ECHONL;
        // The Enter key sends CR, and only LF ends a line.
        modes.input_modes |= InputModes::ICRNL;
        modes.input_modes -= InputModes::INLCR | InputModes::IGNCR;
        let question = Self {
            terminal,
            old,
            local: modes.local_modes & Self::WATCHED,
            answered: false,
        };
        tcsetattr(terminal, OptionalActions::Now, &modes)?;
        tcflush(terminal, QueueSelector::IFlush)?;
        Ok(question)
    }

    /// Whether no other program has changed the modes since. A shell does that
    /// when Ctrl+C ended the program for which we ask.
    fn is_ours(&self) -> bool {
        tcgetattr(self.terminal).is_ok_and(|modes| modes.local_modes & Self::WATCHED == self.local)
    }

    /// Waits until something can be read, or the question is `withdrawn`.
    fn wait(&self, patience: Duration, withdrawn: &AtomicBool) -> io::Result<Waited> {
        let start = Instant::now();
        loop {
            let left = patience.saturating_sub(start.elapsed());
            let time = Timespec::try_from(left.min(LOOK)).map_err(io::Error::other)?;
            let ready = poll(
                &mut [PollFd::new(self.terminal, PollFlags::IN)],
                Some(&time),
            )?;
            // Then the text is meant for the other program.
            if !self.is_ours() {
                return Err(in_use());
            }
            if ready > 0 {
                return Ok(Waited::Ready);
            }
            if withdrawn.load(Ordering::SeqCst) {
                return Ok(Waited::Withdrawn);
            }
            if left.is_zero() {
                return Ok(Waited::TooLong);
            }
        }
    }
}

impl Drop for Question<'_> {
    fn drop(&mut self) {
        // Errors do not matter: the terminal may be gone, and then nothing has to
        // be restored.
        if !self.answered {
            // Otherwise the next program, often a shell, would get a part of a
            // passphrase, show it, and write it to its history. This cannot be done
            // together with the modes, since that would wait for a stopped terminal.
            let _ = tcflush(self.terminal, QueueSelector::IFlush);
        }
        if self.is_ours() {
            let _ = tcsetattr(self.terminal, OptionalActions::Now, &self.old);
        }
    }
}

/// A terminal that a program keeps in the foreground, so that nothing else reads
/// what is typed there.
///
/// Going out of use, it throws away what nobody read, and restores the modes.
/// This ends a question that is still open there.
#[derive(Debug)]
pub struct Kept {
    terminal: Tty,
    old: Termios,
}

impl Drop for Kept {
    fn drop(&mut self) {
        // The terminal may be gone, and then nothing has to be restored.
        let _ = tcflush(&self.terminal.0, QueueSelector::IFlush);
        let _ = tcsetattr(&self.terminal.0, OptionalActions::Now, &self.old);
    }
}

/// The terminal that this program was started in.
#[must_use]
pub fn current() -> Option<PathBuf> {
    let name = |stream: &dyn std::os::fd::AsFd| {
        let name = rustix::termios::ttyname(stream.as_fd(), Vec::new()).ok()?;
        Some(PathBuf::from(name.into_string().ok()?))
    };
    name(&io::stdin())
        .or_else(|| name(&io::stderr()))
        .or_else(|| name(&io::stdout()))
}

/// Whether this program runs in the background of the terminal at its standard input.
/// The system stops it if it reads there or changes the modes.
#[must_use]
pub fn in_background() -> bool {
    let own = rustix::process::getpgrp();
    // Fails if this is not the terminal of this program. Then nothing stops it.
    rustix::termios::tcgetpgrp(io::stdin()).is_ok_and(|front| front != own)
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

    /// Whether a line editor or a full-screen program is reading there, or the
    /// terminal is gone. It would get the answer to a question, or a part of it.
    ///
    /// A program that reads whole lines cannot be noticed.
    #[must_use]
    pub fn is_busy(&self) -> bool {
        !tcgetattr(&self.0).is_ok_and(|modes| passes_lines(&modes))
    }

    /// Remembers the modes, for a program that stays in the foreground.
    ///
    /// # Errors
    /// Fails when the terminal is gone.
    pub fn keep(self) -> io::Result<Kept> {
        let old = tcgetattr(&self.0)?;
        Ok(Kept {
            terminal: self,
            old,
        })
    }

    /// Shows a text and waits for a line. Returns `None` when no answer comes in
    /// time, or soon after `withdrawn` is set. What was typed before the question
    /// does not count, and an answer that was not finished is thrown away.
    ///
    /// # Errors
    /// Fails when the terminal is gone, or with [`io::ErrorKind::ResourceBusy`]
    /// when another program is reading there or begins to.
    pub fn ask(
        &mut self,
        text: &str,
        hidden: bool,
        patience: Duration,
        withdrawn: &AtomicBool,
    ) -> io::Result<Option<Zeroizing<String>>> {
        let mut question = Question::open(&self.0, hidden)?;
        (&self.0).write_all(text.as_bytes())?;
        let reason = match question.wait(patience, withdrawn)? {
            Waited::Ready => None,
            Waited::TooLong => Some("\nNo answer came in time.\n"),
            Waited::Withdrawn => Some("\nThe question is no longer needed.\n"),
        };
        if let Some(reason) = reason {
            (&self.0).write_all(reason.as_bytes())?;
            return Ok(None);
        }
        let mut line = Zeroizing::new(vec![0; LONGEST]);
        let length = (&self.0).read(&mut line)?;
        let Some(line) = line[..length].strip_suffix(b"\n") else {
            return Ok(None);
        };
        question.answered = true;
        let line = std::str::from_utf8(line).map_err(io::Error::other)?;
        Ok(Some(Zeroizing::new(line.to_owned())))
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

    /// Terminals of our own, so that the one of the developer is left alone.
    #[cfg(target_os = "linux")]
    mod in_a_terminal {
        use super::*;
        use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
        use std::sync::Arc;
        use std::sync::mpsc::channel;
        use std::thread;

        /// More than any step takes, so that a mistake ends the test.
        const LIMIT: Duration = Duration::from_secs(20);

        /// The side of a terminal where a person sits.
        struct Person {
            keyboard: File,
            path: PathBuf,
        }

        impl Person {
            fn new() -> Self {
                let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
                let keyboard = openpt(flags).unwrap();
                grantpt(&keyboard).unwrap();
                unlockpt(&keyboard).unwrap();
                let name = ptsname(&keyboard, Vec::new()).unwrap();
                Self {
                    keyboard: keyboard.into(),
                    path: name.into_string().unwrap().into(),
                }
            }

            fn terminal(&self) -> Tty {
                Tty::open(&self.path).unwrap()
            }

            fn types(&self, text: &str) {
                (&self.keyboard).write_all(text.as_bytes()).unwrap();
            }

            /// Waits until the terminal shows this.
            fn sees(&self, text: &str) {
                let start = Instant::now();
                let mut shown = Vec::new();
                while !String::from_utf8_lossy(&shown).contains(text) {
                    let mut ready = [PollFd::new(&self.keyboard, PollFlags::IN)];
                    let second = Timespec::try_from(Duration::from_secs(1)).unwrap();
                    if poll(&mut ready, Some(&second)).unwrap() > 0 {
                        let mut part = [0; 256];
                        let length = (&self.keyboard).read(&mut part).unwrap();
                        shown.extend_from_slice(&part[..length]);
                    }
                    let shown = String::from_utf8_lossy(&shown);
                    assert!(start.elapsed() < LIMIT, "no {text:?} in {shown:?}");
                }
            }
        }

        fn change(terminal: &Tty, change: impl FnOnce(&mut Termios)) {
            let mut modes = tcgetattr(&terminal.0).unwrap();
            change(&mut modes);
            tcsetattr(&terminal.0, OptionalActions::Now, &modes).unwrap();
        }

        fn modes(terminal: &Tty) -> (InputModes, LocalModes) {
            let modes = tcgetattr(&terminal.0).unwrap();
            (modes.input_modes, modes.local_modes)
        }

        /// What the next program gets that reads from the terminal.
        fn left_over(terminal: &Tty) -> String {
            // Then unfinished lines can be read too, as in a shell.
            change(terminal, Termios::make_raw);
            let mut rest = [0; 256];
            match (&terminal.0).read(&mut rest) {
                Ok(length) => String::from_utf8_lossy(&rest[..length]).into_owned(),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => String::new(),
                Err(error) => panic!("{error}"),
            }
        }

        type Answer = io::Result<Option<Zeroizing<String>>>;

        /// Asks for a passphrase, and does something once the question is there.
        fn ask(person: &Person, patience: Duration, then: impl FnOnce()) -> Answer {
            ask_until(person, patience, &Arc::default(), then)
        }

        /// The same, but the question can be taken back.
        fn ask_until(
            person: &Person,
            patience: Duration,
            withdrawn: &Arc<AtomicBool>,
            then: impl FnOnce(),
        ) -> Answer {
            let mut terminal = person.terminal();
            let withdrawn = Arc::clone(withdrawn);
            let (sender, answer) = channel();
            thread::spawn(move || {
                sender.send(terminal.ask("Passphrase: ", true, patience, &withdrawn))
            });
            person.sees("Passphrase: ");
            then();
            answer.recv_timeout(LIMIT).unwrap()
        }

        #[test]
        fn unfinished_answer_is_not_left_for_the_next_program() {
            let person = Person::new();
            let terminal = person.terminal();
            let before = modes(&terminal);
            let answer = ask(&person, Duration::from_secs(1), || person.types("secr"));
            assert!(answer.unwrap().is_none());
            assert_eq!(modes(&terminal), before);
            assert_eq!(left_over(&terminal), "");
        }

        #[test]
        fn enter_ends_the_answer_whatever_the_terminal_makes_of_it() {
            let input = InputModes::ICRNL | InputModes::INLCR | InputModes::IGNCR;
            for odd in [InputModes::empty(), InputModes::INLCR, InputModes::IGNCR] {
                let person = Person::new();
                let terminal = person.terminal();
                change(&terminal, |modes| {
                    modes.input_modes = (modes.input_modes - input) | odd;
                });
                let before = modes(&terminal);
                let answer = ask(&person, Duration::from_secs(5), || {
                    person.types("secret\r");
                });
                let answer = answer.unwrap();
                assert_eq!(answer.as_ref().map(|text| text.as_str()), Some("secret"));
                assert_eq!(modes(&terminal), before);
            }
        }

        #[test]
        fn terminal_of_a_line_editor_is_not_asked_in() {
            let person = Person::new();
            let mut terminal = person.terminal();
            assert!(!terminal.is_busy());
            change(&terminal, Termios::make_raw);
            assert!(terminal.is_busy());
            let before = modes(&terminal);
            person.types("ls");
            let answer = terminal.ask(
                "Passphrase: ",
                true,
                Duration::from_secs(1),
                &AtomicBool::new(false),
            );
            assert_eq!(answer.unwrap_err().kind(), io::ErrorKind::ResourceBusy);
            assert_eq!(modes(&terminal), before);
            assert_eq!(left_over(&terminal), "ls");
        }

        #[test]
        fn question_ends_when_a_line_editor_takes_the_terminal_over() {
            let person = Person::new();
            let terminal = person.terminal();
            let answer = ask(&person, LIMIT * 2, || {
                change(&terminal, Termios::make_raw);
            });
            assert_eq!(answer.unwrap_err().kind(), io::ErrorKind::ResourceBusy);
            assert!(terminal.is_busy(), "the modes were changed");
        }

        #[test]
        fn question_that_is_taken_back_leaves_the_terminal_as_it_was() {
            let person = Person::new();
            let terminal = person.terminal();
            let before = modes(&terminal);
            let withdrawn = Arc::new(AtomicBool::new(false));
            let answer = ask_until(&person, LIMIT * 2, &withdrawn, || {
                person.types("secr");
                withdrawn.store(true, Ordering::SeqCst);
            });
            assert!(answer.unwrap().is_none());
            person.sees("no longer needed");
            assert_eq!(modes(&terminal), before);
            assert_eq!(left_over(&terminal), "");
        }

        #[test]
        fn question_ends_when_the_terminal_is_no_longer_kept() {
            let person = Person::new();
            let terminal = person.terminal();
            let before = modes(&terminal);
            let kept = person.terminal().keep().unwrap();
            let answer = ask(&person, LIMIT * 2, || {
                person.types("secr");
                drop(kept);
            });
            assert_eq!(answer.unwrap_err().kind(), io::ErrorKind::ResourceBusy);
            assert_eq!(modes(&terminal), before);
            assert_eq!(left_over(&terminal), "");
        }
    }
}
