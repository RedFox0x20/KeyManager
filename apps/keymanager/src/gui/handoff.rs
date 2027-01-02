//! Gives a password that the user typed here to OpenSSH, which runs in a terminal.
//!
//! The terminal belongs to another program, so the password cannot be passed on directly.
//! Arguments and variables are visible to others, and a file could stay behind. Instead,
//! OpenSSH starts us again for its question, and we fetch the password through a socket in a
//! private folder, see [`crate::prompt::window`]. That works once and only for a short time.

use crate::prompt::Prompt;
use crate::prompt::window::{ANSWERED, LONGEST};
use km_platform::fs::private_temp_dir;
use secrecy::{ExposeSecret as _, SecretString};
use std::io::{self, BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// How long the password can be fetched. Before OpenSSH asks for it, the user may have to
/// look at the key of a new server.
pub const PATIENCE: Duration = Duration::from_secs(120);

/// How often to look for somebody who fetches the password.
const LOOK: Duration = Duration::from_millis(50);

/// How long the other side may take to say what it wants.
const SLOWEST: Duration = Duration::from_secs(5);

/// A password that waits to be fetched. Dropping this erases it.
pub struct Handoff {
    socket: PathBuf,
    is_closed: Arc<AtomicBool>,
    waiting: JoinHandle<()>,
    _folder: tempfile::TempDir,
}

impl Handoff {
    pub fn new(password: SecretString, patience: Duration) -> io::Result<Self> {
        let folder = private_temp_dir("km-")?;
        let socket = folder.path().join("p");
        let listener = UnixListener::bind(&socket)?;
        listener.set_nonblocking(true)?;
        let is_closed = Arc::new(AtomicBool::new(false));
        let closed = Arc::clone(&is_closed);
        let waiting = std::thread::spawn(move || {
            let end = Instant::now() + patience;
            while !closed.load(Ordering::SeqCst) && Instant::now() < end {
                match listener.accept() {
                    Ok((stream, _)) if give(&stream, &password).is_ok() => break,
                    // Somebody else, or nobody yet.
                    _ => std::thread::sleep(LOOK),
                }
            }
        });
        Ok(Self {
            socket,
            is_closed,
            waiting,
            _folder: folder,
        })
    }

    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// Whether the password was fetched, or nobody came in time.
    pub fn is_over(&self) -> bool {
        self.waiting.is_finished()
    }
}

impl Drop for Handoff {
    fn drop(&mut self) {
        self.is_closed.store(true, Ordering::SeqCst);
    }
}

fn give(mut stream: &UnixStream, password: &SecretString) -> io::Result<()> {
    // On macOS, it does not wait either, like the listener.
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(SLOWEST))?;
    let mut line = String::new();
    let mut reader = BufReader::new(stream.try_clone()?).take(LONGEST.into());
    reader.read_line(&mut line)?;
    if !matches!(serde_json::from_str(&line)?, Prompt::Server(_)) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let password = password.expose_secret().as_bytes();
    let mut reply = Zeroizing::new(Vec::with_capacity(password.len() + 1));
    reply.push(ANSWERED);
    reply.extend_from_slice(password);
    stream.write_all(&reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prompt::{ServerQuestion, window};

    fn question() -> Prompt {
        Prompt::Server(ServerQuestion {
            question: "me@web's password:".to_owned(),
            again: false,
        })
    }

    fn wait_for_end(handoff: &Handoff) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !handoff.is_over() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn password_is_handed_out_once_and_only_for_a_question_of_the_server() {
        let handoff = Handoff::new("s3cret ä".into(), PATIENCE).unwrap();
        let socket = handoff.socket().to_owned();
        assert!(window::ask(&socket, &Prompt::Touch(String::new())).is_err());
        let answer = window::ask(&socket, &question()).unwrap().unwrap();
        assert_eq!(answer.as_slice(), "s3cret ä".as_bytes());
        wait_for_end(&handoff);
        assert!(window::ask(&socket, &question()).is_err());
        drop(handoff);
        assert!(!socket.exists());
    }

    #[test]
    fn password_is_gone_after_a_while() {
        let handoff = Handoff::new("s3cret".into(), Duration::ZERO).unwrap();
        wait_for_end(&handoff);
        assert!(window::ask(handoff.socket(), &question()).is_err());
    }
}
