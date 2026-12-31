//! A login on a server through which several scripts can run.
//!
//! The server may run a fixed command instead of ours, namely for a key with the
//! option `command=`. That command could do anything, so a login first finds out
//! whether there is one, and runs nothing until then. On Unix, the scripts then
//! use the very same connection.

use crate::session::{Accepted, Client, Outcome, SessionError, TestReport};
use km_platform::tools::background_command;
use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStderr, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

/// How long OpenSSH servers may take to tell what a key may do. They do it right
/// after the login.
const OPTIONS_TIME: Duration = Duration::from_secs(5);

/// Whether the server runs the commands that we send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Commands {
    /// Nothing about the key stands against it.
    Allowed,
    /// The key may run only one command, whatever we ask for.
    Forced,
    /// The server does not tell. Only OpenSSH does.
    Unknown,
}

/// An option for `ssh` with a path in it.
pub(crate) fn path_option(name: &str, path: &Path) -> OsString {
    // Percent signs would start a placeholder.
    let path = path.display().to_string().replace('%', "%%");
    OsString::from(format!("{name}=\"{path}\""))
}

/// Reads the messages of `ssh -v` in the background.
fn follow(stderr: ChildStderr) -> Receiver<String> {
    let (sender, receiver) = channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut line = Vec::new();
        while reader.read_until(b'\n', &mut line).is_ok_and(|n| n > 0) {
            // Reading goes on in any case, since ssh would stop otherwise.
            let _ = sender.send(String::from_utf8_lossy(&line).into_owned());
            line.clear();
        }
    });
    receiver
}

/// What an OpenSSH server says about the key after the login, if this line does.
fn commands_in(line: &str) -> Option<Commands> {
    let text = line.strip_prefix("debug1: Remote: ")?.trim_end();
    if let Some((_, options)) = text.rsplit_once("key options:") {
        let forced = options.split_whitespace().any(|word| word == "command");
        return Some(if forced {
            Commands::Forced
        } else {
            Commands::Allowed
        });
    }
    // Before version 7.8, only restrictions were mentioned.
    text.starts_with("Forced command")
        .then_some(Commands::Forced)
}

/// Whether a key had a part in the login. Without one, there are no options of a
/// key either.
fn used_a_key(log: &str) -> bool {
    let partial = log.contains("Authenticated using \"publickey\" with partial success");
    let last = log
        .lines()
        .rfind(|line| line.starts_with("Authenticated to "));
    partial || last.is_none_or(|line| line.contains("using \"publickey\""))
}

/// Whether `ssh` still runs.
enum Status {
    Running,
    /// The exit code, which is missing if a signal ended it.
    GaveUp(Option<i32>),
}

/// What became of an attempt to log in.
struct Attempt {
    child: Child,
    lines: Receiver<String>,
    log: String,
    /// Running means that the server has let us in.
    status: Status,
}

/// Starts `ssh -v -N`, and waits until the server has let us in or `ssh` gives
/// up. Messages for the user go to standard error if `visible`.
fn attempt(command: &mut Command, visible: bool) -> io::Result<Attempt> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let Some(stderr) = child.stderr.take() else {
        return Err(io::Error::other("ssh has no error output"));
    };
    let mut attempt = Attempt {
        child,
        lines: follow(stderr),
        log: String::new(),
        status: Status::Running,
    };
    while let Ok(line) = attempt.lines.recv() {
        attempt.log.push_str(&line);
        // Servers on the way let us in too, so all messages count.
        if line.starts_with("Authenticated to ")
            && TestReport::parse(None, &attempt.log).outcome == Outcome::Success
        {
            return Ok(attempt);
        }
        if visible && !TestReport::is_debugging(&line) {
            let _ = io::stderr().write_all(line.as_bytes());
        }
    }
    attempt.status = Status::GaveUp(attempt.child.wait()?.code());
    Ok(attempt)
}

/// Logs in and out again, without running anything there. Returns the exit code,
/// if `ssh` gave up, and all messages.
pub(crate) fn try_login(command: &mut Command) -> io::Result<(Option<i32>, String)> {
    let mut attempt = attempt(command, false)?;
    if let Status::GaveUp(code) = attempt.status {
        return Ok((code, attempt.log));
    }
    // This connection would stay open for ever.
    attempt.child.kill()?;
    attempt.child.wait()?;
    Ok((None, attempt.log))
}

/// How a script ended.
#[derive(Debug)]
pub(crate) struct Finished {
    pub(crate) code: Option<i32>,
    pub(crate) output: String,
    /// Messages from OpenSSH or the script.
    pub(crate) messages: String,
}

/// An open connection. Dropping it logs out.
#[derive(Debug)]
pub struct Login {
    process: Child,
    commands: Commands,
    accepted: Accepted,
    /// Starts another `ssh` that runs a command, which has to be added.
    arguments: Vec<OsString>,
    /// Holds the socket through which other processes use the connection.
    directory: Option<tempfile::TempDir>,
}

impl Drop for Login {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Login {
    /// Logs in like the user does. OpenSSH may ask questions on the terminal.
    ///
    /// # Errors
    /// Fails when the host name is not usable or the login fails.
    pub fn open(client: &Client, host: &str) -> Result<Self, SessionError> {
        Self::with(client, host, &[], true)
    }

    /// Logs in with additional options for `ssh`.
    pub(crate) fn with(
        client: &Client,
        host: &str,
        options: &[OsString],
        visible: bool,
    ) -> Result<Self, SessionError> {
        let mut common: Vec<OsString> = vec!["-T".into()];
        for option in options {
            common.extend(["-o".into(), option.clone()]);
        }
        for option in ["RemoteCommand=none", "ClearAllForwardings=yes"] {
            common.extend(["-o".into(), option.into()]);
        }
        // Windows cannot share a connection, so each script gets its own there.
        let directory = if cfg!(unix) {
            let directory = tempfile::Builder::new().prefix("km-").tempdir()?;
            Some(directory)
        } else {
            None
        };
        let mut first = common.clone();
        let mut later = common;
        if let Some(directory) = &directory {
            let socket = path_option("ControlPath", &directory.path().join("s"));
            for option in ["ControlMaster=yes".into(), socket.clone()] {
                first.extend(["-o".into(), option]);
            }
            first.extend(["-o".into(), "ControlPersist=no".into()]);
            // Without the shared connection, ssh would silently log in again, and
            // maybe with another key.
            for option in [
                "ControlMaster=no".into(),
                socket,
                "ProxyCommand=false".into(),
            ] {
                later.extend(["-o".into(), option]);
            }
        } else {
            for arguments in [&mut first, &mut later] {
                arguments.extend(["-o".into(), "ControlPath=none".into()]);
            }
        }
        let target = client.arguments(host)?;
        first.extend(target.iter().cloned());
        later.extend(target);

        // Not a background command, since it may need the terminal.
        let mut command = Command::new("ssh");
        command.args(["-v", "-N"]).args(first);
        let attempt = attempt(&mut command, visible)?;
        if let Status::GaveUp(code) = attempt.status {
            let messages = TestReport::parse(code, &attempt.log).messages;
            return Err(SessionError::Login(messages));
        }
        let commands = if used_a_key(&attempt.log) {
            attempt.wait_for_options()
        } else {
            Commands::Allowed
        };
        Ok(Self {
            process: attempt.child,
            commands,
            accepted: Accepted::parse(&attempt.log),
            arguments: later,
            directory,
        })
    }

    /// Whether the server runs the commands that we send. This does not cover a
    /// `ForceCommand` in the configuration of the server, which it never tells
    /// and which holds for every login to the account.
    #[must_use]
    pub const fn commands(&self) -> Commands {
        self.commands
    }

    /// What the server accepts from keys.
    #[must_use]
    pub const fn accepted(&self) -> &Accepted {
        &self.accepted
    }

    /// Runs a script, which must contain no single quotes.
    ///
    /// # Errors
    /// Fails without starting anything when the key may run only one command.
    pub(crate) fn run(&self, script: &str, input: &str) -> Result<Finished, SessionError> {
        if self.commands == Commands::Forced {
            return Err(SessionError::ForcedCommand);
        }
        let mut command = if self.directory.is_some() {
            background_command("ssh")
        } else {
            // A new login, which may need the terminal.
            Command::new("ssh")
        };
        let mut child = command
            .args(&self.arguments)
            // The remote shell can be of any kind.
            .arg(format!("sh -c '{script}'"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            // If ssh has already failed, its exit status says so.
            let _ = stdin.write_all(input.as_bytes());
        }
        let output = child.wait_with_output()?;
        Ok(Finished {
            code: output.status.code(),
            output: String::from_utf8_lossy(&output.stdout).into_owned(),
            messages: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        })
    }
}

impl Attempt {
    fn wait_for_options(&self) -> Commands {
        let end = Instant::now() + OPTIONS_TIME;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    if let Some(commands) = commands_in(&line) {
                        return commands;
                    }
                }
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {
                    return Commands::Unknown;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_of_the_key_tell_whether_commands_run() {
        let options = |text: &str| commands_in(&format!("debug1: Remote: {text}\r\n"));
        let place = "/home/a command/.ssh/authorized_keys:3: key options:";
        assert_eq!(
            options(&format!("{place} agent-forwarding pty")),
            Some(Commands::Allowed)
        );
        for forced in [
            format!("{place} agent-forwarding command user-rc"),
            "cert: key options: command".to_owned(),
            "Forced command.".to_owned(),
        ] {
            assert_eq!(options(&forced), Some(Commands::Forced), "{forced}");
        }
        assert_eq!(options("Pty allocation disabled."), None);
        assert_eq!(commands_in("key options: pty"), None);
    }

    #[test]
    fn only_keys_have_options() {
        let line =
            |method: &str| format!("Authenticated to a ([192.0.2.1]:22) using \"{method}\".\n");
        assert!(used_a_key(&line("publickey")));
        assert!(!used_a_key(&line("password")));
        assert!(!used_a_key(&(line("publickey") + &line("password"))));
        let partial = "Authenticated using \"publickey\" with partial success.\n";
        assert!(used_a_key(&(partial.to_owned() + &line("password"))));
    }
}
