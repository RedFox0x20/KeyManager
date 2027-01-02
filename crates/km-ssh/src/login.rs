//! A login on a server through which several scripts can run.
//!
//! The server may run a fixed command instead of ours, namely for a key with the
//! option `command=`. That command could do anything, so a login first finds out
//! whether there is one, and runs nothing until then. On Unix, the scripts then
//! use the very same connection.

use crate::rotation::accepted_key;
use crate::session::{Accepted, Asking, Client, Outcome, SessionError, TestReport};
use km_platform::command::{Input, Logged as _, Purpose, Script};
use km_platform::fs::private_temp_dir;
use km_platform::tools::background_command;
use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStderr, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

/// How long OpenSSH servers may take to tell what a key may do. They do it right
/// after the login.
const OPTIONS_TIME: Duration = Duration::from_secs(5);

/// How long a server may stay silent before the user hears why nothing happens.
/// `ssh` itself only gives up when the system does, often after two minutes.
const PATIENCE: Duration = Duration::from_secs(4);
/// How often to look whether the user has given up.
const LOOK: Duration = Duration::from_millis(50);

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

/// The address and port to which `ssh` opens a connection, if this line says so.
fn place_in(line: &str) -> Option<String> {
    let text = line.strip_prefix("debug1: Connecting to ")?.trim_end();
    let (host, port) = text.strip_suffix('.')?.rsplit_once(" port ")?;
    let address = host.split_once(" [").and_then(|(_, a)| a.strip_suffix(']'));
    Some(format!("{}, port {port},", address.unwrap_or(host)))
}

/// Starts `ssh -v -N`, and waits until the server has let us in or `ssh` gives
/// up. `show` gets the messages for the user, also one about a server that does
/// not answer within `patience`. Once `stop` is set, `ssh` is ended, which counts as
/// giving up.
fn attempt(
    command: &mut Command,
    patience: Duration,
    stop: &AtomicBool,
    mut show: impl FnMut(&str),
) -> io::Result<Attempt> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .logged()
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
    // Set while `ssh` waits for an answer to its attempt to connect.
    let mut silent: Option<(String, Instant)> = None;
    loop {
        if stop.load(Ordering::SeqCst) {
            attempt.child.kill()?;
            break;
        }
        let line = match attempt.lines.recv_timeout(LOOK) {
            Ok(line) => line,
            Err(RecvTimeoutError::Timeout) => {
                if let Some((place, _)) = silent.take_if(|(_, since)| since.elapsed() >= patience) {
                    show(&format!(
                        "{place} does not answer. Still trying; Ctrl+C stops. Is the computer on, \
                         and does it allow SSH logins, also in its firewall?\n"
                    ));
                }
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => break,
        };
        silent = place_in(&line).map(|place| (place, Instant::now()));
        attempt.log.push_str(&line);
        // Servers on the way let us in too, so all messages count.
        if line.starts_with("Authenticated to ")
            && TestReport::parse(None, &attempt.log).outcome == Outcome::Success
        {
            return Ok(attempt);
        }
        if !TestReport::is_debugging(&line) {
            show(&line);
        }
    }
    attempt.status = Status::GaveUp(attempt.child.wait()?.code());
    Ok(attempt)
}

/// Logs in and out again, without running anything there. Returns the exit code,
/// if `ssh` gave up, and all messages. `show` gets those for the user.
pub(crate) fn try_login(
    command: &mut Command,
    show: impl FnMut(&str),
) -> io::Result<(Option<i32>, String)> {
    let mut attempt = attempt(command, PATIENCE, &AtomicBool::new(false), show)?;
    if let Status::GaveUp(code) = attempt.status {
        return Ok((code, attempt.log));
    }
    // This connection would stay open for ever.
    attempt.child.kill()?;
    attempt.child.wait()?;
    Ok((None, attempt.log))
}

/// The command that runs a script of this length on a server. The script comes first
/// on standard input, and then what the script itself reads.
///
/// The login shell there can be of any kind, and some refuse a text of several lines.
/// This line means the same to all of them. `dd` takes no byte more than it should.
fn run_from_input(length: usize) -> String {
    format!("sh -c 'eval \"$(dd bs=1 count={length} 2>/dev/null)\"'")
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
    /// Fingerprint of the key that logged in, if it was one.
    used_key: Option<String>,
    /// Where OpenSSH asks if it has to log in again.
    asking: Asking,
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
        let stop = AtomicBool::new(false);
        Self::with(client, host, &[], &Asking::Terminal, &stop, true)
    }

    /// Logs in from the background. OpenSSH asks its questions in this `place`. Setting
    /// `stop` ends the attempt.
    ///
    /// # Errors
    /// As for [`Self::open`], and if it was stopped.
    pub fn asking(
        client: &Client,
        host: &str,
        place: &Asking,
        stop: &AtomicBool,
    ) -> Result<Self, SessionError> {
        // Nobody could press Ctrl+C if the server goes away later.
        let options = ["ServerAliveInterval=15".into()];
        let login = Self::with(client, host, &options, place, stop, false);
        if stop.load(Ordering::SeqCst) {
            return Err(SessionError::Stopped);
        }
        login
    }

    /// Logs in with additional options for `ssh`.
    pub(crate) fn with(
        client: &Client,
        host: &str,
        options: &[OsString],
        place: &Asking,
        stop: &AtomicBool,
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
            Some(private_temp_dir("km-")?)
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

        let mut command = place.command();
        command.args(["-v", "-N"]).args(first);
        let attempt = attempt(&mut command, PATIENCE, stop, |text| {
            if visible {
                let _ = io::stderr().write_all(text.as_bytes());
            }
        })?;
        if let Status::GaveUp(code) = attempt.status {
            let messages = TestReport::parse(code, &attempt.log).messages;
            return Err(SessionError::Login(messages));
        }
        let is_by_key = used_a_key(&attempt.log);
        let used_key = accepted_key(&attempt.log)
            .filter(|_| is_by_key)
            .map(str::to_owned);
        let commands = if is_by_key {
            attempt.wait_for_options()
        } else {
            Commands::Allowed
        };
        Ok(Self {
            process: attempt.child,
            commands,
            accepted: Accepted::parse(&attempt.log),
            used_key,
            asking: place.clone(),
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

    /// Fingerprint of the key that logged in, if it was one.
    pub(crate) fn used_key(&self) -> Option<&str> {
        self.used_key.as_deref()
    }

    /// Runs a script for the shell `sh`, which gets this input.
    ///
    /// # Errors
    /// Fails without starting anything when the key may run only one command.
    pub(crate) fn run(&self, script: Script, input: &str) -> Result<Finished, SessionError> {
        self.run_for(Purpose::Action, script, input)
    }

    /// Like [`Self::run`], for a script that changes nothing on the server.
    ///
    /// # Errors
    /// As for [`Self::run`].
    pub(crate) fn look(&self, script: Script, input: &str) -> Result<Finished, SessionError> {
        self.run_for(Purpose::Discovery, script, input)
    }

    fn run_for(
        &self,
        purpose: Purpose,
        script: Script,
        input: &str,
    ) -> Result<Finished, SessionError> {
        if self.commands == Commands::Forced {
            return Err(SessionError::ForcedCommand);
        }
        let mut command = if self.directory.is_some() {
            background_command("ssh")
        } else {
            // A new login, which may have questions.
            self.asking.command()
        };
        let mut child = command
            .args(&self.arguments)
            .arg(run_from_input(script.text.len()))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .logged()
            .purpose(purpose)
            .input(Input::script(script, input.as_bytes()))
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            // If ssh has already failed, its exit status says so.
            let _ = stdin
                .write_all(script.text.as_bytes())
                .and_then(|()| stdin.write_all(input.as_bytes()));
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

    /// What the user sees of a program that prints this instead of `ssh`.
    #[cfg(unix)]
    fn shown(script: &str) -> String {
        let mut text = String::new();
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        let patience = Duration::from_millis(300);
        let stop = AtomicBool::new(false);
        attempt(&mut command, patience, &stop, |message| {
            text.push_str(message);
        })
        .unwrap();
        text
    }

    #[test]
    #[cfg(unix)]
    fn user_hears_of_a_server_that_does_not_answer() {
        let connecting = "echo 'debug1: Connecting to a [192.0.2.1] port 22.' >&2";
        let text = shown(&format!(
            "{connecting}; sleep 1; echo 'timed out' >&2; exit 255"
        ));
        let hint = "192.0.2.1, port 22, does not answer.";
        assert_eq!(text.matches(hint).count(), 1, "{text}");
        assert!(text.ends_with("timed out\n"), "{text}");
    }

    #[test]
    #[cfg(unix)]
    fn waiting_for_the_user_is_not_blamed_on_the_server() {
        let connected = "echo 'debug1: Connecting to a [192.0.2.1] port 22.' >&2; \
                         echo 'debug1: Connection established.' >&2";
        assert_eq!(shown(&format!("{connected}; sleep 1; exit 255")), "");
    }

    #[test]
    #[cfg(unix)]
    fn attempt_ends_when_the_user_gives_up() {
        let stop = AtomicBool::new(false);
        let mut command = Command::new("sh");
        command.args(["-c", "echo ready >&2; exec sleep 60"]);
        let start = Instant::now();
        let ready = |_: &str| stop.store(true, Ordering::SeqCst);
        let attempt = attempt(&mut command, PATIENCE, &stop, ready).unwrap();
        assert!(matches!(attempt.status, Status::GaveUp(None)));
        assert!(start.elapsed() < Duration::from_secs(30));
    }

    #[test]
    #[cfg(unix)]
    fn script_and_its_input_arrive_as_they_are() {
        let script = "#!/bin/sh\n# It's \"more\" than $one `line`, caf\u{e9}.\n\
                      while IFS= read -r line; do\n    printf '<%s>\\n' \"$line\"\ndone\nexit 7\n";
        let mut child = Command::new("sh")
            .args(["-c", &run_from_input(script.len())])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let input = "first 'line'\n\n  $HOME \\ \"x\"\n";
        write!(stdin, "{script}{input}").unwrap();
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(7));
        let text = String::from_utf8(output.stdout).unwrap();
        assert_eq!(text, "<first 'line'>\n<>\n<  $HOME \\ \"x\">\n");
    }

    #[test]
    fn address_is_found_in_the_messages_of_ssh() {
        let place = |text: &str| place_in(&format!("debug1: {text}\r\n"));
        let found = place("Connecting to a.example [2001:db8::1] port 2222.");
        assert_eq!(found.as_deref(), Some("2001:db8::1, port 2222,"));
        let found = place("Connecting to a.example port 22.");
        assert_eq!(found.as_deref(), Some("a.example, port 22,"));
        assert_eq!(place("Connection established."), None);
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
