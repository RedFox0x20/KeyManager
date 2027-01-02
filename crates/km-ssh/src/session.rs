//! Connects to hosts with the system's OpenSSH.

use crate::config::{InvalidHost, InvalidUser, check_host_name, check_user_name};
use crate::login::{Login, try_login};
use km_platform::command::{Logged as _, Script};
use km_platform::tools::background_command;
use std::ffi::OsString;
use std::io::{self, Write as _};
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// Adds the key on standard input to the account's authorized keys once.
const INSTALL_KEY: Script = km_platform::script!("install-key.sh");

/// Whether one of our scripts came to its end. A server that runs something else
/// can end without an error, but does not print this.
pub(crate) fn is_complete(output: &str) -> bool {
    output.lines().any(|line| line == "keymanager-end")
}

/// A connection could not be made.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// The host name is not usable.
    #[error(transparent)]
    Host(#[from] InvalidHost),
    /// The user name is not usable.
    #[error(transparent)]
    User(#[from] InvalidUser),
    /// OpenSSH refuses its configuration.
    #[error("OpenSSH cannot use its configuration: {0}")]
    Settings(String),
    /// OpenSSH could not be started.
    #[error("cannot run ssh: {0}")]
    Start(#[from] io::Error),
    /// The login failed. OpenSSH may have shown its messages already.
    #[error("the login failed{}", explanation(.0))]
    Login(String),
    /// The user has given up.
    #[error("the login was stopped")]
    Stopped,
    /// The key that logged in may run only one command.
    #[error(
        "the key that logs in there may run only one command, so nothing was sent to the server"
    )]
    ForcedCommand,
    /// The remote command failed.
    #[error("installing the key failed{}", explanation(.0))]
    Install(String),
    /// The host has no key of its own that could be used here.
    #[error("getting a key from the server failed{}", explanation(.0))]
    HostKey(String),
    /// The SSH configuration on the host stays as it was.
    #[error("changing ~/.ssh/config on the server failed{}", explanation(.0))]
    Config(String),
    /// The name for a new key on the host belongs to a file that is no usable key.
    #[error(
        "~/.ssh/{0} exists on the server already, and is not a key of its own; choose another name"
    )]
    Taken(String),
}

fn explanation(messages: &str) -> String {
    if messages.is_empty() {
        String::new()
    } else {
        format!(": {messages}")
    }
}

/// Where OpenSSH asks the user.
#[derive(Debug, Clone)]
pub enum Asking {
    /// In the terminal of this process.
    Terminal,
    /// Through a program, which gets the question as its argument and prints the answer.
    Program {
        /// The program to start.
        program: PathBuf,
        /// More variables for its environment.
        variables: Vec<(OsString, OsString)>,
    },
}

impl Asking {
    /// Prepares `ssh` so that it asks there.
    pub(crate) fn command(&self) -> Command {
        match self {
            // Not a background command, since it may need the terminal.
            Self::Terminal => Command::new("ssh"),
            Self::Program { .. } => {
                let mut command = background_command("ssh");
                self.prepare(&mut command);
                command
            }
        }
    }

    /// Lets OpenSSH ask through the program, if there is one.
    fn prepare(&self, command: &mut Command) {
        if let Self::Program { program, variables } = self {
            command
                .env("SSH_ASKPASS", program)
                .env("SSH_ASKPASS_REQUIRE", "force")
                .envs(variables.iter().map(|(name, value)| (name, value)));
        }
    }
}

/// Starts OpenSSH with the right configuration.
#[derive(Debug, Clone, Default)]
pub struct Client {
    config: Option<PathBuf>,
    port: Option<u16>,
    user: Option<String>,
}

/// Asks OpenSSH which settings it would use, with the arguments for a connection. The
/// error is for the user.
pub(crate) fn effective_settings(arguments: Vec<OsString>) -> Result<String, String> {
    let output = background_command("ssh")
        .arg("-G")
        .args(arguments)
        .stdin(Stdio::null())
        .logged()
        .discovery()
        .output()
        .map_err(|error| SessionError::Start(error).to_string())?;
    if !output.status.success() {
        let messages = String::from_utf8_lossy(&output.stderr);
        let lines = messages.lines().map(str::trim);
        let lines: Vec<_> = lines.filter(|line| !line.is_empty()).collect();
        return Err(if lines.is_empty() {
            format!("ssh failed ({})", output.status)
        } else {
            lines.join("; ")
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

impl Client {
    /// Uses the configuration OpenSSH finds itself.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Uses only the given configuration file.
    ///
    /// OpenSSH looks for its files in the home directory of the account and
    /// ignores `HOME`, so a relocated directory has to be named explicitly.
    pub fn with_config(path: impl Into<PathBuf>) -> Self {
        Self {
            config: Some(path.into()),
            ..Self::default()
        }
    }

    /// Connects to this port instead of the one in the configuration.
    #[must_use]
    pub const fn with_port(mut self, port: Option<u16>) -> Self {
        self.port = port;
        self
    }

    /// Logs in as this user instead of the one in the configuration or before the `@`.
    #[must_use]
    pub fn with_user(mut self, user: Option<String>) -> Self {
        self.user = user;
        self
    }

    pub(crate) fn arguments(&self, host: &str) -> Result<Vec<OsString>, SessionError> {
        check_host_name(host)?;
        let mut arguments = Vec::new();
        if let Some(config) = &self.config {
            arguments.extend(["-F".into(), config.into()]);
        }
        if let Some(port) = self.port {
            arguments.extend(["-p".into(), port.to_string().into()]);
        }
        if let Some(user) = &self.user {
            check_user_name(user)?;
            arguments.extend(["-l".into(), user.into()]);
        }
        arguments.extend(["--".into(), host.into()]);
        Ok(arguments)
    }

    /// Prepares an interactive session.
    ///
    /// # Errors
    /// Fails when the host name or the user name is not usable.
    pub fn connect(&self, host: &str) -> Result<Command, SessionError> {
        let mut command = Command::new("ssh");
        command.args(self.arguments(host)?);
        Ok(command)
    }

    /// Prepares an interactive session for a user who wants to log in with a password. It
    /// is tried before the keys, since a server ends the login after too many of them.
    ///
    /// # Errors
    /// As for [`Self::connect`].
    pub fn connect_with_password(
        &self,
        host: &str,
        place: &Asking,
    ) -> Result<Command, SessionError> {
        let mut command = Command::new("ssh");
        place.prepare(&mut command);
        let order = "PreferredAuthentications=password,keyboard-interactive,publickey,\
                     hostbased,gssapi-with-mic";
        command.args(["-o", order, "-o", "PasswordAuthentication=yes"]);
        command.args(self.arguments(host)?);
        Ok(command)
    }

    /// Tries to log in without asking any questions.
    ///
    /// Runs no command there, since a key that may run only one command would run
    /// that one, with all its effects. Takes until the server answers, so call it
    /// outside the user interface.
    ///
    /// # Errors
    /// Fails when the host name is not usable or OpenSSH cannot be started.
    pub fn test(&self, host: &str) -> Result<TestReport, SessionError> {
        let command = background_command("ssh");
        self.test_with(command, host, &["BatchMode=yes"], |_| {})
    }

    /// Tries to log in once more after [`Self::test`] found that the server accepts a key
    /// that is locked. Now the user is asked for its passphrase, and may have to touch a
    /// security key.
    ///
    /// Only keys count, so nobody is asked for a password of the server.
    ///
    /// # Errors
    /// As for [`Self::test`].
    pub fn test_asking(&self, host: &str, place: &Asking) -> Result<TestReport, SessionError> {
        let only_keys = ["BatchMode=no", "PreferredAuthentications=publickey"];
        self.test_with(place.command(), host, &only_keys, |text| {
            if matches!(place, Asking::Terminal) {
                let _ = io::stderr().write_all(text.as_bytes());
            }
        })
    }

    fn test_with(
        &self,
        mut command: Command,
        host: &str,
        options: &[&str],
        show: impl FnMut(&str),
    ) -> Result<TestReport, SessionError> {
        command.args(["-v", "-T", "-N"]);
        for option in options.iter().copied().chain([
            "ConnectTimeout=10",
            // An open connection would make every test succeed.
            "ControlMaster=no",
            "ControlPath=none",
            "ClearAllForwardings=yes",
            "RemoteCommand=none",
        ]) {
            command.args(["-o", option]);
        }
        command.args(self.arguments(host)?);
        let (code, log) = try_login(&mut command, show)?;
        Ok(TestReport::parse(code, &log))
    }
}

impl Login {
    /// Adds a public key to the authorized keys of the account.
    ///
    /// # Errors
    /// Fails when the server does not run the script that does this.
    pub fn install_key(&self, public_key: &str) -> Result<(), SessionError> {
        let result = self.run(INSTALL_KEY, &format!("{}\n", public_key.trim()))?;
        if result.code == Some(0) && is_complete(&result.output) {
            return Ok(());
        }
        Err(SessionError::Install(if result.messages.is_empty() {
            "the server did not run the command that was sent".to_owned()
        } else {
            result.messages
        }))
    }
}

/// Outcome of a connection test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Logging in with a key works.
    Success,
    /// The server's key has not been accepted yet, or has changed.
    HostKeyProblem,
    /// The server accepts a key, but the login did not go on without a question, such as
    /// the one for the passphrase of the key.
    NeedsAnswer,
    /// The server accepts none of the available keys.
    AuthenticationFailed,
    /// The server could not be reached.
    Unreachable,
}

/// Why OpenSSH does not accept the key of a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyIssue {
    /// OpenSSH does not know the server yet.
    New,
    /// It knows the server with another key. Either somebody replaced the key, or
    /// this is another server.
    Changed,
    /// The key was revoked, so nobody should use it any more.
    Revoked,
    /// The problem is not with this server, but with one on the way to it.
    OnTheWay,
}

impl HostKeyIssue {
    /// Finds the reason in the messages of a connection that failed because of it.
    fn parse(log: &str) -> Self {
        // This connection breaks after the one through which it goes. OpenSSH does
        // not know an address then.
        let after = log.rsplit("Host key verification failed").next();
        if after.is_some_and(|text| text.contains("UNKNOWN port 65535")) {
            Self::OnTheWay
        } else if log.contains("REVOKED HOST KEY DETECTED") || log.contains(" revoked by file ") {
            Self::Revoked
        } else if log.contains("REMOTE HOST IDENTIFICATION HAS CHANGED") {
            Self::Changed
        } else {
            // OpenSSH says nothing about it when it may not ask.
            Self::New
        }
    }
}

/// What a connection test found out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestReport {
    /// Whether logging in works.
    pub outcome: Outcome,
    /// The key exchange method both sides agreed on.
    pub key_exchange: Option<String>,
    /// Messages from OpenSSH, without its debugging output.
    pub messages: String,
    /// What the server accepts from keys.
    pub accepted: Accepted,
    /// More about [`Outcome::HostKeyProblem`]. For a changed key, see
    /// [`Client::known_host`].
    pub host_key_issue: Option<HostKeyIssue>,
    /// SHA-256 fingerprint of the key that the server has, or the last one on the
    /// way to it.
    pub host_key: Option<String>,
}

/// The kinds of signatures that a server accepts from keys. Many servers tell, and
/// so does every current OpenSSH.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Accepted(Option<Vec<String>>);

impl Accepted {
    /// Reads the messages of `ssh -v`.
    pub(crate) fn parse(log: &str) -> Self {
        // Servers on the way come first, and what they accept does not matter.
        let start = log.rfind("debug1: Remote protocol version ").unwrap_or(0);
        let list = log[start..].lines().rev().find_map(|line| {
            let text = line.strip_prefix("debug1: kex_ext_info")?;
            let (_, list) = text.split_once("server-sig-algs=<")?;
            list.trim_end().strip_suffix('>')
        });
        Self(list.map(|list| list.split(',').map(str::to_owned).collect()))
    }

    /// Whether the server accepts keys of the same kind as this public key. `None`
    /// if it did not tell.
    #[must_use]
    pub fn accepts(&self, public_key: &str) -> Option<bool> {
        let kind = public_key.split_whitespace().next()?;
        let list = self.0.as_ref()?;
        Some(list.iter().any(|algorithm| match kind {
            // The name for signatures with SHA-1, which hardly any server accepts.
            "ssh-rsa" => algorithm.starts_with("rsa-sha2-") || algorithm == kind,
            _ => algorithm == kind,
        }))
    }
}

/// Whether the last server in the messages of `ssh -v` agreed to a key, and then did not
/// let us in. It agrees before the key has to sign anything.
fn accepts_a_key(log: &str) -> bool {
    // Servers on the way come first.
    let start = log.rfind("debug1: Remote protocol version ");
    let lines = log[start.unwrap_or_default()..].lines();
    let has = |text: &str| lines.clone().any(|line| line.starts_with(text));
    has("debug1: Server accepts key: ") && !has("Authenticated to ")
}

impl TestReport {
    /// Whether the connection is protected against quantum computers.
    #[must_use]
    pub fn is_quantum_safe(&self) -> Option<bool> {
        self.key_exchange
            .as_ref()
            .map(|kex| kex.contains("mlkem") || kex.contains("sntrup"))
    }

    /// Whether `ssh -v` prints a line only because of `-v`.
    pub(crate) fn is_debugging(line: &str) -> bool {
        let starts = [
            "debug1:",
            "OpenSSH_",
            "Authenticated to ",
            "Transferred:",
            "Bytes per second:",
        ];
        starts.iter().any(|start| line.starts_with(start))
    }

    /// `code` is the exit code of OpenSSH, which is 255 for its own errors and
    /// otherwise the one of the remote command.
    pub(crate) fn parse(code: Option<i32>, log: &str) -> Self {
        let find = |text: &str| log.contains(text);
        let count = |text: &str| log.lines().filter(|line| line.starts_with(text)).count();
        // Some servers, such as GitHub, accept the key but run no commands, and
        // may just hang up. On the way there, every jump host needs a login too.
        let logged_in = count("Authenticated to ") > count("debug1: Executing proxy command:");
        let outcome = if code.is_some_and(|code| code != 255) || logged_in {
            Outcome::Success
        } else if find("Host key verification failed") {
            Outcome::HostKeyProblem
        } else if accepts_a_key(log) {
            // Some servers hang up if an answer takes too long.
            Outcome::NeedsAnswer
        } else if find("Permission denied") || find("Too many authentication failures") {
            Outcome::AuthenticationFailed
        } else {
            Outcome::Unreachable
        };
        Self {
            outcome,
            key_exchange: log
                .lines()
                .find_map(|line| line.strip_prefix("debug1: kex: algorithm: "))
                .map(|name| name.trim().to_owned()),
            messages: log
                .lines()
                .filter(|line| !Self::is_debugging(line))
                .collect::<Vec<_>>()
                .join("\n"),
            accepted: Accepted::parse(log),
            host_key_issue: (outcome == Outcome::HostKeyProblem).then(|| HostKeyIssue::parse(log)),
            host_key: log
                .lines()
                .filter_map(|line| line.strip_prefix("debug1: Server host "))
                .next_back()
                .and_then(|line| line.split_whitespace().find(|w| w.starts_with("SHA256:")))
                .map(str::to_owned),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_rejects_a_host_that_looks_like_an_option() {
        assert!(
            Client::new()
                .connect("-oProxyCommand=touch /tmp/x")
                .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn install_script_adds_a_key_only_once() {
        let folder = tempfile::tempdir().unwrap();
        let home = folder.path().join("a home");
        let file = home.join(".ssh/authorized_keys");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::write(&file, "ssh-ed25519 AAAA no-line-break").unwrap();
        for _ in 0..2 {
            let mut child = Command::new("sh")
                .args(["-c", INSTALL_KEY.text])
                .env("HOME", &home)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(b"ssh-ed25519 BBBB new\n").unwrap();
            drop(stdin);
            assert!(child.wait().unwrap().success());
        }
        let expected = "ssh-ed25519 AAAA no-line-break\nssh-ed25519 BBBB new\n";
        assert_eq!(std::fs::read_to_string(file).unwrap(), expected);
    }

    #[test]
    fn report_recognises_a_post_quantum_key_exchange() {
        let log = "debug1: kex: algorithm: mlkem768x25519-sha256\r\n";
        let report = TestReport::parse(Some(0), log);
        assert_eq!(report.is_quantum_safe(), Some(true));
    }

    #[test]
    fn server_tells_which_keys_it_accepts() {
        // From OpenSSH 10.6, shortened.
        let server = |list: &str| {
            format!(
                "debug1: Remote protocol version 2.0, remote software version OpenSSH_10.6\r\n\
                 debug1: kex_ext_info_client_parse: server-sig-algs=<{list}>\r\n\
                 debug1: kex_ext_info_check_ver: ping@openssh.com=<0>\r\n"
            )
        };
        let accepts = |log: &str, key: &str| Accepted::parse(log).accepts(key);
        let new = "ssh-mldsa44-ed25519 AAAA me";
        let old = server("ssh-ed25519,rsa-sha2-512,ssh-mldsa44-ed25519@openssh.com");
        assert_eq!(accepts(&old, "ssh-ed25519 AAAA"), Some(true));
        assert_eq!(accepts(&old, "ssh-rsa AAAA"), Some(true));
        assert_eq!(accepts(&old, new), Some(false));
        let current = server("ssh-ed25519,ssh-mldsa44-ed25519");
        assert_eq!(accepts(&current, new), Some(true));
        assert_eq!(accepts(&current, "ssh-rsa AAAA"), Some(false));

        // Only the last server matters, also if it does not tell.
        assert_eq!(accepts(&format!("{old}{current}"), new), Some(true));
        let silent = "debug1: Remote protocol version 2.0, remote software version Go\r\n";
        assert_eq!(accepts(&format!("{old}{silent}"), new), None);
        assert_eq!(accepts("", new), None);
        // A greeting of the server is no message of ours.
        assert_eq!(accepts("server-sig-algs=<ssh-ed25519>\r\n", new), None);
    }

    #[test]
    fn report_recognises_an_unknown_host_key() {
        let report = TestReport::parse(Some(255), "Host key verification failed.\n");
        assert_eq!(report.outcome, Outcome::HostKeyProblem);
    }

    #[test]
    fn report_counts_a_login_without_a_shell_as_success() {
        let outcome = |code, log: &str| TestReport::parse(Some(code), log).outcome;
        let login = "Authenticated to git.example.org ([192.0.2.1]:22) using \"publickey\".\n";
        assert_eq!(outcome(1, login), Outcome::Success);
        assert_eq!(outcome(255, login), Outcome::Success);
        assert_eq!(outcome(255, ""), Outcome::Unreachable);
    }

    #[test]
    fn report_tells_a_locked_key_from_one_that_is_not_accepted() {
        let outcome = |log: &str| TestReport::parse(Some(255), log).outcome;
        let server = "debug1: Remote protocol version 2.0, remote software version x\n";
        let accepted = "debug1: Server accepts key: /k/id ED25519 SHA256:aaa explicit\n";
        let denied = "git@example.org: Permission denied (publickey).\n";
        assert_eq!(
            outcome(&[server, accepted, denied].concat()),
            Outcome::NeedsAnswer
        );
        assert_eq!(
            outcome(&[server, denied].concat()),
            Outcome::AuthenticationFailed
        );
        // Only a server on the way accepted a key.
        assert_eq!(
            outcome(&[server, accepted, server, denied].concat()),
            Outcome::AuthenticationFailed
        );
        assert_eq!(
            outcome(&[server, accepted, "Connection closed.\n"].concat()),
            Outcome::NeedsAnswer
        );
        // The server on the way let us in, and the target cannot be reached.
        let way = "debug1: Executing proxy command: exec ssh -v -W '[target]:22' jump\n";
        let jump = "Authenticated to jump ([192.0.2.1]:22) using \"publickey\".\n";
        assert_eq!(
            outcome(&[way, server, accepted, jump].concat()),
            Outcome::Unreachable
        );
    }

    #[test]
    fn report_does_not_mistake_the_jump_host_for_the_target() {
        let log = "debug1: Executing proxy command: exec ssh -v -W '[target]:22' jump\n\
                   Authenticated to jump ([192.0.2.1]:22) using \"publickey\".\n";
        let outcome = |rest: &str| TestReport::parse(Some(255), &format!("{log}{rest}")).outcome;
        assert_eq!(outcome(""), Outcome::Unreachable);
        assert_eq!(
            outcome("me@target: Permission denied (publickey).\n"),
            Outcome::AuthenticationFailed
        );
        let target = "Authenticated to target (via proxy) using \"publickey\".\n";
        assert_eq!(outcome(target), Outcome::Success);
    }
}
