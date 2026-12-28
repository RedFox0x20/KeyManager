//! Connects to hosts with the system's OpenSSH.

use crate::config::{InvalidHost, check_host_name};
use km_platform::tools::background_command;
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// Adds the key on standard input to the account's authorized keys once.
///
/// Contains no single quotes, because the remote shell gets it as `sh -c '…'`.
const INSTALL_KEY: &str = "umask 077; mkdir -p ~/.ssh && f=~/.ssh/authorized_keys && touch $f && \
    k=$(cat) && if ! grep -qxF -- \"$k\" $f; then \
    if [ -n \"$(tail -c1 $f)\" ]; then echo >> $f; fi; echo \"$k\" >> $f; fi";

/// A connection could not be made.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// The host name is not usable.
    #[error(transparent)]
    Host(#[from] InvalidHost),
    /// OpenSSH could not be started.
    #[error("cannot run ssh: {0}")]
    Start(#[from] io::Error),
    /// The remote command failed.
    #[error("installing the key failed; see the messages from ssh above")]
    Install,
}

/// Starts OpenSSH with the right configuration.
#[derive(Debug, Clone, Default)]
pub struct Client {
    config: Option<PathBuf>,
}

impl Client {
    /// Uses the configuration OpenSSH finds itself.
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
        }
    }

    fn arguments(&self, host: &str) -> Result<Vec<OsString>, SessionError> {
        check_host_name(host)?;
        let mut arguments = Vec::new();
        if let Some(config) = &self.config {
            arguments.extend(["-F".into(), config.into()]);
        }
        arguments.extend(["--".into(), host.into()]);
        Ok(arguments)
    }

    /// Prepares an interactive session.
    ///
    /// # Errors
    /// Fails when the host name is not usable.
    pub fn connect(&self, host: &str) -> Result<Command, SessionError> {
        let mut command = Command::new("ssh");
        command.args(self.arguments(host)?);
        Ok(command)
    }

    /// Adds a public key to the user's account on a host.
    ///
    /// OpenSSH asks for a password on the terminal if it needs one.
    ///
    /// # Errors
    /// Fails when the host name is not usable, or the connection or the remote
    /// command fails.
    pub fn deploy_key(&self, host: &str, public_key: &str) -> Result<(), SessionError> {
        let mut child = self
            .connect(host)?
            .arg(format!("sh -c '{INSTALL_KEY}'"))
            .stdin(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            // If ssh has already failed, its exit status says so.
            let _ = writeln!(stdin, "{}", public_key.trim());
        }
        if child.wait()?.success() {
            Ok(())
        } else {
            Err(SessionError::Install)
        }
    }

    /// Tries to log in without asking any questions.
    ///
    /// Takes until the server answers, so call it outside the user interface.
    ///
    /// # Errors
    /// Fails when the host name is not usable or OpenSSH cannot be started.
    pub fn test(&self, host: &str) -> Result<TestReport, SessionError> {
        let output = background_command("ssh")
            .args(["-v", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"])
            .args(self.arguments(host)?)
            .arg("exit 0")
            .stdin(Stdio::null())
            .output()?;
        let log = String::from_utf8_lossy(&output.stderr);
        Ok(TestReport::parse(output.status.code(), &log))
    }
}

/// Outcome of a connection test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Logging in with a key works.
    Success,
    /// The server's key has not been accepted yet, or has changed.
    HostKeyProblem,
    /// The server accepts none of the available keys.
    AuthenticationFailed,
    /// The server could not be reached.
    Unreachable,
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
}

impl TestReport {
    /// Whether the connection is protected against quantum computers.
    pub fn is_quantum_safe(&self) -> Option<bool> {
        self.key_exchange
            .as_ref()
            .map(|kex| kex.contains("mlkem") || kex.contains("sntrup"))
    }

    /// `code` is the exit code of OpenSSH, which is 255 for its own errors and
    /// otherwise the one of the remote command.
    fn parse(code: Option<i32>, log: &str) -> Self {
        let find = |text: &str| log.contains(text);
        let count = |text: &str| log.lines().filter(|line| line.starts_with(text)).count();
        // Some servers, such as GitHub, accept the key but run no commands, and
        // may just hang up. On the way there, every jump host needs a login too.
        let logged_in = count("Authenticated to ") > count("debug1: Executing proxy command:");
        let outcome = if code.is_some_and(|code| code != 255) || logged_in {
            Outcome::Success
        } else if find("Host key verification failed") {
            Outcome::HostKeyProblem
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
                .filter(|line| {
                    !line.starts_with("debug1:")
                        && !line.starts_with("OpenSSH_")
                        && !line.starts_with("Authenticated to ")
                        && !line.starts_with("Transferred:")
                        && !line.starts_with("Bytes per second:")
                })
                .collect::<Vec<_>>()
                .join("\n"),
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

    #[test]
    fn install_script_can_be_quoted_for_the_remote_shell() {
        assert!(!INSTALL_KEY.contains('\''));
    }

    #[cfg(unix)]
    #[test]
    fn install_script_adds_a_key_only_once() {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join(".ssh/authorized_keys");
        std::fs::create_dir(home.path().join(".ssh")).unwrap();
        std::fs::write(&file, "ssh-ed25519 AAAA no-line-break").unwrap();
        for _ in 0..2 {
            let mut child = Command::new("sh")
                .args(["-c", INSTALL_KEY])
                .env("HOME", home.path())
                .stdin(Stdio::piped())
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
