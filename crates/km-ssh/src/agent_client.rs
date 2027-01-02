//! Keys held by the running SSH agent, managed through `ssh-add`.

use crate::key::KeyError;
use km_platform::command::{Input, Logged as _, Purpose};
use km_platform::tools::background_command;
use ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

/// An agent operation failed.
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    /// No agent is running, or it cannot be reached.
    #[error("no SSH agent is running, or SSH_AUTH_SOCK does not point to it")]
    Unavailable,
    /// `ssh-add` could not be started.
    #[error("cannot run ssh-add: {0}")]
    Start(#[from] io::Error),
    /// The agent refused the operation.
    #[error("the SSH agent refused: {0}")]
    Refused(String),
    /// The agent claims to have removed the key, but still offers it.
    #[error(
        "the SSH agent keeps this key; if it is the agent of GnuPG, remove the key from the file \
         `sshcontrol` in the folder of GnuPG, or its smart card from the reader"
    )]
    Kept,
    /// The key cannot be encoded.
    #[error(transparent)]
    Key(#[from] KeyError),
}

/// A key held by the agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentKey {
    /// Algorithm name in the SSH protocol.
    pub algorithm: String,
    /// SHA-256 fingerprint.
    pub fingerprint: String,
    /// Comment, often the path of the key.
    pub comment: String,
    /// The public key as one line.
    pub public_key: String,
}

/// Where the agent is that SSH programs started from here use.
#[must_use]
pub fn socket() -> Option<PathBuf> {
    match std::env::var_os("SSH_AUTH_SOCK").filter(|socket| !socket.is_empty()) {
        Some(socket) => Some(socket.into()),
        // The place that OpenSSH for Windows uses.
        None if cfg!(windows) => Some(r"\\.\pipe\openssh-ssh-agent".into()),
        None => None,
    }
}

fn run(arguments: &[&str], input: &[u8]) -> Result<Output, AgentError> {
    let mut command = background_command("ssh-add");
    run_command(command.args(arguments), Purpose::Action, input)
}

fn run_command(
    command: &mut Command,
    purpose: Purpose,
    input: &[u8],
) -> Result<Output, AgentError> {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .logged()
        .purpose(purpose)
        .input(Input::of(input))
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        // If ssh-add has already failed, its exit status says so.
        let _ = stdin.write_all(input);
    }
    let output = child.wait_with_output()?;
    // Documented: 2 means that the agent cannot be contacted.
    if output.status.code() == Some(2) {
        return Err(AgentError::Unavailable);
    }
    Ok(output)
}

fn require_success(output: &Output) -> Result<(), AgentError> {
    if output.status.success() {
        return Ok(());
    }
    let message = String::from_utf8_lossy(&output.stderr);
    Err(AgentError::Refused(message.trim().to_owned()))
}

/// Lists the keys in the agent.
///
/// # Errors
/// Fails when no agent is available.
pub fn list() -> Result<Vec<AgentKey>, AgentError> {
    let mut command = background_command("ssh-add");
    parse_list(&run_command(command.arg("-L"), Purpose::Discovery, b"")?)
}

fn parse_list(output: &Output) -> Result<Vec<AgentKey>, AgentError> {
    // An empty agent also makes ssh-add fail, with a message instead of keys.
    // Only real errors are written to the error output.
    if !output.stderr.trim_ascii().is_empty() {
        require_success(output)?;
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| PublicKey::from_openssh(line).ok())
        .filter_map(|key| {
            Some(AgentKey {
                algorithm: key.algorithm().as_str().to_owned(),
                fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
                comment: key.comment().to_string(),
                public_key: key.to_openssh().ok()?,
            })
        })
        .collect())
}

/// Hands an unlocked key to the agent, optionally for a limited time.
///
/// The key goes through a pipe, so it never touches the disk.
///
/// # Errors
/// Fails when no agent is available or it refuses the key.
pub fn add(key: &PrivateKey, lifetime: Option<Duration>) -> Result<(), AgentError> {
    let text = key.to_openssh(LineEnding::LF).map_err(KeyError::from)?;
    let seconds = lifetime.map(|time| time.as_secs().max(1).to_string());
    let mut arguments = vec!["-q"];
    if let Some(seconds) = &seconds {
        arguments.extend(["-t", seconds]);
    }
    arguments.push("-");
    require_success(&run(&arguments, text.as_bytes())?)
}

/// Hands an unlocked key to the agent behind the given socket.
pub(crate) fn add_to(socket: &Path, key: &PrivateKey) -> Result<(), AgentError> {
    let text = key.to_openssh(LineEnding::LF).map_err(KeyError::from)?;
    let mut command = background_command("ssh-add");
    command.args(["-q", "-"]).env("SSH_AUTH_SOCK", socket);
    require_success(&run_command(
        &mut command,
        Purpose::Action,
        text.as_bytes(),
    )?)
}

/// Removes a key from the agent. The key file is not affected.
///
/// # Errors
/// Fails when no agent is available or it does not hold the key.
pub fn remove(public_key: &str) -> Result<(), AgentError> {
    let line = format!("{}\n", public_key.trim());
    require_success(&run(&["-q", "-d", "-"], line.as_bytes())?)?;
    // The agent of GnuPG agrees to everything and does nothing.
    let wanted = PublicKey::from_openssh(line.trim()).map_err(KeyError::from)?;
    let wanted = wanted.fingerprint(HashAlg::Sha256).to_string();
    if list()?.iter().any(|key| key.fingerprint == wanted) {
        return Err(AgentError::Kept);
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    fn output(code: i32, stdout: &str, stderr: &str) -> Output {
        Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: stdout.into(),
            stderr: stderr.into(),
        }
    }

    #[test]
    fn agent_that_does_not_answer_is_not_taken_for_an_empty_one() {
        let empty = output(1, "The agent has no identities.\n", "");
        assert_eq!(parse_list(&empty).unwrap(), []);
        let broken = output(
            1,
            "",
            "error fetching identities: agent refused operation\n",
        );
        assert!(matches!(parse_list(&broken), Err(AgentError::Refused(_))));
    }
}
