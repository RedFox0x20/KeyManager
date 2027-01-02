//! Talks to the running agent.

use crate::policy::{Policy, Purpose};
use crate::protocol::{Command, Reply, SecretText, read_reply, request};
pub use crate::protocol::{GnupgStatus, HeldKey, OtherAgent, Status};
use crate::wire;
use km_pgp::remote::{RawSignature, SessionKey};
use secrecy::{ExposeSecret, SecretString};
use ssh_key::{LineEnding, PrivateKey};
use std::io;
#[cfg(unix)]
use std::io::Read as _;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::time::Duration;
use zeroize::Zeroizing;

#[cfg(unix)]
type Stream = std::os::unix::net::UnixStream;
#[cfg(windows)]
type Stream = std::fs::File;

/// The agent did not do what was asked.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// No agent is running.
    #[error("the agent of Key Manager is not running; start it with `keymanager agent start`")]
    NotRunning,
    /// The agent gave a reason.
    #[error("{0}")]
    Refused(String),
    /// The passphrase, password or PIN is wrong. Another one may work.
    #[error("{0}")]
    WrongSecret(String),
    /// The agent is locked already, or not locked at all.
    #[error("the agent refused; it may be locked or unlocked already")]
    Lock,
    /// The agent is another program, or of another version.
    #[error("the agent gave an answer that cannot be understood; restart it")]
    Unexpected,
    /// The connection failed.
    #[error("cannot talk to the agent: {0}")]
    Connection(String),
    /// The system allows only about 100 characters for the path of a socket.
    #[error(
        "the agent cannot use {0}, because this path is too long; choose a shorter folder for \
         KEYMANAGER_HOME"
    )]
    TooLong(PathBuf),
    /// The key cannot be sent.
    #[error("SSH key error: {0}")]
    Key(#[from] ssh_key::Error),
}

impl From<io::Error> for ClientError {
    fn from(error: io::Error) -> Self {
        Self::Connection(error.to_string())
    }
}

fn open(socket: &Path) -> io::Result<Stream> {
    #[cfg(unix)]
    return Stream::connect(socket);
    #[cfg(windows)]
    {
        use km_platform::windows::{SECURITY_IDENTIFICATION, check_owner};
        use std::os::windows::fs::OpenOptionsExt as _;
        let pipe = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(socket)?;
        check_owner(&pipe)?;
        Ok(pipe)
    }
}

/// Why the agent no longer asks in a terminal that was kept for it.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// The user pressed Ctrl+C, or the system ended this program.
    Interrupted,
    /// The agent stopped.
    AgentStopped,
}

/// Lets the agent ask the user in this terminal until Ctrl+C is pressed or the
/// agent stops. Calls `ready` once it does.
///
/// # Errors
/// Fails when the agent is not running or cannot use the terminal.
#[cfg(unix)]
pub fn ask_in_terminal(
    socket: &Path,
    terminal: &Path,
    ready: impl FnOnce(),
) -> Result<Ended, ClientError> {
    use tokio::io::AsyncReadExt as _;
    use tokio::signal::unix::{SignalKind, signal};
    let failed = |error: io::Error| ClientError::Connection(error.to_string());
    let mut client = Client::connect(socket)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(failed)?;
    let entered = runtime.enter();
    // Before the agent knows the terminal, so that it always learns of the end.
    let mut interrupt = signal(SignalKind::interrupt()).map_err(failed)?;
    let mut terminate = signal(SignalKind::terminate()).map_err(failed)?;
    // Nothing is sent here. The connection closes when the agent stops.
    let connection = open(socket).map_err(failed)?;
    connection.set_nonblocking(true).map_err(failed)?;
    let mut connection = tokio::net::UnixStream::from_std(connection).map_err(failed)?;
    drop(entered);
    client.use_terminal(Some(terminal))?;
    ready();
    let ended = runtime.block_on(async {
        tokio::select! {
            _ = interrupt.recv() => Ended::Interrupted,
            _ = terminate.recv() => Ended::Interrupted,
            _ = connection.read_u8() => Ended::AgentStopped,
        }
    });
    if ended == Ended::Interrupted {
        client.leave_terminal(terminal)?;
    }
    Ok(ended)
}

fn secret_text(secret: &SecretString) -> SecretText {
    secret.expose_secret().to_owned().into()
}

/// A connection to our own agent.
#[derive(Debug)]
pub struct Client {
    stream: Stream,
}

/// How long to wait for the end of an agent that has agreed to stop.
#[cfg(unix)]
const ENDING: Duration = Duration::from_secs(5);

impl Client {
    /// Connects to the agent.
    ///
    /// # Errors
    /// Fails when it is not running.
    pub fn connect(socket: &Path) -> Result<Self, ClientError> {
        match open(socket) {
            Ok(stream) => Ok(Self { stream }),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
                Err(ClientError::NotRunning)
            }
            Err(error) if cfg!(unix) && error.kind() == io::ErrorKind::InvalidInput => {
                Err(ClientError::TooLong(socket.to_owned()))
            }
            Err(error) => Err(error.into()),
        }
    }

    fn request(&mut self, command: &Command) -> Result<Reply, ClientError> {
        let answer = wire::exchange(&mut self.stream, &request(command)?)?;
        match read_reply(&answer).ok_or(ClientError::Unexpected)? {
            Reply::Failed(reason) => Err(ClientError::Refused(reason)),
            Reply::WrongSecret(reason) => Err(ClientError::WrongSecret(reason)),
            reply => Ok(reply),
        }
    }

    fn order(&mut self, command: &Command) -> Result<(), ClientError> {
        match self.request(command)? {
            Reply::Done => Ok(()),
            _ => Err(ClientError::Unexpected),
        }
    }

    /// Lists the keys and tells whether the agent is locked.
    ///
    /// # Errors
    /// Fails when the agent does not answer.
    pub fn status(&mut self) -> Result<Status, ClientError> {
        match self.request(&Command::Status)? {
            Reply::Status(status) => Ok(status),
            _ => Err(ClientError::Unexpected),
        }
    }

    /// Hands over an unlocked SSH key. It replaces the same key with another
    /// policy. The `name` is shown to the user when the key has no comment. With
    /// a `certificate`, as one line, the key is offered with and without it. With a
    /// `file`, the agent reads the key again after it forgot it.
    ///
    /// # Errors
    /// Fails when the agent refuses the key.
    pub fn add_ssh(
        &mut self,
        name: &str,
        key: &PrivateKey,
        certificate: Option<&str>,
        policy: Policy,
        file: Option<&Path>,
    ) -> Result<(), ClientError> {
        self.order(&Command::AddSsh {
            name: name.to_owned(),
            key: SecretText(key.to_openssh(LineEnding::LF)?),
            certificate: certificate.map(str::to_owned),
            needs: policy.needs(),
            policy,
            file: file.map(Path::to_owned),
        })
    }

    /// Lets the agent offer the keys of another SSH agent as well.
    ///
    /// # Errors
    /// Fails when the agent is locked.
    pub fn join(&mut self, socket: &Path) -> Result<(), ClientError> {
        self.order(&Command::Join(socket.to_owned()))
    }

    /// Ends what [`Self::join`] began.
    ///
    /// # Errors
    /// Fails when the agent is locked.
    pub fn leave(&mut self, socket: &Path) -> Result<(), ClientError> {
        self.order(&Command::Leave(socket.to_owned()))
    }

    /// Lets the agent unlock one of the application's OpenPGP keys.
    ///
    /// # Errors
    /// Fails when the passphrase is wrong or the key cannot sign.
    pub fn add_pgp(
        &mut self,
        fingerprint: &str,
        passphrase: Option<&SecretString>,
        policy: Policy,
    ) -> Result<(), ClientError> {
        self.order(&Command::AddPgp {
            fingerprint: fingerprint.to_owned(),
            passphrase: passphrase.map(secret_text),
            needs: policy.needs(),
            policy,
            card: None,
            used_for: None,
        })
    }

    /// Gives an OpenPGP key back to the agent that waits for its passphrase, or
    /// for the PIN of this `card`. The user has just typed that secret here for
    /// `purpose`, and it was right.
    ///
    /// # Errors
    /// Fails when the agent cannot use the key with it.
    pub fn give_back(
        &mut self,
        held: &HeldKey,
        card: Option<&str>,
        secret: Option<&SecretString>,
        purpose: Purpose,
    ) -> Result<(), ClientError> {
        let policy = held.limits();
        self.order(&Command::AddPgp {
            fingerprint: held.fingerprint.clone(),
            passphrase: secret.map(secret_text),
            needs: policy.needs(),
            policy,
            card: card.map(str::to_owned),
            used_for: Some(purpose),
        })
    }

    /// Lets the agent use an OpenPGP key on a card. The card has just accepted
    /// this PIN.
    ///
    /// # Errors
    /// Fails when the key is not on this card.
    pub fn add_pgp_on_card(
        &mut self,
        fingerprint: &str,
        card: &str,
        pin: &SecretString,
        policy: Policy,
    ) -> Result<(), ClientError> {
        self.order(&Command::AddPgp {
            fingerprint: fingerprint.to_owned(),
            passphrase: Some(secret_text(pin)),
            needs: policy.needs(),
            policy,
            card: Some(card.to_owned()),
            used_for: None,
        })
    }

    /// Lets the agent ask for the PIN of this card again, because it was changed or
    /// unblocked. An outdated one would use up a try.
    ///
    /// # Errors
    /// Fails when the agent does not answer.
    pub fn forget_card(&mut self, card: &str) -> Result<(), ClientError> {
        let card = card.to_owned();
        self.order(&Command::ForgetCard { card })
    }

    /// Makes a separate OpenPGP signature as text. This waits for the user if
    /// the policy of the key says so.
    ///
    /// # Errors
    /// Fails when the agent does not hold the key or the user refuses.
    pub fn sign_pgp(&mut self, fingerprint: &str, data: &[u8]) -> Result<String, ClientError> {
        let command = Command::SignPgp {
            fingerprint: fingerprint.to_owned(),
            data: data.to_vec(),
        };
        match self.request(&command)? {
            Reply::Signature(signature) => Ok(signature),
            _ => Err(ClientError::Unexpected),
        }
    }

    /// Signs a digest with a part of an OpenPGP key. `hash` is the number of the
    /// algorithm in the format. This waits for the user if necessary.
    ///
    /// # Errors
    /// Fails when the agent does not hold the key or the user refuses.
    pub fn sign_pgp_digest(
        &mut self,
        fingerprint: &str,
        part: &str,
        hash: u8,
        digest: &[u8],
    ) -> Result<RawSignature, ClientError> {
        let command = Command::SignPgpDigest {
            fingerprint: fingerprint.to_owned(),
            part: part.to_owned(),
            hash,
            digest: digest.to_vec(),
        };
        match self.request(&command)? {
            Reply::RawSignature { parts, native } => Ok(RawSignature { parts, native }),
            _ => Err(ClientError::Unexpected),
        }
    }

    /// Opens the encrypted session key of a message, which is one of its
    /// packets. This waits for the user if necessary.
    ///
    /// # Errors
    /// Fails when the agent does not hold the key or the user refuses.
    pub fn open_pgp_session_key(
        &mut self,
        fingerprint: &str,
        packet: &[u8],
    ) -> Result<SessionKey, ClientError> {
        let command = Command::OpenPgpSessionKey {
            fingerprint: fingerprint.to_owned(),
            packet: packet.to_vec(),
        };
        match self.request(&command)? {
            Reply::SessionKey {
                version,
                cipher,
                key,
            } => Ok(SessionKey {
                version,
                cipher,
                key: key.0,
            }),
            _ => Err(ClientError::Unexpected),
        }
    }

    /// Lets the agent ask the user in this terminal, or no longer in one.
    ///
    /// # Errors
    /// Fails when it cannot use the terminal.
    pub fn use_terminal(&mut self, terminal: Option<&Path>) -> Result<(), ClientError> {
        self.order(&Command::Terminal(terminal.map(Path::to_owned)))
    }

    /// Ends the questions in this terminal, unless the user has chosen another one
    /// in the meantime. Unlike [`Self::use_terminal`], this also works while the
    /// agent is locked.
    ///
    /// # Errors
    /// Fails when the agent does not answer.
    pub fn leave_terminal(&mut self, terminal: &Path) -> Result<(), ClientError> {
        match self.order(&Command::LeaveTerminal(terminal.to_owned())) {
            // An older agent knows only this.
            Err(ClientError::Unexpected) => self.use_terminal(None),
            result => result,
        }
    }

    /// Makes the agent forget a key. The key file is not affected.
    ///
    /// # Errors
    /// Fails when the agent does not hold the key.
    pub fn remove(&mut self, fingerprint: &str) -> Result<(), ClientError> {
        let fingerprint = fingerprint.to_owned();
        self.order(&Command::Remove { fingerprint })
    }

    /// Ends the agent, which forgets all keys. Returns once another one can
    /// start.
    ///
    /// # Errors
    /// Fails when the agent does not answer.
    pub fn stop(&mut self) -> Result<(), ClientError> {
        self.order(&Command::Stop)?;
        #[cfg(unix)]
        {
            // The connection closes after the sockets are gone. The agent has
            // agreed, so if this takes too long, that is no failure.
            let _ = self.stream.set_read_timeout(Some(ENDING));
            let _ = self.stream.read(&mut [0]);
        }
        Ok(())
    }

    /// Keeps all keys from being used until [`Self::unlock`].
    ///
    /// # Errors
    /// Fails when the agent is locked already.
    pub fn lock(&mut self, password: &SecretString) -> Result<(), ClientError> {
        self.send_password(wire::LOCK, password)
    }

    /// Allows the use of the keys again.
    ///
    /// # Errors
    /// Fails when the password is wrong.
    pub fn unlock(&mut self, password: &SecretString) -> Result<(), ClientError> {
        let result = self.send_password(wire::UNLOCK, password);
        // The protocol of OpenSSH has only one answer for every failure.
        if result.is_err() && self.status().is_ok_and(|status| status.locked) {
            return Err(ClientError::WrongSecret("the password is wrong".to_owned()));
        }
        result
    }

    fn send_password(&mut self, kind: u8, password: &SecretString) -> Result<(), ClientError> {
        let password = password.expose_secret().as_bytes();
        // The number of the message, and the length of the password.
        let mut message = Zeroizing::new(Vec::with_capacity(5 + password.len()));
        message.push(kind);
        wire::put(&mut message, password)?;
        match wire::exchange(&mut self.stream, &message) {
            Ok(answer) if answer.first() == Some(&wire::SUCCESS) => Ok(()),
            _ => Err(ClientError::Lock),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn too_long_path_is_explained() {
        let socket = Path::new("/tmp").join("a".repeat(120));
        let refused = Client::connect(&socket).err();
        assert!(
            matches!(refused, Some(ClientError::TooLong(_))),
            "{refused:?}"
        );
    }
}
