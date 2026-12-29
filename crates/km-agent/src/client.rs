//! Talks to the running agent.

use crate::policy::{Policy, Purpose};
use crate::protocol::{Command, Reply, pack, unpack};
pub use crate::protocol::{GnupgStatus, HeldKey, OtherAgent, Status};
use km_pgp::remote::{RawSignature, SessionKey};
use secrecy::{ExposeSecret, SecretString};
use ssh_agent_lib::blocking;
use ssh_agent_lib::error::AgentError;
use ssh_key::{LineEnding, PrivateKey};
use std::io;
#[cfg(unix)]
use std::io::Read as _;
use std::path::Path;
#[cfg(unix)]
use std::time::Duration;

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
    /// The password for unlocking is wrong, or the agent is already locked.
    #[error("the agent refused; the password may be wrong, or it is locked or unlocked already")]
    Lock,
    /// The agent is another program, or of another version.
    #[error("the agent gave an answer that cannot be understood; restart it")]
    Unexpected,
    /// The connection failed.
    #[error("cannot talk to the agent: {0}")]
    Connection(String),
    /// The key cannot be sent.
    #[error("SSH key error: {0}")]
    Key(#[from] ssh_key::Error),
}

impl From<AgentError> for ClientError {
    fn from(error: AgentError) -> Self {
        match error {
            AgentError::Failure | AgentError::ExtensionFailure => Self::Unexpected,
            error => Self::Connection(error.to_string()),
        }
    }
}

fn open(socket: &Path) -> io::Result<Stream> {
    #[cfg(unix)]
    return Stream::connect(socket);
    #[cfg(windows)]
    return std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(socket);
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

/// A connection to our own agent.
#[derive(Debug)]
pub struct Client {
    session: blocking::Client<Stream>,
    /// The same connection, to notice its end.
    #[cfg(unix)]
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
            Ok(stream) => Ok(Self {
                #[cfg(unix)]
                stream: stream
                    .try_clone()
                    .map_err(|error| ClientError::Connection(error.to_string()))?,
                session: blocking::Client::new(stream),
            }),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
                Err(ClientError::NotRunning)
            }
            Err(error) => Err(ClientError::Connection(error.to_string())),
        }
    }

    fn request(&mut self, command: &Command) -> Result<Reply, ClientError> {
        let message = pack(command).map_err(|_| ClientError::Unexpected)?;
        let answer = self
            .session
            .extension(message)?
            .ok_or(ClientError::Unexpected)?;
        match unpack(&answer).ok_or(ClientError::Unexpected)? {
            Reply::Failed(reason) => Err(ClientError::Refused(reason)),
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
            key: key.to_openssh(LineEnding::LF)?.to_string(),
            certificate: certificate.map(str::to_owned),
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
            passphrase: passphrase.map(|text| text.expose_secret().to_owned()),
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
        self.order(&Command::AddPgp {
            fingerprint: held.fingerprint.clone(),
            passphrase: secret.map(|text| text.expose_secret().to_owned()),
            policy: held.limits(),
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
            passphrase: Some(pin.expose_secret().to_owned()),
            policy,
            card: Some(card.to_owned()),
            used_for: None,
        })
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
                key: key.into(),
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
        let password = password.expose_secret().to_owned();
        self.session.lock(password).map_err(|_| ClientError::Lock)
    }

    /// Allows the use of the keys again.
    ///
    /// # Errors
    /// Fails when the password is wrong.
    pub fn unlock(&mut self, password: &SecretString) -> Result<(), ClientError> {
        let password = password.expose_secret().to_owned();
        self.session.unlock(password).map_err(|_| ClientError::Lock)
    }
}
