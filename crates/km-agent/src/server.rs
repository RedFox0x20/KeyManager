//! The agent itself. It speaks the protocol of the OpenSSH agent.

use crate::access::{Caller, Origin, Shared};
use crate::cards::{Cards, ReadCards};
use crate::destination::{Bindings, read_limits};
use crate::devices::{self, Devices};
#[cfg(unix)]
use crate::gnupg;
use crate::keys::{
    Held, LoadError, Secret, Source, asks_for_sha1, id_of, key_pair, load, needs_device, on_card,
    sign_ssh,
};
#[cfg(unix)]
use crate::others::{Behind, Reach};
use crate::others::{Others, new_id};
use crate::policy::{Approval, Approver, Policy, Purpose, unknown_limit};
use crate::protocol::{self, Command, Reply, SecretBytes, SecretText, Status, pack, unpack};
#[cfg(unix)]
use crate::socket::Socket;
use crate::wire::{self, Identity};
use km_hardware::card::Pin;
use km_pgp::message;
use km_pgp::store::KeyStore;
use secrecy::{ExposeSecret, SecretString};
#[cfg(windows)]
use ssh_agent_lib::agent::NamedPipeListener as Listener;
use ssh_agent_lib::agent::{ListeningSocket, Session};
use ssh_agent_lib::error::AgentError;
use ssh_agent_lib::proto::extension::{
    MessageExtension, QueryResponse, RestrictDestination, SessionBind,
};
use ssh_agent_lib::proto::{
    AddIdentity, AddIdentityConstrained, AddSmartcardKeyConstrained, Extension, KeyConstraint,
    PrivateCredential, RemoveIdentity, Request as Message, Response, SignRequest, SmartcardKey,
};
use ssh_agent_lib::ssh_encoding::{Decode, Decoder, Encode};
use ssh_key::{Algorithm, Certificate, PrivateKey, PublicKey, Signature};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
#[cfg(unix)]
use tokio::net::UnixListener as Listener;
use tokio::sync::Notify;
use zeroize::{Zeroize as _, Zeroizing};

/// How often keys whose time is over are erased.
const CLEANING: Duration = Duration::from_secs(5);
/// Wait before the next connection after one failed.
const BREAK: Duration = Duration::from_millis(200);
/// How often to look whether a program still waits for its answer.
#[cfg(unix)]
const LOOK: Duration = Duration::from_millis(500);
/// Wait after a wrong password for unlocking.
const PENALTY: Duration = Duration::from_secs(1);

/// The agent could not start, or ended unexpectedly.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    /// Another one is running.
    #[error("the agent is already running")]
    AlreadyRunning,
    /// Others could reach the socket.
    #[error("other users can open {0}, so the agent does not use it")]
    Exposed(PathBuf),
    /// The socket cannot be used.
    #[error("cannot use {path}: {source}")]
    Io {
        /// The socket.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
}

/// What the user wants for keys in general.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Preferences {
    /// Time after which a key is forgotten that another program, such as
    /// `ssh-add`, added without a limit.
    pub lifetime: Option<Duration>,
    /// Whether all keys are forgotten when the screen is locked or the computer
    /// goes to sleep.
    pub forget_on_lock: bool,
}

/// A key that the agent may offer before the user has unlocked it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Offer {
    /// An SSH key.
    Ssh {
        /// Shown to the user.
        name: String,
        /// The private key.
        file: PathBuf,
        /// The public key as one line.
        public_key: String,
        /// A certificate for the key, as one line.
        certificate: Option<String>,
    },
    /// One of the application's OpenPGP keys.
    OpenPgp {
        /// Shown to the user.
        name: String,
        /// Fingerprint of the key.
        fingerprint: String,
    },
}

/// What the agent works with.
pub struct Setup {
    /// Where programs find it.
    pub socket: PathBuf,
    /// The same socket, if a service manager has opened it already.
    #[cfg(unix)]
    pub passed: Option<std::os::unix::net::UnixListener>,
    /// The directory with the application's OpenPGP keys.
    pub openpgp: PathBuf,
    /// Sockets of other SSH agents whose keys are offered as well.
    pub others: Vec<PathBuf>,
    /// Finds the keys that are offered although they are still locked. Called
    /// again when a program looks for keys.
    pub offers: ReadOffers,
    /// Finds the files of SSH keys, so that a key from another program goes when its file
    /// is deleted.
    pub files: ReadFiles,
    /// Where to stand in for the agent of `GnuPG`, if at all.
    #[cfg(unix)]
    pub gnupg: Option<Result<crate::gnupg::Setup, crate::gnupg::Broken>>,
    /// How to use security keys and PKCS#11 tokens. Without this, only another
    /// agent can use them.
    pub devices: Option<devices::Setup>,
    /// Finds the OpenPGP cards that are plugged in, if they may be used.
    pub cards: Option<ReadCards>,
    /// Asks the user.
    pub approver: Arc<dyn Approver>,
    /// Reads what the user wants for keys in general. The lifetime is only for
    /// keys from other programs and offered ones, since our own
    /// [client](crate::client) always says how long a key is kept.
    pub preferences: ReadPreferences,
}

/// Reads the preferences. Called again each time they matter, so that changes
/// apply to an agent that is running.
pub type ReadPreferences = Box<dyn Fn() -> Preferences + Send + Sync>;

/// Finds the keys to offer.
pub type ReadOffers = Box<dyn Fn() -> Vec<Offer> + Send + Sync>;

/// Finds the files of private SSH keys, each with the SHA-256 fingerprint of its key.
pub type ReadFiles = Box<dyn Fn() -> Vec<(String, PathBuf)> + Send + Sync>;

/// What is known about the other end of a connection.
#[derive(Debug, Clone, Default)]
pub(crate) struct Peer {
    pub program: Option<String>,
    /// Whether another user is at the other end.
    pub stranger: bool,
}

/// What a program demands for a key that it adds.
#[derive(Default)]
struct Limits {
    policy: Policy,
    /// The library for a security key.
    provider: Option<String>,
}

impl Limits {
    /// Without limits that are understood, accepting a key would promise what is
    /// not kept.
    fn read(constraints: Vec<KeyConstraint>) -> Result<Self, AgentError> {
        let mut limits = Self::default();
        for constraint in constraints {
            match constraint {
                KeyConstraint::Lifetime(seconds) => {
                    limits.policy.lifetime = Some(Duration::from_secs(seconds.into()));
                }
                KeyConstraint::Confirm => limits.policy.approval = Approval::Ask,
                KeyConstraint::Extension(extension) if extension.name == devices::PROVIDER => {
                    let provider = extension.details.as_ref().to_vec();
                    let provider = String::from_utf8(provider).map_err(AgentError::other)?;
                    limits.provider = Some(provider);
                }
                KeyConstraint::Extension(extension) => {
                    let hosts = extension.parse_key_constraint::<RestrictDestination>();
                    let hosts = hosts.ok().flatten().and_then(read_limits);
                    limits.policy.destinations = hosts.ok_or(AgentError::Failure)?;
                }
            }
        }
        Ok(limits)
    }
}

struct Connection {
    shared: Arc<Shared>,
    peer: Peer,
    caller: Arc<Caller>,
    bindings: Bindings,
    others: Others,
}

#[cfg(unix)]
pub(crate) fn peer(socket: &tokio::net::UnixStream) -> Peer {
    use std::os::unix::fs::MetadataExt;
    let owner = socket
        .local_addr()
        .ok()
        .and_then(|address| address.as_pathname()?.metadata().ok())
        .map(|metadata| metadata.uid());
    match (socket.peer_cred(), owner) {
        (Ok(peer), Some(owner)) => Peer {
            program: peer.pid().and_then(program_name),
            stranger: peer.uid() != owner,
        },
        _ => Peer {
            program: None,
            stranger: true,
        },
    }
}

#[cfg(windows)]
fn peer(_: &tokio::net::windows::named_pipe::NamedPipeServer) -> Peer {
    // The default rules of a named pipe let only its owner write to it.
    Peer::default()
}

/// Returns when the program has closed the connection. One that only says that it
/// will send nothing more still waits for its answer.
#[cfg(unix)]
async fn hung_up(stream: &tokio::net::UnixStream) {
    use tokio::io::Interest;
    loop {
        // Nothing tells the end apart from further messages without reading them,
        // so it is looked for from time to time.
        tokio::time::sleep(LOOK).await;
        match stream.ready(Interest::READABLE | Interest::WRITABLE).await {
            Ok(ready) if !ready.is_write_closed() => {}
            _ => return,
        }
    }
}

/// Cannot be noticed here. The question ends when its time is over.
#[cfg(windows)]
async fn hung_up(_: &tokio::net::windows::named_pipe::NamedPipeServer) {
    std::future::pending::<()>().await;
}

/// Serves programs until the socket fails.
async fn listen(listener: &mut Listener, shared: Arc<Shared>) -> io::Result<()> {
    let mut failing = false;
    loop {
        let mut stream = match ListeningSocket::accept(listener).await {
            Ok(stream) => stream,
            // The socket itself is unusable.
            Err(error) if error.kind() == io::ErrorKind::InvalidInput => return Err(error),
            // For example, too many files are open. That passes, but the keys
            // would be lost with the agent.
            Err(error) => {
                if !failing {
                    // Nobody may be left to read this, which is no reason to end.
                    let _ = writeln!(io::stderr(), "error: cannot accept a connection: {error}");
                }
                failing = true;
                tokio::time::sleep(BREAK).await;
                continue;
            }
        };
        failing = false;
        let mut connection = Connection {
            shared: Arc::clone(&shared),
            peer: peer(&stream),
            caller: Arc::default(),
            bindings: Bindings::default(),
            others: Others::new(shared.id),
        };
        tokio::spawn(async move {
            // An error means that the program is gone or does not speak the
            // protocol. Either way, there is nobody to tell.
            while let Ok(Some(message)) = wire::read(&mut stream, connection.longest()).await {
                let (shared, caller) = (
                    Arc::clone(&connection.shared),
                    Arc::clone(&connection.caller),
                );
                let answer = connection.answer(message);
                let answer = shared.ask_for(&caller, answer, hung_up(&stream)).await;
                if wire::write(&mut stream, &answer).await.is_err() {
                    break;
                }
            }
        });
    }
}

#[cfg(target_os = "linux")]
fn program_name(process: i32) -> Option<String> {
    let name = std::fs::read_to_string(format!("/proc/{process}/comm")).ok()?;
    Some(name.trim_end().to_owned())
}

#[cfg(target_os = "macos")]
fn program_name(process: i32) -> Option<String> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
    let process = Pid::from_u32(process.try_into().ok()?);
    let mut system = System::new().ok()?;
    // Only the name, and only of this one.
    let (which, what) = (&[process], ProcessRefreshKind::nothing());
    system.refresh_processes_specifics(ProcessesToUpdate::Some(which), false, what);
    let name = system.process(process)?.name().to_string_lossy();
    (!name.is_empty()).then(|| name.into_owned())
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
const fn program_name(_process: i32) -> Option<String> {
    None
}

impl Connection {
    /// Finds a key and asks the user if necessary.
    async fn authorize(&self, id: &[u8], purpose: Purpose, data: &[u8]) -> Result<Secret, String> {
        self.authorize_as(id, purpose, data, false).await
    }

    /// The same, but `sha1` tells whether the signature will use SHA-1.
    async fn authorize_as(
        &self,
        id: &[u8],
        purpose: Purpose,
        data: &[u8],
        sha1: bool,
    ) -> Result<Secret, String> {
        if self.peer.stranger {
            return Err("this is the agent of another user".to_owned());
        }
        let from = Origin {
            program: self.peer.program.clone(),
            caller: &self.caller,
            bindings: &self.bindings,
            data,
            remote: false,
            sha1,
        };
        let secret = self.shared.authorize(id, purpose, from).await;
        secret.map_err(String::from)
    }

    /// Longest message to accept. Nobody else may fill our memory.
    const fn longest(&self) -> usize {
        if self.peer.stranger || self.bindings.is_forwarded() {
            wire::LONGEST_OPENSSH
        } else {
            wire::LONGEST
        }
    }

    /// Only the user's own programs on this computer may change the agent.
    fn check_control(&self) -> Result<(), String> {
        if self.peer.stranger || self.bindings.is_forwarded() {
            Err("only programs on the computer of the agent may do this".to_owned())
        } else if self.shared.state().locked.is_some() {
            Err("the agent is locked".to_owned())
        } else {
            Ok(())
        }
    }

    /// Adds a key from our own programs. It replaces the same key together with
    /// its certificates, so that no limit of the past stays in force.
    async fn add_ssh(
        &self,
        name: String,
        key: PrivateKey,
        certificate: Option<&Certificate>,
        policy: Policy,
        file: Option<PathBuf>,
    ) -> Result<(), String> {
        let comment = key.comment().to_string();
        let name = if comment.is_empty() { name } else { comment };
        let public = key.public_key().clone();
        let secret = Secret::ssh(key, None);
        if !self.can_use(&secret).await {
            let text = "this needs an OpenSSH that can use security keys; `ssh` can also work \
                        with the key directly";
            return Err(text.to_owned());
        }
        let held = Held::ssh(name, &public, secret, policy);
        let mut held = held.map_err(|e| e.to_string())?;
        held.source = file.map(Source::File);
        let certified = certificate.map(|c| held.certified(c)).transpose();
        let certified = certified.map_err(|e| e.to_string())?;
        let mut state = self.shared.state();
        state.keys.retain(|key| key.fingerprint != held.fingerprint);
        state.add(held);
        if let Some(certified) = certified {
            state.add(certified);
        }
        Ok(())
    }

    /// Whether a key can ever sign. Security keys need the help of OpenSSH.
    async fn can_use(&self, secret: &Secret) -> bool {
        match (secret, &self.shared.devices) {
            (Secret::SecurityKey(key), Some(devices)) => devices.accept(key).await,
            (Secret::SecurityKey(_), None) => false,
            _ => true,
        }
    }

    /// Adds a certificate for a key that is here already. `ssh-add` sends the
    /// key first and then, once more, the key with its certificate. For kinds of
    /// keys whose second message the library cannot read, the first suffices, but
    /// the limits in the second one count too.
    fn attach_certificate(&self, message: &[u8]) -> Option<()> {
        self.check_control().ok()?;
        let (&kind, mut rest) = message.split_first()?;
        if !matches!(kind, wire::ADD_IDENTITY | wire::ADD_ID_CONSTRAINED) {
            return None;
        }
        let _algorithm = wire::string(&mut rest)?;
        let certificate = Certificate::from_bytes(wire::string(&mut rest)?).ok()?;
        let limits = if kind == wire::ADD_ID_CONSTRAINED {
            skip_private(&certificate.algorithm(), &mut rest)?;
            let _comment = wire::string(&mut rest)?;
            Limits::read(read_constraints(rest)?).ok()?
        } else {
            Limits::default()
        };
        let mut policy = limits.policy;
        let usual = || (self.shared.preferences)().lifetime;
        policy.lifetime = policy.lifetime.or_else(usual);
        let id = PublicKey::from(certificate.public_key().clone());
        let mut state = self.shared.state();
        let held = state.find(&id.to_bytes().ok()?)?.certified(&certificate);
        let mut held = held.ok()?.limited(policy)?;
        if let Some(old) = state.find(&held.id) {
            held.keep_limits(old);
        }
        // It is here because of the program, not because of the settings.
        held.offered = false;
        state.add(held);
        Some(())
    }

    /// Finds an OpenPGP key and lets it do something with the data.
    async fn use_pgp<T: Send + 'static>(
        &self,
        fingerprint: &str,
        purpose: Purpose,
        data: Vec<u8>,
        work: impl FnOnce(&Secret, &[u8]) -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        // Unlike with SSH, no format shows what the data is for, and forwarding
        // is meant for logging in.
        if self.bindings.is_forwarded() {
            let text = "OpenPGP keys work only for programs on the computer of the agent";
            return Err(text.to_owned());
        }
        let store = KeyStore::new(self.shared.openpgp.clone());
        let id = {
            let state = self.shared.state();
            state.entry_for(fingerprint, &purpose, &data, &store)
        };
        let secret = self.authorize(&id, purpose, &data).await?;
        tokio::task::spawn_blocking(move || work(&secret, &data))
            .await
            .map_err(|_| "the key failed unexpectedly".to_owned())?
    }

    async fn sign_pgp(&self, fingerprint: &str, data: Vec<u8>) -> Result<Reply, String> {
        let work = |key: &Secret, data: &[u8]| {
            key.sign_with(|signer| message::sign(signer, data).map_err(|e| e.to_string()))
        };
        self.use_pgp(fingerprint, Purpose::OpenPgp, data, work)
            .await
            .map(Reply::Signature)
    }

    async fn sign_digest(
        &self,
        fingerprint: &str,
        part: String,
        hash: u8,
        digest: Vec<u8>,
    ) -> Result<Reply, String> {
        // Our own programs never want that.
        if message::broken_hash(hash).is_some() {
            return Err("signatures with this hash algorithm are not secure".to_owned());
        }
        let work = move |key: &Secret, digest: &[u8]| {
            key.sign_with(|signer| {
                if signer.part() != part {
                    return Err("another part of the key signs now".to_owned());
                }
                signer.sign_digest(hash, digest).map_err(|e| e.to_string())
            })
        };
        let signature = self
            .use_pgp(fingerprint, Purpose::OpenPgp, digest, work)
            .await?;
        Ok(Reply::RawSignature {
            parts: signature.parts,
            native: signature.native,
        })
    }

    async fn open_session_key(&self, fingerprint: &str, packet: Vec<u8>) -> Result<Reply, String> {
        let work = |key: &Secret, packet: &[u8]| {
            let open = |opener: &message::Opener| opener.open_session_key(packet);
            key.open_with(packet, |opener| open(opener).map_err(|e| e.to_string()))
        };
        let session = self
            .use_pgp(fingerprint, Purpose::OpenPgpDecrypt, packet, work)
            .await?;
        Ok(Reply::SessionKey {
            version: session.version,
            cipher: session.cipher,
            key: SecretBytes(session.key),
        })
    }

    async fn status(&mut self) -> Status {
        self.shared.refresh().await;
        let cannot_ask = !self.shared.approver.can_ask();
        let mut status = {
            let state = self.shared.state();
            let locked = state.locked.is_some();
            Status {
                locked,
                keys: if locked { Vec::new() } else { state.describe() },
                others: Vec::new(),
                misses_lock: (self.shared.preferences)().forget_on_lock
                    && self.shared.misses_lock.load(Ordering::Relaxed),
                can_be_swapped: km_platform::process::can_be_swapped(),
                cannot_ask,
                gnupg: self.shared.gnupg().clone(),
            }
        };
        if let Some(others) = self.others() {
            status.others = others.describe().await;
        }
        status
    }

    async fn command(&mut self, command: Command) -> Result<Reply, Refusal> {
        let command = match command {
            Command::SignPgp { fingerprint, data } => {
                return Ok(self.sign_pgp(&fingerprint, data).await?);
            }
            Command::SignPgpDigest {
                fingerprint,
                part,
                hash,
                digest,
            } => return Ok(self.sign_digest(&fingerprint, part, hash, digest).await?),
            Command::OpenPgpSessionKey {
                fingerprint,
                packet,
            } => return Ok(self.open_session_key(&fingerprint, packet).await?),
            other => other,
        };
        if matches!(command, Command::Status)
            && !self.peer.stranger
            && !self.bindings.is_forwarded()
        {
            return Ok(Reply::Status(self.status().await));
        }
        // These give nobody access to anything.
        let is_harmless = matches!(
            command,
            Command::Stop | Command::LeaveTerminal(_) | Command::ForgetCard { .. }
        );
        if !is_harmless || self.peer.stranger || self.bindings.is_forwarded() {
            self.check_control()?;
        }
        match command {
            Command::AddSsh {
                name,
                key,
                certificate,
                policy,
                file,
                needs,
            } => {
                refuse_unknown_limits(&needs)?;
                let (key, certificate) = read_ssh(&key, certificate.as_deref())?;
                self.add_ssh(name, key, certificate.as_ref(), policy, file)
                    .await?;
            }
            Command::AddPgp {
                fingerprint,
                passphrase,
                policy,
                card,
                used_for,
                needs,
            } => {
                refuse_unknown_limits(&needs)?;
                let shared = Arc::clone(&self.shared);
                let used_for = used_for.map(|purpose| (purpose, self.peer.program.clone()));
                let add =
                    move || add_pgp(&shared, &fingerprint, passphrase, &policy, card, used_for);
                // Other programs must not wait for this.
                tokio::task::spawn_blocking(add)
                    .await
                    .map_err(|_| "the key failed unexpectedly".to_owned())??;
            }
            Command::Remove { fingerprint } => {
                if !self
                    .shared
                    .state()
                    .remove(|key| key.fingerprint == fingerprint)
                {
                    return Err("the agent does not hold this key".into());
                }
                self.shared.close_devices().await;
            }
            Command::ForgetCard { card } => {
                if let Some(cards) = &self.shared.cards {
                    cards.pin_changed(&card);
                }
                let source = Some(Source::Card(card));
                self.shared.state().forget(|key| key.source == source);
            }
            Command::Join(socket) => {
                let mut others = self.shared.others();
                let sockets = others.iter().cloned().chain([socket]).collect();
                *others = others_except(sockets, &self.shared.socket);
            }
            Command::Leave(socket) => self.shared.others().retain(|known| *known != socket),
            Command::Stop => self.shared.stop.notify_one(),
            Command::Terminal(terminal) => self.shared.approver.use_terminal(terminal)?,
            Command::LeaveTerminal(terminal) => self.shared.approver.leave_terminal(&terminal),
            Command::Status
            | Command::Through(_)
            | Command::SignPgp { .. }
            | Command::SignPgpDigest { .. }
            | Command::OpenPgpSessionKey { .. } => {}
        }
        Ok(Reply::Done)
    }

    fn control(&self) -> Result<(), AgentError> {
        self.check_control().map_err(|_| AgentError::Failure)
    }

    async fn add_credential(
        &self,
        identity: AddIdentity,
        limits: Limits,
    ) -> Result<(), AgentError> {
        self.control()?;
        let Limits {
            mut policy,
            provider,
        } = limits;
        policy.lifetime = policy
            .lifetime
            .or_else(|| (self.shared.preferences)().lifetime);
        let (pair, certificate, comment) = match identity.credential {
            PrivateCredential::Key { privkey, comment } => (privkey, None, comment),
            PrivateCredential::Cert {
                certificate,
                privkey,
                comment,
                ..
            } => {
                let pair = key_pair(privkey, certificate.public_key());
                let pair = pair.ok_or(AgentError::Failure)?;
                (pair, Some(certificate), comment)
            }
        };
        let key = PrivateKey::new(pair, comment.clone()).map_err(AgentError::other)?;
        if provider.is_some() && !needs_device(&key) {
            return Err(AgentError::Failure);
        }
        let name = if comment.is_empty() {
            "SSH key without a name".to_owned()
        } else {
            comment
        };
        let public = key.public_key().clone();
        let secret = Secret::ssh(key, provider);
        if !self.can_use(&secret).await {
            return Err(AgentError::Failure);
        }
        let held = Held::ssh(name, &public, secret, policy);
        let mut held = held.map_err(AgentError::other)?;
        if let Some(certificate) = certificate {
            // Alone: other programs send only this when they want only this.
            held = held.certified(&certificate).map_err(AgentError::other)?;
        }
        held.own = false;
        self.shared.state().add_foreign(held);
        // Now, since the file may be gone when the next program asks for keys. Without an
        // answer, the key only stays as long as it would have before.
        let shared = Arc::clone(&self.shared);
        let _ = tokio::task::spawn_blocking(move || shared.find_files()).await;
        Ok(())
    }

    /// Adds the keys of a PKCS#11 token.
    async fn add_token(&self, token: SmartcardKey, limits: Limits) -> Result<(), AgentError> {
        self.control()?;
        let Limits {
            mut policy,
            provider,
        } = limits;
        let devices = self.shared.devices.as_ref();
        let devices = devices.filter(|_| provider.is_none());
        let devices = devices.ok_or(AgentError::Failure)?;
        let lifetime = policy.lifetime;
        policy.lifetime = lifetime.or_else(|| (self.shared.preferences)().lifetime);
        let is_there = |key: &Held| key.token_provider() == Some(&*token.id);
        let mut added = false;
        let add = |keys: Vec<Identity>| {
            let keys = keys.into_iter().filter_map(|key| {
                // One of a kind that we cannot name must not hide the others.
                let mut held = Held::token(key, &token.id, policy.clone()).ok()?;
                held.own = false;
                Some(held)
            });
            let keys: Vec<_> = keys.collect();
            let mut state = self.shared.state();
            let is_gone = |old: &Held| is_there(old) && keys.iter().all(|key| key.id != old.id);
            state.keys.retain(|key| !is_gone(key));
            added = !keys.is_empty();
            for key in keys {
                state.add_foreign(key);
            }
        };
        let prompts = self.shared.approver.device_prompts();
        let loaded = devices.load(&token, prompts, add).await;
        if loaded.is_err() {
            // The attempt has closed the token.
            self.shared.state().keys.retain(|key| !is_there(key));
            self.shared.drop_lost_devices().await;
        }
        self.shared.close_devices().await;
        (loaded.is_ok() && added)
            .then_some(())
            .ok_or(AgentError::Failure)
    }

    /// The other agents, if this connection may use them now.
    fn others(&mut self) -> Option<&mut Others> {
        if self.peer.stranger || self.shared.state().locked.is_some() {
            return None;
        }
        let behind = self.shared.behind.get();
        self.others.choose(&self.shared.others(), behind);
        Some(&mut self.others)
    }

    async fn identities(&mut self) -> Vec<u8> {
        self.shared.refresh().await;
        let mut identities = Vec::new();
        let can_ask = self.shared.approver.can_ask();
        if !self.peer.stranger {
            let state = self.shared.state();
            let keys = state.keys.iter().filter(|_| state.locked.is_none());
            identities.extend(
                keys.filter(|key| !key.openpgp)
                    // Programs try other ways only without the key.
                    .filter(|key| key.secret.is_some() || can_ask)
                    .filter(|key| self.bindings.may_see(&key.policy.destinations))
                    .map(|key| Identity {
                        blob: key.id.clone(),
                        comment: key.name.clone().into_bytes(),
                    }),
            );
        }
        if let Some(others) = self.others() {
            for identity in others.identities().await {
                if identities.iter().all(|known| known.blob != identity.blob) {
                    identities.push(identity);
                }
            }
        }
        wire::encode_identities(&identities).unwrap_or_else(|_| vec![wire::FAILURE])
    }

    /// Answers with our own keys only.
    async fn answer_alone(&mut self, message: &[u8]) -> wire::Message {
        let request = Decoder::from_bytes(message)
            .ok()
            .and_then(|mut decoder| Message::decode(&mut decoder).ok());
        let response = match request {
            Some(request) => self.handle(request).await.unwrap_or(Response::Failure),
            None if self.attach_certificate(message).is_some() => Response::Success,
            None => Response::Failure,
        };
        let length = response.encoded_len().unwrap_or_default();
        let mut answer = Zeroizing::new(Vec::with_capacity(length));
        let encoded = response.encode(&mut *answer);
        if let Response::ExtensionResponse(extension) = response {
            // It may be the key of a message.
            extension.details.into_bytes().zeroize();
        }
        match encoded {
            Ok(()) => answer,
            Err(_) => vec![wire::FAILURE].into(),
        }
    }

    /// Whether we would have the key only if someone could unlock it. Then we do
    /// not tell that it is here, and leave it to another agent.
    fn only_offers(&self, id: &[u8]) -> bool {
        if self.shared.approver.can_ask() {
            return false;
        }
        let mut state = self.shared.state();
        let Some(key) = state.find(id) else {
            return false;
        };
        let (offered, fingerprint) = (key.offered, key.fingerprint.clone());
        offered && state.in_use(&fingerprint).is_none()
    }

    /// Answers a message, with the help of the other agents if necessary.
    async fn answer(&mut self, message: wire::Message) -> wire::Message {
        let kind = message.first().copied().unwrap_or_default();
        if kind == wire::REQUEST_IDENTITIES {
            return self.identities().await.into();
        }
        let answer = self.answer_alone(&message).await;
        let failed = answer.first() == Some(&wire::FAILURE);
        let mut rest = message.get(1..).unwrap_or_default();
        let subject = wire::string(&mut rest).unwrap_or_default();
        let caller = Arc::clone(&self.caller);
        // If the program ends, we hang up, and the other agent takes its question back.
        let help = match kind {
            // Told even while we are locked, or else they would take later
            // requests from another computer for ones from here.
            wire::EXTENSION if subject == SessionBind::NAME.as_bytes() => {
                self.others.bind(message.to_vec()).await;
                None
            }
            wire::SIGN_REQUEST | wire::REMOVE_IDENTITY if failed => {
                // Our no is final for a key that we hold. Another agent with the
                // same key must not undo a limit or the refusal of the user.
                if self.shared.state().find(subject).is_some() && !self.only_offers(subject) {
                    return answer;
                }
                if kind == wire::REMOVE_IDENTITY && self.check_control().is_err() {
                    return answer;
                }
                match self.others() {
                    Some(others) => {
                        let work = others.ask_holder(subject, &message);
                        caller.unless_gone(work).await.flatten()
                    }
                    None => None,
                }
            }
            // A wrong PIN must not use up another try there.
            wire::ADD_SMARTCARD_KEY | wire::ADD_SMARTCARD_KEY_CONSTRAINED
                if self.shared.devices.is_some() =>
            {
                None
            }
            wire::ADD_SMARTCARD_KEY | wire::ADD_SMARTCARD_KEY_CONSTRAINED
                if failed && self.check_control().is_ok() =>
            {
                match self.others() {
                    Some(others) => {
                        let work = others.hand_over(&message);
                        caller.unless_gone(work).await.flatten()
                    }
                    None => None,
                }
            }
            // What we cannot hold, such as security keys.
            wire::ADD_IDENTITY | wire::ADD_ID_CONSTRAINED | wire::REMOVE_SMARTCARD_KEY
                if failed && self.check_control().is_ok() =>
            {
                match self.others() {
                    Some(others) => {
                        let work = others.ask_any(&message);
                        caller.unless_gone(work).await.flatten()
                    }
                    None => None,
                }
            }
            wire::REMOVE_ALL_IDENTITIES if !failed => {
                if let Some(others) = self.others() {
                    others.tell_all(&message).await;
                }
                None
            }
            _ => None,
        };
        help.unwrap_or(answer)
    }

    /// Whether SHA-1 is acceptable here. It is broken, so that others could move a
    /// signature to another text. For a login that would have to happen within
    /// the seconds that it takes, and old servers accept nothing else. The agent
    /// of OpenSSH does the same.
    fn may_use_sha1(&self, id: &[u8], purpose: &Purpose, flags: u32) -> bool {
        // Cards sign only with SHA-2 here, and the server would refuse that.
        let is_on_card = |key: &mut Held| key.card().is_some();
        let is_on_card = self.shared.state().find(id).is_some_and(is_on_card);
        flags == 0 && matches!(purpose, Purpose::Login(_)) && !is_on_card
    }

    /// Signs with a key that may be used.
    async fn sign_with(
        &self,
        secret: Secret,
        id: Vec<u8>,
        request: SignRequest,
    ) -> Result<Signature, AgentError> {
        let key = match secret {
            Secret::Ssh(key) => key,
            Secret::Pgp(key) => key.login(&id).ok_or(AgentError::Failure)?,
            Secret::SecurityKey(key) => {
                let devices = self.shared.devices.as_ref().ok_or(AgentError::Failure)?;
                let prompts = self.shared.approver.device_prompts();
                let work = devices.sign_with_key(&key, &request, prompts);
                // The security key stops blinking when nobody waits any more.
                let signature = self.caller.unless_gone(work).await;
                let signature = signature.ok_or(AgentError::Failure)?;
                return signature.map_err(AgentError::other);
            }
            Secret::Card(key) => {
                let work = move || key.log_in(&id, &request);
                let signature = tokio::task::spawn_blocking(work).await;
                let signature = signature.map_err(AgentError::other)?;
                return signature.map_err(|_| AgentError::Failure);
            }
            Secret::Token(key) => {
                let devices = self.shared.devices.as_ref().ok_or(AgentError::Failure)?;
                let signature = devices.sign_with_token(&key, &request).await;
                if signature.is_err() {
                    self.shared.drop_lost_devices().await;
                }
                return signature.map_err(AgentError::other);
            }
        };
        tokio::task::spawn_blocking(move || sign_ssh(&key, &request))
            .await
            .map_err(AgentError::other)?
    }
}

/// Reads an unlocked SSH key and its certificate.
fn read_ssh(
    key: &SecretText,
    certificate: Option<&str>,
) -> Result<(PrivateKey, Option<Certificate>), Refusal> {
    let key = PrivateKey::from_openssh(&*key.0).map_err(|e| e.to_string())?;
    if key.is_encrypted() {
        return Err("the key is locked".into());
    }
    let certificate = certificate
        .map(Certificate::from_openssh)
        .transpose()
        .map_err(|e| e.to_string())?;
    if certificate
        .as_ref()
        .is_some_and(|c| c.public_key() != key.public_key().key_data())
    {
        return Err("the certificate is for another key".into());
    }
    Ok((key, certificate))
}

/// Skips the secret part of a key that comes with a certificate, for the kinds that
/// the library does not know. `None` for all others.
fn skip_private(algorithm: &Algorithm, rest: &mut &[u8]) -> Option<()> {
    match algorithm {
        Algorithm::MlDsa44Ed25519 | Algorithm::MlDsa87P384 => {
            wire::string(rest)?;
        }
        Algorithm::SkEd25519 | Algorithm::SkEcdsaSha2NistP256 => {
            if *algorithm == Algorithm::SkEd25519 {
                let _public = wire::string(rest)?;
            }
            let _application = wire::string(rest)?;
            let (_flags, after) = rest.split_first()?;
            *rest = after;
            let _handle = wire::string(rest)?;
            let _reserved = wire::string(rest)?;
        }
        _ => return None,
    }
    Some(())
}

/// Reads the limits at the end of a message.
fn read_constraints(rest: &[u8]) -> Option<Vec<KeyConstraint>> {
    let mut decoder = Decoder::from_bytes(rest).ok()?;
    let mut constraints = Vec::new();
    while !decoder.is_finished() {
        constraints.push(KeyConstraint::decode(&mut decoder).ok()?);
    }
    Some(constraints)
}

/// Why a command was not carried out.
#[derive(Debug)]
enum Refusal {
    Reason(String),
    /// Another passphrase or PIN may work.
    Secret(String),
}

impl From<String> for Refusal {
    fn from(reason: String) -> Self {
        Self::Reason(reason)
    }
}

impl From<&str> for Refusal {
    fn from(reason: &str) -> Self {
        Self::Reason(reason.to_owned())
    }
}

impl From<LoadError> for Refusal {
    fn from(error: LoadError) -> Self {
        match error {
            LoadError::Passphrase | LoadError::Pin(_) => Self::Secret(error.to_string()),
            LoadError::Other(reason) => Self::Reason(reason),
        }
    }
}

impl From<Refusal> for Reply {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Reason(reason) => Self::Failed(reason),
            Refusal::Secret(reason) => Self::WrongSecret(reason),
        }
    }
}

fn refuse_unknown_limits(needed: &[String]) -> Result<(), Refusal> {
    match unknown_limit(needed) {
        None => Ok(()),
        Some(name) => Err(format!(
            "this agent is older than the program and does not know the limit `{name}`; restart it"
        )
        .into()),
    }
}

/// Adds an OpenPGP key from our own programs. Deriving a key from the passphrase
/// takes a while. `used_for` tells for what the user has typed the passphrase, and
/// in which program.
fn add_pgp(
    shared: &Shared,
    fingerprint: &str,
    passphrase: Option<SecretText>,
    policy: &Policy,
    card: Option<String>,
    used_for: Option<(Purpose, Option<String>)>,
) -> Result<(), Refusal> {
    if !policy.only.is_empty() {
        return Err("the purpose of OpenPGP signatures cannot be checked".into());
    }
    let passphrase = passphrase.map(|text| SecretString::from(text.0.as_str()));
    let used_for = used_for.filter(|_| passphrase.is_some());
    let before = shared.state().absences().load(Ordering::Relaxed);
    let store = KeyStore::new(shared.openpgp.clone());
    let entry = store.find(fingerprint).map_err(|e| e.to_string())?;
    let id = &entry.info.fingerprint;
    let cards = shared.cards.as_ref();
    let keys = Held::openpgp(&entry, &store, cards.is_some(), policy)?;
    if keys.is_empty() {
        return Err("there is no secret here that signs, opens messages or logs in".into());
    }
    let source = card.map_or(Source::Store, Source::Card);
    if matches!(source, Source::Card(_)) && keys.iter().all(|k| k.source.as_ref() != Some(&source))
    {
        return Err("the key is not on this card".into());
    }
    let has_card = keys.iter().any(|key| key.source != Some(Source::Store));
    let secret = match (&source, passphrase) {
        (Source::Card(card), Some(pin)) => {
            let cards = cards.ok_or("this agent does not use cards")?;
            let pin = (Pin::new(pin), cards.changes(card));
            // The card has checked the PIN, and may still be in use.
            Some(on_card(card, id, &store, cards, pin).map_err(|e| e.to_string())?)
        }
        (_, passphrase) if keys.iter().any(|key| key.source == Some(Source::Store)) => {
            match load(&Source::Store, id, &store, cards, passphrase.as_ref()) {
                // The card may be all that is needed.
                Err(LoadError::Passphrase) if passphrase.is_none() && has_card => None,
                secret => Some(secret?),
            }
        }
        // A card asks for its PIN at the first use.
        _ => None,
    };
    let mut state = shared.state();
    // Other parts of the key stay as they are when this one only returns.
    let returns = state.keys.iter().any(|key| {
        let is_same = key.fingerprint == *id && key.source.as_ref() == Some(&source);
        is_same && key.secret.is_none() && key.policy == *policy
    });
    if !returns {
        state.keys.retain(|key| key.fingerprint != *id);
        for key in keys {
            state.add(key);
        }
    }
    // If the user left in the meantime, the key waits like the others.
    let is_here = state.absences().load(Ordering::Relaxed) == before;
    if !is_here {
        state.forget(|key| key.fingerprint == *id);
    } else if let Some(secret) = secret {
        state.restore(id, &source, &secret);
        // The question for the passphrase takes the place of the first one.
        if let Some((purpose, program)) = used_for.filter(|_| returns) {
            state.has_typed(id, &source, purpose, program);
        }
    }
    Ok(())
}

/// The list without repetitions and without ourselves, which would never end.
fn others_except(sockets: Vec<PathBuf>, own: &Path) -> Vec<PathBuf> {
    let real = |path: &Path| path.canonicalize().unwrap_or_else(|_| path.to_owned());
    let mut kept: Vec<PathBuf> = Vec::new();
    for socket in sockets {
        if real(&socket) != real(own) && !kept.contains(&socket) {
            kept.push(socket);
        }
    }
    kept
}

#[ssh_agent_lib::async_trait]
impl Session for Connection {
    async fn sign(&mut self, request: SignRequest) -> Result<Signature, AgentError> {
        let id = id_of(&request.credential)?;
        let purpose = Purpose::of(&request.data);
        let sha1 = asks_for_sha1(&id, request.flags);
        if sha1 && !self.may_use_sha1(&id, &purpose, request.flags) {
            return Err(AgentError::Failure);
        }
        let secret = self.authorize_as(&id, purpose.clone(), &request.data, sha1);
        let secret = secret.await.map_err(|_| AgentError::Failure)?;
        let signature = self.sign_with(secret, id.clone(), request).await?;
        if sha1 {
            self.shared.note_sha1(&id, purpose).await;
        }
        Ok(signature)
    }

    async fn add_identity(&mut self, identity: AddIdentity) -> Result<(), AgentError> {
        self.add_credential(identity, Limits::default()).await
    }

    async fn add_identity_constrained(
        &mut self,
        identity: AddIdentityConstrained,
    ) -> Result<(), AgentError> {
        let limits = Limits::read(identity.constraints)?;
        self.add_credential(identity.identity, limits).await
    }

    async fn add_smartcard_key(&mut self, key: SmartcardKey) -> Result<(), AgentError> {
        self.add_token(key, Limits::default()).await
    }

    async fn add_smartcard_key_constrained(
        &mut self,
        key: AddSmartcardKeyConstrained,
    ) -> Result<(), AgentError> {
        self.add_token(key.key, Limits::read(key.constraints)?)
            .await
    }

    async fn remove_smartcard_key(&mut self, key: SmartcardKey) -> Result<(), AgentError> {
        self.control()?;
        let is_there = |held: &Held| held.token_provider() == Some(&*key.id);
        if !self.shared.state().remove(is_there) {
            return Err(AgentError::Failure);
        }
        if let Some(devices) = &self.shared.devices {
            // If this fails, all tokens are closed the hard way.
            if devices.unload(&key).await.is_err() {
                self.shared.drop_lost_devices().await;
            }
        }
        self.shared.close_devices().await;
        Ok(())
    }

    async fn remove_identity(&mut self, identity: RemoveIdentity) -> Result<(), AgentError> {
        self.control()?;
        let id = id_of(&identity.credential)?;
        let removed = self.shared.state().remove(|key| key.id == id);
        self.shared.close_devices().await;
        removed.then_some(()).ok_or(AgentError::Failure)
    }

    async fn remove_all_identities(&mut self) -> Result<(), AgentError> {
        self.control()?;
        self.shared.state().remove(|_| true);
        self.shared.close_devices().await;
        Ok(())
    }

    async fn lock(&mut self, password: String) -> Result<(), AgentError> {
        let password = SecretString::from(password);
        self.control()?;
        let mut state = self.shared.state();
        // Another program may have been faster.
        if state.locked.is_some() {
            return Err(AgentError::Failure);
        }
        state.locked = Some(password);
        Ok(())
    }

    async fn unlock(&mut self, password: String) -> Result<(), AgentError> {
        let password = SecretString::from(password);
        if self.peer.stranger || self.bindings.is_forwarded() {
            return Err(AgentError::Failure);
        }
        // Through several connections, guessing would not be slow.
        let _turn = self.shared.unlocking.lock().await;
        if self.caller.is_gone() {
            return Err(AgentError::Failure);
        }
        let unlocked = {
            let mut state = self.shared.state();
            let matches = state
                .locked
                .as_ref()
                .is_some_and(|locked| locked.expose_secret() == password.expose_secret());
            if matches {
                state.locked = None;
            }
            matches
        };
        if !unlocked {
            // Makes guessing slow, and hides how much of the password fits.
            tokio::time::sleep(PENALTY).await;
            return Err(AgentError::Failure);
        }
        Ok(())
    }

    async fn extension(&mut self, extension: Extension) -> Result<Option<Extension>, AgentError> {
        // OpenSSH announces with this for whom it opens the connection.
        if extension.name == SessionBind::NAME {
            let added = self.bindings.add(extension.details.as_ref());
            return added.then_some(None).ok_or(AgentError::Failure);
        }
        if extension.name == QueryResponse::NAME {
            // One name after the other. The library would put their length in
            // front, which OpenSSH does not understand.
            let mut names = Vec::new();
            for name in [QueryResponse::NAME, SessionBind::NAME, protocol::NAME] {
                name.encode(&mut names).map_err(AgentError::other)?;
            }
            return Ok(Some(Extension {
                name: QueryResponse::NAME.to_owned(),
                details: names.into(),
            }));
        }
        let command = unpack(extension).ok_or(AgentError::Failure)?;
        if let Command::Through(way) = command {
            // Only takes possibilities away, so everybody may say it.
            self.others.come_through(way);
            return pack(&Reply::Done).map(Some).map_err(AgentError::other);
        }
        let reply = self.command(command).await.unwrap_or_else(Refusal::into);
        pack(&reply).map(Some).map_err(AgentError::other)
    }
}

#[cfg(windows)]
fn bind(socket: &Path) -> Result<Listener, ServeError> {
    Listener::bind(socket).map_err(|source| ServeError::Io {
        path: socket.to_owned(),
        source,
    })
}

/// The user who runs the agent, as a number.
#[cfg(unix)]
fn owner(socket: &Path) -> io::Result<u32> {
    use std::os::unix::fs::MetadataExt;
    Ok(socket.metadata()?.uid())
}

/// Users have no numbers here, and nothing needs one.
// The caller is the same on all systems, and on the others this can fail.
#[cfg(windows)]
#[expect(clippy::unnecessary_wraps)]
fn owner(_: &Path) -> io::Result<u32> {
    Ok(0)
}

/// Waits until the system or the user ends the program.
async fn interrupted() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// Opens the sockets of `GnuPG`. A failure is no reason to do without the rest,
/// so it is only remembered.
#[cfg(unix)]
async fn open_gnupg(
    setup: Option<Result<gnupg::Setup, gnupg::Broken>>,
    shared: &Shared,
) -> Option<gnupg::Service> {
    let (service, status) = gnupg::Service::open(setup?).await;
    *shared.gnupg() = Some(status);
    if let Some((name, real)) = service.for_ssh() {
        let open: Reach = Box::new(move || {
            let real = Arc::clone(&real);
            Box::pin(async move { real.ssh().await })
        });
        // Nobody has set it before.
        let _ = shared.behind.set(Arc::new(Behind { name, open }));
    }
    Some(service)
}

/// Never ends.
#[cfg(unix)]
async fn serve_gnupg(service: Option<&gnupg::Service>, shared: &Arc<Shared>) {
    match service {
        Some(service) => service.serve(shared).await,
        None => std::future::pending().await,
    }
}

/// Runs the agent until it is stopped. All unlocked keys are only in its memory.
///
/// `ready` is called once programs can connect.
///
/// # Errors
/// Fails when another agent is running or the socket cannot be used.
pub fn run(setup: Setup, ready: impl FnOnce()) -> Result<(), ServeError> {
    let Setup {
        socket,
        #[cfg(unix)]
        passed,
        openpgp,
        others,
        offers,
        files,
        devices,
        cards,
        approver,
        preferences,
        #[cfg(unix)]
        gnupg,
    } = setup;
    let io_error = |source| ServeError::Io {
        path: socket.clone(),
        source,
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(io_error)?;
    let user = Arc::clone(&approver);
    let result = runtime.block_on(async {
        #[cfg(unix)]
        let mut opened = Socket::open(&socket, passed).await?;
        #[cfg(unix)]
        let (socket, listener) = (&*opened.path, &mut opened.listener);
        #[cfg(windows)]
        let (socket, listener) = (&*socket, &mut bind(&socket)?);
        let owner = owner(socket).map_err(io_error)?;
        let shared = Arc::new(Shared {
            id: new_id(),
            state: Mutex::default(),
            openpgp,
            socket: socket.to_owned(),
            others: Mutex::new(others_except(others, socket)),
            cards: cards.map(|read| Arc::new(Cards::new(read, Arc::clone(&approver)))),
            approver,
            devices: devices.map(Devices::new),
            preferences,
            offers,
            files,
            offered: Mutex::default(),
            gnupg: Mutex::default(),
            behind: OnceLock::new(),
            misses_lock: AtomicBool::new(false),
            asking: tokio::sync::Mutex::default(),
            asks_for: Mutex::default(),
            unlocking: tokio::sync::Mutex::default(),
            stop: Notify::new(),
        });
        #[cfg(unix)]
        let gnupg = open_gnupg(gnupg, &shared).await;
        #[cfg(unix)]
        let for_gnupg = serve_gnupg(gnupg.as_ref(), &shared);
        // GnuPG is only served through Unix sockets.
        #[cfg(windows)]
        let for_gnupg = std::future::pending::<()>();
        ready();
        let clean = async {
            loop {
                tokio::time::sleep(CLEANING).await;
                shared.state().clean();
                shared.close_idle_devices();
            }
        };
        let result = tokio::select! {
            result = listen(listener, Arc::clone(&shared)) => result.map_err(io_error),
            () = interrupted() => Ok(()),
            () = clean => Ok(()),
            () = shared.forget_on_lock(owner) => Ok(()),
            () = for_gnupg => Ok(()),
            () = shared.stop.notified() => {
                // Time for the answer to the program that asked for this.
                tokio::time::sleep(Duration::from_millis(100)).await;
                Ok(())
            }
        };
        #[cfg(unix)]
        {
            opened.remove();
            if let Some(gnupg) = gnupg {
                gnupg.close().await;
            }
        }
        result
    });
    // A question that is still open must not keep the program running, nor leave
    // a terminal in which nothing is shown.
    user.end();
    runtime.shutdown_background();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::State;
    use crate::policy::{CannotAsk, Request};

    /// Agrees to everything and counts the questions.
    #[derive(Default)]
    struct User(Mutex<Vec<Request>>);

    impl Approver for User {
        fn approve(&self, request: &Request) -> Result<bool, CannotAsk> {
            self.0.lock().unwrap().push(request.clone());
            Ok(true)
        }
    }

    const ID: &[u8] = b"key";

    /// Shared state with one key, for which an answer holds for an hour.
    fn agent() -> (Arc<Shared>, Arc<User>) {
        let user = Arc::new(User::default());
        let pair = ssh_key::private::Ed25519Keypair::from_seed(&[7; 32]);
        let secret = Secret::Ssh(Arc::new(PrivateKey::from(pair)));
        let policy = Policy {
            approval: Approval::Remember(Duration::from_secs(3600)),
            ..Policy::default()
        };
        let mut state = State::default();
        state.add(Held::new(
            ID.to_vec(),
            "laptop".to_owned(),
            "fingerprint".to_owned(),
            "ssh-ed25519",
            Some(secret),
            policy,
        ));
        let shared = Shared {
            id: 0,
            state: Mutex::new(state),
            openpgp: PathBuf::from("/nonexistent"),
            socket: PathBuf::from("/nonexistent"),
            others: Mutex::default(),
            approver: Arc::clone(&user) as Arc<dyn Approver>,
            devices: None,
            cards: None,
            preferences: Box::new(Preferences::default),
            offers: Box::new(Vec::new),
            files: Box::new(Vec::new),
            offered: Mutex::default(),
            gnupg: Mutex::default(),
            behind: OnceLock::new(),
            misses_lock: AtomicBool::new(false),
            asking: tokio::sync::Mutex::default(),
            asks_for: Mutex::default(),
            unlocking: tokio::sync::Mutex::default(),
            stop: Notify::new(),
        };
        (Arc::new(shared), user)
    }

    fn connect(shared: &Arc<Shared>, program: &str, forwarded: bool) -> Connection {
        let mut bindings = Bindings::default();
        if forwarded {
            // One that cannot be read counts as forwarded.
            bindings.add(b"");
        }
        Connection {
            shared: Arc::clone(shared),
            peer: Peer {
                program: Some(program.to_owned()),
                stranger: false,
            },
            caller: Arc::default(),
            bindings,
            others: Others::new(0),
        }
    }

    fn run<T>(work: impl Future<Output = T>) -> T {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build();
        runtime.unwrap().block_on(work)
    }

    #[test]
    fn answer_covers_only_the_same_purpose_and_program() {
        let (shared, user) = agent();
        let git = || Purpose::Signature("git".to_owned());
        let login = || Purpose::Login("me".to_owned());
        for (program, purpose, questions) in [
            ("ssh-keygen", git(), 1),
            ("ssh-keygen", git(), 1),
            ("ssh-keygen", login(), 2),
            ("other", git(), 3),
            // The first answer still holds.
            ("ssh-keygen", git(), 3),
        ] {
            let connection = connect(&shared, program, false);
            assert!(run(connection.authorize(ID, purpose, b"")).is_ok());
            assert_eq!(user.0.lock().unwrap().len(), questions, "{program}");
        }
    }

    #[test]
    fn other_computer_needs_an_answer_each_time() {
        let (shared, user) = agent();
        let sign = |forwarded| {
            let connection = connect(&shared, "ssh", forwarded);
            let purpose = Purpose::Login("me".to_owned());
            assert!(run(connection.authorize(ID, purpose, b"")).is_ok());
        };
        for forwarded in [false, true, true] {
            sign(forwarded);
        }
        let asked = user.0.lock().unwrap();
        let remembered: Vec<_> = asked.iter().map(|r| r.remember.is_some()).collect();
        assert_eq!(remembered, [true, false, false]);
    }

    #[test]
    fn only_one_password_at_a_time_is_tried() {
        let (shared, _) = agent();
        let mut first = connect(&shared, "ssh-add", false);
        let mut second = connect(&shared, "ssh-add", false);
        run(async {
            first.lock("right".to_owned()).await.unwrap();
            // The first password stays.
            assert!(second.lock("other".to_owned()).await.is_err());
            let start = std::time::Instant::now();
            let (wrong, right) = tokio::join!(
                first.unlock("wrong".to_owned()),
                second.unlock("right".to_owned())
            );
            assert!(wrong.is_err() && right.is_ok());
            assert!(start.elapsed() >= PENALTY);
            // Of a program that has ended, none is tried.
            first.lock("right".to_owned()).await.unwrap();
            second.caller.leave();
            assert!(second.unlock("right".to_owned()).await.is_err());
        });
        assert!(shared.state().locked.is_some());
    }

    #[test]
    fn other_computer_gets_no_openpgp_signature() {
        let (shared, user) = agent();
        let command = Command::SignPgp {
            fingerprint: "fingerprint".to_owned(),
            data: b"forged".to_vec(),
        };
        let refused = run(connect(&shared, "ssh", true).command(command))
            .err()
            .unwrap();
        assert!(
            matches!(&refused, Refusal::Reason(why) if why.contains("on the computer of the agent")),
            "{refused:?}"
        );
        assert!(user.0.lock().unwrap().is_empty());
    }

    /// The secret is read from a pipe, so the user can leave while that goes on.
    #[cfg(unix)]
    #[test]
    fn key_is_not_kept_if_the_user_leaves_while_it_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let pair = ssh_key::private::Ed25519Keypair::from_seed(&[7; 32]);
        let key = PrivateKey::from(pair);
        let text = key.to_openssh(ssh_key::LineEnding::LF).unwrap();
        for leaves in [false, true] {
            // A new one each time. A program that another test starts can hold the
            // reading end of the last one for a moment, and we would not wait then.
            let file = dir.path().join(format!("key {leaves}"));
            let made = std::process::Command::new("mkfifo").arg(&file).status();
            assert!(made.unwrap().success());
            let (shared, _) = agent();
            {
                let mut state = shared.state();
                let held = state.find(ID).unwrap();
                held.fingerprint = key.fingerprint(ssh_key::HashAlg::Sha256).to_string();
                held.source = Some(Source::File(file.clone()));
                held.secret = None;
            }
            let program = {
                let shared = Arc::clone(&shared);
                std::thread::spawn(move || {
                    let connection = connect(&shared, "ssh", false);
                    let purpose = Purpose::Login("me".to_owned());
                    run(connection.authorize(ID, purpose, b"")).is_ok()
                })
            };
            // Returns once the agent begins to read.
            let mut pipe = std::fs::OpenOptions::new().write(true).open(&file).unwrap();
            if leaves {
                shared.state().leave();
            }
            pipe.write_all(text.as_bytes()).unwrap();
            drop(pipe);
            assert_eq!(program.join().unwrap(), !leaves);
            let is_kept = shared.state().find(ID).unwrap().secret.is_some();
            assert_eq!(is_kept, !leaves);
        }
    }
}
