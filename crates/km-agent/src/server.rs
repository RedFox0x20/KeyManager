//! The agent itself. It speaks the protocol of the OpenSSH agent.

use crate::away::Watch;
use crate::others::Others;
use crate::policy::{Approval, Approver, Policy, Purpose, Request};
use crate::protocol::{Command, HeldKey, Reply, Status, pack, unpack, whole_seconds};
use crate::wire::{self, Identity};
use km_pgp::message::{self, Signer};
use km_pgp::store::KeyStore;
#[cfg(unix)]
use km_platform::fs::create_private_dir;
use secrecy::{ExposeSecret, SecretString};
use signature::Signer as _;
#[cfg(windows)]
use ssh_agent_lib::agent::NamedPipeListener as Listener;
use ssh_agent_lib::agent::{ListeningSocket, Session};
use ssh_agent_lib::error::AgentError;
use ssh_agent_lib::proto::extension::{MessageExtension, SessionBind};
use ssh_agent_lib::proto::{
    AddIdentity, AddIdentityConstrained, Extension, KeyConstraint, PrivateCredential,
    PrivateKeyData, PublicCredential, RemoveIdentity, Request as Message, Response, SignRequest,
};
use ssh_agent_lib::ssh_encoding::{Decode, Decoder, Encode};
use ssh_key::private::{EcdsaKeypair, KeypairData, RsaKeypair};
use ssh_key::public::{EcdsaPublicKey, KeyData};
use ssh_key::{Certificate, HashAlg, PrivateKey, PublicKey, Signature};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};
#[cfg(unix)]
use tokio::net::UnixListener as Listener;
use tokio::sync::Notify;

/// How often keys whose time is over are erased.
const CLEANING: Duration = Duration::from_secs(5);
/// Wait before another attempt to find out when the screen is locked.
const RETRY: Duration = Duration::from_secs(5);
/// Wait before the next connection after one failed.
const BREAK: Duration = Duration::from_millis(200);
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

/// Reads the preferences. Called again each time they matter, so that changes
/// apply to an agent that is running.
pub type ReadPreferences = Box<dyn Fn() -> Preferences + Send + Sync>;

/// A moment in the future. Of the two clocks, one stands still while the
/// computer sleeps, and the other can be set back.
#[derive(Debug, Clone, Copy)]
struct Deadline {
    steady: Instant,
    wall: SystemTime,
}

impl Deadline {
    /// `None` for a time too far away to matter.
    fn after(time: Duration) -> Option<Self> {
        Some(Self {
            steady: Instant::now().checked_add(time)?,
            wall: SystemTime::now().checked_add(time)?,
        })
    }

    fn left(&self) -> Duration {
        let wall = self.wall.duration_since(SystemTime::now());
        self.steady
            .saturating_duration_since(Instant::now())
            .min(wall.unwrap_or_default())
    }

    fn is_over(&self) -> bool {
        self.left().is_zero()
    }
}

#[derive(Clone)]
enum Secret {
    Ssh(Arc<PrivateKey>),
    Pgp(Arc<Signer>),
}

/// A yes of the user that still holds. It covers only what the question named.
struct Approved {
    purpose: Purpose,
    program: Option<String>,
    until: Deadline,
}

struct Held {
    /// How the protocol names it: the public key or the certificate. For an
    /// OpenPGP key, its fingerprint.
    id: Vec<u8>,
    name: String,
    fingerprint: String,
    /// What the certificate says that it is for, if this is one.
    certificate: Option<String>,
    secret: Secret,
    policy: Policy,
    expires: Option<Deadline>,
    approved: Vec<Approved>,
    /// Whether our own client added it, and so chose its limits.
    own: bool,
}

impl Held {
    fn pgp(name: String, fingerprint: String, signer: Signer, policy: Policy) -> Self {
        let id = fingerprint.clone().into_bytes();
        let secret = Secret::Pgp(Arc::new(signer));
        Self::new(id, name, fingerprint, secret, policy)
    }

    fn ssh(name: String, key: Arc<PrivateKey>, policy: Policy) -> Result<Self, ssh_key::Error> {
        let id = key.public_key().to_bytes()?;
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        Ok(Self::new(id, name, fingerprint, Secret::Ssh(key), policy))
    }

    /// The same key, but offered with a certificate.
    fn certified(&self, certificate: &Certificate) -> Result<Self, ssh_key::Error> {
        Ok(Self {
            id: certificate.to_bytes()?,
            name: self.name.clone(),
            fingerprint: self.fingerprint.clone(),
            certificate: Some(certificate.key_id().to_owned()),
            secret: self.secret.clone(),
            policy: self.policy.clone(),
            expires: self.expires,
            approved: Vec::new(),
            own: self.own,
        })
    }

    fn new(id: Vec<u8>, name: String, fingerprint: String, secret: Secret, policy: Policy) -> Self {
        Self {
            id,
            name,
            fingerprint,
            certificate: None,
            secret,
            expires: policy.lifetime.and_then(Deadline::after),
            policy,
            approved: Vec::new(),
            own: true,
        }
    }

    /// Takes over the limits of the same key that is here already. Otherwise,
    /// a program that adds it again, as ssh does by itself with
    /// `AddKeysToAgent`, would lift them.
    fn keep_limits(&mut self, old: &Self) {
        self.policy.approval = self.policy.approval.stricter(old.policy.approval);
        if self.policy.only.is_empty() {
            self.policy.only.clone_from(&old.policy.only);
        }
        // Other programs may give their own keys more time, like in OpenSSH.
        if old.own {
            self.own = true;
            self.expires = match (self.expires, old.expires) {
                (Some(new), Some(old)) if new.left() < old.left() => Some(new),
                (new, old) => old.or(new),
            };
        }
    }

    fn describe(&self) -> HeldKey {
        let (algorithm, openpgp) = match &self.secret {
            Secret::Ssh(key) => (key.algorithm().as_str().to_owned(), false),
            Secret::Pgp(_) => ("openpgp".to_owned(), true),
        };
        let mut policy = self.policy.clone();
        policy.lifetime = self.expires.map(|end| whole_seconds(end.left()));
        HeldKey {
            name: self.name.clone(),
            algorithm,
            fingerprint: self.fingerprint.clone(),
            openpgp,
            certificate: self.certificate.clone(),
            policy,
        }
    }
}

#[derive(Default)]
struct State {
    keys: Vec<Held>,
    locked: Option<SecretString>,
}

impl State {
    fn clean(&mut self) {
        self.keys
            .retain(|key| key.expires.is_none_or(|end| !end.is_over()));
    }

    fn add(&mut self, key: Held) {
        self.keys.retain(|old| old.id != key.id);
        self.keys.push(key);
    }

    /// Forgets the key together with its certificates. Returns whether it was
    /// there.
    fn remove(&mut self, fingerprint: &str) -> bool {
        let before = self.keys.len();
        self.keys.retain(|key| key.fingerprint != fingerprint);
        self.keys.len() != before
    }

    /// Adds a key from another program, which cannot lift limits.
    fn add_foreign(&mut self, mut key: Held) {
        // The key may be here with a certificate, without one, or both.
        for old in &self.keys {
            if old.fingerprint == key.fingerprint {
                key.keep_limits(old);
            }
        }
        self.add(key);
    }

    fn find(&mut self, id: &[u8]) -> Option<&mut Held> {
        self.keys.iter_mut().find(|key| key.id == id)
    }
}

struct Shared {
    state: Mutex<State>,
    openpgp: KeyStore,
    socket: PathBuf,
    /// Other agents whose keys are offered as well.
    others: Mutex<Vec<PathBuf>>,
    approver: Arc<dyn Approver>,
    preferences: ReadPreferences,
    /// Whether the last attempt to find out about the screen lock failed.
    misses_lock: AtomicBool,
    /// Held while the user is asked, so that questions come one by one.
    asking: tokio::sync::Mutex<()>,
    stop: Notify,
}

impl Shared {
    /// The state without keys whose time is over.
    fn state(&self) -> MutexGuard<'_, State> {
        // No operation leaves the state half changed when it panics.
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.clean();
        state
    }

    fn others(&self) -> MutexGuard<'_, Vec<PathBuf>> {
        self.others.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Forgets the keys each time the user leaves the computer. Never ends.
    async fn forget_on_lock(&self, user: u32) {
        loop {
            if (self.preferences)().forget_on_lock {
                let watch = Watch::open(user).await;
                self.misses_lock.store(watch.is_none(), Ordering::Relaxed);
                if let Some(mut watch) = watch {
                    while watch.left().await.is_some() {
                        // It may have been turned off in the meantime.
                        if (self.preferences)().forget_on_lock {
                            self.state().keys.clear();
                        }
                    }
                }
            }
            tokio::time::sleep(RETRY).await;
        }
    }

    /// The key, unless the agent is locked or the key has another purpose.
    /// Also tells whether the user has to be asked.
    fn lookup(&self, id: &[u8], purpose: &Purpose, from: &Origin) -> Result<Found, String> {
        let mut state = self.state();
        if state.locked.is_some() {
            return Err("the agent is locked".to_owned());
        }
        let key = state.find(id).ok_or("the agent does not hold this key")?;
        if !key.policy.permits(purpose) {
            let only = key.policy.only.join(", ");
            return Err(format!("the key may be used only for: {only}"));
        }
        let remembered = key.approved.iter().any(|approved| {
            approved.purpose == *purpose
                && approved.program == from.program
                && !approved.until.is_over()
        });
        Ok(Found {
            name: key.name.clone(),
            fingerprint: key.fingerprint.clone(),
            secret: key.secret.clone(),
            ask: match key.policy.approval {
                Approval::Always => None,
                // Nobody can tell which program on the other computer asks.
                Approval::Remember(_) if from.forwarded => Some(None),
                Approval::Remember(_) if remembered => None,
                Approval::Ask => Some(None),
                Approval::Remember(time) => Some(Some(time)),
            },
        })
    }
}

/// Where a request comes from.
struct Origin {
    program: Option<String>,
    forwarded: bool,
}

struct Found {
    name: String,
    fingerprint: String,
    secret: Secret,
    /// Whether to ask, and how long the answer holds.
    ask: Option<Option<Duration>>,
}

/// What is known about the other end of a connection.
#[derive(Debug, Clone, Default)]
struct Peer {
    program: Option<String>,
    /// Whether another user is at the other end.
    stranger: bool,
}

struct Connection {
    shared: Arc<Shared>,
    peer: Peer,
    forwarded: bool,
    others: Others,
}

#[cfg(unix)]
fn peer(socket: &tokio::net::UnixStream) -> Peer {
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

/// Serves programs until the socket fails.
async fn listen(mut listener: Listener, shared: Arc<Shared>) -> io::Result<()> {
    let mut failing = false;
    loop {
        let mut stream = match ListeningSocket::accept(&mut listener).await {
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
            forwarded: false,
            others: Others::default(),
        };
        tokio::spawn(async move {
            // An error means that the program is gone or does not speak the
            // protocol. Either way, there is nobody to tell.
            while let Ok(Some(message)) = wire::read(&mut stream).await {
                let answer = connection.answer(message).await;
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

#[cfg(all(unix, not(target_os = "linux")))]
const fn program_name(_process: i32) -> Option<String> {
    None
}

impl Connection {
    /// Finds a key and asks the user if necessary.
    async fn authorize(&self, id: &[u8], purpose: Purpose) -> Result<Secret, String> {
        let shared = &self.shared;
        if self.peer.stranger {
            return Err("this is the agent of another user".to_owned());
        }
        let from = Origin {
            program: self.peer.program.clone(),
            forwarded: self.forwarded,
        };
        let found = shared.lookup(id, &purpose, &from)?;
        if found.ask.is_none() {
            return Ok(found.secret);
        }
        let _turn = shared.asking.lock().await;
        // The answer to the question before may cover this one as well.
        let found = shared.lookup(id, &purpose, &from)?;
        let Some(remember) = found.ask else {
            return Ok(found.secret);
        };
        let request = Request {
            key: found.name,
            fingerprint: found.fingerprint,
            purpose: purpose.clone(),
            program: from.program.clone(),
            forwarded: from.forwarded,
            remember,
        };
        let approver = Arc::clone(&shared.approver);
        let answer = tokio::task::spawn_blocking(move || approver.approve(&request)).await;
        if !answer.unwrap_or(false) {
            return Err("the use of the key was not approved".to_owned());
        }
        // Meanwhile, the agent may have been locked, or the time be over.
        let found = shared.lookup(id, &purpose, &from)?;
        if let (Some(until), Some(key)) =
            (remember.and_then(Deadline::after), shared.state().find(id))
        {
            key.approved.retain(|approved| !approved.until.is_over());
            key.approved.push(Approved {
                purpose,
                program: from.program,
                until,
            });
        }
        Ok(found.secret)
    }

    /// Only the user's own programs on this computer may change the agent.
    fn check_control(&self) -> Result<(), String> {
        if self.peer.stranger || self.forwarded {
            Err("only programs on the computer of the agent may do this".to_owned())
        } else if self.shared.state().locked.is_some() {
            Err("the agent is locked".to_owned())
        } else {
            Ok(())
        }
    }

    /// Adds a key from our own programs. It replaces the same key together with
    /// its certificates, so that no limit of the past stays in force.
    fn add_ssh(
        &self,
        name: String,
        key: PrivateKey,
        certificate: Option<&Certificate>,
        policy: Policy,
    ) -> Result<(), ssh_key::Error> {
        let comment = key.comment().to_string();
        let name = if comment.is_empty() { name } else { comment };
        let held = Held::ssh(name, Arc::new(key), policy)?;
        let certified = certificate.map(|c| held.certified(c)).transpose()?;
        let mut state = self.shared.state();
        state.remove(&held.fingerprint);
        state.add(held);
        if let Some(certified) = certified {
            state.add(certified);
        }
        Ok(())
    }

    /// Adds a certificate for a key that is here already. `ssh-add` sends the
    /// key first and then, once more, the key with its certificate. For kinds of
    /// keys whose second message the library cannot read, the first suffices.
    fn attach_certificate(&self, message: &[u8]) -> Option<()> {
        self.check_control().ok()?;
        let (&kind, mut rest) = message.split_first()?;
        if !matches!(kind, wire::ADD_IDENTITY | wire::ADD_ID_CONSTRAINED) {
            return None;
        }
        let _algorithm = wire::string(&mut rest)?;
        let certificate = Certificate::from_bytes(wire::string(&mut rest)?).ok()?;
        let id = PublicKey::from(certificate.public_key().clone());
        let mut state = self.shared.state();
        // With the limits of the key, since those in the message are unread.
        let held = state.find(&id.to_bytes().ok()?)?.certified(&certificate);
        state.add(held.ok()?);
        Some(())
    }

    fn add_pgp(
        &self,
        fingerprint: &str,
        passphrase: Option<String>,
        policy: Policy,
    ) -> Result<(), String> {
        if !policy.only.is_empty() {
            return Err("the purpose of OpenPGP signatures cannot be checked".to_owned());
        }
        let passphrase = passphrase.map(SecretString::from);
        let store = &self.shared.openpgp;
        let entry = store.find(fingerprint).map_err(|e| e.to_string())?;
        let id = &entry.info.fingerprint;
        let key = store.secret_key(id).map_err(|e| e.to_string())?;
        let signer = Signer::new(key, passphrase.as_ref()).map_err(|e| e.to_string())?;
        let name = entry.info.name().to_owned();
        let held = Held::pgp(name, id.clone(), signer, policy);
        self.shared.state().add(held);
        Ok(())
    }

    async fn sign_pgp(&self, fingerprint: &str, data: Vec<u8>) -> Result<String, String> {
        let Secret::Pgp(signer) = self
            .authorize(fingerprint.as_bytes(), Purpose::OpenPgp)
            .await?
        else {
            return Err("this is not an OpenPGP key".to_owned());
        };
        tokio::task::spawn_blocking(move || message::sign(&signer, &data[..]))
            .await
            .map_err(|_| "signing failed unexpectedly".to_owned())?
            .map_err(|e| e.to_string())
    }

    async fn command(&mut self, command: Command) -> Result<Reply, String> {
        if let Command::SignPgp { fingerprint, data } = command {
            // Unlike with SSH, no format shows what the data is for, and
            // forwarding is meant for logging in.
            if self.forwarded {
                let text = "OpenPGP keys sign only for programs on the computer of the agent";
                return Err(text.to_owned());
            }
            let signature = self.sign_pgp(&fingerprint, data).await?;
            return Ok(Reply::Signature(signature));
        }
        if matches!(command, Command::Status) && !self.peer.stranger && !self.forwarded {
            let mut status = {
                let state = self.shared.state();
                let locked = state.locked.is_some();
                let visible = state.keys.iter().filter(|_| !locked);
                Status {
                    locked,
                    keys: visible.map(Held::describe).collect(),
                    others: Vec::new(),
                    misses_lock: (self.shared.preferences)().forget_on_lock
                        && self.shared.misses_lock.load(Ordering::Relaxed),
                }
            };
            if let Some(others) = self.others() {
                status.others = others.describe().await;
            }
            return Ok(Reply::Status(status));
        }
        if !matches!(command, Command::Stop) || self.peer.stranger || self.forwarded {
            self.check_control()?;
        }
        match command {
            Command::AddSsh {
                name,
                key,
                certificate,
                policy,
            } => {
                let key = PrivateKey::from_openssh(&key).map_err(|e| e.to_string())?;
                if key.is_encrypted() {
                    return Err("the key is locked".to_owned());
                }
                if !can_sign(&key) {
                    let text = "this agent cannot use security keys; `ssh` and the agent of \
                                OpenSSH work with them directly";
                    return Err(text.to_owned());
                }
                let certificate = certificate
                    .map(|text| Certificate::from_openssh(&text))
                    .transpose()
                    .map_err(|e| e.to_string())?;
                if certificate
                    .as_ref()
                    .is_some_and(|c| c.public_key() != key.public_key().key_data())
                {
                    return Err("the certificate is for another key".to_owned());
                }
                self.add_ssh(name, key, certificate.as_ref(), policy)
                    .map_err(|e| e.to_string())?;
            }
            Command::AddPgp {
                fingerprint,
                passphrase,
                policy,
            } => self.add_pgp(&fingerprint, passphrase, policy)?,
            Command::Remove { fingerprint } => {
                if !self.shared.state().remove(&fingerprint) {
                    return Err("the agent does not hold this key".to_owned());
                }
            }
            Command::Join(socket) => {
                let mut others = self.shared.others();
                let sockets = others.iter().cloned().chain([socket]).collect();
                *others = others_except(sockets, &self.shared.socket);
            }
            Command::Leave(socket) => self.shared.others().retain(|known| *known != socket),
            Command::Stop => self.shared.stop.notify_one(),
            Command::Status | Command::SignPgp { .. } => {}
        }
        Ok(Reply::Done)
    }

    fn control(&self) -> Result<(), AgentError> {
        self.check_control().map_err(|_| AgentError::Failure)
    }

    fn add_credential(&self, identity: AddIdentity, mut policy: Policy) -> Result<(), AgentError> {
        self.control()?;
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
        if !can_sign(&key) {
            return Err(AgentError::Failure);
        }
        let name = if comment.is_empty() {
            "SSH key without a name".to_owned()
        } else {
            comment
        };
        let mut held = Held::ssh(name, Arc::new(key), policy).map_err(AgentError::other)?;
        if let Some(certificate) = certificate {
            // Alone: other programs send only this when they want only this.
            held = held.certified(&certificate).map_err(AgentError::other)?;
        }
        held.own = false;
        self.shared.state().add_foreign(held);
        Ok(())
    }

    /// The other agents, if this connection may use them now.
    fn others(&mut self) -> Option<&mut Others> {
        if self.peer.stranger || self.shared.state().locked.is_some() {
            return None;
        }
        self.others.choose(&self.shared.others());
        Some(&mut self.others)
    }

    async fn identities(&mut self) -> Vec<u8> {
        let mut identities = Vec::new();
        if !self.peer.stranger {
            let state = self.shared.state();
            let keys = state.keys.iter().filter(|_| state.locked.is_none());
            identities.extend(
                keys.filter(|key| matches!(key.secret, Secret::Ssh(_)))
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
    async fn answer_alone(&mut self, message: &[u8]) -> Vec<u8> {
        let request = Decoder::from_bytes(message)
            .ok()
            .and_then(|mut decoder| Message::decode(&mut decoder).ok());
        let response = match request {
            Some(request) => self.handle(request).await.unwrap_or(Response::Failure),
            None if self.attach_certificate(message).is_some() => Response::Success,
            None => Response::Failure,
        };
        let mut answer = Vec::new();
        match response.encode(&mut answer) {
            Ok(()) => answer,
            Err(_) => vec![wire::FAILURE],
        }
    }

    /// Answers a message, with the help of the other agents if necessary.
    async fn answer(&mut self, message: Vec<u8>) -> Vec<u8> {
        let kind = message.first().copied().unwrap_or_default();
        if kind == wire::REQUEST_IDENTITIES {
            return self.identities().await;
        }
        let answer = self.answer_alone(&message).await;
        let failed = answer.first() == Some(&wire::FAILURE);
        let mut rest = message.get(1..).unwrap_or_default();
        let subject = wire::string(&mut rest).unwrap_or_default();
        let help = match kind {
            // Told even while we are locked, or else they would take later
            // requests from another computer for ones from here.
            wire::EXTENSION if subject == SessionBind::NAME.as_bytes() => {
                self.others.bind(message).await;
                None
            }
            wire::SIGN_REQUEST | wire::REMOVE_IDENTITY if failed => {
                // Our no is final for a key that we hold. Another agent with the
                // same key must not undo a limit or the refusal of the user.
                if self.shared.state().find(subject).is_some() {
                    return answer;
                }
                if kind == wire::REMOVE_IDENTITY && self.check_control().is_err() {
                    return answer;
                }
                match self.others() {
                    Some(others) => others.ask_holder(subject, &message).await,
                    None => None,
                }
            }
            // What we cannot hold, such as security keys, PKCS#11 tokens and
            // keys limited to a destination.
            wire::ADD_IDENTITY
            | wire::ADD_ID_CONSTRAINED
            | wire::ADD_SMARTCARD_KEY
            | wire::ADD_SMARTCARD_KEY_CONSTRAINED
            | wire::REMOVE_SMARTCARD_KEY
                if failed && self.check_control().is_ok() =>
            {
                match self.others() {
                    Some(others) => others.ask_any(&message).await,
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

/// Security keys need a device, which this agent does not talk to.
fn can_sign(key: &PrivateKey) -> bool {
    !matches!(
        key.key_data(),
        KeypairData::SkEd25519(_) | KeypairData::SkEcdsaSha2NistP256(_)
    )
}

/// Puts a private key together with the public key from its certificate.
/// Returns `None` when they do not belong together.
fn key_pair(private: PrivateKeyData, public: &KeyData) -> Option<KeypairData> {
    use ssh_agent_lib::proto::EcdsaPrivateKey as Ecdsa;
    let pair = match (private, public) {
        (PrivateKeyData::Ed25519(pair), _) => pair.into(),
        (PrivateKeyData::Rsa(private), KeyData::Rsa(public)) => {
            RsaKeypair::new(public.clone(), private).ok()?.into()
        }
        (PrivateKeyData::Ecdsa(private), KeyData::Ecdsa(public)) => match (private, *public) {
            (Ecdsa::NistP256(private), EcdsaPublicKey::NistP256(public)) => {
                EcdsaKeypair::NistP256 { public, private }
            }
            (Ecdsa::NistP384(private), EcdsaPublicKey::NistP384(public)) => {
                EcdsaKeypair::NistP384 { public, private }
            }
            (Ecdsa::NistP521(private), EcdsaPublicKey::NistP521(public)) => {
                EcdsaKeypair::NistP521 { public, private }
            }
            _ => return None,
        }
        .into(),
        _ => return None,
    };
    (KeyData::try_from(&pair).ok()? == *public).then_some(pair)
}

fn sign_ssh(key: &PrivateKey, request: &SignRequest) -> Result<Signature, AgentError> {
    let result = match key.key_data() {
        KeypairData::Rsa(key) => {
            let hash = if request.flags & ssh_agent_lib::proto::signature::RSA_SHA2_512 != 0 {
                HashAlg::Sha512
            } else if request.flags & ssh_agent_lib::proto::signature::RSA_SHA2_256 != 0 {
                HashAlg::Sha256
            } else {
                // Would mean SHA-1, which is broken.
                return Err(AgentError::Failure);
            };
            (key, Some(hash)).try_sign(&request.data)
        }
        key => key.try_sign(&request.data),
    };
    result.map_err(AgentError::other)
}

/// How a key or certificate is named in the protocol.
fn id_of(credential: &PublicCredential) -> Result<Vec<u8>, AgentError> {
    match credential {
        PublicCredential::Key(key) => PublicKey::from(key.clone()).to_bytes(),
        PublicCredential::Cert(certificate) => certificate.to_bytes(),
    }
    .map_err(AgentError::other)
}

#[ssh_agent_lib::async_trait]
impl Session for Connection {
    async fn sign(&mut self, request: SignRequest) -> Result<Signature, AgentError> {
        let id = id_of(&request.credential)?;
        let purpose = Purpose::of(&request.data);
        let secret = self.authorize(&id, purpose).await;
        let Ok(Secret::Ssh(key)) = secret else {
            return Err(AgentError::Failure);
        };
        tokio::task::spawn_blocking(move || sign_ssh(&key, &request))
            .await
            .map_err(AgentError::other)?
    }

    async fn add_identity(&mut self, identity: AddIdentity) -> Result<(), AgentError> {
        self.add_credential(identity, Policy::default())
    }

    async fn add_identity_constrained(
        &mut self,
        identity: AddIdentityConstrained,
    ) -> Result<(), AgentError> {
        let mut policy = Policy::default();
        for constraint in identity.constraints {
            match constraint {
                KeyConstraint::Lifetime(seconds) => {
                    policy.lifetime = Some(Duration::from_secs(seconds.into()));
                }
                KeyConstraint::Confirm => policy.approval = Approval::Ask,
                // Accepting the key would promise a limit that is not kept.
                KeyConstraint::Extension(_) => return Err(AgentError::Failure),
            }
        }
        self.add_credential(identity.identity, policy)
    }

    async fn remove_identity(&mut self, identity: RemoveIdentity) -> Result<(), AgentError> {
        self.control()?;
        let id = id_of(&identity.credential)?;
        let mut state = self.shared.state();
        let before = state.keys.len();
        state.keys.retain(|key| key.id != id);
        let removed = state.keys.len() != before;
        removed.then_some(()).ok_or(AgentError::Failure)
    }

    async fn remove_all_identities(&mut self) -> Result<(), AgentError> {
        self.control()?;
        self.shared.state().keys.clear();
        Ok(())
    }

    async fn lock(&mut self, password: String) -> Result<(), AgentError> {
        self.control()?;
        self.shared.state().locked = Some(password.into());
        Ok(())
    }

    async fn unlock(&mut self, password: String) -> Result<(), AgentError> {
        let password = SecretString::from(password);
        if self.peer.stranger || self.forwarded {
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
            let bind = extension.parse_message::<SessionBind>();
            // Never goes back, since everything after it comes from there too.
            // What cannot be read is treated with the same caution.
            self.forwarded |= !matches!(&bind, Ok(Some(bind)) if !bind.is_forwarding);
            let bind = bind?.ok_or(AgentError::Failure)?;
            bind.verify_signature().map_err(|_| AgentError::Failure)?;
            return Ok(None);
        }
        let command = unpack(&extension).ok_or(AgentError::Failure)?;
        let reply = self.command(command).await.unwrap_or_else(Reply::Failed);
        pack(&reply).map(Some).map_err(AgentError::other)
    }
}

/// Opens the socket, in a directory that only the user can enter.
#[cfg(unix)]
async fn bind(socket: &Path) -> Result<Listener, ServeError> {
    use std::os::unix::fs::PermissionsExt;
    let io_error = |source| ServeError::Io {
        path: socket.to_owned(),
        source,
    };
    let directory = socket.parent().unwrap_or(Path::new("/"));
    create_private_dir(directory).map_err(io_error)?;
    let permissions = directory.metadata().map_err(io_error)?.permissions();
    if permissions.mode() & 0o077 != 0 {
        return Err(ServeError::Exposed(directory.to_owned()));
    }
    if socket.symlink_metadata().is_ok() {
        if tokio::net::UnixStream::connect(socket).await.is_ok() {
            return Err(ServeError::AlreadyRunning);
        }
        // Left behind by an agent that was killed.
        std::fs::remove_file(socket).map_err(io_error)?;
    }
    Listener::bind(socket).map_err(io_error)
}

#[cfg(windows)]
#[expect(clippy::unused_async, reason = "other systems have to wait here")]
async fn bind(socket: &Path) -> Result<Listener, ServeError> {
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
#[cfg(windows)]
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

/// Runs the agent until it is stopped. All keys are only in its memory.
///
/// `openpgp` is the directory with the application's OpenPGP keys. `others` are
/// the sockets of other SSH agents whose keys are offered as well. `ready` is
/// called once programs can connect.
///
/// Our own [client](crate::client) always says how long a key is kept, so the
/// lifetime among the `preferences` is only for other programs.
///
/// # Errors
/// Fails when another agent is running or the socket cannot be used.
pub fn run(
    socket: &Path,
    openpgp: PathBuf,
    others: Vec<PathBuf>,
    approver: Arc<dyn Approver>,
    preferences: ReadPreferences,
    ready: impl FnOnce(),
) -> Result<(), ServeError> {
    let io_error = |source| ServeError::Io {
        path: socket.to_owned(),
        source,
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(io_error)?;
    let result = runtime.block_on(async {
        let listener = bind(socket).await?;
        let user = owner(socket).map_err(io_error)?;
        ready();
        let shared = Arc::new(Shared {
            state: Mutex::default(),
            openpgp: KeyStore::new(openpgp),
            socket: socket.to_owned(),
            others: Mutex::new(others_except(others, socket)),
            approver,
            preferences,
            misses_lock: AtomicBool::new(false),
            asking: tokio::sync::Mutex::default(),
            stop: Notify::new(),
        });
        let clean = async {
            loop {
                tokio::time::sleep(CLEANING).await;
                drop(shared.state());
            }
        };
        let result = tokio::select! {
            result = listen(listener, Arc::clone(&shared)) => result.map_err(io_error),
            () = interrupted() => Ok(()),
            () = clean => Ok(()),
            () = shared.forget_on_lock(user) => Ok(()),
            () = shared.stop.notified() => {
                // Time for the answer to the program that asked for this.
                tokio::time::sleep(Duration::from_millis(100)).await;
                Ok(())
            }
        };
        #[cfg(unix)]
        let _ = std::fs::remove_file(socket);
        result
    });
    // A question that is still open must not keep the program running.
    runtime.shutdown_background();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Agrees to everything and counts the questions.
    #[derive(Default)]
    struct User(Mutex<Vec<Request>>);

    impl Approver for User {
        fn approve(&self, request: &Request) -> bool {
            self.0.lock().unwrap().push(request.clone());
            true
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
            secret,
            policy,
        ));
        let shared = Shared {
            state: Mutex::new(state),
            openpgp: KeyStore::new(PathBuf::from("/nonexistent")),
            socket: PathBuf::from("/nonexistent"),
            others: Mutex::default(),
            approver: Arc::clone(&user) as Arc<dyn Approver>,
            preferences: Box::new(Preferences::default),
            misses_lock: AtomicBool::new(false),
            asking: tokio::sync::Mutex::default(),
            stop: Notify::new(),
        };
        (Arc::new(shared), user)
    }

    fn connect(shared: &Arc<Shared>, program: &str, forwarded: bool) -> Connection {
        Connection {
            shared: Arc::clone(shared),
            peer: Peer {
                program: Some(program.to_owned()),
                stranger: false,
            },
            forwarded,
            others: Others::default(),
        }
    }

    fn run<T>(work: impl Future<Output = T>) -> T {
        let runtime = tokio::runtime::Builder::new_current_thread().build();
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
            assert!(run(connection.authorize(ID, purpose)).is_ok());
            assert_eq!(user.0.lock().unwrap().len(), questions, "{program}");
        }
    }

    #[test]
    fn other_computer_needs_an_answer_each_time() {
        let (shared, user) = agent();
        let sign = |forwarded| {
            let connection = connect(&shared, "ssh", forwarded);
            let purpose = Purpose::Login("me".to_owned());
            assert!(run(connection.authorize(ID, purpose)).is_ok());
        };
        for forwarded in [false, true, true] {
            sign(forwarded);
        }
        let asked = user.0.lock().unwrap();
        let remembered: Vec<_> = asked.iter().map(|r| r.remember.is_some()).collect();
        assert_eq!(remembered, [true, false, false]);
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
            refused.contains("on the computer of the agent"),
            "{refused}"
        );
        assert!(user.0.lock().unwrap().is_empty());
    }
}
