//! The agent itself. It speaks the protocol of the OpenSSH agent.

use crate::policy::{Approval, Approver, Policy, Purpose, Request};
use crate::protocol::{Command, HeldKey, Reply, Status, pack, unpack, whole_seconds};
use km_pgp::message::{self, Signer};
use km_pgp::store::KeyStore;
use km_platform::fs::create_private_dir;
use secrecy::{ExposeSecret, SecretString};
use signature::Signer as _;
#[cfg(windows)]
use ssh_agent_lib::agent::NamedPipeListener as Listener;
use ssh_agent_lib::agent::{Agent, Session, listen};
use ssh_agent_lib::error::AgentError;
use ssh_agent_lib::proto::extension::{MessageExtension, SessionBind};
use ssh_agent_lib::proto::{
    AddIdentity, AddIdentityConstrained, Extension, Identity, KeyConstraint, PrivateCredential,
    RemoveIdentity, SignRequest,
};
use ssh_key::private::KeypairData;
use ssh_key::{HashAlg, PrivateKey, Signature};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};
#[cfg(unix)]
use tokio::net::UnixListener as Listener;
use tokio::sync::Notify;

/// How often keys whose time is over are erased.
const CLEANING: Duration = Duration::from_secs(5);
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

struct Held {
    name: String,
    fingerprint: String,
    secret: Secret,
    policy: Policy,
    expires: Option<Deadline>,
    approved: Option<Deadline>,
}

impl Held {
    fn new(name: String, fingerprint: String, secret: Secret, policy: Policy) -> Self {
        Self {
            name,
            fingerprint,
            secret,
            expires: policy.lifetime.and_then(Deadline::after),
            policy,
            approved: None,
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
        self.keys.retain(|old| old.fingerprint != key.fingerprint);
        self.keys.push(key);
    }

    /// Returns whether the key was there.
    fn remove(&mut self, fingerprint: &str) -> bool {
        let before = self.keys.len();
        self.keys.retain(|key| key.fingerprint != fingerprint);
        self.keys.len() != before
    }

    fn find(&mut self, fingerprint: &str) -> Option<&mut Held> {
        self.keys
            .iter_mut()
            .find(|key| key.fingerprint == fingerprint)
    }
}

struct Shared {
    state: Mutex<State>,
    openpgp: KeyStore,
    approver: Arc<dyn Approver>,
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

    /// The key, unless the agent is locked or the key has another purpose.
    /// Also tells whether the user has to be asked.
    fn lookup(&self, fingerprint: &str, purpose: &Purpose) -> Result<Found, String> {
        let mut state = self.state();
        if state.locked.is_some() {
            return Err("the agent is locked".to_owned());
        }
        let key = state
            .find(fingerprint)
            .ok_or("the agent does not hold this key")?;
        if !key.policy.permits(purpose) {
            let only = key.policy.only.join(", ");
            return Err(format!("the key may be used only for: {only}"));
        }
        let remembered = key.approved.is_some_and(|end| !end.is_over());
        Ok(Found {
            name: key.name.clone(),
            secret: key.secret.clone(),
            ask: match key.policy.approval {
                Approval::Always => None,
                Approval::Remember(_) if remembered => None,
                Approval::Ask => Some(None),
                Approval::Remember(time) => Some(Some(time)),
            },
        })
    }
}

struct Found {
    name: String,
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

struct Server(Arc<Shared>);

struct Connection {
    shared: Arc<Shared>,
    peer: Peer,
    forwarded: bool,
}

#[cfg(unix)]
impl Agent<Listener> for Server {
    fn new_session(&mut self, socket: &tokio::net::UnixStream) -> impl Session {
        use std::os::unix::fs::MetadataExt;
        let owner = socket
            .local_addr()
            .ok()
            .and_then(|address| address.as_pathname()?.metadata().ok())
            .map(|metadata| metadata.uid());
        let peer = match (socket.peer_cred(), owner) {
            (Ok(peer), Some(owner)) => Peer {
                program: peer.pid().and_then(program_name),
                stranger: peer.uid() != owner,
            },
            _ => Peer {
                program: None,
                stranger: true,
            },
        };
        Connection {
            shared: Arc::clone(&self.0),
            peer,
            forwarded: false,
        }
    }
}

#[cfg(windows)]
impl Agent<Listener> for Server {
    fn new_session(
        &mut self,
        _: &tokio::net::windows::named_pipe::NamedPipeServer,
    ) -> impl Session {
        // The default rules of a named pipe let only its owner write to it.
        Connection {
            shared: Arc::clone(&self.0),
            peer: Peer::default(),
            forwarded: false,
        }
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
    async fn authorize(&self, fingerprint: &str, purpose: Purpose) -> Result<Secret, String> {
        let shared = &self.shared;
        if self.peer.stranger {
            return Err("this is the agent of another user".to_owned());
        }
        let found = shared.lookup(fingerprint, &purpose)?;
        if found.ask.is_none() {
            return Ok(found.secret);
        }
        let _turn = shared.asking.lock().await;
        // The answer to the question before may cover this one as well.
        let found = shared.lookup(fingerprint, &purpose)?;
        let Some(remember) = found.ask else {
            return Ok(found.secret);
        };
        let request = Request {
            key: found.name,
            fingerprint: fingerprint.to_owned(),
            purpose: purpose.clone(),
            program: self.peer.program.clone(),
            forwarded: self.forwarded,
            remember,
        };
        let approver = Arc::clone(&shared.approver);
        let answer = tokio::task::spawn_blocking(move || approver.approve(&request)).await;
        if !answer.unwrap_or(false) {
            return Err("the use of the key was not approved".to_owned());
        }
        // Meanwhile, the agent may have been locked, or the time be over.
        let found = shared.lookup(fingerprint, &purpose)?;
        if let (Some(time), Some(key)) = (remember, shared.state().find(fingerprint)) {
            key.approved = Deadline::after(time);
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

    fn add_ssh(&self, name: String, key: PrivateKey, policy: Policy) {
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let comment = key.comment().to_string();
        let name = if comment.is_empty() { name } else { comment };
        let held = Held::new(name, fingerprint, Secret::Ssh(Arc::new(key)), policy);
        self.shared.state().add(held);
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
        let held = Held::new(name, id.clone(), Secret::Pgp(Arc::new(signer)), policy);
        self.shared.state().add(held);
        Ok(())
    }

    async fn sign_pgp(&self, fingerprint: &str, data: Vec<u8>) -> Result<String, String> {
        let Secret::Pgp(signer) = self.authorize(fingerprint, Purpose::OpenPgp).await? else {
            return Err("this is not an OpenPGP key".to_owned());
        };
        tokio::task::spawn_blocking(move || message::sign(&signer, &data[..]))
            .await
            .map_err(|_| "signing failed unexpectedly".to_owned())?
            .map_err(|e| e.to_string())
    }

    async fn command(&self, command: Command) -> Result<Reply, String> {
        if let Command::SignPgp { fingerprint, data } = command {
            let signature = self.sign_pgp(&fingerprint, data).await?;
            return Ok(Reply::Signature(signature));
        }
        if matches!(command, Command::Status) && !self.peer.stranger && !self.forwarded {
            let state = self.shared.state();
            let locked = state.locked.is_some();
            let visible = state.keys.iter().filter(|_| !locked);
            let keys = visible.map(Held::describe).collect();
            return Ok(Reply::Status(Status { locked, keys }));
        }
        if !matches!(command, Command::Stop) || self.peer.stranger || self.forwarded {
            self.check_control()?;
        }
        match command {
            Command::AddSsh { name, key, policy } => {
                let key = PrivateKey::from_openssh(&key).map_err(|e| e.to_string())?;
                if key.is_encrypted() {
                    return Err("the key is locked".to_owned());
                }
                if matches!(
                    key.algorithm(),
                    ssh_key::Algorithm::SkEd25519 | ssh_key::Algorithm::SkEcdsaSha2NistP256
                ) {
                    let text = "this agent cannot use security keys; `ssh` and the agent of \
                                OpenSSH work with them directly";
                    return Err(text.to_owned());
                }
                self.add_ssh(name, key, policy);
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
            Command::Stop => self.shared.stop.notify_one(),
            Command::Status | Command::SignPgp { .. } => {}
        }
        Ok(Reply::Done)
    }

    fn control(&self) -> Result<(), AgentError> {
        self.check_control().map_err(|_| AgentError::Failure)
    }

    fn add_credential(&self, identity: AddIdentity, policy: Policy) -> Result<(), AgentError> {
        self.control()?;
        let PrivateCredential::Key { privkey, comment } = identity.credential else {
            // Certificates are not supported yet.
            return Err(AgentError::Failure);
        };
        let key = PrivateKey::new(privkey, comment).map_err(AgentError::other)?;
        self.add_ssh("SSH key without a name".to_owned(), key, policy);
        Ok(())
    }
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

#[ssh_agent_lib::async_trait]
impl Session for Connection {
    async fn request_identities(&mut self) -> Result<Vec<Identity>, AgentError> {
        let state = self.shared.state();
        if state.locked.is_some() || self.peer.stranger {
            return Ok(Vec::new());
        }
        let keys = state.keys.iter().filter_map(|key| match &key.secret {
            Secret::Ssh(secret) => Some(Identity {
                credential: secret.public_key().key_data().clone().into(),
                comment: key.name.clone(),
            }),
            Secret::Pgp(_) => None,
        });
        Ok(keys.collect())
    }

    async fn sign(&mut self, request: SignRequest) -> Result<Signature, AgentError> {
        let fingerprint = request.credential.key_data().fingerprint(HashAlg::Sha256);
        let purpose = Purpose::of(&request.data);
        let secret = self.authorize(&fingerprint.to_string(), purpose).await;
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
        let fingerprint = identity.credential.key_data().fingerprint(HashAlg::Sha256);
        let removed = self.shared.state().remove(&fingerprint.to_string());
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
/// `openpgp` is the directory with the application's OpenPGP keys. `ready` is
/// called once programs can connect.
///
/// # Errors
/// Fails when another agent is running or the socket cannot be used.
pub fn run(
    socket: &Path,
    openpgp: PathBuf,
    approver: Arc<dyn Approver>,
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
        ready();
        let shared = Arc::new(Shared {
            state: Mutex::default(),
            openpgp: KeyStore::new(openpgp),
            approver,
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
            result = listen(listener, Server(Arc::clone(&shared))) => {
                result.map_err(|error| io_error(io::Error::other(error.to_string())))
            }
            () = interrupted() => Ok(()),
            () = clean => Ok(()),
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
