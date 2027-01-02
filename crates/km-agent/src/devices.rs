//! Security keys and PKCS#11 tokens, which the agent of OpenSSH uses for us.
//!
//! Its helpers load the libraries of the manufacturers, so these never get into
//! the process with our keys. That agent runs only for us: the name of its
//! socket is gone as soon as we are connected, so nobody can use a device there
//! without our limits.

use crate::wire::{self, Identity, Message};
#[cfg(unix)]
use km_platform::command::{Input, Logged as _, Script};
use ssh_agent_lib::proto::{
    AddIdentity, AddIdentityConstrained, Extension, KeyConstraint, PrivateCredential, SignRequest,
    SmartcardKey,
};
use ssh_agent_lib::ssh_encoding::Encode;
use ssh_key::{PrivateKey, Signature};
use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::process::Child;
use std::time::Duration;
use tokio::sync::{Mutex, Notify};
use zeroize::Zeroizing;

/// Libraries that may be loaded. On most systems, only an administrator can put
/// something into these directories. With Nix or Homebrew, the user's own programs
/// can do so too, and this does not protect from those.
#[cfg(unix)]
const LIBRARIES: &str = "/usr/lib*/*,/usr/local/*,/opt/*,/nix/store/*,/Library/OpenSC/*";

/// Runs beside the agent and ends it when we close the pipe, which also happens
/// if we crash. The first line says that its socket is there.
#[cfg(unix)]
const GUARD: Script = km_platform::script!("guard-ssh-agent.sh");

/// The constraint with which `ssh-add` names the library for a security key.
pub(crate) const PROVIDER: &str = "sk-provider@openssh.com";
/// The library that is a part of OpenSSH.
const BUILT_IN: &str = "internal";

/// Time for a token to do its work. The user may have to answer a question,
/// which stays open for two minutes.
const PATIENCE: Duration = Duration::from_secs(180);

/// How to use security keys and tokens.
#[derive(Debug, Clone)]
pub struct Setup {
    /// The `ssh-agent` of OpenSSH.
    pub program: PathBuf,
    /// A directory of ours, which only the user can enter.
    pub directory: PathBuf,
    /// The library for security keys that come without one, or `None` for that
    /// of OpenSSH.
    pub provider: Option<String>,
}

/// Variables that tell OpenSSH how to ask the user.
pub(crate) type Prompts = Vec<(OsString, OsString)>;

/// A key that works only together with its security key.
pub(crate) struct SecurityKey {
    pub key: PrivateKey,
    /// The library that talks to the device.
    pub provider: Option<String>,
}

/// A key on a PKCS#11 token.
pub(crate) struct TokenKey {
    /// How the protocol names it.
    pub blob: Vec<u8>,
    /// The library that talks to the token.
    pub provider: String,
}

#[cfg(unix)]
type Stream = tokio::net::UnixStream;
/// Never opened: there, the agent of OpenSSH is a service of the system.
#[cfg(windows)]
type Stream = tokio::io::DuplexStream;

/// An agent of OpenSSH that ends together with this value.
struct Worker {
    process: Child,
    stream: Stream,
}

impl Drop for Worker {
    fn drop(&mut self) {
        // The guard waits for this, and ends at once.
        drop(self.process.stdin.take());
        let _ = self.process.wait();
    }
}

impl Worker {
    #[cfg(unix)]
    async fn start(setup: &Setup, prompts: Prompts) -> io::Result<Self> {
        let setup = setup.clone();
        let start = move || {
            let (process, stream) = start(&setup, prompts)?;
            Ok::<_, io::Error>((process, stream))
        };
        let (process, stream) = tokio::task::spawn_blocking(start)
            .await
            .map_err(io::Error::other)??;
        Ok(Self {
            process,
            stream: Stream::from_std(stream)?,
        })
    }

    /// The caller is the same on all systems, and has to wait on the others.
    #[cfg(windows)]
    fn start(_: &Setup, _: Prompts) -> impl Future<Output = io::Result<Self>> {
        std::future::ready(Err(io::ErrorKind::Unsupported.into()))
    }

    /// Whether it was killed or crashed.
    // On Windows none is ever started, so there is nothing to look at.
    #[cfg_attr(windows, expect(clippy::unused_self))]
    fn has_ended(&self) -> bool {
        #[cfg(unix)]
        // It says nothing without being asked, so there is only an end to read.
        return !matches!(
            self.stream.try_read(&mut [0]),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock
        );
        #[cfg(windows)]
        false
    }

    async fn ask(&mut self, message: &[u8]) -> io::Result<Message> {
        wire::write(&mut self.stream, message).await?;
        let answer = wire::read(&mut self.stream, wire::LONGEST).await?;
        answer.ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
    }

    /// Fails unless the agent agrees.
    async fn order(&mut self, message: &[u8]) -> io::Result<()> {
        if self.ask(message).await?.first() == Some(&wire::SUCCESS) {
            Ok(())
        } else {
            Err(refused())
        }
    }

    async fn sign(&mut self, blob: &[u8], request: &SignRequest) -> io::Result<Signature> {
        let mut message = vec![wire::SIGN_REQUEST];
        wire::put(&mut message, blob)?;
        wire::put(&mut message, &request.data)?;
        message.extend(request.flags.to_be_bytes());
        let answer = self.ask(&message).await?;
        let mut answer = answer.strip_prefix(&[wire::SIGN_RESPONSE]);
        let signature = answer.as_mut().and_then(wire::string).ok_or_else(refused)?;
        Signature::try_from(signature).map_err(io::Error::other)
    }

    async fn identities(&mut self) -> io::Result<Vec<Identity>> {
        let answer = self.ask(&[wire::REQUEST_IDENTITIES]).await?;
        wire::decode_identities(&answer).ok_or_else(refused)
    }
}

/// Starts the agent and connects to it.
#[cfg(unix)]
fn start(setup: &Setup, prompts: Prompts) -> io::Result<(Child, std::os::unix::net::UnixStream)> {
    use std::io::Read as _;
    use std::process::Stdio;
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);

    km_platform::fs::create_private_dir(&setup.directory)?;
    // Never the same again, since an agent removes its socket at its end.
    let name = format!("d{}", NEXT.fetch_add(1, Ordering::Relaxed));
    let socket = setup.directory.join(name);
    let remove = || match std::fs::remove_file(&socket) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    };
    // One from an earlier run of ours may still be there.
    remove()?;
    let mut process = km_platform::tools::background_command(&setup.program)
        .args(["-P", LIBRARIES, "-a"])
        .arg(&socket)
        .args(["/bin/sh", "-c", GUARD.text])
        .envs(prompts)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .logged()
        .script(GUARD)
        // Nothing is ever written to it. It ends the agent together with us.
        .input(Input::Nothing)
        .spawn()?;
    let mut connect = || {
        let output = process.stdout.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        output.read_exact(&mut [0])?;
        let stream = std::os::unix::net::UnixStream::connect(&socket)?;
        stream.set_nonblocking(true)?;
        Ok(stream)
    };
    let stream = connect();
    let removed = remove();
    match stream.and_then(|stream| removed.map(|()| stream)) {
        Ok(stream) => Ok((process, stream)),
        Err(error) => {
            drop(process.stdin.take());
            let _ = process.wait();
            Err(error)
        }
    }
}

fn refused() -> io::Error {
    io::Error::other("the agent of OpenSSH refused")
}

/// The devices that are in use.
pub(crate) struct Devices {
    setup: Setup,
    /// Remembers the PINs of tokens, so it stays while one is in use.
    tokens: Mutex<Option<Worker>>,
    /// Ends what the tokens are doing.
    interrupted: Notify,
}

impl Devices {
    pub(crate) fn new(setup: Setup) -> Self {
        Self {
            setup,
            tokens: Mutex::default(),
            interrupted: Notify::new(),
        }
    }

    /// Lets a token work until it is done, its time is over or the user leaves.
    /// `work` keeps the agent of the token out of its place meanwhile, so the
    /// agent and its PIN are gone if `work` is not finished.
    async fn limited<T>(&self, work: impl Future<Output = io::Result<T>>) -> io::Result<T> {
        tokio::select! {
            result = tokio::time::timeout(PATIENCE, work) => result?,
            () = self.interrupted.notified() => Err(io::ErrorKind::Interrupted.into()),
        }
    }

    /// Ends what the tokens are doing now, and forgets their PINs then.
    pub(crate) fn interrupt(&self) {
        self.interrupted.notify_waiters();
    }

    /// Starts an agent that knows this one key. Its limits are ours to check.
    async fn with_key(&self, key: &SecurityKey, prompts: Prompts) -> io::Result<Worker> {
        let provider = key.provider.as_ref().or(self.setup.provider.as_ref());
        let provider = provider.map_or(BUILT_IN, |provider| provider);
        let message = AddIdentityConstrained {
            identity: AddIdentity {
                credential: PrivateCredential::Key {
                    privkey: key.key.key_data().clone(),
                    comment: key.key.comment().to_string(),
                },
            },
            constraints: vec![KeyConstraint::Extension(Extension {
                name: PROVIDER.to_owned(),
                details: provider.as_bytes().to_vec().into(),
            })],
        };
        let mut bytes = vec![wire::ADD_ID_CONSTRAINED];
        message.encode(&mut bytes).map_err(io::Error::other)?;
        let mut worker = Worker::start(&self.setup, prompts).await?;
        worker.order(&bytes).await?;
        Ok(worker)
    }

    /// Whether OpenSSH can use such a key with its library. Asks nobody.
    pub(crate) async fn accept(&self, key: &SecurityKey) -> bool {
        self.with_key(key, Prompts::new()).await.is_ok()
    }

    /// Waits until the user has touched the security key.
    pub(crate) async fn sign_with_key(
        &self,
        key: &SecurityKey,
        request: &SignRequest,
        prompts: Prompts,
    ) -> io::Result<Signature> {
        let blob = key.key.public_key().to_bytes().map_err(io::Error::other)?;
        let mut worker = self.with_key(key, prompts).await?;
        worker.sign(&blob, request).await
    }

    pub(crate) async fn sign_with_token(
        &self,
        key: &TokenKey,
        request: &SignRequest,
    ) -> io::Result<Signature> {
        self.limited(async {
            let mut tokens = self.tokens.lock().await;
            // Out of its place until the answer is there, so that a late one is
            // never taken for that to the next question.
            let mut worker = tokens.take().ok_or(io::ErrorKind::NotConnected)?;
            let signature = worker.sign(&key.blob, request).await;
            // After any other failure, it no longer answers.
            let answered = |error: &io::Error| error.kind() == io::ErrorKind::Other;
            if signature.as_ref().err().is_none_or(answered) {
                *tokens = Some(worker);
            }
            signature
        })
        .await
    }

    /// Unlocks a token. `add` gets its keys, before anything else can happen to
    /// them.
    pub(crate) async fn load(
        &self,
        token: &SmartcardKey,
        prompts: Prompts,
        add: impl FnOnce(Vec<Identity>),
    ) -> io::Result<()> {
        self.limited(self.load_now(token, prompts, add)).await
    }

    async fn load_now(
        &self,
        token: &SmartcardKey,
        prompts: Prompts,
        add: impl FnOnce(Vec<Identity>),
    ) -> io::Result<()> {
        let mut tokens = self.tokens.lock().await;
        let mut worker = match tokens.take() {
            Some(worker) => worker,
            None => Worker::start(&self.setup, prompts).await?,
        };
        // One that is known already would be refused.
        let _ = worker
            .ask(&token_message(wire::REMOVE_SMARTCARD_KEY, token)?)
            .await?;
        let before = worker.identities().await?;
        let message = token_message(wire::ADD_SMARTCARD_KEY, token)?;
        if let Err(error) = worker.order(&message).await {
            // The keys of other tokens still work.
            *tokens = Some(worker);
            return Err(error);
        }
        let mut keys = worker.identities().await?;
        keys.retain(|key| before.iter().all(|known| known.blob != key.blob));
        *tokens = Some(worker);
        add(keys);
        Ok(())
    }

    /// Lets go of the tokens, unless one is still `in_use`. Their PINs are
    /// forgotten.
    pub(crate) async fn close(&self, in_use: impl FnOnce() -> bool) {
        let mut tokens = self.tokens.lock().await;
        if tokens.is_some() && !in_use() {
            *tokens = None;
        }
    }

    /// The same, but does nothing while a token is working. Calls `lost` if the agent
    /// of the tokens has ended by itself, while their keys cannot change.
    pub(crate) fn close_idle(&self, in_use: impl FnOnce() -> bool, lost: impl FnOnce()) {
        let Ok(mut tokens) = self.tokens.try_lock() else {
            return;
        };
        match &*tokens {
            Some(worker) if worker.has_ended() => {
                *tokens = None;
                lost();
            }
            Some(_) if !in_use() => *tokens = None,
            _ => {}
        }
    }

    /// Calls `lost` if there is no agent for tokens. None can start meanwhile.
    pub(crate) async fn if_lost(&self, lost: impl FnOnce()) {
        let tokens = self.tokens.lock().await;
        if tokens.is_none() {
            lost();
        }
    }

    /// Lets go of one token.
    pub(crate) async fn unload(&self, token: &SmartcardKey) -> io::Result<()> {
        self.limited(async {
            let mut tokens = self.tokens.lock().await;
            if let Some(mut worker) = tokens.take() {
                let message = token_message(wire::REMOVE_SMARTCARD_KEY, token)?;
                worker.order(&message).await?;
                *tokens = Some(worker);
            }
            Ok(())
        })
        .await
    }
}

/// Names a token. Contains its PIN.
fn token_message(kind: u8, token: &SmartcardKey) -> io::Result<Message> {
    let length = token.encoded_len().map_err(io::Error::other)?;
    let mut message = Zeroizing::new(Vec::with_capacity(1 + length));
    message.push(kind);
    token.encode(&mut *message).map_err(io::Error::other)?;
    Ok(message)
}

#[cfg(unix)]
#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use std::sync::Arc;

    /// Devices with a token that never answers, and the other end of it.
    fn hanging() -> (Arc<Devices>, Stream) {
        let devices = Devices::new(Setup {
            program: PathBuf::new(),
            directory: PathBuf::new(),
            provider: None,
        });
        // Ends when its input is closed, like the guard.
        let mut process = Command::new("cat");
        let process = process.stdin(Stdio::piped()).stdout(Stdio::null());
        let (stream, other) = Stream::pair().unwrap();
        let worker = Worker {
            process: process.spawn().unwrap(),
            stream,
        };
        *devices.tokens.try_lock().unwrap() = Some(worker);
        (Arc::new(devices), other)
    }

    #[tokio::test]
    async fn token_that_hangs_is_left_when_the_user_leaves() {
        let (devices, _other) = hanging();
        let busy = Arc::clone(&devices);
        let work = tokio::spawn(async move {
            let key = TokenKey {
                blob: vec![1],
                provider: String::new(),
            };
            let pair = ssh_key::private::Ed25519Keypair::from_seed(&[7; 32]);
            let request = SignRequest {
                credential: PrivateKey::from(pair)
                    .public_key()
                    .key_data()
                    .clone()
                    .into(),
                data: vec![2],
                flags: 0,
            };
            busy.sign_with_token(&key, &request).await.map(drop)
        });
        while devices.tokens.try_lock().is_ok() {
            tokio::task::yield_now().await;
        }
        // Does not wait for it.
        devices.close_idle(|| false, || {});
        assert!(!work.is_finished());
        devices.interrupt();
        let close = devices.close(|| false);
        tokio::time::timeout(Duration::from_secs(10), close)
            .await
            .unwrap();
        let error = work.await.unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert!(devices.tokens.lock().await.is_none());
    }
}
