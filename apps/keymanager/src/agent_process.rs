//! Starts the agent in the background, as other SSH agents do.

use anyhow::{Context as _, Result, bail};
use km_agent::client::{Client, ClientError};
use km_agent::devices;
use km_agent::server::Offer;
use km_core::settings::{Agent as AgentSettings, Settings};
use km_platform::command::Logged as _;
use km_platform::paths::Paths;
use km_platform::tools::{background_command, find_program};
use km_ssh::authority::certificate_for;
use std::fs::File;
use std::io::{Read as _, Seek as _};
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Time the agent gets to start.
const START_TIME: Duration = Duration::from_secs(10);

/// Sockets that a service manager opened, so that the first connection starts the
/// agent.
#[cfg(unix)]
#[derive(Debug, Default)]
pub struct Passed {
    pub ssh: Option<UnixListener>,
    /// The one that `gpg` looks for, and the one for other computers.
    pub gnupg: [Option<UnixListener>; 2],
}

#[cfg(unix)]
impl Passed {
    /// Takes them over. Call this once, before there are other threads.
    pub fn take() -> Result<Self> {
        let names = std::env::var("LISTEN_FDNAMES").unwrap_or_default();
        let names: Vec<_> = names.split(':').collect();
        let mut sockets = listenfd::ListenFd::from_env();
        let mut passed = Self::default();
        for index in 0..sockets.len() {
            let socket = sockets
                .take_unix_listener(index)
                .context("the service manager passed something else than a socket")?;
            match names.get(index).copied() {
                Some("gnupg") => passed.gnupg[0] = socket,
                Some("gnupg-extra") => passed.gnupg[1] = socket,
                // Alone, it needs no name.
                Some("ssh") => passed.ssh = socket,
                _ if sockets.len() == 1 => passed.ssh = socket,
                name => bail!(
                    "the socket has an unknown name: {}",
                    name.unwrap_or_default()
                ),
            }
        }
        Ok(passed)
    }
}

/// Result of starting the agent.
#[derive(Debug, PartialEq, Eq)]
pub enum Started {
    /// There was one, which stays as it is.
    AlreadyRunning,
    /// A new one runs. It said this while it started.
    New(String),
}

fn is_running(socket: &Path) -> Result<bool, ClientError> {
    match Client::connect(socket).and_then(|mut client| client.status()) {
        Ok(_) => Ok(true),
        Err(ClientError::NotRunning) => Ok(false),
        Err(error) => Err(error),
    }
}

fn spawn(paths: &Paths, messages: &File) -> Result<Child> {
    // Absolute, since the agent runs in another directory.
    let program = std::path::absolute(crate::program::path()?)?;
    let mut command = background_command(program);
    command
        .args(["agent", "run", "--detached"])
        .stdin(Stdio::null())
        // Not ours: a shell that reads our output would wait for the agent.
        .stdout(Stdio::null())
        .stderr(messages.try_clone()?);
    // Otherwise the agent would keep a drive from being removed. The place of
    // relocated files can depend on the current directory.
    if cfg!(unix) && !paths.is_relocated() {
        command.current_dir("/");
    }
    command.logged().spawn().context("cannot start the agent")
}

/// Starts the agent as a program of its own, unless it is running already.
/// Returns once other programs can use it.
pub fn start(paths: &Paths) -> Result<Started> {
    let socket = paths.agent_socket();
    if is_running(&socket)? {
        return Ok(Started::AlreadyRunning);
    }
    // A file rather than a pipe: the agent could not write to a pipe after we
    // have ended. It has no name, and goes away together with the agent.
    let mut messages = tempfile::tempfile().context("cannot create a temporary file")?;
    let mut agent = spawn(paths, &messages)?;
    let mut said = || {
        let mut bytes = Vec::new();
        messages.rewind()?;
        messages.read_to_end(&mut bytes)?;
        anyhow::Ok(String::from_utf8_lossy(&bytes).trim().to_owned())
    };
    let deadline = Instant::now() + START_TIME;
    while Instant::now() < deadline {
        // First, so that an agent that answers now is not taken for this one.
        let has_ended = agent.try_wait()?.is_some();
        let is_running = matches!(is_running(&socket), Ok(true));
        match (has_ended, is_running) {
            (false, true) => {
                // Collects the exit status, which would otherwise leave a
                // zombie while the window is open.
                std::thread::spawn(move || agent.wait());
                return Ok(Started::New(said()?));
            }
            // Someone else started one at the same time.
            (true, true) => return Ok(Started::AlreadyRunning),
            (true, false) => bail!("the agent did not start: {}", said()?),
            (false, false) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    let _ = agent.kill();
    let _ = agent.wait();
    bail!("the agent does not answer")
}

/// The settings of an agent that is running. While their file cannot be read, for
/// example since an editor is writing it, the ones before stay in use. The built-in
/// ones could be less strict.
pub struct Current {
    paths: Paths,
    last: Mutex<AgentSettings>,
}

impl Current {
    pub const fn new(paths: Paths, first: AgentSettings) -> Self {
        let last = Mutex::new(first);
        Self { paths, last }
    }

    pub fn read(&self) -> AgentSettings {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        if let Ok(settings) = Settings::load(&self.paths) {
            *last = settings.agent;
        }
        last.clone()
    }
}

/// The keys that the agent offers without being given them, as the settings say.
/// Those that cannot be read are left out.
pub fn offers(paths: &Paths, settings: &AgentSettings) -> Vec<Offer> {
    let mut offers = Vec::new();
    if settings.offer_keys {
        offers.extend(ssh_offers(paths));
    }
    if settings.offer_keys || settings.gnupg {
        offers.extend(openpgp_offers(paths));
    }
    offers
}

/// The files of the SSH keys, with their fingerprints.
pub fn ssh_files(paths: &Paths) -> Vec<(String, PathBuf)> {
    let keys = km_ssh::store::KeyStore::new(paths.ssh());
    let keys = keys.list().unwrap_or_default().into_iter();
    // Of some keys, only the public part is here.
    keys.filter(|key| key.path.exists())
        .map(|key| (key.fingerprint, key.path))
        .collect()
}

/// How to reach security keys and tokens, if OpenSSH is installed.
pub fn devices(paths: &Paths) -> Option<devices::Setup> {
    // On Windows, its agent is a service of the system. One can join it.
    let program = find_program("ssh-agent").filter(|_| cfg!(unix))?;
    Some(devices::Setup {
        program,
        directory: paths.agent_socket().with_file_name("devices"),
        provider: std::env::var("SSH_SK_PROVIDER").ok(),
    })
}

fn ssh_offers(paths: &Paths) -> impl Iterator<Item = Offer> {
    let now = km_pgp::info::now();
    let keys = km_ssh::store::KeyStore::new(paths.ssh());
    let keys = keys.list().unwrap_or_default().into_iter();
    keys.filter(|key| key.private.is_usable())
        .map(move |key| Offer::Ssh {
            certificate: certificate_for(&key, now).map(|certificate| certificate.text),
            name: key.name,
            file: key.path,
            public_key: key.public_key,
        })
}

fn openpgp_offers(paths: &Paths) -> impl Iterator<Item = Offer> {
    let keys = km_pgp::store::KeyStore::new(paths.openpgp());
    let keys = keys.list().unwrap_or_default().keys.into_iter();
    // An expired key still opens old messages.
    keys.filter(km_pgp::store::KeyEntry::has_secret)
        .map(|key| Offer::OpenPgp {
            name: key.info.name().to_owned(),
            fingerprint: key.info.fingerprint,
        })
}
