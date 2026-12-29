//! Starts the agent in the background, as other SSH agents do.

use anyhow::{Context as _, Result, bail};
use km_agent::client::{Client, ClientError};
use km_agent::server::Offer;
use km_core::settings::Settings;
use km_pgp::store::SecretPart;
use km_platform::paths::Paths;
use km_platform::tools::background_command;
use km_ssh::authority::certificate_for;
use km_ssh::store::PrivatePart;
use std::fs::File;
use std::io::{Read as _, Seek as _};
use std::path::Path;
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

/// Time the agent gets to start.
const START_TIME: Duration = Duration::from_secs(10);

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
    let program = std::path::absolute(std::env::current_exe()?)?;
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
    command.spawn().context("cannot start the agent")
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

/// The keys that the agent offers without being given them, as the settings say.
/// Those that cannot be read are left out.
pub fn offers(paths: &Paths) -> Vec<Offer> {
    let settings = Settings::load(paths).unwrap_or_default().agent;
    let mut offers = Vec::new();
    if settings.offer_keys {
        offers.extend(ssh_offers(paths));
    }
    if settings.offer_keys || settings.gnupg {
        offers.extend(openpgp_offers(paths));
    }
    offers
}

fn ssh_offers(paths: &Paths) -> impl Iterator<Item = Offer> {
    let now = km_pgp::info::now();
    let keys = km_ssh::store::KeyStore::new(paths.ssh());
    let keys = keys.list().unwrap_or_default().into_iter();
    keys.filter(|key| key.private != PrivatePart::Missing && key.security_key.is_none())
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
    keys.filter(|key| key.secret != SecretPart::Missing)
        .map(|key| Offer::OpenPgp {
            name: key.info.name().to_owned(),
            fingerprint: key.info.fingerprint,
        })
}
