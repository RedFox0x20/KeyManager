//! Gets a key ready to sign or to open a message: through the agent, or by
//! asking for the passphrase, which the agent then keeps.

use crate::agent_keys::{self, Asking};
use crate::{agent_process, prompt};
use anyhow::{Result, bail};
use km_agent::client::{Client, ClientError, HeldKey};
use km_agent::policy::Policy;
use km_core::settings::Settings;
use km_pgp::SecretKey;
use km_pgp::message::{self, MessageError, Opener, Sealed, Signer};
use km_pgp::store::{KeyEntry, KeyStore, SecretPart};
use km_platform::paths::Paths;
use secrecy::SecretString;

/// Where a key can stay after the user unlocked it.
enum Holder {
    /// The key is there already if it is known, perhaps without its secret.
    Running(Client, Option<Box<HeldKey>>),
    /// An agent of another version, for example after an update.
    Outdated(Client),
    /// No agent runs, for example since the computer started.
    NotStarted,
    /// The agent is locked or does not answer.
    Unavailable,
}

impl Holder {
    fn find(id: &str, paths: &Paths) -> Self {
        let mut client = match Client::connect(&paths.agent_socket()) {
            Ok(client) => client,
            Err(ClientError::NotRunning) => return Self::NotStarted,
            Err(_) => return Self::Unavailable,
        };
        match client.status() {
            Ok(status) => {
                let held = status.keys.into_iter().find(|held| held.fingerprint == id);
                if status.locked && held.is_none() {
                    Self::Unavailable
                } else {
                    Self::Running(client, held.map(Box::new))
                }
            }
            Err(ClientError::Unexpected) => Self::Outdated(client),
            Err(_) => Self::Unavailable,
        }
    }

    /// Lets the agent keep a key that the user just unlocked, if the settings
    /// say so. Starts the agent if there is none, since the user would otherwise
    /// be asked every time. The key works without that, so a failure only means
    /// that the user is asked again.
    fn keep(self, key: &KeyEntry, passphrase: &SecretString, paths: &Paths) {
        let Ok(settings) = Settings::load(paths) else {
            return;
        };
        let limits = match &self {
            // Those of a key that the agent waits for.
            Self::Running(_, Some(held)) => Some(held.policy.clone()),
            _ => None,
        };
        if limits.is_none() && !settings.agent.keep_openpgp {
            return;
        }
        let mut agent = match self {
            Self::Running(client, _) | Self::Outdated(client) => client,
            Self::NotStarted => match start_agent(paths) {
                Ok(client) => client,
                Err(error) => {
                    // Git hides what we print when the signature succeeds.
                    let reason = format!("{error:#}");
                    crate::activity::record(paths, "Could not start the agent", &reason);
                    return;
                }
            },
            Self::Unavailable => return,
        };
        let policy = limits.unwrap_or_else(|| Policy {
            lifetime: settings.agent.lifetime(),
            ..Policy::default()
        });
        let added = agent.add_pgp(&key.info.fingerprint, Some(passphrase), policy);
        if added.is_ok() {
            crate::activity::record(paths, "Added a key to the agent", key.info.name());
        }
    }
}

fn start_agent(paths: &Paths) -> Result<Client> {
    agent_process::start(paths)?;
    Ok(Client::connect(&paths.agent_socket())?)
}

/// Unlocks a key in this process.
fn unlock<T>(
    key: &KeyEntry,
    holder: Holder,
    batch: bool,
    paths: &Paths,
    open: impl FnOnce(SecretKey, Option<&SecretString>) -> Result<T, MessageError>,
) -> Result<T> {
    let secret = KeyStore::new(paths.openpgp()).secret_key(&key.info.fingerprint)?;
    let passphrase = match key.secret {
        SecretPart::Encrypted if batch => bail!(
            "the key needs a passphrase, and --batch forbids to ask for it; add the key to the \
             agent first with `keymanager agent add`"
        ),
        SecretPart::Encrypted => Some(prompt::passphrase(key.info.name())?),
        SecretPart::Missing | SecretPart::Unencrypted => None,
    };
    let opened = open(secret, passphrase.as_ref())?;
    if let Some(passphrase) = &passphrase {
        holder.keep(key, passphrase, paths);
    }
    Ok(opened)
}

const fn asking(batch: bool) -> Asking {
    if batch { Asking::Agent } else { Asking::Here }
}

/// Makes a separate signature as text.
pub(super) fn sign_detached(
    key: &KeyEntry,
    data: &[u8],
    batch: bool,
    paths: &Paths,
) -> Result<String> {
    let id = &key.info.fingerprint;
    // The agent first, which may know the passphrase.
    let mut holder = Holder::find(id, paths);
    match &mut holder {
        Holder::Running(client, Some(held)) if !held.waiting || batch => {
            return Ok(client.sign_pgp(id, data)?);
        }
        // Without it, the user would be asked for every signature.
        Holder::Outdated(client) => {
            if let Ok(signature) = client.sign_pgp(id, data) {
                return Ok(signature);
            }
        }
        _ => {}
    }
    let signer = unlock(key, holder, batch, paths, |key, passphrase| {
        Signer::new(key, passphrase)
    })?;
    Ok(message::sign(&signer, data)?)
}

/// Prepares any other signature.
pub(super) fn signer(key: &KeyEntry, batch: bool, paths: &Paths) -> Result<Signer> {
    let keys = KeyStore::new(paths.openpgp());
    if let Some(signer) = agent_keys::signer(paths, &keys, key, asking(batch))? {
        return Ok(signer);
    }
    let holder = Holder::find(&key.info.fingerprint, paths);
    unlock(key, holder, batch, paths, |key, passphrase| {
        Signer::new(key, passphrase)
    })
}

/// Prepares opening a message.
pub(super) fn opener(
    key: &KeyEntry,
    sealed: &Sealed<'_>,
    batch: bool,
    paths: &Paths,
) -> Result<Opener> {
    let keys = KeyStore::new(paths.openpgp());
    if let Some(opener) = agent_keys::opener(paths, &keys, key, sealed, asking(batch))? {
        return Ok(opener);
    }
    let holder = Holder::find(&key.info.fingerprint, paths);
    unlock(key, holder, batch, paths, |key, passphrase| {
        Opener::new(key, passphrase)
    })
}
