//! Gets a key ready to sign or to open a message: through the agent, or by
//! asking for the passphrase, which the agent then keeps.

use crate::agent_keys::{self, Asking};
use crate::cards::{self, OnCard};
use crate::{agent_process, prompt};
use anyhow::{Result, bail};
use km_agent::client::{Client, ClientError, HeldKey};
use km_agent::policy::{CardPin, Policy};
use km_core::settings::Settings;
use km_hardware::card::Pin;
use km_hardware::card_key::{TouchNow, tries_left};
use km_pgp::SecretKey;
use km_pgp::message::{self, MessageError, Opener, Sealed, Signer};
use km_pgp::store::{KeyEntry, KeyStore, SecretPart};
use km_platform::paths::Paths;
use secrecy::SecretString;
use std::sync::Arc;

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
    fn keep(self, key: &KeyEntry, secret: &SecretString, card: Option<&str>, paths: &Paths) {
        let Ok(settings) = Settings::load(paths) else {
            return;
        };
        let limits = match &self {
            // Typed for another reason, for example since the message does not
            // tell for whom it is.
            Self::Running(_, Some(held)) if !held.waiting => return,
            // Those of a key that the agent waits for.
            Self::Running(_, Some(held)) => Some(held.limits()),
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
        let id = &key.info.fingerprint;
        let added = match card {
            Some(card) => agent.add_pgp_on_card(id, card, secret, policy),
            None => agent.add_pgp(id, Some(secret), policy),
        };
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
        holder.keep(key, passphrase, None, paths);
    }
    Ok(opened)
}

/// Whether the agent knows this key, so that it can ask for what it needs.
pub(super) fn is_held(key: &KeyEntry, paths: &Paths) -> bool {
    let holder = Holder::find(&key.info.fingerprint, paths);
    matches!(holder, Holder::Running(_, Some(_)))
}

/// Uses a card in this process.
fn use_card<T>(
    key: &KeyEntry,
    place: &OnCard,
    batch: bool,
    paths: &Paths,
    work: impl FnOnce(&KeyStore, &Pin, TouchNow) -> Result<T>,
) -> Result<T> {
    if batch {
        bail!(
            "the card {} needs its PIN, and --batch forbids to ask for it; add the key to the \
             agent first with `keymanager agent add`",
            place.card
        );
    }
    let holder = Holder::find(&key.info.fingerprint, paths);
    // Nobody is asked when the answer could block the card.
    let card = CardPin {
        name: place.card.clone(),
        tries: tries_left(&*cards::source()?, &place.card)?,
    };
    let pin = Pin::new(prompt::pin(key.info.name(), &card)?);
    let touch_now: TouchNow = Arc::new(|| prompt::notice("Touch the card now if it blinks."));
    let done = work(&KeyStore::new(paths.openpgp()), &pin, touch_now)?;
    holder.keep(key, &pin.text, Some(&place.card), paths);
    Ok(done)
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
    if let Some(place) = cards::signing_card(&KeyStore::new(paths.openpgp()), key)? {
        return use_card(key, &place, batch, paths, |keys, pin, touch_now| {
            let signer = cards::signer(keys, key, &place, pin, touch_now)?;
            Ok(message::sign(&signer, data)?)
        });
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
    if let Some(place) = cards::signing_card(&keys, key)? {
        return use_card(key, &place, batch, paths, |keys, pin, touch_now| {
            cards::signer(keys, key, &place, pin, touch_now)
        });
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
    if let Some(place) = cards::opening_card(sealed, &keys, key)? {
        return use_card(key, &place, batch, paths, |keys, pin, touch_now| {
            cards::opener(keys, key, &place, pin, touch_now)
        });
    }
    let holder = Holder::find(&key.info.fingerprint, paths);
    unlock(key, holder, batch, paths, |key, passphrase| {
        Opener::new(key, passphrase)
    })
}
