//! Uses OpenPGP keys that the agent holds, so that the user does not have to
//! type the passphrase again.

use crate::cards::OnCard;
use crate::signing_setup::CANNOT_ASK;
use anyhow::{Result, anyhow};
use km_agent::client::{Client, HeldKey};
use km_agent::policy::{Approval, Policy, Purpose};
use km_core::settings::Settings;
use km_hardware::card::Pin;
use km_pgp::message::{self, Opener, Sealed, Signer};
use km_pgp::remote;
use km_pgp::store::{KeyEntry, KeyStore, SecretPart};
use km_platform::paths::Paths;
use km_ssh::agent_client;
use km_ssh::authority::certificate_for;
use km_ssh::store::{KeyEntry as SshKeyEntry, KeyStore as SshKeyStore, PrivatePart, StoreError};
use secrecy::SecretString;
#[cfg(feature = "gui")]
use std::collections::HashSet;
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

/// The agent, if it runs, is not locked, and knows this key.
fn find(paths: &Paths, key: &KeyEntry) -> Option<(Client, HeldKey)> {
    if key.secret != SecretPart::Encrypted && key.on_card.is_empty() {
        // Nothing would have to be typed.
        return None;
    }
    let mut client = Client::connect(&paths.agent_socket()).ok()?;
    // One of another version cannot be used, and is no reason to fail.
    let keys = client.status().ok()?.keys;
    let id = &key.info.fingerprint;
    let held = keys.into_iter().find(|held| held.fingerprint == *id)?;
    Some((client, held))
}

/// Whether the agent needs the PIN of a card first.
const fn needs_pin(held: &HeldKey) -> bool {
    held.waiting && held.device.is_some()
}

/// The OpenPGP keys whose passphrase or PIN the agent does not need at the moment.
#[cfg(feature = "gui")]
#[derive(Debug, Clone, Default)]
pub struct InAgent {
    /// Fingerprints of those that sign.
    pub signing: HashSet<String>,
    /// Fingerprints of those that open messages.
    pub opening: HashSet<String>,
}

#[cfg(feature = "gui")]
impl InAgent {
    pub fn find(paths: &Paths) -> Self {
        let client = Client::connect(&paths.agent_socket()).ok();
        let keys = client.and_then(|mut client| Some(client.status().ok()?.keys));
        let mut found = Self::default();
        let keys = keys.unwrap_or_default().into_iter();
        for key in keys.filter(|key| !needs_pin(key)) {
            if key.opens {
                found.opening.insert(key.fingerprint.clone());
            }
            if key.signs_with.is_some() {
                found.signing.insert(key.fingerprint);
            }
        }
        found
    }
}

/// Who asks for the passphrase of a key that the agent waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asking {
    /// This program, where the user is.
    Here,
    /// The agent, because this program must not ask.
    Agent,
}

/// Prepares signing by the agent. `None` means that the passphrase or the PIN is
/// needed.
pub fn signer(
    paths: &Paths,
    keys: &KeyStore,
    key: &KeyEntry,
    asking: Asking,
) -> Result<Option<Signer>> {
    let can_use = |held: &HeldKey| asking == Asking::Agent || !needs_pin(held);
    let Some((client, held)) = find(paths, key).filter(|(_, held)| can_use(held)) else {
        return Ok(None);
    };
    let public = keys.public_key(&key.info.fingerprint)?;
    let part = match held.signs_with {
        None if held.waiting && asking == Asking::Agent => {
            message::signing_parts(&public)?.into_iter().next()
        }
        part => part,
    };
    let Some(part) = part else {
        return Ok(None);
    };
    let (id, part_id) = (held.fingerprint, part.clone());
    let client = Mutex::new(client);
    let sign = move |hash: u8, digest: &[u8]| {
        let mut client = client.lock().unwrap_or_else(PoisonError::into_inner);
        client
            .sign_pgp_digest(&id, &part_id, hash, digest)
            .map_err(|error| error.to_string())
    };
    Ok(Some(remote::signer(&public, &part, Box::new(sign))?))
}

/// Lets the agent open a message. `None` means that the passphrase or the PIN is
/// needed.
pub fn opener(
    paths: &Paths,
    keys: &KeyStore,
    key: &KeyEntry,
    sealed: &Sealed<'_>,
    asking: Asking,
) -> Result<Option<Opener>> {
    let packets = sealed.packets_for(&keys.public_key(&key.info.fingerprint)?);
    if packets.is_empty() {
        // Without knowing for whom it is, the user would have to approve for
        // nothing.
        return Ok(None);
    }
    let opens = |held: &HeldKey| match asking {
        Asking::Here => held.opens && !needs_pin(held),
        Asking::Agent => held.opens || held.waiting,
    };
    let Some((mut client, held)) = find(paths, key).filter(|(_, held)| opens(held)) else {
        return Ok(None);
    };
    let mut failure = None;
    for packet in packets {
        match client.open_pgp_session_key(&held.fingerprint, &packet) {
            Ok(session) => return Ok(Some(remote::opener(session))),
            Err(error) => failure = Some(error),
        }
    }
    failure.map_or(Ok(None), |error| {
        Err(anyhow!("the agent did not open the message: {error}"))
    })
}

/// Gives an SSH key to the agent, with its certificate if it has one that is
/// valid now.
pub fn add_ssh(
    client: &mut Client,
    paths: &Paths,
    name: &str,
    passphrase: Option<&SecretString>,
    policy: Policy,
) -> Result<()> {
    let keys = SshKeyStore::new(paths.ssh());
    // Without its public file, nothing is known about an old key before it is
    // unlocked, and there is no certificate either.
    let entry = match keys.get(name) {
        Ok(entry) => Some(entry),
        Err(StoreError::Locked(_)) => None,
        Err(error) => return Err(error.into()),
    };
    let certificate = entry.and_then(|entry| certificate_for(&entry, km_pgp::info::now()));
    let certificate = certificate.as_ref().map(|c| c.text.as_str());
    let key = keys.load(name, passphrase)?;
    client.add_ssh(
        name,
        &key,
        certificate,
        policy,
        Some(&paths.ssh().join(name)),
    )?;
    Ok(())
}

/// What the user should know after adding a key that needs an answer.
pub fn warning(client: &mut Client) -> Option<&'static str> {
    // The key is there, even if this cannot be found out.
    let cannot_ask = client.status().is_ok_and(|status| status.cannot_ask);
    cannot_ask.then_some(CANNOT_ASK)
}

/// Gives an SSH key to the agent that SSH programs use now. Ours asks at the first
/// use, as for each key that is added here. Others get it without limits that they
/// may not know. Returns what the user should know.
pub fn add_ssh_in_use(
    paths: &Paths,
    name: &str,
    passphrase: Option<&SecretString>,
    lifetime: Option<Duration>,
) -> Result<Option<&'static str>> {
    let own = paths.agent_socket();
    if !agent_client::socket().is_some_and(|socket| is_same(&socket, &own)) {
        let key = SshKeyStore::new(paths.ssh()).load(name, passphrase)?;
        agent_client::add(&key, lifetime)?;
        return Ok(None);
    }
    let policy = Policy {
        approval: Approval::FIRST,
        lifetime: match lifetime {
            Some(time) => Some(time),
            None => Settings::load(paths)?.agent.lifetime(),
        },
        ..Policy::default()
    };
    let mut client = Client::connect(&own)?;
    add_ssh(&mut client, paths, name, passphrase, policy)?;
    Ok(warning(&mut client))
}

/// Makes the agents forget an SSH key that was just deleted, since it could still log in
/// from there. Returns what the user should know if one keeps it.
pub fn forget_deleted(paths: &Paths, key: &SshKeyEntry) -> Option<&'static str> {
    let left = SshKeyStore::new(paths.ssh()).list().unwrap_or_default();
    let has_copy = |other: &SshKeyEntry| {
        other.fingerprint == key.fingerprint && other.private != PrivatePart::Missing
    };
    if left.iter().any(has_copy) {
        return None;
    }
    let own = paths.agent_socket();
    // Without an agent, or if it does not have the key, there is nothing to do.
    let is_kept = Client::connect(&own).is_ok_and(|mut client| {
        client.status().is_ok_and(|status| {
            let is_this = |held: &HeldKey| held.fingerprint == key.fingerprint;
            // A locked agent does not tell which keys it has.
            status.locked
                || status.keys.iter().any(is_this) && client.remove(&key.fingerprint).is_err()
        })
    });
    let is_kept_elsewhere = agent_client::socket().is_some_and(|socket| !is_same(&socket, &own))
        && agent_client::list().is_ok_and(|keys| {
            keys.iter().any(|held| held.fingerprint == key.fingerprint)
                && agent_client::remove(&key.public_key).is_err()
        });
    (is_kept || is_kept_elsewhere)
        .then_some("An agent may still have the key in memory. Unlock or restart the agent.")
}

/// Whether two paths lead to the same socket, perhaps through a link.
fn is_same(one: &Path, other: &Path) -> bool {
    let real = |path: &Path| std::fs::canonicalize(path).ok();
    one == other || real(one).is_some_and(|one| real(other) == Some(one))
}

/// Gives a key back to the agent that waits for its passphrase. The user has
/// just typed it for `purpose`, and it was right.
pub fn give_back(
    paths: &Paths,
    key: &KeyEntry,
    passphrase: Option<&SecretString>,
    purpose: Purpose,
) {
    if let Some((mut client, held)) = find(paths, key).filter(|(_, held)| held.waiting) {
        // If this fails, the user is only asked again.
        let _ = client.give_back(&held, None, passphrase, purpose);
    }
}

/// Gives the PIN to the agent that waits for it. The user has just typed it for
/// `purpose`, and the card has accepted it.
pub fn give_back_pin(paths: &Paths, key: &KeyEntry, place: &OnCard, pin: &Pin, purpose: Purpose) {
    if let Some((mut client, held)) = find(paths, key).filter(|(_, held)| needs_pin(held)) {
        // If this fails, the user is only asked again.
        let _ = client.give_back(&held, Some(&place.card), Some(&pin.text), purpose);
    }
}
