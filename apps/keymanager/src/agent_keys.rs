//! Uses OpenPGP keys that the agent holds, so that the user does not have to
//! type the passphrase again.

use anyhow::{Result, anyhow};
use km_agent::client::{Client, HeldKey};
use km_pgp::message::{self, Opener, Sealed, Signer};
use km_pgp::remote;
use km_pgp::store::{KeyEntry, KeyStore, SecretPart};
use km_platform::paths::Paths;
use secrecy::SecretString;
#[cfg(feature = "gui")]
use std::collections::HashSet;
use std::sync::{Mutex, PoisonError};

/// The agent, if it runs, is not locked, and knows this key.
fn find(paths: &Paths, key: &KeyEntry) -> Option<(Client, HeldKey)> {
    if key.secret != SecretPart::Encrypted {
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

/// The OpenPGP keys whose passphrase the agent does not need at the moment.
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
        for key in keys.unwrap_or_default() {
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

/// Prepares signing by the agent. `None` means that the passphrase is needed.
pub fn signer(
    paths: &Paths,
    keys: &KeyStore,
    key: &KeyEntry,
    asking: Asking,
) -> Result<Option<Signer>> {
    let Some((client, held)) = find(paths, key) else {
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

/// Lets the agent open a message. `None` means that the passphrase is needed.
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
    let opens = |held: &HeldKey| held.opens || (held.waiting && asking == Asking::Agent);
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

/// Gives a key back to the agent that waits for its passphrase. The user has
/// just typed it, and it was right.
pub fn give_back(paths: &Paths, key: &KeyEntry, passphrase: Option<&SecretString>) {
    if let Some((mut client, held)) = find(paths, key).filter(|(_, held)| held.waiting) {
        // If this fails, the user is only asked again.
        let _ = client.add_pgp(&held.fingerprint, passphrase, held.policy);
    }
}
