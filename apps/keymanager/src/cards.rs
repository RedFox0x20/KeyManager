//! What the command line and the graphical interface have in common when they
//! work with smart cards and security keys.
//!
//! Only a request of the user may lead to a call of these functions, apart from
//! those that look at the stored keys.

use crate::messages::printable;
use anyhow::Result;
use km_hardware::card::{CardError, CardInfo, CardSource, OpenCard, Pin, Readers, Slot};
use km_hardware::card_key::{self, TouchNow};
use km_hardware::fido::{Prompts, SecurityKeys, is_security_key};
use km_pgp::info::now;
use km_pgp::message::{Opener, Sealed, Signer, signing_parts};
use km_pgp::store::{KeyEntry, KeyStore, SecretPart};
use km_ssh::signature as ssh_signature;
use km_ssh::store::SecurityKey;
use secrecy::SecretString;
use std::io::Read;

/// Says why keys on devices are not like the others here.
pub const NOT_QUANTUM_SAFE: &str = "Smart cards and security keys know only classical \
                                    algorithms, so these keys are not post-quantum.";

#[cfg(feature = "offscreen")]
mod simulated {
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Set while the interface is drawn into a file.
    static NO_DEVICES: AtomicBool = AtomicBool::new(false);

    /// Keeps this process away from the devices of the user.
    pub fn forbid_devices() {
        NO_DEVICES.store(true, Ordering::Relaxed);
    }

    pub fn devices_are_forbidden() -> bool {
        NO_DEVICES.load(Ordering::Relaxed)
    }
}
#[cfg(feature = "offscreen")]
pub use simulated::forbid_devices;

/// The cards that are plugged in.
///
/// Builds for developers use a simulated card when `KEYMANAGER_SIMULATED_CARD`
/// names a file for its contents.
// Builds for developers can fail here, and the callers are the same in all builds.
// It only looks like a failure that cannot happen in the others.
#[cfg_attr(
    not(feature = "offscreen"),
    expect(clippy::unnecessary_wraps, reason = "can fail for developers")
)]
pub fn source() -> Result<Box<dyn CardSource>, CardError> {
    #[cfg(feature = "offscreen")]
    {
        if let Some(file) = std::env::var_os("KEYMANAGER_SIMULATED_CARD") {
            let cards = km_hardware::simulation::SimulatedCards::in_file(file.into());
            return Ok(Box::new(cards));
        }
        if simulated::devices_are_forbidden() {
            return Err(CardError::NoReader);
        }
    }
    Ok(Box::new(Readers))
}

/// Runs `ssh-keygen` for security keys, which asks for the PIN in this way.
pub fn security_keys(prompts: Prompts) -> Result<SecurityKeys> {
    #[cfg(feature = "offscreen")]
    if simulated::devices_are_forbidden() && std::env::var_os("SSH_SK_PROVIDER").is_none() {
        anyhow::bail!("no security keys are used while drawing into a file");
    }
    Ok(SecurityKeys::new(prompts)?)
}

/// Questions of `ssh-keygen` appear in windows of this program.
#[cfg(feature = "gui")]
pub fn window_prompts() -> Result<Prompts> {
    Ok(Prompts::Window(std::env::current_exe()?))
}

/// A part of a stored key whose secret is on a card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnCard {
    /// Name of the card.
    pub card: String,
    /// Fingerprint of the part.
    pub part: String,
}

fn on_card(entry: &KeyEntry, part: &str) -> Option<OnCard> {
    let found = entry.on_card.iter().find(|p| p.fingerprint == part)?;
    Some(OnCard {
        card: found.card_name(),
        part: part.to_owned(),
    })
}

/// The card that signs with this key, or `None` if the secret is stored here.
pub fn signing_card(keys: &KeyStore, entry: &KeyEntry) -> Result<Option<OnCard>> {
    if entry.on_card.is_empty() {
        return Ok(None);
    }
    let parts = signing_parts(&keys.public_key(&entry.info.fingerprint)?)?;
    for part in &parts {
        let found = on_card(entry, part);
        let is_primary = *part == entry.info.fingerprint;
        let is_here = entry.secret != SecretPart::Missing && !(is_primary && entry.offline_primary);
        if found.is_some() || is_here {
            return Ok(found);
        }
    }
    Ok(None)
}

/// The card that opens a message with this key, or `None` if a secret that is
/// stored here opens it.
pub fn opening_card(
    sealed: &Sealed<'_>,
    keys: &KeyStore,
    entry: &KeyEntry,
) -> Result<Option<OnCard>> {
    if entry.on_card.is_empty() {
        return Ok(None);
    }
    let id = &entry.info.fingerprint;
    if entry.secret != SecretPart::Missing && sealed.is_for(&keys.secret_key(id)?) {
        return Ok(None);
    }
    let named = sealed.named_parts(&keys.public_key(id)?);
    let found = named.iter().find_map(|part| on_card(entry, part));
    if found.is_some() || !sealed.hides_recipient() {
        return Ok(found);
    }
    let mut encrypting = entry.info.subkeys.iter().filter(|subkey| subkey.encrypts);
    Ok(encrypting.find_map(|subkey| on_card(entry, &subkey.fingerprint)))
}

/// Prepares one signature by a card.
pub fn signer(
    keys: &KeyStore,
    entry: &KeyEntry,
    place: &OnCard,
    pin: &Pin,
    touch_now: TouchNow,
) -> Result<Signer> {
    let key = keys.public_key(&entry.info.fingerprint)?;
    let source = source()?;
    let signer = card_key::signer(&*source, &place.card, &key, &place.part, pin, touch_now);
    // The type of the inner error decides about the exit code.
    signer.map_err(|error| match error {
        card_key::CardKeyError::Card(error) => error.into(),
        card_key::CardKeyError::Message(error) => error.into(),
    })
}

/// Prepares decryption by a card.
pub fn opener(
    keys: &KeyStore,
    entry: &KeyEntry,
    place: &OnCard,
    pin: &Pin,
    touch_now: TouchNow,
) -> Result<Opener> {
    let key = keys.public_key(&entry.info.fingerprint)?;
    let source = source()?;
    let opener = card_key::opener(&*source, &place.card, &key, &place.part, pin, touch_now);
    Ok(opener?)
}

/// Signs with an SSH key from a file, or with a security key.
pub fn sign_ssh(
    key: &km_ssh::PrivateKey,
    namespace: &str,
    data: impl Read,
    prompts: impl FnOnce() -> Result<Prompts>,
) -> Result<String> {
    if is_security_key(key) {
        return Ok(security_keys(prompts()?)?.sign(key, namespace, data)?);
    }
    Ok(ssh_signature::sign(key, namespace, data)?)
}

/// A part of a key that can go to a card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Movable {
    pub slot: Slot,
    /// Fingerprint of the part.
    pub part: String,
    /// It also certifies the other parts.
    pub is_primary: bool,
}

/// The parts of a key that signing and decryption need, and that can go to a
/// card.
pub fn movable(keys: &KeyStore, entry: &KeyEntry) -> Result<Vec<Movable>> {
    let info = &entry.info;
    if info.version != 4 {
        return Err(CardError::TooModern.into());
    }
    if entry.secret == SecretPart::Missing {
        return Ok(Vec::new());
    }
    let is_here = |part: &String| {
        on_card(entry, part).is_none() && !(*part == info.fingerprint && entry.offline_primary)
    };
    let signing = signing_parts(&keys.public_key(&info.fingerprint)?)?;
    let signing = signing.into_iter().next();
    let mut encrypting: Vec<_> = info
        .subkeys
        .iter()
        .filter(|s| s.encrypts && !s.revoked && s.expires.is_none_or(|time| time > now()))
        .collect();
    encrypting.sort_by_key(|subkey| std::cmp::Reverse(subkey.created));
    let encrypting = encrypting.first().map(|subkey| subkey.fingerprint.clone());
    let parts = [(Slot::Signing, signing), (Slot::Decryption, encrypting)];
    let parts = parts.into_iter().filter_map(|(slot, part)| {
        let part = part.filter(is_here)?;
        let is_primary = part == info.fingerprint;
        Some(Movable {
            slot,
            part,
            is_primary,
        })
    });
    Ok(parts.collect())
}

/// The stored key that a part belongs to.
pub fn owner<'a>(keys: &'a [KeyEntry], part: &str) -> Option<&'a KeyEntry> {
    keys.iter().find(|key| {
        key.info.fingerprint == part || key.info.subkeys.iter().any(|s| s.fingerprint == part)
    })
}

/// What it means to move the primary key.
pub const PRIMARY_MOVES: &str = "The primary key moves too. Without its secret here, this program \
                                 can no longer change names, subkeys or the expiry date.";

/// Why a move to the slot for logging in is a copy.
pub const SIGNING_STAYS: &str = "The secret key also stays here: the card uses the slot for \
                                 authentication only to log in, so it could not sign any more.";

/// Whether the secret has to stay, because the card could not do its work from
/// this slot. The slot for authentication cannot sign messages.
pub fn stays_here(card: &CardInfo, part: &Movable) -> bool {
    let signing = card.slot(Slot::Signing);
    let signing = signing.and_then(|slot| slot.fingerprint.as_ref());
    part.slot == Slot::Authentication && signing != Some(&part.part)
}

/// A request to move parts of a key to a card.
pub struct Move<'a> {
    pub key: &'a KeyEntry,
    pub parts: &'a [Movable],
    pub passphrase: Option<&'a SecretString>,
    /// Leave the secret here too.
    pub keep: bool,
    /// Overwrite keys on the card.
    pub replace: bool,
}

/// Copies parts of a key to a card, and deletes each one here once the card
/// has it, unless it has to stay. `info` describes the card before the move.
pub fn move_to_card(
    keys: &KeyStore,
    card: &mut OpenCard,
    info: &CardInfo,
    admin: &Pin,
    request: &Move<'_>,
) -> Result<KeyEntry> {
    let id = &request.key.info.fingerprint;
    let mut entry = request.key.clone();
    for movable in request.parts {
        let Movable { slot, part, .. } = movable;
        let secret = keys.secret_part(id, part)?;
        card.upload(admin, *slot, secret, request.passphrase, request.replace)?;
        entry = if request.keep || stays_here(info, movable) {
            // Whoever unlocks a key and has the card owns both.
            keys.claim(id)?
        } else {
            keys.move_to_card(id, &info.id, std::slice::from_ref(part))?
        };
    }
    Ok(entry)
}

/// Describes how an SSH key works together with a security key.
pub fn describe_security_key(key: &SecurityKey) -> String {
    let needs = match (key.touch, key.pin) {
        (Some(true), Some(true)) => "needs a touch and the PIN",
        (Some(true), Some(false)) => "needs a touch",
        (Some(false), Some(true)) => "needs the PIN, but no touch",
        (Some(false), Some(false)) => "needs neither a touch nor the PIN",
        _ => "locked, so its settings are unknown",
    };
    let purpose = printable(&key.application);
    format!("On a security key for `{purpose}`; {needs}.")
}
