//! What the command line and the graphical interface have in common when they
//! work with smart cards and security keys.
//!
//! Only a request of the user may lead to a call of these functions, apart from
//! those that look at the stored keys.

use crate::activity;
use crate::messages::printable;
use crate::own::{self, PGP_HINT};
use anyhow::{Context as _, Result, anyhow, bail};
use km_agent::client::{Client, ClientError};
use km_hardware::card::{
    self, CardError, CardInfo, CardSource, NewCardKey, OpenCard, Pin, Readers, Slot,
};
use km_hardware::card_key::{self, TouchNow};
use km_hardware::fido::{
    FidoError, Loaded, LoadedKeys, NewFidoKey, Prompts, SecurityKeys, is_security_key,
};
use km_pgp::info::now;
use km_pgp::message::{Opener, Sealed, Signer, signing_parts};
use km_pgp::store::{KeyEntry, KeyStore, SecretPart};
use km_platform::paths::Paths;
use km_ssh::signature as ssh_signature;
use km_ssh::store::{KeyEntry as SshKeyEntry, KeyStore as SshKeyStore, SecurityKey};
use secrecy::SecretString;
use std::io::Read;

/// Says why keys on devices are not like the others here.
pub const NOT_QUANTUM_SAFE: &str = "The security keys and smart cards that Key Manager \
                                    supports use classical algorithms, so these keys are not \
                                    post-quantum.";

#[cfg(feature = "offscreen")]
mod simulated {
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Set while the interface is drawn into a file.
    static NO_DEVICES: AtomicBool = AtomicBool::new(false);

    /// Contents of the card that the tests in this process use, since they
    /// cannot change the environment while others run.
    #[cfg(test)]
    pub static CARD_FOR_TESTS: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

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

/// Lets all tests in this process find a simulated card.
#[cfg(all(test, feature = "offscreen"))]
pub fn simulate_for_tests(file: std::path::PathBuf) {
    let is_first = simulated::CARD_FOR_TESTS.set(file).is_ok();
    assert!(is_first, "another test already has a card");
}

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
        let file = std::env::var_os("KEYMANAGER_SIMULATED_CARD").map(Into::into);
        #[cfg(test)]
        let file = simulated::CARD_FOR_TESTS.get().cloned().or(file);
        if let Some(file) = file {
            let cards = km_hardware::simulation::SimulatedCards::in_file(file);
            return Ok(Box::new(cards));
        }
        if simulated::devices_are_forbidden() {
            return Err(CardError::NoReader);
        }
    }
    Ok(Box::new(Readers))
}

/// The cards that are plugged in.
#[derive(Debug, Clone, Default)]
pub struct Found {
    pub cards: Vec<CardInfo>,
    /// What is wrong with those that cannot be read.
    pub problems: Vec<String>,
}

/// Looks for cards.
pub fn list() -> Result<Found, CardError> {
    let cards = card::list(&*source()?)?;
    let tell = |(name, error)| format!("The card {name} cannot be read: {error}.");
    Ok(Found {
        problems: cards.unreadable.into_iter().map(tell).collect(),
        cards: cards.readable,
    })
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
    Ok(Prompts::Window(crate::program::path()?.to_owned()))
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

/// Lets the agent ask for the PIN of this card again, because it was changed,
/// unblocked or reset. With the old one, the agent would use up a try.
///
/// The result says what to tell the user if that did not work.
pub fn forget_pin(paths: &Paths, card: &str) -> Option<&'static str> {
    let told = Client::connect(&paths.agent_socket()).and_then(|mut agent| agent.forget_card(card));
    match told {
        Ok(()) | Err(ClientError::NotRunning) => None,
        Err(_) => Some(
            "The agent may still use the old PIN, which would count as a wrong one. Stop \
             the agent, and start it again.",
        ),
    }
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

/// Creates an SSH key on a security key.
pub fn create_fido(
    paths: &Paths,
    program: &SecurityKeys,
    new: &NewFidoKey,
    passphrase: Option<&SecretString>,
) -> Result<SshKeyEntry> {
    let key = program.create(&SshKeyStore::new(paths.ssh()), new, passphrase)?;
    activity::record(paths, "Created an SSH key on a security key", &key.name);
    Ok(key)
}

/// Adds what to do when a key could not be made, perhaps because the device or
/// OpenSSH cannot ask for a PIN. `without` tells how to do without one.
pub fn explain_pin(error: anyhow::Error, new: &NewFidoKey, without: &str) -> anyhow::Error {
    let may_be_pin = matches!(
        error.downcast_ref(),
        Some(FidoError::DeviceTooOld | FidoError::WrongPin | FidoError::Failed(_))
    );
    if !new.verify_required || !may_be_pin {
        return error;
    }
    anyhow!(
        "{error}. The key would need the PIN of the device at each use. If the device has none, \
         set one with the program of its manufacturer, or {without}"
    )
}

/// Copies the keys that are stored on a security key into `~/.ssh`.
pub fn load_fido(
    paths: &Paths,
    program: &SecurityKeys,
    passphrase: Option<&SecretString>,
) -> Result<Vec<Loaded>> {
    settle_loaded(
        paths,
        program.load(&SshKeyStore::new(paths.ssh()), passphrase)?,
    )
}

/// Records what was loaded, also if some keys are missing.
fn settle_loaded(paths: &Paths, loaded: LoadedKeys) -> Result<Vec<Loaded>> {
    let LoadedKeys {
        keys: loaded,
        error,
    } = loaded;
    for key in loaded.iter().filter(|key| key.new) {
        let action = "Loaded an SSH key from a security key";
        activity::record(paths, action, &key.key.name);
    }
    // The device is here, and its PIN was right.
    for key in &loaded {
        own::claim_ssh(paths, &key.key.fingerprint)?;
    }
    let Some(error) = error else {
        return Ok(loaded);
    };
    if loaded.is_empty() {
        return Err(error.into());
    }
    let names: Vec<_> = loaded.iter().map(|key| printable(&key.key.name)).collect();
    Err(anyhow::Error::from(error).context(format!(
        "only these keys of the device are here now: {}",
        names.join(", ")
    )))
}

/// Uses a card for the stored public keys that belong to it. Returns what to
/// tell the user about each of them.
pub fn link(paths: &Paths, card: &CardInfo) -> Result<Vec<String>> {
    let linked = card::link(card, &KeyStore::new(paths.openpgp()))?;
    if linked.is_empty() {
        bail!(
            "no stored key belongs to this card; import its public key first, on the page OpenPGP \
             keys or with `keymanager pgp import`"
        );
    }
    let tell = |key: &KeyEntry| {
        let name = key.info.name();
        activity::record(paths, "Linked a key to a card", name);
        let mut text = format!("Linked the key of {}.", printable(name));
        if !key.own {
            text.push_str(
                " The card holds only an encryption subkey of it, which proves nothing. ",
            );
            text.push_str(PGP_HINT);
        }
        text
    };
    Ok(linked.iter().map(tell).collect())
}

/// Creates a key on a card and stores its public half.
pub fn generate(
    paths: &Paths,
    card: &mut OpenCard,
    admin: &Pin,
    user: &Pin,
    new: &NewCardKey,
    touch_now: &TouchNow,
) -> Result<KeyEntry> {
    let before = card.info()?;
    let key = match card.generate(admin, user, new, &**touch_now) {
        Ok(key) => key,
        Err(error) => {
            let is_changed = card
                .info()
                .is_ok_and(|after| !after.fingerprints().eq(before.fingerprints()));
            let error = anyhow::Error::from(error);
            return Err(if is_changed {
                error.context(
                    "the card has new keys already, but they are of no use, because their public \
                     half is not complete; create them again and replace those on the card",
                )
            } else {
                error
            });
        }
    };
    let store = KeyStore::new(paths.openpgp());
    let stored = card
        .info()
        .and_then(|info| card::store_generated(&info, &key, &store));
    let key = stored.map_err(|error| card::not_stored(&key, error))?;
    activity::record(paths, "Created a key on a card", key.info.name());
    Ok(key)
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
    paths: &Paths,
    card: &mut OpenCard,
    info: &CardInfo,
    admin: &Pin,
    request: &Move<'_>,
) -> Result<KeyEntry> {
    let keys = KeyStore::new(paths.openpgp());
    let id = &request.key.info.fingerprint;
    let mut entry = request.key.clone();
    let mut done = Vec::new();
    let mut move_part = |movable: &Movable| -> Result<KeyEntry> {
        let Movable { slot, part, .. } = movable;
        let secret = keys.secret_part(id, part)?;
        card.upload(admin, *slot, secret, request.passphrase, request.replace)?;
        done.push(slot.to_string());
        Ok(if request.keep || stays_here(info, movable) {
            // Whoever unlocks a key and has the card owns both.
            keys.claim(id)?
        } else {
            keys.move_to_card(id, &info.id, std::slice::from_ref(part))?
        })
    };
    let mut result = Ok(());
    for movable in request.parts {
        match move_part(movable) {
            Ok(changed) => entry = changed,
            Err(error) => {
                result = Err(error);
                break;
            }
        }
    }
    // Also after an error: some parts may be only on the card now.
    if !done.is_empty() {
        activity::record(paths, "Moved a key to a card", request.key.info.name());
        result = result.with_context(|| {
            format!(
                "only the part for {} is on the card now",
                done.join(" and ")
            )
        });
    }
    result.map(|()| entry)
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

#[cfg(test)]
mod tests {
    use super::*;
    use km_core::algorithm::SshAlgorithm;
    use km_hardware::fido::FidoError;

    #[test]
    fn keys_that_were_loaded_before_an_error_belong_to_the_user() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let sent = SshKeyStore::new(dir.path().join("sent"));
        let sent = sent.generate("rk", SshAlgorithm::Ed25519, "", None);
        let key = own::import_ssh(&paths, &sent.unwrap().path, "rk", None).unwrap();
        let id = key.fingerprint.clone();
        assert!(!own::is_own_ssh(&paths, &id));
        let loaded = LoadedKeys {
            keys: vec![Loaded { key, new: true }],
            error: Some(FidoError::NothingStored),
        };
        let error = settle_loaded(&paths, loaded).unwrap_err();
        assert!(error.to_string().ends_with("here now: rk"), "{error}");
        assert!(matches!(
            error.downcast_ref(),
            Some(FidoError::NothingStored)
        ));
        assert!(own::is_own_ssh(&paths, &id));
    }

    #[cfg(feature = "offscreen")]
    #[test]
    fn a_move_that_stops_halfway_says_what_the_card_has() {
        use km_core::algorithm::PgpProfile;
        use km_hardware::simulation::SimulatedCards;

        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let keys = KeyStore::new(paths.openpgp());
        let cards = SimulatedCards::new(&[1]);
        let mut card = OpenCard::open(&cards, None).unwrap();
        let info = card.info().unwrap();
        let admin = Pin::new(SecretString::from("12345678"));
        let mut move_parts = |name: &str, slots: &[Slot]| {
            let profile = PgpProfile::GnupgCompatible;
            let key = keys.generate(profile, name, None, None).unwrap();
            let mut parts = movable(&keys, &key).unwrap();
            parts.retain(|part| slots.contains(&part.slot));
            let request = Move {
                key: &key,
                parts: &parts,
                passphrase: None,
                keep: false,
                replace: false,
            };
            move_to_card(&paths, &mut card, &info, &admin, &request)
        };
        move_parts("First", &[Slot::Decryption]).unwrap();
        let error = move_parts("Second", &[Slot::Signing, Slot::Decryption]).unwrap_err();
        assert!(
            error.to_string().starts_with("only the part for signing"),
            "{error}"
        );
        assert!(matches!(
            error.downcast_ref(),
            Some(CardError::SlotTaken(Slot::Decryption))
        ));
        let moved = keys.find("Second").unwrap();
        assert_eq!(moved.on_card.len(), 1);
    }
}
