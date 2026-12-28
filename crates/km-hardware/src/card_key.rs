//! Signing and decrypting with a key on a card.

use crate::card::{CardError, CardSource, OpenCard, Pin, Slot};
use km_pgp::PublicKey as Certificate;
use km_pgp::message::{MessageError, Opener, Signer};
use openpgp_card::Card;
use openpgp_card::state::{Open, Transaction};
use openpgp_card_rpgp::CardSlot;
use pgp::composed::PlainSessionKey;
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::errors::Error as PgpError;
use pgp::packet::PublicKey;
use pgp::types::{
    DecryptionKey, EskType, Fingerprint, KeyDetails, KeyId, KeyVersion, Password, PkeskBytes,
    PublicParams, SignatureBytes, SigningKey, Timestamp,
};
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

/// Asks the user to touch the card.
pub type TouchNow = Arc<dyn Fn() + Send + Sync>;

/// A key on a card whose PIN was already checked. The PIN itself is forgotten.
struct CardKey {
    card: Mutex<Card<Open>>,
    slot: Slot,
    public: PublicKey,
    touch_now: TouchNow,
}

impl fmt::Debug for CardKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CardKey({:X})", self.public.fingerprint())
    }
}

/// The part of a key with this fingerprint, in the form that cards work with.
fn find_part(key: &Certificate, part: &str) -> Option<PublicKey> {
    if format!("{:X}", key.primary_key.fingerprint()) == part {
        return Some(key.primary_key.clone());
    }
    let subkey = key
        .public_subkeys
        .iter()
        .find(|subkey| format!("{:X}", subkey.key.fingerprint()) == part)?;
    let inner = pgp::packet::PubKeyInner::new(
        subkey.key.version(),
        subkey.key.algorithm(),
        subkey.key.created_at(),
        None,
        subkey.key.public_params().clone(),
    );
    PublicKey::from_inner(inner.ok()?).ok()
}

impl CardKey {
    fn new(
        mut card: OpenCard,
        slot: Slot,
        key: &Certificate,
        part: &str,
        touch_now: TouchNow,
    ) -> Result<Self, CardError> {
        if card.fingerprint(slot)?.as_deref() != Some(part) {
            return Err(CardError::WrongKey);
        }
        let public = find_part(key, part).ok_or(CardError::WrongKey)?;
        Ok(Self {
            card: Mutex::new(card.card),
            slot,
            public,
            touch_now,
        })
    }

    fn with_slot<T>(
        &self,
        work: impl FnOnce(&CardSlot<'_, '_>) -> Result<T, PgpError>,
    ) -> Result<T, PgpError> {
        let mut card = self.card.lock().unwrap_or_else(PoisonError::into_inner);
        let mut tx: Card<Transaction<'_>> =
            card.transaction().map_err(openpgp_card_rpgp::Error::from)?;
        let slot = CardSlot::with_public_key(
            &mut tx,
            self.slot.key_type(),
            self.public.clone(),
            &*self.touch_now,
        )?;
        work(&slot)
    }
}

impl KeyDetails for CardKey {
    fn version(&self) -> KeyVersion {
        self.public.version()
    }

    fn legacy_key_id(&self) -> KeyId {
        self.public.legacy_key_id()
    }

    fn fingerprint(&self) -> Fingerprint {
        self.public.fingerprint()
    }

    fn algorithm(&self) -> PublicKeyAlgorithm {
        self.public.algorithm()
    }

    fn created_at(&self) -> Timestamp {
        self.public.created_at()
    }

    fn legacy_v3_expiration_days(&self) -> Option<u16> {
        self.public.legacy_v3_expiration_days()
    }

    fn public_params(&self) -> &PublicParams {
        self.public.public_params()
    }
}

impl SigningKey for CardKey {
    fn sign(
        &self,
        password: &Password,
        hash: HashAlgorithm,
        data: &[u8],
    ) -> Result<SignatureBytes, PgpError> {
        self.with_slot(|slot| slot.sign(password, hash, data))
    }

    fn hash_alg(&self) -> HashAlgorithm {
        HashAlgorithm::Sha512
    }
}

impl DecryptionKey for CardKey {
    fn decrypt(
        &self,
        password: &Password,
        values: &PkeskBytes,
        kind: EskType,
    ) -> Result<Result<PlainSessionKey, PgpError>, PgpError> {
        self.with_slot(|slot| slot.decrypt(password, values, kind))
    }
}

/// A key on a card could not be prepared.
#[derive(Debug, thiserror::Error)]
pub enum CardKeyError {
    /// The card is at fault.
    #[error(transparent)]
    Card(#[from] CardError),
    /// The key is at fault.
    #[error(transparent)]
    Message(#[from] MessageError),
}

/// Prepares one signature. `part` is the fingerprint of the key on the card.
///
/// # Errors
/// Fails when the card is missing, the PIN is wrong, or the key must not sign.
pub fn signer(
    source: &dyn CardSource,
    card: &str,
    key: &Certificate,
    part: &str,
    pin: &Pin,
    touch_now: TouchNow,
) -> Result<Signer, CardKeyError> {
    let mut card = OpenCard::open(source, Some(card))?;
    if card.fingerprint(Slot::Signing)?.as_deref() != Some(part) {
        return Err(CardError::WrongKey.into());
    }
    card.unlock_signing(pin)?;
    let outside = CardKey::new(card, Slot::Signing, key, part, touch_now)?;
    Ok(Signer::outside(key, Box::new(outside))?)
}

/// Prepares decryption. `part` is the fingerprint of the key on the card.
///
/// # Errors
/// Fails when the card is missing or the PIN is wrong.
pub fn opener(
    source: &dyn CardSource,
    card: &str,
    key: &Certificate,
    part: &str,
    pin: &Pin,
    touch_now: TouchNow,
) -> Result<Opener, CardError> {
    let mut card = OpenCard::open(source, Some(card))?;
    if card.fingerprint(Slot::Decryption)?.as_deref() != Some(part) {
        return Err(CardError::WrongKey);
    }
    card.unlock_decryption(pin)?;
    let outside = CardKey::new(card, Slot::Decryption, key, part, touch_now)?;
    Ok(Opener::outside(Box::new(outside)))
}
