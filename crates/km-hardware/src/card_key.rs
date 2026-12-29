//! Signing and decrypting with a key on a card.

use crate::card::{CardError, CardSource, OpenCard, Pin, PinKind, Slot};
use km_pgp::PublicKey as Certificate;
use km_pgp::login::login_keys;
use km_pgp::message::{MessageError, Opener, Signer};
use km_pgp::raw::{Encrypted, Numbers, parts};
use km_pgp::remote::{RawSignature, find_part};
use openpgp_card::Card;
use openpgp_card::ocard::crypto::Cryptogram;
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
use secrecy::zeroize::Zeroizing;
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

impl CardKey {
    fn sign_now(&self, hash: HashAlgorithm, data: &[u8]) -> Result<RawSignature, CardError> {
        let signature = SigningKey::sign(self, &Password::empty(), hash, data);
        let signature = signature.map_err(|error| CardError::Card(error.to_string()))?;
        Ok(signature.into())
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
    card.unlock_others(pin)?;
    let outside = CardKey::new(card, Slot::Decryption, key, part, touch_now)?;
    Ok(Opener::outside(Box::new(outside)))
}

/// A key on a card, for programs that build signatures and messages themselves.
#[derive(Clone, Copy)]
pub struct Place<'a> {
    /// Where cards come from.
    pub source: &'a dyn CardSource,
    /// Name of the card.
    pub card: &'a str,
    /// The whole key.
    pub key: &'a Certificate,
    /// Fingerprint of the part on the card.
    pub part: &'a str,
}

impl Place<'_> {
    fn unlock(&self, slot: Slot, pin: &Pin, touch_now: TouchNow) -> Result<CardKey, CardError> {
        let mut card = OpenCard::open(self.source, Some(self.card))?;
        // The PIN is for this key only.
        if card.fingerprint(slot)?.as_deref() != Some(self.part) {
            return Err(CardError::WrongKey);
        }
        if slot == Slot::Signing {
            card.unlock_signing(pin)?;
        } else {
            card.unlock_others(pin)?;
        }
        CardKey::new(card, slot, self.key, self.part, touch_now)
    }

    /// Signs a digest. `hash` is the number of the algorithm.
    ///
    /// # Errors
    /// Fails when the card is missing, the PIN is wrong, or the digest does not
    /// have the length of the algorithm.
    pub fn sign(
        &self,
        pin: &Pin,
        touch_now: TouchNow,
        hash: u8,
        digest: &[u8],
    ) -> Result<RawSignature, CardError> {
        let hash = HashAlgorithm::from(hash);
        let weak = matches!(hash, HashAlgorithm::Md5 | HashAlgorithm::Sha1);
        if weak || hash.digest_size() != Some(digest.len()) {
            return Err(CardError::Unsupported("this digest".to_owned()));
        }
        let key = self.unlock(Slot::Signing, pin, touch_now)?;
        key.sign_now(hash, digest)
    }

    /// Signs data to log in over SSH. For RSA, `long` chooses the longer digest.
    ///
    /// # Errors
    /// Fails when the card is missing, the PIN is wrong, or SSH has no such kind
    /// of key.
    pub fn log_in(
        &self,
        pin: &Pin,
        touch_now: TouchNow,
        data: &[u8],
        long: bool,
    ) -> Result<ssh_key::Signature, CardError> {
        let unknown = || CardError::Unsupported("this kind of key for SSH".to_owned());
        let mut logins = login_keys(self.key).into_iter();
        let login = logins.find(|login| login.part == self.part);
        let login = login.ok_or_else(unknown)?;
        let (hash, digest) = login.digest(data, long).ok_or_else(unknown)?;
        let key = self.unlock(Slot::Authentication, pin, touch_now)?;
        let signature = key.sign_now(hash.into(), &digest)?;
        login.signature(hash, &signature).ok_or_else(unknown)
    }

    /// Decrypts a number like [`km_pgp::raw::RawKey::decrypt`].
    ///
    /// # Errors
    /// Fails when the card is missing, the PIN is wrong, or the number is not
    /// for this key.
    pub fn decrypt(
        &self,
        pin: &Pin,
        touch_now: TouchNow,
        encrypted: &Encrypted,
    ) -> Result<Zeroizing<Vec<u8>>, CardError> {
        let known = parts(self.key).into_iter();
        let known = known.map(|part| (part.fingerprint, part.numbers));
        let mut numbers = known.filter(|(part, _)| part == self.part).map(|(_, n)| n);
        let numbers = numbers.next_back().ok_or(CardError::WrongKey)?;
        let key = self.unlock(Slot::Decryption, pin, touch_now)?;
        let mut card = key.card.lock().unwrap_or_else(PoisonError::into_inner);
        let mut tx = card.transaction()?;
        let flag = tx.user_interaction_flag(Slot::Decryption.key_type());
        if matches!(flag, Ok(Some(flag)) if flag.touch_policy().touch_required()) {
            (key.touch_now)();
        }
        match (encrypted, numbers) {
            (Encrypted::Rsa(number), Numbers::Rsa { n, .. }) => {
                // As long as the key, although numbers have no zeros in front.
                let mut whole = vec![0; n.len().saturating_sub(number.len())];
                whole.extend_from_slice(number);
                let opened = tx.card().decipher(Cryptogram::RSA(&whole))?;
                Ok(Zeroizing::new(opened))
            }
            (Encrypted::Ecdh(point), Numbers::Ecc { .. }) => {
                let short = point.strip_prefix(&[0x40]);
                let shared = tx
                    .card()
                    .decipher(Cryptogram::ECDH(short.unwrap_or(point)))?;
                let shared = Zeroizing::new(shared);
                // Some cards return only half of the point. `gpg` then wants to
                // know which kind it is.
                let is_whole = shared.len() == point.len();
                let mark: &[u8] = match short {
                    Some(_) => &[0x40],
                    None if is_whole => &[],
                    None => &[0x41],
                };
                Ok(Zeroizing::new([mark, &shared].concat()))
            }
            _ => Err(CardError::WrongKey),
        }
    }
}

/// How many tries are left for the PIN of a card. Refuses to go on when a wrong
/// PIN would block the card.
///
/// # Errors
/// Fails when the card is missing, or at most one try is left.
pub fn tries_left(source: &dyn CardSource, card: &str) -> Result<u8, CardError> {
    match OpenCard::open(source, Some(card))?.info()?.user_tries {
        0 => Err(CardError::Blocked(PinKind::User)),
        1 => Err(CardError::LastTry(PinKind::User)),
        left => Ok(left),
    }
}

/// Checks the PIN of a card.
///
/// # Errors
/// Fails when the card is missing or the PIN is wrong.
pub fn check_pin(source: &dyn CardSource, card: &str, pin: &Pin) -> Result<(), CardError> {
    OpenCard::open(source, Some(card))?.unlock_others(pin)
}
