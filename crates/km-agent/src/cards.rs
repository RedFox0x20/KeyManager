//! Keys on OpenPGP cards.
//!
//! The agent keeps the PIN for as long as it would keep an unlocked key. It lets
//! go of the card after each use, so that other programs can have it.

use crate::keys::CANNOT_SIGN;
use crate::policy::Approver;
use km_hardware::card::{CardError, CardSource, Pin};
use km_hardware::card_key::{self, CardKeyError, Place, TouchNow};
use km_pgp::PublicKey;
use km_pgp::login::{LoginKey, login_keys};
use km_pgp::message::{Opener, Signer, parts_for_packet, signing_parts};
use km_pgp::raw::Encrypted;
use km_pgp::remote::RawSignature;
use ssh_agent_lib::proto::{SignRequest, signature};
use ssh_key::Signature;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use zeroize::Zeroizing;

/// Finds the cards that are plugged in.
pub type ReadCards = Box<dyn Fn() -> Result<Box<dyn CardSource>, CardError> + Send + Sync>;

/// The cards of the user.
pub(crate) struct Cards {
    read: ReadCards,
    approver: Arc<dyn Approver>,
    /// Held while a card is in use, since it does one thing at a time.
    turn: Mutex<()>,
    /// How often the PIN of each card stopped being right. A PIN from before that
    /// must not use up the tries.
    changes: Mutex<HashMap<String, u64>>,
}

impl Cards {
    pub(crate) fn new(read: ReadCards, approver: Arc<dyn Approver>) -> Self {
        Self {
            read,
            approver,
            turn: Mutex::default(),
            changes: Mutex::default(),
        }
    }

    /// Read this before a PIN is checked, and keep it together with the PIN.
    pub(crate) fn changes(&self, card: &str) -> u64 {
        let changes = self.changes.lock().unwrap_or_else(PoisonError::into_inner);
        changes.get(card).copied().unwrap_or_default()
    }

    /// Makes the PINs useless that are known for this card, also for requests that
    /// wait for it.
    pub(crate) fn pin_changed(&self, card: &str) {
        let mut changes = self.changes.lock().unwrap_or_else(PoisonError::into_inner);
        let count = changes.entry(card.to_owned()).or_default();
        *count = count.wrapping_add(1);
    }

    fn with<T, E: From<CardError>>(
        &self,
        work: impl FnOnce(&dyn CardSource) -> Result<T, E>,
    ) -> Result<T, E> {
        let _turn = self.turn.lock().unwrap_or_else(PoisonError::into_inner);
        work(&*(self.read)()?)
    }

    /// How many tries are left for the PIN. Refuses when a wrong one would block
    /// the card.
    pub(crate) fn tries_left(&self, card: &str) -> Result<u8, CardError> {
        self.with(|source| card_key::tries_left(source, card))
    }

    pub(crate) fn check_pin(&self, card: &str, pin: &Pin) -> Result<(), CardError> {
        self.with(|source| card_key::check_pin(source, card, pin))
    }
}

/// The parts of a key that are on one card, with its PIN.
pub(crate) struct CardKey {
    pub(crate) cards: Arc<Cards>,
    /// Name of the card.
    pub(crate) card: String,
    /// Shown to the user.
    pub(crate) name: String,
    pub(crate) key: PublicKey,
    /// Fingerprints of the parts.
    pub(crate) parts: Vec<String>,
    pub(crate) pin: Pin,
    /// What [`Cards::changes`] said before the PIN was checked.
    pub(crate) changes: u64,
}

/// Why a card did not do its work.
enum Failure {
    OutdatedPin,
    Card(CardKeyError),
}

impl From<CardError> for Failure {
    fn from(error: CardError) -> Self {
        Self::Card(error.into())
    }
}

impl CardKey {
    /// Whether the PIN is no longer right.
    pub(crate) fn is_outdated(&self) -> bool {
        self.cards.changes(&self.card) != self.changes
    }

    fn use_card<T>(
        &self,
        work: impl FnOnce(&dyn CardSource, TouchNow) -> Result<T, CardKeyError>,
    ) -> Result<T, String> {
        // The message to the user goes away when the card is done.
        let notice = Arc::new(Mutex::new(None));
        let touch_now: TouchNow = {
            let (notice, approver) = (Arc::clone(&notice), Arc::clone(&self.cards.approver));
            let name = self.name.clone();
            Arc::new(move || {
                let shown = approver.touch_now(&name);
                *notice.lock().unwrap_or_else(PoisonError::into_inner) = Some(shown);
            })
        };
        let result = self.cards.with(|source| {
            // Only now, since the request before may have found out.
            if self.is_outdated() {
                return Err(Failure::OutdatedPin);
            }
            let result = work(source, touch_now);
            if let Err(CardKeyError::Card(
                CardError::WrongPin { .. } | CardError::LastTry(_) | CardError::Blocked(_),
            )) = &result
            {
                self.cards.pin_changed(&self.card);
            }
            result.map_err(Failure::Card)
        });
        drop(notice.lock().unwrap_or_else(PoisonError::into_inner).take());
        result.map_err(|failure| match failure {
            Failure::OutdatedPin => "the PIN of the card has changed".to_owned(),
            Failure::Card(error) => error.to_string(),
        })
    }

    fn place<'a>(&'a self, source: &'a dyn CardSource, part: &'a str) -> Place<'a> {
        Place {
            source,
            card: &self.card,
            key: &self.key,
            part,
        }
    }

    /// Lets `work` make one signature.
    pub(crate) fn sign_with<T>(
        &self,
        work: impl FnOnce(&Signer) -> Result<T, String>,
    ) -> Result<T, String> {
        let parts = signing_parts(&self.key).map_err(|error| error.to_string())?;
        let mut parts = parts.iter().filter(|part| self.parts.contains(part));
        let part = parts.next().ok_or(CANNOT_SIGN)?;
        self.use_card(|source, touch_now| {
            let signer =
                card_key::signer(source, &self.card, &self.key, part, &self.pin, touch_now)?;
            Ok(work(&signer))
        })?
    }

    /// Lets `work` open the encrypted session key in `packet`.
    pub(crate) fn open_with<T>(
        &self,
        packet: &[u8],
        work: impl FnOnce(&Opener) -> Result<T, String>,
    ) -> Result<T, String> {
        let parts = parts_for_packet(packet, &self.key);
        let mut parts = parts.iter().filter(|part| self.parts.contains(part));
        let part = parts.next().ok_or("the message is not for this card")?;
        self.use_card(|source, touch_now| {
            let opener =
                card_key::opener(source, &self.card, &self.key, part, &self.pin, touch_now)?;
            Ok(work(&opener))
        })?
    }

    /// Signs a digest for `gpg`.
    #[cfg_attr(windows, expect(dead_code, reason = "gpg has its own agent there"))]
    pub(crate) fn sign(&self, part: &str, hash: u8, digest: &[u8]) -> Result<RawSignature, String> {
        self.use_card(|source, touch_now| {
            let place = self.place(source, part);
            Ok(place.sign(&self.pin, touch_now, hash, digest)?)
        })
    }

    /// Decrypts a number for `gpg`.
    #[cfg_attr(windows, expect(dead_code, reason = "gpg has its own agent there"))]
    pub(crate) fn decrypt(
        &self,
        part: &str,
        encrypted: &Encrypted,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        self.use_card(|source, touch_now| {
            let place = self.place(source, part);
            Ok(place.decrypt(&self.pin, touch_now, encrypted)?)
        })
    }

    /// Logs in with the subkey that SSH knows by this public key.
    pub(crate) fn log_in(&self, id: &[u8], request: &SignRequest) -> Result<Signature, String> {
        let is_wanted = |login: &LoginKey| login.key.to_bytes().is_ok_and(|bytes| bytes == id);
        let login = login_keys(&self.key).into_iter().find(is_wanted);
        let login = login.ok_or("the key can no longer log in")?;
        let long = request.flags & signature::RSA_SHA2_512 != 0;
        self.use_card(|source, touch_now| {
            let place = self.place(source, &login.part);
            Ok(place.log_in(&self.pin, touch_now, &request.data, long)?)
        })
    }
}
