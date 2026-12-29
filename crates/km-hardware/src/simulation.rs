//! A simulated OpenPGP card, for tests and pictures. It is not a safe place for
//! keys.
//!
//! It answers the same commands as a real card (OpenPGP card specification 3.4)
//! with Ed25519 and X25519 keys, so everything above it is the real code.

use crate::card::{Backend, CardError, CardSource, PinKind};
use card_backend::{CardBackend, CardCaps, CardTransaction, PinType, SmartcardError};
use ed25519_dalek::{Signer as _, SigningKey};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use x25519_dalek::{PublicKey, StaticSecret};

const ED25519: &[u8] = &[0x16, 0x2B, 6, 1, 4, 1, 0xDA, 0x47, 0x0F, 1];
const X25519: &[u8] = &[0x12, 0x2B, 6, 1, 4, 1, 0x97, 0x55, 1, 5, 1];
/// Bytes that tell about chaining, long commands and that a reset is possible.
const HISTORICAL: &[u8] = &[0x00, 0x31, 0xC5, 0x73, 0xC0, 0x01, 0x40, 0x05, 0x90, 0x00];

const OK: u16 = 0x9000;
const NOT_SATISFIED: u16 = 0x6982;
const BLOCKED: u16 = 0x6983;
const WRONG_DATA: u16 = 0x6A80;
const NOT_FOUND: u16 = 0x6A88;
const UNKNOWN_COMMAND: u16 = 0x6D00;

type Reply = Result<Vec<u8>, u16>;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StoredKey {
    secret: Option<[u8; 32]>,
    fingerprint: Vec<u8>,
    time: Vec<u8>,
    touch: u8,
}

/// The contents of a simulated card.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Contents {
    serial: u32,
    holder: String,
    url: String,
    keys: [StoredKey; 3],
    pins: [String; 2],
    tries: [u8; 2],
    signatures: u32,
}

impl Contents {
    fn new(serial: u32) -> Self {
        Self {
            serial,
            holder: String::new(),
            url: String::new(),
            keys: std::array::from_fn(|_| StoredKey {
                fingerprint: vec![0; 20],
                time: vec![0; 4],
                ..StoredKey::default()
            }),
            pins: ["123456".to_owned(), "12345678".to_owned()],
            tries: [3, 3],
            signatures: 0,
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Simulated cards that are all plugged in.
#[derive(Debug, Clone)]
pub struct SimulatedCards {
    cards: Arc<Mutex<Vec<Contents>>>,
    file: Option<PathBuf>,
}

impl SimulatedCards {
    /// New cards with these serial numbers.
    pub fn new(serials: &[u32]) -> Self {
        let cards = serials.iter().copied().map(Contents::new).collect();
        Self {
            cards: Arc::new(Mutex::new(cards)),
            file: None,
        }
    }

    /// Cards that remember their contents in a file. A new file starts with one
    /// empty card.
    #[must_use]
    pub fn in_file(file: PathBuf) -> Self {
        let cards = std::fs::read(&file).ok();
        let cards = cards.and_then(|data| serde_json::from_slice(&data).ok());
        let cards = cards.unwrap_or_else(|| vec![Contents::new(0x1234_5678)]);
        Self {
            cards: Arc::new(Mutex::new(cards)),
            file: Some(file),
        }
    }

    /// Remaining tries of the first card.
    #[must_use]
    pub fn tries(&self, kind: PinKind) -> u8 {
        let index = usize::from(kind == PinKind::Admin);
        lock(&self.cards)
            .first()
            .map_or(0, |card| card.tries[index])
    }
}

impl CardSource for SimulatedCards {
    fn connect(&self) -> Result<Vec<Backend>, CardError> {
        let count = lock(&self.cards).len();
        Ok((0..count)
            .map(|index| -> Backend {
                Box::new(SimulatedCard {
                    cards: self.clone(),
                    index,
                    session: Session::default(),
                })
            })
            .collect())
    }
}

/// What happened since the card was plugged in.
#[derive(Debug, Clone, Copy, Default)]
struct Session {
    verified: Verified,
    terminated: bool,
}

/// Which PINs were given. The first one is for a single signature.
#[derive(Debug, Clone, Copy, Default)]
struct Verified {
    signing: bool,
    user: bool,
    admin: bool,
}

struct SimulatedCard {
    cards: SimulatedCards,
    index: usize,
    session: Session,
}

impl CardBackend for SimulatedCard {
    fn limit_card_caps(&self, caps: CardCaps) -> CardCaps {
        caps
    }

    fn transaction(
        &mut self,
        _application: Option<&[u8]>,
    ) -> Result<Box<dyn CardTransaction + Send + Sync + '_>, SmartcardError> {
        Ok(Box::new(SimulatedTransaction(self)))
    }
}

struct SimulatedTransaction<'a>(&'a mut SimulatedCard);

impl CardTransaction for SimulatedTransaction<'_> {
    fn transmit(&mut self, command: &[u8], _size: usize) -> Result<Vec<u8>, SmartcardError> {
        let card = &mut *self.0;
        let mut cards = lock(&card.cards.cards);
        let gone = || SmartcardError::CardNotFound("simulated card".to_owned());
        let contents = cards.get_mut(card.index).ok_or_else(gone)?;
        let mut applet = Applet {
            card: contents,
            session: &mut card.session,
        };
        let (mut reply, status) = match applet.run(command) {
            Ok(data) => (data, OK),
            Err(status) => (Vec::new(), status),
        };
        reply.extend(status.to_be_bytes());
        if let Some(file) = &card.cards.file {
            let failed = |error: std::io::Error| SmartcardError::Error(error.to_string());
            let text = serde_json::to_vec(&*cards).map_err(|e| failed(e.into()))?;
            std::fs::write(file, text).map_err(failed)?;
        }
        Ok(reply)
    }

    fn feature_pinpad_verify(&self) -> bool {
        false
    }

    fn feature_pinpad_modify(&self) -> bool {
        false
    }

    fn pinpad_verify(
        &mut self,
        _pin: PinType,
        _caps: &Option<CardCaps>,
    ) -> Result<Vec<u8>, SmartcardError> {
        Err(SmartcardError::Error("there is no pin pad".to_owned()))
    }

    fn pinpad_modify(
        &mut self,
        _pin: PinType,
        _caps: &Option<CardCaps>,
    ) -> Result<Vec<u8>, SmartcardError> {
        Err(SmartcardError::Error("there is no pin pad".to_owned()))
    }

    fn was_reset(&self) -> bool {
        false
    }
}

/// Writes a data object.
fn object(tag: &[u8], data: &[u8]) -> Vec<u8> {
    let mut bytes = tag.to_vec();
    let [high, low] = u16::try_from(data.len()).unwrap_or(u16::MAX).to_be_bytes();
    match data.len() {
        0..=127 => bytes.push(low),
        128..=255 => bytes.extend([0x81, low]),
        _ => bytes.extend([0x82, high, low]),
    }
    bytes.extend_from_slice(data);
    bytes
}

/// Reads the length of a data object. Returns it with what follows.
fn read_length(data: &[u8]) -> Option<(usize, &[u8])> {
    match data {
        [0x82, high, low, rest @ ..] => Some((usize::from(*high) << 8 | usize::from(*low), rest)),
        [0x81, length, rest @ ..] | [length @ 0..=127, rest @ ..] => {
            Some((usize::from(*length), rest))
        }
        _ => None,
    }
}

/// Finds a data object among its neighbours.
fn find<'a>(mut data: &'a [u8], wanted: &[u8]) -> Option<&'a [u8]> {
    while let Some(first) = data.first() {
        let size = if first & 0x1F == 0x1F { 2 } else { 1 };
        let (tag, rest) = data.split_at_checked(size)?;
        let (length, rest) = read_length(rest)?;
        let (value, rest) = rest.split_at_checked(length)?;
        if tag == wanted {
            return Some(value);
        }
        data = rest;
    }
    None
}

/// Takes a command apart, in its short or its long form.
fn parse(command: &[u8]) -> Option<([u8; 4], &[u8])> {
    let (head, rest) = command.split_first_chunk::<4>()?;
    let data = match rest {
        [] | [_] | [0, _, _] => &[],
        [0, high, low, rest @ ..] => rest.get(..usize::from(*high) << 8 | usize::from(*low))?,
        [length, rest @ ..] => rest.get(..usize::from(*length))?,
    };
    Some((*head, data))
}

struct Applet<'a> {
    card: &'a mut Contents,
    session: &'a mut Session,
}

/// Position of the key that a "control reference template" names.
fn key_index(tag: u8) -> Option<usize> {
    [0xB6, 0xB8, 0xA4].iter().position(|known| *known == tag)
}

fn public_key(index: usize, secret: [u8; 32]) -> [u8; 32] {
    if index == 1 {
        PublicKey::from(&StaticSecret::from(secret)).to_bytes()
    } else {
        SigningKey::from_bytes(&secret).verifying_key().to_bytes()
    }
}

impl Applet<'_> {
    fn run(&mut self, command: &[u8]) -> Reply {
        let ([_, code, p1, p2], data) = parse(command).ok_or(0x6700_u16)?;
        if self.session.terminated && code != 0x44 {
            return Err(0x6285);
        }
        match (code, p1, p2) {
            (0xA4, 4, 0) if data.starts_with(&[0xD2, 0x76, 0, 1, 0x24, 1]) => Ok(Vec::new()),
            (0xA4, ..) => Err(0x6A82),
            (0xCA, ..) => self.get(u16::from_be_bytes([p1, p2])),
            (0x20, 0, 0x81..=0x83) => self.verify(p2, data),
            (0x24, 0, 0x81 | 0x83) => self.change_pin(p2, data),
            (0x2C, 2, 0x81) => self.unblock(data),
            (0xDA, ..) => self.put(u16::from_be_bytes([p1, p2]), data),
            (0xDB, 0x3F, 0xFF) => self.import(data),
            (0x47, 0x80 | 0x81, 0) => self.key_pair(p1 == 0x80, data),
            (0x2A, 0x9E, 0x9A) => self.sign(data),
            (0x2A, 0x80, 0x86) => self.decrypt(data),
            (0x88, 0, 0) => self.log_in(data),
            (0xE6, 0, 0) => self.terminate(),
            (0x44, 0, 0) => {
                self.activate();
                Ok(Vec::new())
            }
            _ => Err(UNKNOWN_COMMAND),
        }
    }

    fn joined(&self, part: impl Fn(&StoredKey) -> &[u8]) -> Vec<u8> {
        self.card
            .keys
            .iter()
            .flat_map(|key| part(key).to_vec())
            .collect()
    }

    fn status(&self) -> Vec<u8> {
        let [user, admin] = self.card.tries;
        vec![0, 127, 127, 127, user, 0, admin]
    }

    fn application_data(&self) -> Vec<u8> {
        let mut id = vec![0xD2, 0x76, 0, 1, 0x24, 1, 3, 4, 0xFF, 0xFE];
        id.extend(self.card.serial.to_be_bytes());
        id.extend([0, 0]);
        let mut inner = object(&[0xC0], &[0x74, 0, 0, 0xFF, 8, 0, 0, 0xFF, 0, 0]);
        for (tag, value) in [(0xC1, ED25519), (0xC2, X25519), (0xC3, ED25519)] {
            inner.extend(object(&[tag], value));
        }
        inner.extend(object(&[0xC4], &self.status()));
        inner.extend(object(&[0xC5], &self.joined(|key| &key.fingerprint)));
        inner.extend(object(&[0xC6], &[0; 60]));
        inner.extend(object(&[0xCD], &self.joined(|key| &key.time)));
        for (tag, key) in (0xD6..=0xD8).zip(&self.card.keys) {
            inner.extend(object(&[tag], &[key.touch, 0x20]));
        }
        let mut data = object(&[0x4F], &id);
        data.extend(object(&[0x5F, 0x52], HISTORICAL));
        data.extend(object(&[0x7F, 0x66], &[2, 2, 0x0B, 0xFE, 2, 2, 0x0B, 0xFE]));
        data.extend(object(&[0x73], &inner));
        object(&[0x6E], &data)
    }

    fn get(&self, tag: u16) -> Reply {
        Ok(match tag {
            0x6E => self.application_data(),
            0x65 => {
                let mut data = object(&[0x5B], self.card.holder.as_bytes());
                data.extend(object(&[0x5F, 0x2D], b"en"));
                data.extend(object(&[0x5F, 0x35], b"9"));
                object(&[0x65], &data)
            }
            0x7A => {
                let [_, count @ ..] = self.card.signatures.to_be_bytes();
                object(&[0x7A], &object(&[0x93], &count))
            }
            0x5F50 => self.card.url.clone().into_bytes(),
            0x5F52 => HISTORICAL.to_vec(),
            0xC4 => self.status(),
            0xFA => {
                let algorithms = [(0xC1, ED25519), (0xC2, X25519), (0xC3, ED25519)];
                let objects = algorithms.iter().map(|(tag, value)| object(&[*tag], value));
                objects.collect::<Vec<_>>().concat()
            }
            _ => return Err(NOT_FOUND),
        })
    }

    fn check_pin(&mut self, index: usize, right: impl Fn(&str) -> bool) -> Result<(), u16> {
        if self.card.tries[index] == 0 {
            return Err(BLOCKED);
        }
        if right(&self.card.pins[index]) {
            self.card.tries[index] = 3;
            return Ok(());
        }
        self.card.tries[index] -= 1;
        Err(NOT_SATISFIED)
    }

    fn verify(&mut self, pin: u8, data: &[u8]) -> Reply {
        let flag = match pin {
            0x81 => &mut self.session.verified.signing,
            0x82 => &mut self.session.verified.user,
            _ => &mut self.session.verified.admin,
        };
        *flag = false;
        self.check_pin(usize::from(pin == 0x83), |pin| pin.as_bytes() == data)?;
        match pin {
            0x81 => self.session.verified.signing = true,
            0x82 => self.session.verified.user = true,
            _ => self.session.verified.admin = true,
        }
        Ok(Vec::new())
    }

    fn set_pin(&mut self, index: usize, new: &[u8]) -> Reply {
        let new = std::str::from_utf8(new).map_err(|_| WRONG_DATA)?;
        if new.len() < [6, 8][index] {
            return Err(WRONG_DATA);
        }
        new.clone_into(&mut self.card.pins[index]);
        self.card.tries[index] = 3;
        Ok(Vec::new())
    }

    fn change_pin(&mut self, pin: u8, data: &[u8]) -> Reply {
        let index = usize::from(pin == 0x83);
        let size = self.card.pins[index].len();
        self.check_pin(index, |pin| data.starts_with(pin.as_bytes()))?;
        self.set_pin(index, &data[size..])
    }

    fn need_admin(&self) -> Result<(), u16> {
        self.session
            .verified
            .admin
            .then_some(())
            .ok_or(NOT_SATISFIED)
    }

    fn unblock(&mut self, new: &[u8]) -> Reply {
        self.need_admin()?;
        self.set_pin(0, new)
    }

    fn put(&mut self, tag: u16, data: &[u8]) -> Reply {
        self.need_admin()?;
        let text = || String::from_utf8(data.to_vec()).map_err(|_| WRONG_DATA);
        let algorithm = |known: &[u8]| (data == known).then_some(()).ok_or(WRONG_DATA);
        match tag {
            0x5B => self.card.holder = text()?,
            0x5F50 => self.card.url = text()?,
            0xC1 | 0xC3 => algorithm(ED25519)?,
            0xC2 => algorithm(X25519)?,
            0xC7..=0xC9 if data.len() == 20 => {
                self.card.keys[usize::from(tag - 0xC7)].fingerprint = data.to_vec();
            }
            0xCE..=0xD0 if data.len() == 4 => {
                self.card.keys[usize::from(tag - 0xCE)].time = data.to_vec();
            }
            0xD6..=0xD8 if data.len() == 2 => {
                let key = &mut self.card.keys[usize::from(tag - 0xD6)];
                if matches!(key.touch, 2 | 4) {
                    return Err(NOT_SATISFIED);
                }
                key.touch = data[0];
            }
            _ => return Err(NOT_FOUND),
        }
        Ok(Vec::new())
    }

    fn import(&mut self, data: &[u8]) -> Reply {
        self.need_admin()?;
        let list = find(data, &[0x4D]).ok_or(WRONG_DATA)?;
        let index = list
            .first()
            .copied()
            .and_then(key_index)
            .ok_or(WRONG_DATA)?;
        let secret = find(list, &[0x5F, 0x48]).ok_or(WRONG_DATA)?;
        let mut secret = *secret.first_chunk::<32>().ok_or(WRONG_DATA)?;
        if index == 1 {
            // OpenPGP writes these numbers in the other direction.
            secret.reverse();
        }
        self.card.keys[index].secret = Some(secret);
        Ok(Vec::new())
    }

    fn key_pair(&mut self, new: bool, data: &[u8]) -> Reply {
        let index = data
            .first()
            .copied()
            .and_then(key_index)
            .ok_or(WRONG_DATA)?;
        if new {
            self.need_admin()?;
            let key = StaticSecret::random();
            self.card.keys[index].secret = Some(key.to_bytes());
        }
        let secret = self.card.keys[index].secret.ok_or(NOT_FOUND)?;
        let point = object(&[0x86], &public_key(index, secret));
        Ok(object(&[0x7F, 0x49], &point))
    }

    fn sign(&mut self, data: &[u8]) -> Reply {
        // Each signature needs the PIN again.
        if !std::mem::take(&mut self.session.verified.signing) {
            return Err(NOT_SATISFIED);
        }
        let secret = self.card.keys[0].secret.ok_or(NOT_FOUND)?;
        self.card.signatures += 1;
        Ok(SigningKey::from_bytes(&secret).sign(data).to_vec())
    }

    fn log_in(&self, data: &[u8]) -> Reply {
        if !self.session.verified.user {
            return Err(NOT_SATISFIED);
        }
        let secret = self.card.keys[2].secret.ok_or(NOT_FOUND)?;
        Ok(SigningKey::from_bytes(&secret).sign(data).to_vec())
    }

    fn decrypt(&self, data: &[u8]) -> Reply {
        if !self.session.verified.user {
            return Err(NOT_SATISFIED);
        }
        let secret = self.card.keys[1].secret.ok_or(NOT_FOUND)?;
        let point = find(data, &[0xA6])
            .and_then(|data| find(data, &[0x7F, 0x49]))
            .and_then(|data| find(data, &[0x86]))
            .and_then(|point| <[u8; 32]>::try_from(point).ok())
            .ok_or(WRONG_DATA)?;
        let shared = StaticSecret::from(secret).diffie_hellman(&PublicKey::from(point));
        Ok(shared.to_bytes().to_vec())
    }

    fn terminate(&mut self) -> Reply {
        if !self.session.verified.admin && self.card.tries != [0, 0] {
            return Err(NOT_SATISFIED);
        }
        self.session.terminated = true;
        Ok(Vec::new())
    }

    fn activate(&mut self) {
        if self.session.terminated {
            *self.card = Contents::new(self.card.serial);
            *self.session = Session::default();
        }
    }
}
