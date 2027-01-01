//! The keys that the agent holds, with their limits.

use crate::cards::{CardKey, Cards};
use crate::devices::{SecurityKey, TokenKey};
use crate::policy::{Approval, CardPin, KeyKind, Policy, Purpose, is_until_forgotten};
use crate::protocol::{HeldKey, whole_seconds};
use crate::server::Offer;
use crate::wire::Identity;
use km_hardware::card::{CardError, Pin};
use km_pgp::SecretKey;
use km_pgp::card::CardPart;
use km_pgp::key::KeyError as PgpKeyError;
use km_pgp::login::{LoginKey, login_keys, usable_login_keys};
use km_pgp::message::{MessageError, Opener, Signer, parts_for_packet, signing_parts, works_here};
use km_pgp::raw::{Part, RawKey, parts};
use km_pgp::store::{KeyEntry, KeyStore, SecretPart, StoreError};
use km_ssh::key::KeyError;
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use secrecy::SecretString;
use sha1::Sha1;
use signature::{SignatureEncoding as _, Signer as _};
use ssh_agent_lib::error::AgentError;
use ssh_agent_lib::proto::{PrivateKeyData, PublicCredential, SignRequest, signature as flags};
use ssh_key::private::{EcdsaKeypair, KeypairData, RsaKeypair};
use ssh_key::public::{EcdsaPublicKey, KeyData};
use ssh_key::{Algorithm, Certificate, HashAlg, PrivateKey, PublicKey, Signature};
use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};
use zeroize::Zeroizing;

/// A moment in the future. Of the two clocks, one stands still while the
/// computer sleeps, and the other can be set back.
#[derive(Debug, Clone, Copy)]
pub struct Deadline {
    steady: Instant,
    wall: SystemTime,
}

impl Deadline {
    /// `None` for a time too far away to matter.
    pub fn after(time: Duration) -> Option<Self> {
        Some(Self {
            steady: Instant::now().checked_add(time)?,
            wall: SystemTime::now().checked_add(time)?,
        })
    }

    pub fn left(&self) -> Duration {
        let wall = self.wall.duration_since(SystemTime::now());
        self.steady
            .saturating_duration_since(Instant::now())
            .min(wall.unwrap_or_default())
    }

    pub fn is_over(&self) -> bool {
        self.left().is_zero()
    }
}

/// Why a key makes no signature.
pub const CANNOT_SIGN: &str = "the key cannot sign";
const NOT_OPENPGP: &str = "this is not an OpenPGP key";

#[derive(Clone)]
pub enum Secret {
    Ssh(Arc<PrivateKey>),
    Pgp(Arc<PgpKey>),
    SecurityKey(Arc<SecurityKey>),
    Token(Arc<TokenKey>),
    Card(Arc<CardKey>),
}

impl Secret {
    pub fn ssh(key: PrivateKey, provider: Option<String>) -> Self {
        if needs_device(&key) {
            Self::SecurityKey(Arc::new(SecurityKey { key, provider }))
        } else {
            Self::Ssh(Arc::new(key))
        }
    }

    /// Lets `work` make an OpenPGP signature.
    pub fn sign_with<T>(
        &self,
        work: impl FnOnce(&Signer) -> Result<T, String>,
    ) -> Result<T, String> {
        match self {
            Self::Pgp(key) => work(key.signer.as_ref().ok_or(CANNOT_SIGN)?),
            Self::Card(key) => key.sign_with(work),
            _ => Err(NOT_OPENPGP.to_owned()),
        }
    }

    /// Lets `work` open the encrypted session key in `packet`.
    pub fn open_with<T>(
        &self,
        packet: &[u8],
        work: impl FnOnce(&Opener) -> Result<T, String>,
    ) -> Result<T, String> {
        match self {
            Self::Pgp(key) => work(key.opener.as_ref().ok_or("the key cannot open messages")?),
            Self::Card(key) => key.open_with(packet, work),
            _ => Err(NOT_OPENPGP.to_owned()),
        }
    }
}

/// What an OpenPGP key can do.
pub struct PgpKey {
    pub signer: Option<Signer>,
    pub opener: Option<Opener>,
    /// For the programs of `GnuPG`, which use the parts one by one.
    #[cfg(unix)]
    pub raw: RawKey,
    /// Subkeys that log in, in the form of SSH.
    logins: Vec<(LoginKey, Arc<PrivateKey>)>,
}

impl PgpKey {
    pub fn unlock(key: SecretKey, passphrase: Option<&SecretString>) -> Result<Self, String> {
        let signer = Signer::new(key.clone(), passphrase);
        let opener = Opener::new(key.clone(), passphrase);
        let logins = usable_login_keys(&key);
        let raw = RawKey::new(key, passphrase).map_err(|e| e.to_string())?;
        let logins = logins.into_iter().filter_map(|login| {
            let key = Arc::new(raw.login_key(&login)?);
            Some((login, key))
        });
        let logins: Vec<_> = logins.collect();
        match (signer, opener) {
            (Err(error), Err(_)) if logins.is_empty() => Err(error.to_string()),
            (signer, opener) => Ok(Self {
                signer: signer.ok(),
                opener: opener.ok(),
                #[cfg(unix)]
                raw,
                logins,
            }),
        }
    }

    /// The subkey that SSH knows by this public key.
    pub fn login(&self, id: &[u8]) -> Option<Arc<PrivateKey>> {
        let is_wanted = |login: &LoginKey| login.key.to_bytes().is_ok_and(|bytes| bytes == id);
        let mut logins = self.logins.iter();
        logins
            .find(|(login, _)| is_wanted(login))
            .map(|(_, key)| Arc::clone(key))
    }
}

/// Where a key can be read again after it was forgotten.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// The file of an SSH key.
    File(PathBuf),
    /// The application's store of OpenPGP keys.
    Store,
    /// The card with this name.
    Card(String),
}

/// A key could not be read again.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// Another passphrase may work.
    #[error("the passphrase is missing or wrong")]
    Passphrase,
    /// The PIN of the card is missing or wrong, but may be tried again.
    #[error("the PIN of the card is missing or wrong")]
    Pin(CardPin),
    /// Nothing the user types would help.
    #[error("{0}")]
    Other(String),
}

impl From<KeyError> for LoadError {
    fn from(error: KeyError) -> Self {
        match error {
            KeyError::PassphraseNeeded | KeyError::WrongPassphrase => Self::Passphrase,
            error => Self::Other(error.to_string()),
        }
    }
}

/// Reads a key again. The answer of the user is `passphrase`.
pub fn load(
    source: &Source,
    fingerprint: &str,
    store: &KeyStore,
    cards: Option<&Arc<Cards>>,
    passphrase: Option<&SecretString>,
) -> Result<Secret, LoadError> {
    let other = |error: &dyn std::fmt::Display| LoadError::Other(error.to_string());
    match source {
        Source::File(file) => {
            let text = Zeroizing::new(std::fs::read(file).map_err(|e| other(&e))?);
            let key = km_ssh::key::unlock(&text, passphrase)?;
            if key.fingerprint(HashAlg::Sha256).to_string() != fingerprint {
                return Err(other(&"the file contains another key now"));
            }
            Ok(Secret::ssh(key, None))
        }
        Source::Store => {
            let entry = store.find(fingerprint).map_err(|e| other(&e))?;
            if entry.secret == SecretPart::Encrypted && passphrase.is_none() {
                return Err(LoadError::Passphrase);
            }
            let key = store.secret_key(fingerprint).map_err(|e| other(&e))?;
            // An error with the right passphrase would repeat for ever if it
            // were taken for a wrong one.
            if let Err(MessageError::Key(PgpKeyError::WrongPassphrase)) =
                Opener::new(key.clone(), passphrase)
            {
                return Err(LoadError::Passphrase);
            }
            let key = PgpKey::unlock(key, passphrase).map_err(LoadError::Other)?;
            Ok(Secret::Pgp(Arc::new(key)))
        }
        Source::Card(card) => {
            let cards = cards.ok_or_else(|| other(&"this agent does not use cards"))?;
            let question = |tries| {
                let name = card.clone();
                LoadError::Pin(CardPin { name, tries })
            };
            // Nobody is asked when the answer could block the card.
            let tries = cards.tries_left(card).map_err(|e| other(&e))?;
            let pin = Pin::new(passphrase.ok_or_else(|| question(tries))?.clone());
            let changes = cards.changes(card);
            match cards.check_pin(card, &pin) {
                Ok(()) => {}
                Err(CardError::WrongPin { left, .. }) if left > 1 => return Err(question(left)),
                Err(CardError::PinLength { .. }) => return Err(question(tries)),
                Err(error) => return Err(other(&error)),
            }
            on_card(card, fingerprint, store, cards, (pin, changes)).map_err(|e| other(&e))
        }
    }
}

/// The parts of a key on this card, whose PIN is known. It comes with what
/// [`Cards::changes`] said before it was checked.
pub fn on_card(
    card: &str,
    fingerprint: &str,
    store: &KeyStore,
    cards: &Arc<Cards>,
    (pin, changes): (Pin, u64),
) -> Result<Secret, StoreError> {
    let entry = store.find(fingerprint)?;
    Ok(Secret::Card(Arc::new(CardKey {
        cards: Arc::clone(cards),
        name: entry.info.name().to_owned(),
        key: store.public_key(fingerprint)?,
        parts: parts_on(&entry.on_card, card),
        card: card.to_owned(),
        pin,
        changes,
    })))
}

/// Fingerprints of the parts that are on this card.
fn parts_on(parts: &[CardPart], card: &str) -> Vec<String> {
    let parts = parts.iter().filter(|part| part.card_name() == card);
    parts.map(|part| part.fingerprint.clone()).collect()
}

/// A yes of the user that still holds. It covers only what the question named.
pub struct Approved {
    pub purpose: Purpose,
    pub host: Option<String>,
    pub program: Option<String>,
    /// Whether the question warned of a signature with SHA-1.
    pub sha1: bool,
    pub until: Deadline,
}

// Each says something else about the key, and any mix of them can occur, so there
// is no state that could be forgotten in a check.
#[expect(clippy::struct_excessive_bools, reason = "independent facts")]
pub struct Held {
    /// How the protocol names it: the public key or the certificate. For an
    /// OpenPGP key, its fingerprint.
    pub id: Vec<u8>,
    pub name: String,
    pub fingerprint: String,
    /// What the certificate says that it is for, if this is one.
    pub certificate: Option<String>,
    algorithm: String,
    pub openpgp: bool,
    /// The parts of an OpenPGP key that `GnuPG` can use.
    pub parts: Vec<Part>,
    /// Fingerprints of all subkeys, which tell whether the key has changed.
    subkeys: Vec<String>,
    /// The part that signs, if this is the entry for a card and it is there.
    signs_with: Option<String>,
    /// Parts on the card that open messages.
    opens: Vec<String>,
    /// Fingerprint for SSH, if this is an OpenPGP key's subkey that logs in.
    pub login: Option<String>,
    /// Whether it is here only because the settings say so, and was not used.
    pub offered: bool,
    /// `None` while the agent waits for the passphrase.
    pub secret: Option<Secret>,
    /// Without one, the whole key is forgotten when its time is over.
    pub source: Option<Source>,
    /// Where a key from another program is stored, which does not say so itself. The key
    /// goes together with this file, but is not read from it again.
    pub file: Option<PathBuf>,
    pub policy: Policy,
    pub expires: Option<Deadline>,
    pub approved: Vec<Approved>,
    /// Whether its time was over or the user left since the last use. Without a
    /// passphrase, the user then has to agree before it is read again.
    pub lapsed: bool,
    /// Whether our own client added it, and so chose its limits.
    pub own: bool,
    /// Whether it made a signature with SHA-1.
    pub used_sha1: bool,
}

impl Held {
    /// An OpenPGP key, whose secrets are still locked. There is one entry for
    /// what is stored here, one for each card, and one for each subkey that logs
    /// in.
    pub fn openpgp(
        entry: &KeyEntry,
        store: &KeyStore,
        has_cards: bool,
        policy: &Policy,
    ) -> Result<Vec<Self>, String> {
        let text = |error: &dyn std::fmt::Display| error.to_string();
        let id = &entry.info.fingerprint;
        let public = store.public_key(id).map_err(|e| text(&e))?;
        let new = |id: Vec<u8>, algorithm: &str, source: Source| {
            let (name, fingerprint) =
                (entry.info.name().to_owned(), entry.info.fingerprint.clone());
            let mut held = Self::new(id, name, fingerprint, algorithm, None, policy.clone());
            held.source = Some(source);
            held.expires = None;
            let subkeys = entry.info.subkeys.iter();
            held.subkeys = subkeys.map(|subkey| subkey.fingerprint.clone()).collect();
            held
        };
        let card_of = |part: &str| {
            let mut parts = entry.on_card.iter();
            Some(
                parts
                    .find(|on_card| on_card.fingerprint == part)?
                    .card_name(),
            )
        };
        let secret = store.secret_key(id).ok().filter(works_here);
        let mut keys = Vec::new();
        if secret.is_some() {
            let mut held = new(id.clone().into_bytes(), "openpgp", Source::Store);
            held.openpgp = true;
            held.parts = parts(&public);
            held.parts
                .retain(|part| card_of(&part.fingerprint).is_none());
            keys.push(held);
        }
        // The first part that signs, wherever it is.
        let signing = signing_parts(&public).unwrap_or_default();
        let is_here = |part: &String| {
            let here = |key: &SecretKey| km_pgp::store::is_part_here(key, part);
            card_of(part).is_some() || secret.as_ref().is_some_and(here)
        };
        let signing = signing.into_iter().find(is_here);
        let names: BTreeSet<_> = entry.on_card.iter().map(CardPart::card_name).collect();
        for card in names.into_iter().filter(|_| has_cards) {
            let source = Source::Card(card.clone());
            let mut held = new(format!("{card} {id}").into_bytes(), "openpgp", source);
            let on_card = parts_on(&entry.on_card, &card);
            held.openpgp = true;
            held.parts = parts(&public);
            held.parts
                .retain(|part| on_card.contains(&part.fingerprint));
            held.signs_with = signing.clone().filter(|part| on_card.contains(part));
            let opens = entry.info.subkeys.iter().filter(|subkey| subkey.encrypts);
            let opens = opens.map(|subkey| subkey.fingerprint.clone());
            held.opens = opens.filter(|part| on_card.contains(part)).collect();
            keys.push(held);
        }
        let here = secret.as_ref().map_or_default(usable_login_keys);
        for login in login_keys(&public) {
            let source = match card_of(&login.part) {
                Some(card) if has_cards => Source::Card(card),
                None if here.contains(&login) => Source::Store,
                _ => continue,
            };
            let blob = login.key.to_bytes().map_err(|e| text(&e))?;
            let mut held = new(blob, login.key.algorithm().as_str(), source);
            held.login = Some(login.key.fingerprint(HashAlg::Sha256).to_string());
            keys.push(held);
        }
        Ok(keys)
    }

    /// `secret` is that of `key`.
    pub fn ssh(
        name: String,
        key: &PublicKey,
        secret: Secret,
        policy: Policy,
    ) -> Result<Self, ssh_key::Error> {
        let id = key.to_bytes()?;
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let algorithm = key.algorithm();
        let algorithm = algorithm.as_str();
        Ok(Self::new(
            id,
            name,
            fingerprint,
            algorithm,
            Some(secret),
            policy,
        ))
    }

    /// A key on a PKCS#11 token.
    pub fn token(key: Identity, provider: &str, policy: Policy) -> Result<Self, ssh_key::Error> {
        let name = String::from_utf8_lossy(&key.comment).into_owned();
        let certificate = Certificate::from_bytes(&key.blob).ok();
        let public = match &certificate {
            Some(certificate) => certificate.public_key().clone().into(),
            None => PublicKey::from_bytes(&key.blob)?,
        };
        let secret = Secret::Token(Arc::new(TokenKey {
            blob: key.blob,
            provider: provider.to_owned(),
        }));
        let held = Self::ssh(name, &public, secret, policy)?;
        certificate
            .map_or(Ok(None), |c| held.certified(&c).map(Some))
            .map(|c| c.unwrap_or(held))
    }

    /// The library of the token that holds this key.
    pub fn token_provider(&self) -> Option<&str> {
        match &self.secret {
            Some(Secret::Token(key)) => Some(&key.provider),
            _ => None,
        }
    }

    /// Whether there can be a file with this key that nobody has told us about.
    pub fn may_have_a_file(&self) -> bool {
        self.source.is_none()
            && matches!(self.secret, Some(Secret::Ssh(_) | Secret::SecurityKey(_)))
    }

    /// The place with which the key goes.
    fn stored_in(&self) -> Option<Source> {
        let file = || self.file.clone().map(Source::File);
        self.source.clone().or_else(file)
    }

    /// Whether it is on a security key.
    pub fn needs_security_key(&self) -> bool {
        self.algorithm.starts_with("sk-")
    }

    fn device(&self) -> Option<String> {
        if self.needs_security_key() {
            return Some("a security key".to_owned());
        }
        if let Some(card) = self.card() {
            return Some(format!("the card {card}"));
        }
        self.token_provider()
            .map(|provider| format!("the token of {provider}"))
    }

    pub const fn kind(&self) -> KeyKind {
        if self.openpgp || self.login.is_some() {
            KeyKind::OpenPgp
        } else {
            KeyKind::Ssh
        }
    }

    pub fn card(&self) -> Option<&str> {
        match &self.source {
            Some(Source::Card(card)) => Some(card),
            _ => None,
        }
    }

    /// A key that the agent only knows. It asks for the passphrase at the first
    /// use.
    pub fn offered(
        offer: Offer,
        store: &KeyStore,
        has_cards: bool,
        policy: Policy,
    ) -> Result<Vec<Self>, String> {
        let mut keys = match offer {
            Offer::OpenPgp { fingerprint, .. } => {
                let entry = store.find(&fingerprint).map_err(|e| e.to_string())?;
                Self::openpgp(&entry, store, has_cards, &policy)?
            }
            Offer::Ssh {
                name,
                file,
                public_key,
                certificate,
            } => {
                let key = (name, public_key, certificate);
                Self::in_file(key, file, policy).map_err(|e| e.to_string())?
            }
        };
        for key in &mut keys {
            key.offered = true;
            key.expires = None;
        }
        Ok(keys)
    }

    /// A locked SSH key, and the same with its certificate.
    fn in_file(
        (name, public_key, certificate): (String, String, Option<String>),
        file: PathBuf,
        policy: Policy,
    ) -> Result<Vec<Self>, ssh_key::Error> {
        let key = PublicKey::from_openssh(&public_key)?;
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let algorithm = key.algorithm();
        let id = key.to_bytes()?;
        let mut held = Self::new(id, name, fingerprint, algorithm.as_str(), None, policy);
        held.source = Some(Source::File(file));
        let certified = certificate
            .map(|text| held.certified(&Certificate::from_openssh(&text)?))
            .transpose()?;
        Ok(std::iter::once(held).chain(certified).collect())
    }

    /// The same key, but offered with a certificate.
    pub fn certified(&self, certificate: &Certificate) -> Result<Self, ssh_key::Error> {
        Ok(Self {
            id: certificate.to_bytes()?,
            name: self.name.clone(),
            fingerprint: self.fingerprint.clone(),
            certificate: Some(certificate.key_id().to_owned()),
            algorithm: self.algorithm.clone(),
            openpgp: self.openpgp,
            parts: self.parts.clone(),
            subkeys: self.subkeys.clone(),
            signs_with: self.signs_with.clone(),
            opens: self.opens.clone(),
            login: self.login.clone(),
            offered: self.offered,
            secret: self.secret.clone(),
            source: self.source.clone(),
            file: self.file.clone(),
            policy: self.policy.clone(),
            expires: self.expires,
            approved: Vec::new(),
            lapsed: self.lapsed,
            own: self.own,
            used_sha1: self.used_sha1,
        })
    }

    pub fn new(
        id: Vec<u8>,
        name: String,
        fingerprint: String,
        algorithm: &str,
        secret: Option<Secret>,
        policy: Policy,
    ) -> Self {
        Self {
            id,
            name,
            fingerprint,
            certificate: None,
            algorithm: algorithm.to_owned(),
            openpgp: false,
            parts: Vec::new(),
            subkeys: Vec::new(),
            signs_with: None,
            opens: Vec::new(),
            login: None,
            offered: false,
            secret,
            source: None,
            file: None,
            expires: policy.lifetime.and_then(Deadline::after),
            policy,
            approved: Vec::new(),
            lapsed: false,
            own: true,
            used_sha1: false,
        }
    }

    /// The same key with further limits. `None` if it is for certain hosts and they
    /// name others, since no key can be limited to what both have in common.
    pub fn limited(mut self, limits: Policy) -> Option<Self> {
        let policy = &mut self.policy;
        policy.approval = policy.approval.stricter(limits.approval);
        if policy.destinations.is_empty() {
            policy.destinations = limits.destinations;
        } else if !limits.destinations.is_empty() && policy.destinations != limits.destinations {
            return None;
        }
        // Nothing else can be asked for.
        if let Some(time) = limits.lifetime {
            policy.lifetime = Some(policy.lifetime.map_or(time, |old| old.min(time)));
            let end = Deadline::after(time);
            self.expires = match (self.expires, end) {
                (Some(old), Some(new)) if old.left() < new.left() => Some(old),
                (old, new) => new.or(old),
            };
        }
        Some(self)
    }

    /// Takes over the limits of the same key that is here already. Otherwise,
    /// a program that adds it again, as ssh does by itself with
    /// `AddKeysToAgent`, would lift them.
    pub fn keep_limits(&mut self, old: &Self) {
        self.policy.approval = self.policy.approval.stricter(old.policy.approval);
        if self.policy.only.is_empty() {
            self.policy.only.clone_from(&old.policy.only);
        }
        if self.policy.destinations.is_empty() {
            let limits = &old.policy.destinations;
            self.policy.destinations.clone_from(limits);
        }
        // Other programs may give their own keys more time, like in OpenSSH.
        if old.own {
            self.own = true;
            self.source.clone_from(&old.source);
            // A forgotten key has no end, but still a limit.
            let limit = old.policy.lifetime;
            let end = old.expires.or_else(|| limit.and_then(Deadline::after));
            self.policy.lifetime = match (self.policy.lifetime, limit) {
                (Some(new), Some(old)) => Some(new.min(old)),
                (new, old) => old.or(new),
            };
            self.expires = match (self.expires, end) {
                (Some(new), Some(old)) if new.left() < old.left() => Some(new),
                (new, old) => old.or(new),
            };
        }
    }

    /// Erases the secret.
    fn forget(&mut self) {
        self.secret = None;
        self.expires = None;
        self.approved.clear();
        self.lapsed = true;
    }

    /// Takes over what has changed in the files since. The limits stay.
    fn update(&mut self, new: Self) {
        if self.subkeys != new.subkeys {
            // The secret in memory lacks the new parts.
            self.forget();
        }
        self.name = new.name;
        self.source = new.source;
        self.parts = new.parts;
        self.subkeys = new.subkeys;
        self.signs_with = new.signs_with;
        self.opens = new.opens;
    }

    pub fn describe(&self) -> HeldKey {
        let mut policy = self.policy.clone();
        let waiting = self.secret.is_none();
        if !waiting {
            policy.lifetime = self.expires.map(|end| whole_seconds(end.left()));
        }
        let pgp = match &self.secret {
            Some(Secret::Pgp(key)) => Some(key),
            _ => None,
        };
        HeldKey {
            name: self.name.clone(),
            algorithm: self.algorithm.clone(),
            fingerprint: self.fingerprint.clone(),
            openpgp: self.openpgp,
            certificate: self.certificate.clone(),
            policy,
            lifetime: self.policy.lifetime,
            waiting,
            signs_with: pgp
                .and_then(|key| Some(key.signer.as_ref()?.part()))
                .or_else(|| self.signs_with.clone()),
            opens: pgp.is_some_and(|key| key.opener.is_some()) || !self.opens.is_empty(),
            logs_in_with: Vec::new(),
            device: self.device(),
            // The subkeys of an OpenPGP key that log in have entries of their own.
            sha1: self.used_sha1 && !self.openpgp,
            sha1_openpgp: self.used_sha1 && self.openpgp,
        }
    }
}

#[derive(Default)]
pub struct State {
    pub keys: Vec<Held>,
    pub locked: Option<SecretString>,
    /// Fingerprints of keys that the user removed, so they are not offered.
    removed: HashSet<String>,
    /// How often the user left the computer.
    absences: Arc<AtomicU64>,
}

impl State {
    pub fn clean(&mut self) {
        self.forget(|key| {
            let is_outdated = match &key.secret {
                Some(Secret::Card(card)) => card.is_outdated(),
                _ => false,
            };
            is_outdated || key.expires.is_some_and(|end| end.is_over())
        });
    }

    /// Erases the secrets of these keys. Those that can be read again stay
    /// known, and wait for their passphrase.
    pub fn forget(&mut self, which: impl Fn(&Held) -> bool) {
        self.keys.retain_mut(|key| {
            if !which(key) {
                return true;
            }
            key.forget();
            key.source.is_some()
        });
    }

    /// Forgets all keys because the user leaves. Also those that are being read
    /// at this moment, see [`Self::absences`].
    pub fn leave(&mut self) {
        self.absences.fetch_add(1, Ordering::Relaxed);
        self.forget(|_| true);
    }

    /// Counts how often the user left. If that has changed while a key was read,
    /// the key must not be kept. It can be read without holding the state.
    pub fn absences(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.absences)
    }

    /// Remembers a yes of the user. It goes with the secret, so it comes too late
    /// if the agent has forgotten the key in the meantime.
    pub fn remember(&mut self, id: &[u8], approved: Approved) {
        if let Some(key) = self.find(id).filter(|key| key.secret.is_some()) {
            key.approved.retain(|approved| !approved.until.is_over());
            key.approved.push(approved);
        }
    }

    /// The user has just typed the passphrase of this OpenPGP key for `purpose` in
    /// `program`. A key that asks at its first use has its answer with that.
    pub fn has_typed(
        &mut self,
        fingerprint: &str,
        source: &Source,
        purpose: Purpose,
        program: Option<String>,
    ) {
        let mut keys = self.keys.iter();
        let key = keys.find(|key| {
            key.openpgp && key.fingerprint == fingerprint && key.source.as_ref() == Some(source)
        });
        if let Some(key) = key
            && let Approval::Remember(time) = key.policy.approval
            && is_until_forgotten(time)
            && let Some(until) = Deadline::after(time)
        {
            let approved = Approved {
                purpose,
                host: None,
                program,
                sha1: false,
                until,
            };
            self.remember(&key.id.clone(), approved);
        }
    }

    /// Puts a secret that was read again into the key and its certificates.
    pub fn restore(&mut self, fingerprint: &str, source: &Source, secret: &Secret) {
        for key in &mut self.keys {
            let is_same = key.fingerprint == fingerprint && key.source.as_ref() == Some(source);
            if is_same && key.secret.is_none() {
                key.secret = Some(secret.clone());
                key.offered = false;
                key.lapsed = false;
                key.expires = key.policy.lifetime.and_then(Deadline::after);
            }
        }
    }

    /// The keys for our own programs. An OpenPGP key is one of them, although it
    /// has several entries here.
    pub fn describe(&self) -> Vec<HeldKey> {
        let mut all: Vec<HeldKey> = Vec::new();
        for key in &self.keys {
            let mut others = all.iter_mut();
            let whole = others.find(|other| other.openpgp && other.fingerprint == key.fingerprint);
            match (whole, &key.login) {
                (Some(whole), Some(login)) => {
                    whole.logs_in_with.push(login.clone());
                    whole.sha1 |= key.used_sha1;
                }
                (Some(whole), None) => {
                    let part = key.describe();
                    // What is on a card there is not used here.
                    whole.signs_with = part.signs_with.or(whole.signs_with.take());
                    whole.opens |= part.opens;
                    whole.waiting |= part.waiting;
                    whole.sha1_openpgp |= part.sha1_openpgp;
                    whole.device = whole.device.take().or(part.device);
                }
                // One that only logs in follows its key.
                (None, Some(_)) => {}
                (None, None) => all.push(key.describe()),
            }
        }
        all
    }

    /// The entry of an OpenPGP key that can do this. `data` is what to sign, or
    /// the packet to open.
    pub fn entry_for(
        &self,
        fingerprint: &str,
        purpose: &Purpose,
        data: &[u8],
        store: &KeyStore,
    ) -> Vec<u8> {
        let mut on_cards = self
            .keys
            .iter()
            .filter(|key| key.openpgp && key.fingerprint == fingerprint && key.card().is_some());
        let wanted = match purpose {
            Purpose::OpenPgpDecrypt => {
                // Only a key with a card needs to be read.
                let has_card = on_cards.clone().next().is_some();
                let key = has_card.then(|| store.public_key(fingerprint).ok());
                key.flatten().map(|key| parts_for_packet(data, &key))
            }
            _ => None,
        };
        let entry = on_cards.find(|key| match &wanted {
            Some(parts) => key.opens.iter().any(|part| parts.contains(part)),
            None => key.signs_with.is_some(),
        });
        entry.map_or_else(|| fingerprint.as_bytes().to_vec(), |key| key.id.clone())
    }

    pub fn add(&mut self, key: Held) {
        // The user wants it again.
        self.removed.remove(&key.fingerprint);
        self.keys.retain(|old| old.id != key.id);
        self.keys.push(key);
    }

    /// Forgets keys. Returns whether there were any.
    pub fn remove(&mut self, which: impl Fn(&Held) -> bool) -> bool {
        let gone: Vec<_> = self.keys.extract_if(.., |key| which(key)).collect();
        let found = !gone.is_empty();
        self.removed
            .extend(gone.into_iter().map(|key| key.fingerprint));
        found
    }

    /// Where the keys are stored that the user added or has used.
    pub fn sources(&self) -> Vec<(String, Source)> {
        let keys = self.keys.iter().filter(|key| !key.offered);
        let mut sources: Vec<_> = keys
            .filter_map(|key| Some((key.fingerprint.clone(), key.stored_in()?)))
            .collect();
        sources.dedup();
        sources
    }

    /// Lets go of a key that is not there any more. Unlike after
    /// [`Self::remove`], it is offered again if it comes back.
    pub fn drop_deleted(&mut self, fingerprint: &str, source: &Source) {
        let is_gone =
            |key: &Held| key.fingerprint == fingerprint && key.stored_in().as_ref() == Some(source);
        self.keys.retain(|key| !is_gone(key));
    }

    /// Brings the keys up to date with the files.
    pub fn offer(&mut self, offers: Vec<Held>) {
        let is_known = |key: &Held| offers.iter().any(|offer| offer.id == key.id);
        self.keys.retain(|key| !key.offered || is_known(key));
        for mut offer in offers {
            if self.keys.iter().any(|key| key.id == offer.id) {
                self.update(offer);
            } else if !self.removed.contains(&offer.fingerprint) {
                if let Some(whole) = self.in_use(&offer.fingerprint) {
                    offer.policy = whole.policy.clone();
                    offer.lapsed = whole.lapsed;
                }
                self.keys.push(offer);
            }
        }
    }

    /// The entry of this key that the user added or has used. An offered subkey
    /// or certificate must not escape its limits.
    pub fn in_use(&self, fingerprint: &str) -> Option<&Held> {
        let mut keys = self.keys.iter().filter(|key| !key.offered);
        keys.find(|key| key.fingerprint == fingerprint)
    }

    /// Brings a key up to date if it is here.
    pub fn update(&mut self, mut new: Held) {
        let limits = self.in_use(&new.fingerprint).map(|key| key.policy.clone());
        let Some(key) = self.find(&new.id) else {
            return;
        };
        if key.offered {
            // Never used, so there is nothing to keep but this.
            new.lapsed = key.lapsed;
            new.offered = true;
            if let Some(limits) = limits {
                new.policy = limits;
            }
            *key = new;
        } else {
            key.update(new);
        }
    }

    /// OpenPGP keys that the user added and that are stored here.
    pub fn added(&self) -> BTreeSet<String> {
        let keys = self.keys.iter();
        let keys = keys.filter(|key| key.openpgp && !key.offered && key.source.is_some());
        keys.map(|key| key.fingerprint.clone()).collect()
    }

    /// Adds a key from another program, which cannot lift limits.
    pub fn add_foreign(&mut self, mut key: Held) {
        // The key may be here with a certificate, without one, or both.
        for old in &self.keys {
            if old.fingerprint == key.fingerprint || old.id == key.id {
                key.keep_limits(old);
            }
        }
        self.add(key);
    }

    pub fn find(&mut self, id: &[u8]) -> Option<&mut Held> {
        self.keys.iter_mut().find(|key| key.id == id)
    }
}

/// Whether a key works only together with its security key.
pub fn needs_device(key: &PrivateKey) -> bool {
    matches!(
        key.key_data(),
        KeypairData::SkEd25519(_) | KeypairData::SkEcdsaSha2NistP256(_)
    )
}

/// Puts a private key together with the public key from its certificate.
/// Returns `None` when they do not belong together.
pub fn key_pair(private: PrivateKeyData, public: &KeyData) -> Option<KeypairData> {
    use ssh_agent_lib::proto::EcdsaPrivateKey as Ecdsa;
    let pair = match (private, public) {
        (PrivateKeyData::Ed25519(pair), _) => pair.into(),
        (PrivateKeyData::Rsa(private), KeyData::Rsa(public)) => {
            RsaKeypair::new(public.clone(), private).ok()?.into()
        }
        (PrivateKeyData::Ecdsa(private), KeyData::Ecdsa(public)) => match (private, *public) {
            (Ecdsa::NistP256(private), EcdsaPublicKey::NistP256(public)) => {
                EcdsaKeypair::NistP256 { public, private }
            }
            (Ecdsa::NistP384(private), EcdsaPublicKey::NistP384(public)) => {
                EcdsaKeypair::NistP384 { public, private }
            }
            (Ecdsa::NistP521(private), EcdsaPublicKey::NistP521(public)) => {
                EcdsaKeypair::NistP521 { public, private }
            }
            _ => return None,
        }
        .into(),
        _ => return None,
    };
    (KeyData::try_from(&pair).ok()? == *public).then_some(pair)
}

/// Whether a request to an SSH agent means a signature with SHA-1. That is so for
/// an RSA key when the program names no other algorithm.
pub fn asks_for_sha1(id: &[u8], flags: u32) -> bool {
    let safe = flags::RSA_SHA2_256 | flags::RSA_SHA2_512;
    let kind = crate::wire::string(&mut &*id).unwrap_or_default();
    kind.starts_with(b"ssh-rsa") && flags & safe == 0
}

/// Proves to an old server who logs in. SHA-1 is broken, so this must sign nothing
/// else.
fn sign_with_sha1(key: &RsaKeypair, data: &[u8]) -> Result<Signature, ssh_key::Error> {
    let signature = RsaSigningKey::<Sha1>::try_from(key)?.try_sign(data)?;
    Signature::new(Algorithm::Rsa { hash: None }, signature.to_vec())
}

/// Signs for a program. The caller has made sure that a request for SHA-1 is one
/// to log in.
pub fn sign_ssh(key: &PrivateKey, request: &SignRequest) -> Result<Signature, AgentError> {
    let result = match key.key_data() {
        KeypairData::Rsa(key) => {
            let hash = if request.flags & flags::RSA_SHA2_512 != 0 {
                HashAlg::Sha512
            } else if request.flags & flags::RSA_SHA2_256 != 0 {
                HashAlg::Sha256
            } else {
                return sign_with_sha1(key, &request.data).map_err(AgentError::other);
            };
            (key, Some(hash)).try_sign(&request.data)
        }
        key => key.try_sign(&request.data),
    };
    result.map_err(AgentError::other)
}

/// How a key or certificate is named in the protocol.
pub fn id_of(credential: &PublicCredential) -> Result<Vec<u8>, AgentError> {
    match credential {
        PublicCredential::Key(key) => PublicKey::from(key.clone()).to_bytes(),
        PublicCredential::Cert(certificate) => certificate.to_bytes(),
    }
    .map_err(AgentError::other)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(id: &str, approval: Approval) -> Held {
        let policy = Policy {
            approval,
            ..Policy::default()
        };
        let (id, name) = (id.as_bytes().to_vec(), "me".to_owned());
        Held::new(id, name, "AB".to_owned(), "openpgp", None, policy)
    }

    fn offer(id: &str) -> Held {
        let mut key = held(id, Approval::Always);
        key.offered = true;
        key
    }

    #[test]
    fn new_subkey_keeps_the_limits_of_its_key() {
        let mut state = State::default();
        state.add(held("key", Approval::Ask));
        // The agent looks at the files again and again.
        for _ in 0..3 {
            state.offer(vec![offer("subkey")]);
            assert_eq!(
                state.find(b"subkey").unwrap().policy.approval,
                Approval::Ask
            );
            // This is how it looks for changes of keys that the user added.
            state.update(held("subkey", Approval::Always));
            let subkey = state.find(b"subkey").unwrap();
            assert_eq!(subkey.policy.approval, Approval::Ask);
            assert!(subkey.offered);
        }
    }

    #[test]
    fn answer_that_comes_after_the_key_was_forgotten_does_not_hold() {
        let mut state = State::default();
        let mut key = held("key", Approval::FIRST);
        key.source = Some(Source::Store);
        let pair = ssh_key::private::Ed25519Keypair::from_seed(&[7; 32]);
        let secret = Secret::Ssh(Arc::new(PrivateKey::from(pair)));
        key.secret = Some(secret.clone());
        state.add(key);
        let approved = || Approved {
            purpose: Purpose::OpenPgp,
            host: None,
            program: None,
            sha1: false,
            until: Deadline::after(Duration::from_secs(60)).unwrap(),
        };
        let count = |state: &mut State| state.find(b"key").unwrap().approved.len();
        state.remember(b"key", approved());
        assert_eq!(count(&mut state), 1);
        state.leave();
        state.remember(b"key", approved());
        state.restore("AB", &Source::Store, &secret);
        assert_eq!(count(&mut state), 0);
    }

    #[test]
    fn removed_key_is_offered_again_once_the_user_adds_it() {
        let mut state = State::default();
        state.offer(vec![offer("key")]);
        state.remove(|_| true);
        state.offer(vec![offer("key")]);
        assert!(state.keys.is_empty());
        state.add(held("key", Approval::Always));
        state.offer(vec![offer("subkey")]);
        assert_eq!(state.keys.len(), 2);
    }
}
