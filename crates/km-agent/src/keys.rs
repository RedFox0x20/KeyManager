//! The keys that the agent holds, with their limits.

use crate::policy::{Policy, Purpose};
use crate::protocol::{HeldKey, whole_seconds};
use crate::server::Offer;
use km_pgp::SecretKey;
use km_pgp::key::KeyError as PgpKeyError;
use km_pgp::login::{LoginKey, usable_login_keys};
use km_pgp::message::{MessageError, Opener, Signer};
use km_pgp::raw::{Part, RawKey, parts};
use km_pgp::store::{KeyStore, SecretPart};
use km_ssh::key::KeyError;
use secrecy::SecretString;
use signature::Signer as _;
use ssh_agent_lib::error::AgentError;
use ssh_agent_lib::proto::{PrivateKeyData, PublicCredential, SignRequest};
use ssh_key::private::{EcdsaKeypair, KeypairData, RsaKeypair};
use ssh_key::public::{EcdsaPublicKey, KeyData};
use ssh_key::{Certificate, HashAlg, PrivateKey, PublicKey, Signature};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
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

#[derive(Clone)]
pub enum Secret {
    Ssh(Arc<PrivateKey>),
    Pgp(Arc<PgpKey>),
}

/// What an OpenPGP key can do.
pub struct PgpKey {
    pub signer: Option<Signer>,
    pub opener: Option<Opener>,
    /// For the programs of `GnuPG`, which use the parts one by one.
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
}

/// A key could not be read again.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// Another passphrase may work.
    #[error("the passphrase is missing or wrong")]
    Passphrase,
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
            Ok(Secret::Ssh(Arc::new(key)))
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
    }
}

/// A yes of the user that still holds. It covers only what the question named.
pub struct Approved {
    pub purpose: Purpose,
    pub host: Option<String>,
    pub program: Option<String>,
    pub until: Deadline,
}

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
    /// Fingerprint for SSH, if this is an OpenPGP key's subkey that logs in.
    pub login: Option<String>,
    /// Whether it is here only because the settings say so, and was not used.
    pub offered: bool,
    /// `None` while the agent waits for the passphrase.
    pub secret: Option<Secret>,
    /// Without one, the whole key is forgotten when its time is over.
    pub source: Option<Source>,
    pub policy: Policy,
    pub expires: Option<Deadline>,
    pub approved: Vec<Approved>,
    /// Whether our own client added it, and so chose its limits.
    pub own: bool,
}

impl Held {
    pub fn pgp(
        name: String,
        fingerprint: String,
        key: PgpKey,
        parts: Vec<Part>,
        policy: Policy,
    ) -> Self {
        let id = fingerprint.clone().into_bytes();
        let secret = Some(Secret::Pgp(Arc::new(key)));
        let mut held = Self::new(id, name, fingerprint, "openpgp", secret, policy);
        held.openpgp = true;
        held.parts = parts;
        held.source = Some(Source::Store);
        held
    }

    /// The subkeys of this OpenPGP key that log in. They share its secret and
    /// its limits.
    pub fn logins(&self, key: &SecretKey) -> Result<Vec<Self>, ssh_key::Error> {
        let logins = usable_login_keys(key).into_iter().map(|login| {
            let algorithm = login.key.algorithm();
            let (name, id) = (self.name.clone(), self.fingerprint.clone());
            let secret = self.secret.clone();
            let policy = self.policy.clone();
            let blob = login.key.to_bytes()?;
            let mut held = Self::new(blob, name, id, algorithm.as_str(), secret, policy);
            held.login = Some(login.key.fingerprint(HashAlg::Sha256).to_string());
            held.source.clone_from(&self.source);
            held.expires = self.expires;
            Ok(held)
        });
        logins.collect()
    }

    pub fn ssh(name: String, key: Arc<PrivateKey>, policy: Policy) -> Result<Self, ssh_key::Error> {
        let id = key.public_key().to_bytes()?;
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let algorithm = key.algorithm().as_str().to_owned();
        let secret = Some(Secret::Ssh(key));
        Ok(Self::new(id, name, fingerprint, &algorithm, secret, policy))
    }

    /// A key that the agent only knows. It asks for the passphrase at the first
    /// use.
    pub fn offered(
        offer: Offer,
        store: &KeyStore,
        policy: Policy,
    ) -> Result<Vec<Self>, ssh_key::Error> {
        let mut keys = Self::waiting(offer, store, policy)?;
        for key in &mut keys {
            key.offered = true;
            key.expires = None;
        }
        Ok(keys)
    }

    fn waiting(
        offer: Offer,
        store: &KeyStore,
        policy: Policy,
    ) -> Result<Vec<Self>, ssh_key::Error> {
        match offer {
            Offer::OpenPgp { name, fingerprint } => {
                let id = fingerprint.clone().into_bytes();
                let secret = store.secret_key(&fingerprint).ok();
                let mut held = Self::new(id, name, fingerprint, "openpgp", None, policy);
                held.openpgp = true;
                held.source = Some(Source::Store);
                let mut logins = Vec::new();
                if let Some(secret) = secret {
                    held.parts = parts(&secret.to_public_key());
                    logins = held.logins(&secret)?;
                }
                Ok(std::iter::once(held).chain(logins).collect())
            }
            Offer::Ssh {
                name,
                file,
                public_key,
                certificate,
            } => {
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
        }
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
            login: self.login.clone(),
            offered: self.offered,
            secret: self.secret.clone(),
            source: self.source.clone(),
            policy: self.policy.clone(),
            expires: self.expires,
            approved: Vec::new(),
            own: self.own,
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
            login: None,
            offered: false,
            secret,
            source: None,
            expires: policy.lifetime.and_then(Deadline::after),
            policy,
            approved: Vec::new(),
            own: true,
        }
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
            self.expires = match (self.expires, old.expires) {
                (Some(new), Some(old)) if new.left() < old.left() => Some(new),
                (new, old) => old.or(new),
            };
        }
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
            waiting,
            signs_with: pgp.and_then(|key| Some(key.signer.as_ref()?.part())),
            opens: pgp.is_some_and(|key| key.opener.is_some()),
            logs_in_with: Vec::new(),
        }
    }
}

#[derive(Default)]
pub struct State {
    pub keys: Vec<Held>,
    pub locked: Option<SecretString>,
    /// Fingerprints of keys that the user removed, so they are not offered.
    removed: HashSet<String>,
}

impl State {
    pub fn clean(&mut self) {
        self.forget(|key| key.expires.is_some_and(|end| end.is_over()));
    }

    /// Erases the secrets of these keys. Those that can be read again stay
    /// known, and wait for their passphrase.
    pub fn forget(&mut self, which: impl Fn(&Held) -> bool) {
        self.keys.retain_mut(|key| {
            if !which(key) {
                return true;
            }
            key.secret = None;
            key.expires = None;
            key.approved.clear();
            key.source.is_some()
        });
    }

    /// Puts a secret that was read again into the key and its certificates.
    pub fn restore(&mut self, fingerprint: &str, secret: &Secret) {
        for key in &mut self.keys {
            if key.fingerprint == fingerprint && key.secret.is_none() {
                key.secret = Some(secret.clone());
                key.offered = false;
                key.expires = key.policy.lifetime.and_then(Deadline::after);
            }
        }
    }

    /// The keys for our own programs. A subkey that logs in is a part of its key.
    pub fn describe(&self) -> Vec<HeldKey> {
        let keys = self.keys.iter().filter(|key| key.login.is_none());
        keys.map(|key| {
            let logins = self.keys.iter().filter(|login| {
                key.openpgp && login.login.is_some() && login.fingerprint == key.fingerprint
            });
            HeldKey {
                logs_in_with: logins.filter_map(|login| login.login.clone()).collect(),
                ..key.describe()
            }
        })
        .collect()
    }

    pub fn add(&mut self, key: Held) {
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

    /// Brings the keys that wait for their first use up to date.
    pub fn offer(&mut self, offers: Vec<Held>) {
        let is_known = |key: &Held| offers.iter().any(|offer| offer.id == key.id);
        self.keys.retain(|key| !key.offered || is_known(key));
        for offer in offers {
            let is_here = self.keys.iter().any(|key| key.id == offer.id);
            if !is_here && !self.removed.contains(&offer.fingerprint) {
                self.keys.push(offer);
            }
        }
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

/// Security keys need a device, which this agent does not talk to.
pub fn can_sign(key: &PrivateKey) -> bool {
    !matches!(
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

pub fn sign_ssh(key: &PrivateKey, request: &SignRequest) -> Result<Signature, AgentError> {
    let result = match key.key_data() {
        KeypairData::Rsa(key) => {
            let hash = if request.flags & ssh_agent_lib::proto::signature::RSA_SHA2_512 != 0 {
                HashAlg::Sha512
            } else if request.flags & ssh_agent_lib::proto::signature::RSA_SHA2_256 != 0 {
                HashAlg::Sha256
            } else {
                // Would mean SHA-1, which is broken.
                return Err(AgentError::Failure);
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
