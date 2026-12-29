//! The keys that the agent holds, with their limits.

use crate::policy::{Policy, Purpose};
use crate::protocol::{HeldKey, whole_seconds};
use km_pgp::message::Signer;
use secrecy::SecretString;
use signature::Signer as _;
use ssh_agent_lib::error::AgentError;
use ssh_agent_lib::proto::{PrivateKeyData, PublicCredential, SignRequest};
use ssh_key::private::{EcdsaKeypair, KeypairData, RsaKeypair};
use ssh_key::public::{EcdsaPublicKey, KeyData};
use ssh_key::{Certificate, HashAlg, PrivateKey, PublicKey, Signature};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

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
    Pgp(Arc<Signer>),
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
    pub secret: Secret,
    pub policy: Policy,
    pub expires: Option<Deadline>,
    pub approved: Vec<Approved>,
    /// Whether our own client added it, and so chose its limits.
    pub own: bool,
}

impl Held {
    pub fn pgp(name: String, fingerprint: String, signer: Signer, policy: Policy) -> Self {
        let id = fingerprint.clone().into_bytes();
        let secret = Secret::Pgp(Arc::new(signer));
        Self::new(id, name, fingerprint, secret, policy)
    }

    pub fn ssh(name: String, key: Arc<PrivateKey>, policy: Policy) -> Result<Self, ssh_key::Error> {
        let id = key.public_key().to_bytes()?;
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        Ok(Self::new(id, name, fingerprint, Secret::Ssh(key), policy))
    }

    /// The same key, but offered with a certificate.
    pub fn certified(&self, certificate: &Certificate) -> Result<Self, ssh_key::Error> {
        Ok(Self {
            id: certificate.to_bytes()?,
            name: self.name.clone(),
            fingerprint: self.fingerprint.clone(),
            certificate: Some(certificate.key_id().to_owned()),
            secret: self.secret.clone(),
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
        secret: Secret,
        policy: Policy,
    ) -> Self {
        Self {
            id,
            name,
            fingerprint,
            certificate: None,
            secret,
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
            self.expires = match (self.expires, old.expires) {
                (Some(new), Some(old)) if new.left() < old.left() => Some(new),
                (new, old) => old.or(new),
            };
        }
    }

    pub fn describe(&self) -> HeldKey {
        let (algorithm, openpgp) = match &self.secret {
            Secret::Ssh(key) => (key.algorithm().as_str().to_owned(), false),
            Secret::Pgp(_) => ("openpgp".to_owned(), true),
        };
        let mut policy = self.policy.clone();
        policy.lifetime = self.expires.map(|end| whole_seconds(end.left()));
        HeldKey {
            name: self.name.clone(),
            algorithm,
            fingerprint: self.fingerprint.clone(),
            openpgp,
            certificate: self.certificate.clone(),
            policy,
        }
    }
}

#[derive(Default)]
pub struct State {
    pub keys: Vec<Held>,
    pub locked: Option<SecretString>,
}

impl State {
    pub fn clean(&mut self) {
        self.keys
            .retain(|key| key.expires.is_none_or(|end| !end.is_over()));
    }

    pub fn add(&mut self, key: Held) {
        self.keys.retain(|old| old.id != key.id);
        self.keys.push(key);
    }

    /// Forgets the key together with its certificates. Returns whether it was
    /// there.
    pub fn remove(&mut self, fingerprint: &str) -> bool {
        let before = self.keys.len();
        self.keys.retain(|key| key.fingerprint != fingerprint);
        self.keys.len() != before
    }

    /// Adds a key from another program, which cannot lift limits.
    pub fn add_foreign(&mut self, mut key: Held) {
        // The key may be here with a certificate, without one, or both.
        for old in &self.keys {
            if old.fingerprint == key.fingerprint {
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
