//! Subkeys for authentication, which log in over SSH.
//!
//! SSH has formats of its own for keys and signatures, so such a subkey is
//! turned into an SSH key. That works with classical algorithms: the hybrid ones
//! of the two standards differ.

use crate::edit::SecretHalf as _;
use crate::info::{Status, inspect, now};
use crate::raw::{Numbers, RawKey, numbers};
use crate::remote::RawSignature;
use crate::{PublicKey, SecretKey};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::{ecdsa, eddsa_legacy};
use pgp::types::{KeyDetails, PlainSecretParams, PublicParams};
use ssh_key::encoding::Encode as _;
use ssh_key::private::{EcdsaKeypair, Ed25519Keypair, KeypairData, RsaKeypair, RsaPrivateKey};
use ssh_key::public::{EcdsaPublicKey, Ed25519PublicKey, KeyData, RsaPublicKey};
use ssh_key::{
    Algorithm, EcdsaCurve, HashAlg, Mpint, PrivateKey, PublicKey as SshPublicKey, Signature,
};
use zeroize::Zeroizing;

/// A subkey that logs in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginKey {
    /// Fingerprint of the subkey.
    pub part: String,
    /// How SSH sees it.
    pub key: SshPublicKey,
}

/// A positive number. Only its first bit tells it from a negative one.
fn number(bytes: &[u8]) -> Option<Mpint> {
    let start = bytes.iter().position(|byte| *byte != 0)?;
    let bytes = Zeroizing::new([&[0], bytes.get(start..)?].concat());
    let is_marked = bytes.get(1).is_some_and(|byte| byte & 0x80 != 0);
    Mpint::from_bytes(bytes.get(usize::from(!is_marked)..)?).ok()
}

fn public(params: &PublicParams) -> Option<KeyData> {
    if let PublicParams::Ed25519(params) = params {
        return Some(Ed25519PublicKey(params.key.to_bytes()).into());
    }
    match numbers(params)? {
        Numbers::Rsa { n, e } => Some(RsaPublicKey::new(number(&e)?, number(&n)?).ok()?.into()),
        Numbers::Ecc { q, .. } => match params {
            PublicParams::EdDSALegacy(_) => {
                let q: [u8; 32] = q.strip_prefix(&[0x40])?.try_into().ok()?;
                Some(Ed25519PublicKey(q).into())
            }
            // Curves that SSH does not have are refused.
            PublicParams::ECDSA(params) if params.curve().name().starts_with("NIST") => {
                Some(EcdsaPublicKey::from_sec1_bytes(&q).ok()?.into())
            }
            _ => None,
        },
        // SSH has given these up.
        Numbers::Dsa { .. } | Numbers::Elgamal { .. } => None,
    }
}

fn pair(params: &PublicParams, secret: &PlainSecretParams) -> Option<KeypairData> {
    let pair = match (public(params)?, secret) {
        (KeyData::Ed25519(_), PlainSecretParams::Ed25519(key)) => {
            Ed25519Keypair::from_seed(key.as_bytes()).into()
        }
        (
            KeyData::Ed25519(_),
            PlainSecretParams::EdDSALegacy(eddsa_legacy::SecretKey::Ed25519(key)),
        ) => Ed25519Keypair::from_seed(key.as_bytes()).into(),
        (KeyData::Rsa(public), PlainSecretParams::RSA(key)) => {
            let (d, p, q, u) = key.to_bytes().ok()?;
            let [d, p, q, u] = [d, p, q, u].map(Zeroizing::new);
            let [d, p, q, u] = [number(&d)?, number(&p)?, number(&q)?, number(&u)?];
            // OpenPGP keeps the inverse of p, and SSH that of q.
            let private = RsaPrivateKey::new(d, u, q, p).ok()?;
            RsaKeypair::new(public, private).ok()?.into()
        }
        (KeyData::Ecdsa(public), PlainSecretParams::ECDSA(key)) => match (public, key) {
            (EcdsaPublicKey::NistP256(public), ecdsa::SecretKey::P256(key)) => {
                let private = key.clone().into();
                EcdsaKeypair::NistP256 { public, private }.into()
            }
            (EcdsaPublicKey::NistP384(public), ecdsa::SecretKey::P384(key)) => {
                let private = key.clone().into();
                EcdsaKeypair::NistP384 { public, private }.into()
            }
            (EcdsaPublicKey::NistP521(public), ecdsa::SecretKey::P521(key)) => {
                let private = key.clone().into();
                EcdsaKeypair::NistP521 { public, private }.into()
            }
            _ => return None,
        },
        _ => return None,
    };
    Some(pair)
}

/// The subkeys that may log in now. None if the whole key is no longer valid.
pub fn login_keys(key: &PublicKey) -> Vec<LoginKey> {
    let Some(info) = inspect(key).filter(|info| info.status(now()) == Status::Valid) else {
        return Vec::new();
    };
    let is_usable = |part: &str| {
        info.subkeys.iter().any(|subkey| {
            subkey.fingerprint == part
                && subkey.authenticates
                && !subkey.revoked
                && subkey.expires.is_none_or(|time| time > now())
        })
    };
    key.public_subkeys
        .iter()
        .map(|subkey| (format!("{:X}", subkey.key.fingerprint()), &subkey.key))
        .filter(|(part, _)| is_usable(part))
        .filter_map(|(part, key)| {
            let key = SshPublicKey::new(public(key.public_params())?, info.name());
            Some(LoginKey { part, key })
        })
        .collect()
}

/// Like [`login_keys`], but only those whose secret is here, and not on a card.
pub fn usable_login_keys(key: &SecretKey) -> Vec<LoginKey> {
    let mut logins = login_keys(&key.to_public_key());
    logins.retain(|login| {
        let mut subkeys = key.secret_subkeys.iter().map(|subkey| &subkey.key);
        subkeys.any(|key| key.is_here() && format!("{:X}", key.fingerprint()) == login.part)
    });
    logins
}

impl LoginKey {
    /// What another program has to sign so that the subkey logs in: the number of
    /// the hash algorithm, and the digest. Ed25519 signs the data itself. For
    /// RSA, `long` chooses the longer digest.
    #[must_use]
    pub fn digest(&self, data: &[u8], long: bool) -> Option<(u8, Vec<u8>)> {
        let bits = match self.key.algorithm() {
            Algorithm::Ed25519 => return Some((HashAlgorithm::Sha512.into(), data.to_vec())),
            Algorithm::Rsa { .. } if long => 512,
            Algorithm::Rsa { .. } => 256,
            Algorithm::Ecdsa { curve } => match curve {
                EcdsaCurve::NistP256 => 256,
                EcdsaCurve::NistP384 => 384,
                EcdsaCurve::NistP521 => 512,
            },
            _ => return None,
        };
        let hash = match bits {
            256 => HashAlgorithm::Sha256,
            384 => HashAlgorithm::Sha384,
            _ => HashAlgorithm::Sha512,
        };
        Some((hash.into(), hash.digest(data).ok()?))
    }

    /// Turns the numbers that the other program returned into a signature. `hash`
    /// comes from [`Self::digest`].
    #[must_use]
    pub fn signature(&self, hash: u8, raw: &RawSignature) -> Option<Signature> {
        // Numbers have no zeros in front, but these parts have a fixed length.
        let whole = |part: &[u8], length: usize| {
            let mut whole = vec![0; length.checked_sub(part.len())?];
            whole.extend_from_slice(part);
            Some(whole)
        };
        let (algorithm, bytes) = match (self.key.key_data(), &raw.parts[..]) {
            (KeyData::Ed25519(_), [r, s]) => {
                (Algorithm::Ed25519, [whole(r, 32)?, whole(s, 32)?].concat())
            }
            (KeyData::Rsa(key), [s]) => {
                let hash = match HashAlgorithm::from(hash) {
                    HashAlgorithm::Sha256 => HashAlg::Sha256,
                    _ => HashAlg::Sha512,
                };
                let modulus = key.n().as_bytes();
                let length = modulus.strip_prefix(&[0]).unwrap_or(modulus).len();
                (Algorithm::Rsa { hash: Some(hash) }, whole(s, length)?)
            }
            (KeyData::Ecdsa(key), [r, s]) => {
                let mut bytes = Vec::new();
                for part in [r, s] {
                    number(part)?.encode(&mut bytes).ok()?;
                }
                let curve = key.curve();
                (Algorithm::Ecdsa { curve }, bytes)
            }
            _ => return None,
        };
        Signature::new(algorithm, bytes).ok()
    }
}

impl RawKey {
    /// The SSH key of a subkey. `None` if its secret is not here, or SSH has no
    /// such kind of key.
    #[must_use]
    pub fn login_key(&self, login: &LoginKey) -> Option<PrivateKey> {
        let work = |params: &PublicParams, secret: &PlainSecretParams| Ok(pair(params, secret));
        let mut subkeys = self.key.secret_subkeys.iter().map(|subkey| &subkey.key);
        let subkey = subkeys
            .find(|key| key.is_here() && format!("{:X}", key.fingerprint()) == login.part)?;
        let pair = subkey.unlock(&self.password, work).ok()?.ok()??;
        let key = PrivateKey::new(pair, login.key.comment().clone()).ok()?;
        (key.public_key().key_data() == login.key.key_data()).then_some(key)
    }
}
