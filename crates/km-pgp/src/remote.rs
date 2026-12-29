//! Lets another program, such as an agent, use a secret key for us.
//!
//! Only a digest or an encrypted session key goes there, never the message.

use crate::PublicKey as Certificate;
use crate::message::{MessageError, Opener, Signer};
use pgp::composed::PlainSessionKey;
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::errors::Error;
use pgp::packet::{PubKeyInner, PublicKey};
use pgp::types::{
    Fingerprint, KeyDetails, KeyId, KeyVersion, Mpi, Password, PublicParams, SignatureBytes,
    SigningKey, Timestamp,
};
use std::fmt;
use zeroize::Zeroizing;

/// The bare numbers of a signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSignature {
    /// One or more numbers, depending on the algorithm.
    pub parts: Vec<Vec<u8>>,
    /// Whether this is a single string of bytes, as newer algorithms use it.
    pub native: bool,
}

impl From<SignatureBytes> for RawSignature {
    fn from(bytes: SignatureBytes) -> Self {
        match bytes {
            SignatureBytes::Mpis(numbers) => Self {
                parts: numbers.iter().map(|n| n.as_ref().to_vec()).collect(),
                native: false,
            },
            SignatureBytes::Native(bytes) => Self {
                parts: vec![bytes.to_vec()],
                native: true,
            },
        }
    }
}

impl From<RawSignature> for SignatureBytes {
    fn from(raw: RawSignature) -> Self {
        if raw.native {
            Self::Native(raw.parts.concat().into())
        } else {
            Self::Mpis(raw.parts.iter().map(|part| Mpi::from_slice(part)).collect())
        }
    }
}

/// The key that opens one message, and no other.
pub struct SessionKey {
    /// Version of the packet that it was in: 3 or 6.
    pub version: u8,
    /// Number of the cipher, which only version 3 names.
    pub cipher: u8,
    /// The secret.
    pub key: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionKey(version {})", self.version)
    }
}

impl From<PlainSessionKey> for SessionKey {
    fn from(key: PlainSessionKey) -> Self {
        let (version, cipher, key) = match &key {
            PlainSessionKey::V3_4 { sym_alg, key } => (3, (*sym_alg).into(), key),
            PlainSessionKey::V5 { key } => (5, 0, key),
            PlainSessionKey::V6 { key } => (6, 0, key),
        };
        Self {
            version,
            cipher,
            key: Zeroizing::new(key.as_ref().to_vec()),
        }
    }
}

impl From<SessionKey> for PlainSessionKey {
    fn from(from: SessionKey) -> Self {
        let key = from.key.into();
        match from.version {
            3 => Self::V3_4 {
                sym_alg: SymmetricKeyAlgorithm::from(from.cipher),
                key,
            },
            5 => Self::V5 { key },
            _ => Self::V6 { key },
        }
    }
}

/// The part of a key with this fingerprint, in the form of a primary key.
pub fn find_part(key: &Certificate, part: &str) -> Option<PublicKey> {
    if format!("{:X}", key.primary_key.fingerprint()) == part {
        return Some(key.primary_key.clone());
    }
    let subkey = key
        .public_subkeys
        .iter()
        .find(|subkey| format!("{:X}", subkey.key.fingerprint()) == part)?;
    let inner = PubKeyInner::new(
        subkey.key.version(),
        subkey.key.algorithm(),
        subkey.key.created_at(),
        None,
        subkey.key.public_params().clone(),
    );
    PublicKey::from_inner(inner.ok()?).ok()
}

/// Asks the other program to sign a digest. The first value is the number of
/// the hash algorithm.
pub type SignDigest = Box<dyn Fn(u8, &[u8]) -> Result<RawSignature, String> + Send + Sync>;

struct RemoteKey {
    public: PublicKey,
    sign: SignDigest,
}

impl fmt::Debug for RemoteKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RemoteKey({:X})", self.public.fingerprint())
    }
}

impl KeyDetails for RemoteKey {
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

impl SigningKey for RemoteKey {
    fn sign(
        &self,
        _: &Password,
        hash: HashAlgorithm,
        data: &[u8],
    ) -> Result<SignatureBytes, Error> {
        (self.sign)(hash.into(), data)
            .map(SignatureBytes::from)
            .map_err(Error::from)
    }

    fn hash_alg(&self) -> HashAlgorithm {
        HashAlgorithm::Sha512
    }
}

/// Prepares signing with a secret that another program holds. `part` is the
/// fingerprint of the part of `key` that signs.
///
/// # Errors
/// Fails when that part cannot sign now.
pub fn signer(key: &Certificate, part: &str, sign: SignDigest) -> Result<Signer, MessageError> {
    let public = find_part(key, part).ok_or(MessageError::Unrecognized("key"))?;
    Signer::outside(key, Box::new(RemoteKey { public, sign }))
}

/// Opens a message with the session key that another program returned.
#[must_use]
pub fn opener(key: SessionKey) -> Opener {
    Opener::session(key.into())
}
