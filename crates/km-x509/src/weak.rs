//! Signatures that others may be able to forge: those with SHA-1, and those by
//! RSA keys that are too short.
//!
//! They are refused everywhere. Only a check that the user started can accept
//! them once, because somebody has to say so for every check.

use crate::cms::Hash;
use crate::inspect::{SAFE_RSA, modulus_bits};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA1_ASN1, ECDSA_P521_SHA1_ASN1, RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512,
    UnparsedPublicKey, VerificationAlgorithm,
};
use der::Decode;
use p384::ecdsa::signature::hazmat::PrehashVerifier;
use p384::ecdsa::{Signature, VerifyingKey};
use rsa::pkcs1::{DecodeRsaPublicKey, RsaPublicKeyRef};
use rustls::pki_types::{
    AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id,
};
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};
use x509_parser::x509::{self, SubjectPublicKeyInfo};

/// Reasons why others may be able to forge a signature. Also says which of them
/// the user accepts for one check.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Weak {
    /// It uses SHA-1.
    pub sha1: bool,
    /// It was made with an RSA key of 1024 to 2047 bits.
    pub short_rsa: bool,
}

impl Weak {
    /// No reason. This is what counts unless the user said something else.
    pub const NONE: Self = Self::new(false, false);
    /// Only SHA-1.
    pub const SHA1: Self = Self::new(true, false);
    /// Only a short RSA key.
    pub const SHORT_RSA: Self = Self::new(false, true);
    /// SHA-1 and a short RSA key.
    pub const BOTH: Self = Self::new(true, true);

    /// Everything that can be asked of the user, with the least first.
    pub(crate) const CHOICES: [Self; 3] = [Self::SHA1, Self::SHORT_RSA, Self::BOTH];

    /// Combines the two reasons.
    #[must_use]
    pub const fn new(sha1: bool, short_rsa: bool) -> Self {
        Self { sha1, short_rsa }
    }

    /// Whether there is no reason.
    #[must_use]
    pub const fn is_none(self) -> bool {
        !self.sha1 && !self.short_rsa
    }

    /// What is left without the reasons that the user accepts.
    #[must_use]
    pub const fn without(self, accepted: Self) -> Self {
        Self::new(
            self.sha1 && !accepted.sha1,
            self.short_rsa && !accepted.short_rsa,
        )
    }

    /// The reasons of both.
    #[must_use]
    pub const fn and(self, other: Self) -> Self {
        Self::new(self.sha1 || other.sha1, self.short_rsa || other.short_rsa)
    }

    /// Whether the user accepts all these reasons.
    pub(crate) const fn is_covered_by(self, accepted: Self) -> bool {
        self.without(accepted).is_none()
    }
}

/// How weak signatures mattered for a result.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Found {
    /// The result does not depend on them.
    #[default]
    Nothing,
    /// The result would be better if they were accepted.
    Refused(Weak),
    /// The result relies on them.
    Accepted(Weak),
}

/// Signature algorithms with SHA-1, for RSA in both spellings and for ECDSA.
const IDENTIFIERS: [&str; 3] = ["1.2.840.113549.1.1.5", "1.3.14.3.2.29", "1.2.840.10045.4.1"];

/// Whether this is the number of a signature algorithm with SHA-1.
pub(crate) fn is_sha1(id: &str) -> bool {
    IDENTIFIERS.contains(&id)
}

/// ECDSA with SHA-1, which the other libraries here do not know.
#[derive(Debug)]
struct Ecdsa {
    key: AlgorithmIdentifier,
    /// `None` for the curve P-384, for which the usual library has no such
    /// algorithm.
    algorithm: Option<&'static dyn VerificationAlgorithm>,
}

/// Checks ECDSA on the curve P-384 with SHA-1.
fn verify_p384(key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
    let key = VerifyingKey::from_sec1_bytes(key).map_err(|_| InvalidSignature)?;
    let signature = Signature::from_der(signature).map_err(|_| InvalidSignature)?;
    // The library wants a longer hash. ECDSA uses it as a number, which zeros in
    // front do not change.
    let mut number = [0; 48];
    let hash = Hash::Sha1.digest(message);
    number[48 - hash.as_ref().len()..].copy_from_slice(hash.as_ref());
    key.verify_prehash(&number, &signature)
        .map_err(|_| InvalidSignature)
}

impl SignatureVerificationAlgorithm for Ecdsa {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        match self.algorithm {
            Some(algorithm) => UnparsedPublicKey::new(algorithm, public_key)
                .verify(message, signature)
                .map_err(|_| InvalidSignature),
            None => verify_p384(public_key, message, signature),
        }
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.key
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        ECDSA_SHA1
    }
}

/// RSA with the padding of PKCS#1 v1.5.
#[derive(Debug)]
struct Rsa {
    signature: AlgorithmIdentifier,
    hash: Hash,
    /// Whether keys of 1024 to 2047 bits count too.
    short: bool,
}

/// Checks a signature by a key that is too short for the usual library. This one
/// refuses keys with fewer than 1024 bits.
fn verify_short(
    key: &[u8],
    hash: Hash,
    message: &[u8],
    signature: &[u8],
) -> Result<(), InvalidSignature> {
    let key = rsa::PublicKey::from_pkcs1_der(key).map_err(|_| InvalidSignature)?;
    match hash {
        Hash::Sha1 => key.pkcs1v15_verify::<Sha1>(message, signature),
        Hash::Sha256 => key.pkcs1v15_verify::<Sha256>(message, signature),
        Hash::Sha384 => key.pkcs1v15_verify::<Sha384>(message, signature),
        Hash::Sha512 => key.pkcs1v15_verify::<Sha512>(message, signature),
    }
    .map_err(|_| InvalidSignature)
}

impl SignatureVerificationAlgorithm for Rsa {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let parsed = RsaPublicKeyRef::from_der(public_key).map_err(|_| InvalidSignature)?;
        if modulus_bits(parsed.modulus.as_bytes()) < SAFE_RSA {
            return if self.short {
                verify_short(public_key, self.hash, message, signature)
            } else {
                Err(InvalidSignature)
            };
        }
        let algorithm: &'static dyn VerificationAlgorithm = match self.hash {
            Hash::Sha1 => &RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
            Hash::Sha256 => &RSA_PKCS1_2048_8192_SHA256,
            Hash::Sha384 => &RSA_PKCS1_2048_8192_SHA384,
            Hash::Sha512 => &RSA_PKCS1_2048_8192_SHA512,
        };
        UnparsedPublicKey::new(algorithm, public_key)
            .verify(message, signature)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_ENCRYPTION
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature
    }
}

const ECDSA_SHA1: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01]);
const RSA_SHA1: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05, 0x05, 0x00,
]);
/// Another number for the same, which old programs from Microsoft use.
const RSA_SHA1_OLD: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1D, 0x05, 0x00]);
// Some programs leave out the empty parameters, which is wrong but common.
const RSA_SHA256_BARE: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B,
]);
const RSA_SHA384_BARE: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C,
]);
const RSA_SHA512_BARE: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D,
]);

/// RSA with SHA-1.
static LONG_SHA1: [Rsa; 2] = [
    Rsa {
        short: false,
        ..any_rsa(RSA_SHA1, Hash::Sha1)
    },
    Rsa {
        short: false,
        ..any_rsa(RSA_SHA1_OLD, Hash::Sha1)
    },
];
/// The same, also for short keys.
static ANY_SHA1: [Rsa; 2] = [
    any_rsa(RSA_SHA1, Hash::Sha1),
    any_rsa(RSA_SHA1_OLD, Hash::Sha1),
];
/// RSA with SHA-2, also for short keys.
static ANY_SHA2: [Rsa; 6] = [
    any_rsa(alg_id::RSA_PKCS1_SHA256, Hash::Sha256),
    any_rsa(alg_id::RSA_PKCS1_SHA384, Hash::Sha384),
    any_rsa(alg_id::RSA_PKCS1_SHA512, Hash::Sha512),
    any_rsa(RSA_SHA256_BARE, Hash::Sha256),
    any_rsa(RSA_SHA384_BARE, Hash::Sha384),
    any_rsa(RSA_SHA512_BARE, Hash::Sha512),
];
static ECDSA: [Ecdsa; 3] = [
    Ecdsa {
        key: alg_id::ECDSA_P256,
        algorithm: Some(&ECDSA_P256_SHA1_ASN1),
    },
    Ecdsa {
        key: alg_id::ECDSA_P384,
        algorithm: None,
    },
    Ecdsa {
        key: alg_id::ECDSA_P521,
        algorithm: Some(&ECDSA_P521_SHA1_ASN1),
    },
];

const fn any_rsa(signature: AlgorithmIdentifier, hash: Hash) -> Rsa {
    Rsa {
        signature,
        hash,
        short: true,
    }
}

/// RSA with this hash function, for keys of every length that anyone may accept.
pub(crate) fn any_length(hash: Hash) -> &'static dyn SignatureVerificationAlgorithm {
    match hash {
        Hash::Sha1 => &ANY_SHA1[0],
        Hash::Sha256 => &ANY_SHA2[0],
        Hash::Sha384 => &ANY_SHA2[1],
        Hash::Sha512 => &ANY_SHA2[2],
    }
}

/// The algorithm for a signature with SHA-1 or by a short RSA key.
pub(crate) fn find(
    key: &SubjectPublicKeyInfo<'_>,
    signature: &x509::AlgorithmIdentifier<'_>,
) -> Option<&'static dyn SignatureVerificationAlgorithm> {
    let curve = key.algorithm.parameters.as_ref();
    let curve = curve.and_then(|parameters| parameters.as_oid().ok());
    let curve = curve.map(|curve| curve.to_id_string());
    let key = key.algorithm.algorithm.to_id_string();
    let signature = signature.algorithm.to_id_string();
    Some(match (key.as_str(), signature.as_str(), curve.as_deref()) {
        ("1.2.840.113549.1.1.1", "1.2.840.113549.1.1.5" | "1.3.14.3.2.29", _) => {
            any_length(Hash::Sha1)
        }
        ("1.2.840.113549.1.1.1", "1.2.840.113549.1.1.11", _) => any_length(Hash::Sha256),
        ("1.2.840.113549.1.1.1", "1.2.840.113549.1.1.12", _) => any_length(Hash::Sha384),
        ("1.2.840.113549.1.1.1", "1.2.840.113549.1.1.13", _) => any_length(Hash::Sha512),
        ("1.2.840.10045.2.1", "1.2.840.10045.4.1", Some("1.2.840.10045.3.1.7")) => &ECDSA[0],
        ("1.2.840.10045.2.1", "1.2.840.10045.4.1", Some("1.3.132.0.34")) => &ECDSA[1],
        ("1.2.840.10045.2.1", "1.2.840.10045.4.1", Some("1.3.132.0.35")) => &ECDSA[2],
        _ => return None,
    })
}

fn each<T: SignatureVerificationAlgorithm>(
    list: &'static [T],
) -> impl Iterator<Item = &'static dyn SignatureVerificationAlgorithm> {
    list.iter()
        .map(|algorithm| algorithm as &'static dyn SignatureVerificationAlgorithm)
}

/// The algorithms that count, depending on what the user accepts.
pub(crate) fn algorithms(accepted: Weak) -> Vec<&'static dyn SignatureVerificationAlgorithm> {
    let mut all = Vec::new();
    if accepted.short_rsa {
        // These come before the usual ones, because only the first algorithm that
        // fits a signature is tried.
        all.extend(each(&ANY_SHA2));
    }
    all.extend_from_slice(webpki::ALL_VERIFICATION_ALGS);
    if accepted.sha1 {
        all.extend(each(if accepted.short_rsa {
            &ANY_SHA1
        } else {
            &LONG_SHA1
        }));
        all.extend(each(&ECDSA));
    }
    all
}
