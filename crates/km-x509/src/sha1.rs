//! Signatures with SHA-1, which others can forge.
//!
//! They are refused everywhere. Only a check that the user started can accept
//! them once, because somebody has to say so for every check.

use aws_lc_rs::signature::{
    ECDSA_P256_SHA1_ASN1, ECDSA_P521_SHA1_ASN1, RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
    UnparsedPublicKey, VerificationAlgorithm,
};
use rustls::pki_types::{
    AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id,
};
use x509_parser::x509::{self, SubjectPublicKeyInfo};

/// Whether signatures with SHA-1 count.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Sha1 {
    /// They prove nothing.
    #[default]
    Refused,
    /// The user accepts them for one check.
    AllowedOnce,
}

impl Sha1 {
    /// Whether the user accepts them.
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::AllowedOnce)
    }
}

/// How SHA-1 mattered for a result.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Found {
    /// The result does not depend on it.
    #[default]
    Nothing,
    /// The result would be better if SHA-1 were accepted.
    Refused,
    /// The result relies on it.
    Accepted,
}

/// Signature algorithms with SHA-1, for RSA in both spellings and for ECDSA.
const IDENTIFIERS: [&str; 3] = ["1.2.840.113549.1.1.5", "1.3.14.3.2.29", "1.2.840.10045.4.1"];

/// Whether this is the number of a signature algorithm with SHA-1.
pub(crate) fn is_sha1(id: &str) -> bool {
    IDENTIFIERS.contains(&id)
}

/// Checks signatures with SHA-1, which the other libraries here do not know.
#[derive(Debug)]
struct Legacy {
    key: AlgorithmIdentifier,
    signature: AlgorithmIdentifier,
    algorithm: &'static dyn VerificationAlgorithm,
}

impl SignatureVerificationAlgorithm for Legacy {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        UnparsedPublicKey::new(self.algorithm, public_key)
            .verify(message, signature)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.key
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature
    }
}

const RSA_SHA1: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05, 0x05, 0x00,
]);
/// Another number for the same, which old programs from Microsoft use.
const RSA_SHA1_OLD: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1D, 0x05, 0x00]);
const ECDSA_SHA1: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01]);

/// RSA with SHA-1.
pub(crate) static RSA: &dyn SignatureVerificationAlgorithm = &Legacy {
    key: alg_id::RSA_ENCRYPTION,
    signature: RSA_SHA1,
    algorithm: &RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
};

/// All algorithms with SHA-1. The library has none for the curve P-384.
pub(crate) static ALL: &[&dyn SignatureVerificationAlgorithm] = &[
    RSA,
    &Legacy {
        key: alg_id::RSA_ENCRYPTION,
        signature: RSA_SHA1_OLD,
        algorithm: &RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
    },
    &Legacy {
        key: alg_id::ECDSA_P256,
        signature: ECDSA_SHA1,
        algorithm: &ECDSA_P256_SHA1_ASN1,
    },
    &Legacy {
        key: alg_id::ECDSA_P521,
        signature: ECDSA_SHA1,
        algorithm: &ECDSA_P521_SHA1_ASN1,
    },
];

/// The algorithm for a signature with SHA-1 by this key.
pub(crate) fn find(
    key: &SubjectPublicKeyInfo<'_>,
    signature: &x509::AlgorithmIdentifier<'_>,
) -> Option<&'static dyn SignatureVerificationAlgorithm> {
    let curve = key.algorithm.parameters.as_ref();
    let curve = curve.and_then(|parameters| parameters.as_oid().ok());
    let curve = curve.map(|curve| curve.to_id_string());
    let key = key.algorithm.algorithm.to_id_string();
    let index = match (
        signature.algorithm.to_id_string().as_str(),
        key.as_str(),
        curve.as_deref(),
    ) {
        ("1.2.840.113549.1.1.5", "1.2.840.113549.1.1.1", _) => 0,
        ("1.3.14.3.2.29", "1.2.840.113549.1.1.1", _) => 1,
        ("1.2.840.10045.4.1", "1.2.840.10045.2.1", Some("1.2.840.10045.3.1.7")) => 2,
        ("1.2.840.10045.4.1", "1.2.840.10045.2.1", Some("1.3.132.0.35")) => 3,
        _ => return None,
    };
    ALL.get(index).copied()
}

/// The algorithms that count, depending on what the user accepts.
pub(crate) fn algorithms(sha1: Sha1) -> Vec<&'static dyn SignatureVerificationAlgorithm> {
    let mut all = webpki::ALL_VERIFICATION_ALGS.to_vec();
    if sha1.is_allowed() {
        all.extend_from_slice(ALL);
    }
    all
}
