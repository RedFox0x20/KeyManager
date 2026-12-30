//! Private keys that sign, and checking single signatures.

use super::CmsError;
use crate::chain::{Certificate, ChainError};
use crate::text::one_line;
use crate::weak::{self, Weak};
use aws_lc_rs::digest::{self, SHA1_FOR_LEGACY_USE_ONLY, SHA256, SHA384, SHA512, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeyPair as RsaKeyPair;
use aws_lc_rs::signature::{
    self as sig, EcdsaKeyPair, EcdsaSigningAlgorithm, KeyPair, PqdsaKeyPair, PqdsaSigningAlgorithm,
};
use der::asn1::{Null, ObjectIdentifier};
use der::{Any, Decode, Encode};
use pkcs8::PrivateKeyInfoRef;
use rustls::pki_types::{CertificateDer, SignatureVerificationAlgorithm};
use webpki::EndEntityCert;
use x509_cert::spki::AlgorithmIdentifierOwned;

const fn oid(text: &str) -> ObjectIdentifier {
    ObjectIdentifier::new_unwrap(text)
}

pub const EC: ObjectIdentifier = oid("1.2.840.10045.2.1");
pub const P256: ObjectIdentifier = oid("1.2.840.10045.3.1.7");
pub const P384: ObjectIdentifier = oid("1.3.132.0.34");
pub const RSA: ObjectIdentifier = oid("1.2.840.113549.1.1.1");
const RSA_SHA256: ObjectIdentifier = oid("1.2.840.113549.1.1.11");
const ECDSA_SHA256: ObjectIdentifier = oid("1.2.840.10045.4.3.2");
const ECDSA_SHA384: ObjectIdentifier = oid("1.2.840.10045.4.3.3");
const ML_DSA_44: ObjectIdentifier = oid("2.16.840.1.101.3.4.3.17");
const ML_DSA_65: ObjectIdentifier = oid("2.16.840.1.101.3.4.3.18");
const ML_DSA_87: ObjectIdentifier = oid("2.16.840.1.101.3.4.3.19");

/// Functions that shorten the contents before they are signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    /// Only for old signatures that the user accepts.
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub const fn oid(self) -> ObjectIdentifier {
        match self {
            Self::Sha1 => oid("1.3.14.3.2.26"),
            Self::Sha256 => oid("2.16.840.1.101.3.4.2.1"),
            Self::Sha384 => oid("2.16.840.1.101.3.4.2.2"),
            Self::Sha512 => oid("2.16.840.1.101.3.4.2.3"),
        }
    }

    /// Like [`Self::from_oid`], but also knows SHA-1. The caller has to ask
    /// whether the user accepts that.
    pub fn from_old_oid(oid: ObjectIdentifier) -> Result<Self, CmsError> {
        if oid == Self::Sha1.oid() {
            return Ok(Self::Sha1);
        }
        Self::from_oid(oid)
    }

    pub fn from_oid(oid: ObjectIdentifier) -> Result<Self, CmsError> {
        [Self::Sha256, Self::Sha384, Self::Sha512]
            .into_iter()
            .find(|hash| hash.oid() == oid)
            .ok_or_else(|| {
                CmsError::Unsupported(match oid.to_string().as_str() {
                    "1.3.14.3.2.26" => "SHA-1, which is no longer secure".to_owned(),
                    "1.2.840.113549.2.5" => "MD5, which anyone can forge".to_owned(),
                    other => format!("the hash function {other}"),
                })
            })
    }

    pub fn digest(self, data: &[u8]) -> digest::Digest {
        let algorithm = match self {
            Self::Sha1 => &SHA1_FOR_LEGACY_USE_ONLY,
            Self::Sha256 => &SHA256,
            Self::Sha384 => &SHA384,
            Self::Sha512 => &SHA512,
        };
        digest(algorithm, data)
    }

    /// Name for the header of a signed mail.
    pub const fn mail_name(self) -> &'static str {
        match self {
            Self::Sha1 => "sha-1",
            Self::Sha256 => "sha-256",
            Self::Sha384 => "sha-384",
            Self::Sha512 => "sha-512",
        }
    }

    /// Number that OpenPGP gives this function, which `gpgsm` reports.
    pub const fn gpg_number(self) -> u8 {
        match self {
            Self::Sha1 => 2,
            Self::Sha256 => 8,
            Self::Sha384 => 9,
            Self::Sha512 => 10,
        }
    }
}

enum Private {
    MlDsa(PqdsaKeyPair, ObjectIdentifier),
    Ecdsa(EcdsaKeyPair, Hash),
    Rsa(RsaKeyPair),
}

/// A certificate with its private key, ready to sign.
pub struct Signer {
    certificate: Certificate,
    issuers: Vec<Certificate>,
    private: Private,
}

/// The public key of a certificate as it is in there.
pub fn public_key(
    certificate: &Certificate,
) -> Result<(AlgorithmIdentifierOwned, Vec<u8>), CmsError> {
    let parsed = parse(certificate)?;
    let info = parsed.tbs_certificate().subject_public_key_info();
    let key = info.subject_public_key.as_bytes();
    let key = key.ok_or(ChainError::Certificate)?.to_vec();
    Ok((info.algorithm.clone(), key))
}

/// The certificate in the form that messages need.
pub fn parse(certificate: &Certificate) -> Result<x509_cert::Certificate, CmsError> {
    x509_cert::Certificate::from_der(certificate.der()).map_err(|_| ChainError::Certificate.into())
}

/// The curve that the parameters of a key name.
pub fn curve(parameters: Option<&Any>) -> Option<ObjectIdentifier> {
    parameters?.decode_as().ok()
}

/// Checks that the key in a certificate is good enough for something new.
///
/// # Errors
/// Fails when it is an RSA key that is too short. Such a key can only open old
/// messages.
pub fn check_strength(certificate: &Certificate) -> Result<(), CmsError> {
    match certificate.short_rsa_bits() {
        Some(bits) => Err(CmsError::ShortKey {
            name: one_line(&certificate.name),
            bits,
        }),
        None => Ok(()),
    }
}

fn load(key: &[u8]) -> Result<Private, CmsError> {
    let info =
        PrivateKeyInfoRef::try_from(key).map_err(|error| CmsError::Key(error.to_string()))?;
    let rejected = |error: aws_lc_rs::error::KeyRejected| CmsError::Key(error.to_string());
    let ml_dsa = |algorithm: &'static PqdsaSigningAlgorithm| {
        let pair = PqdsaKeyPair::from_pkcs8(algorithm, key).map_err(rejected)?;
        Ok(Private::MlDsa(pair, info.algorithm.oid))
    };
    let ecdsa = |algorithm: &'static EcdsaSigningAlgorithm, hash| {
        let pair = EcdsaKeyPair::from_pkcs8(algorithm, key).map_err(rejected)?;
        Ok(Private::Ecdsa(pair, hash))
    };
    match info.algorithm.oid {
        ML_DSA_44 => ml_dsa(&sig::ML_DSA_44_SIGNING),
        ML_DSA_65 => ml_dsa(&sig::ML_DSA_65_SIGNING),
        ML_DSA_87 => ml_dsa(&sig::ML_DSA_87_SIGNING),
        EC => match info.algorithm.parameters.and_then(|p| p.decode_as().ok()) {
            Some(P256) => ecdsa(&sig::ECDSA_P256_SHA256_ASN1_SIGNING, Hash::Sha256),
            Some(P384) => ecdsa(&sig::ECDSA_P384_SHA384_ASN1_SIGNING, Hash::Sha384),
            _ => Err(CmsError::Key("only the curves P-256 and P-384 work".into())),
        },
        RSA => RsaKeyPair::from_pkcs8(key)
            .map(Private::Rsa)
            .map_err(rejected),
        _ => Err(CmsError::Key(
            "only ML-DSA, ECDSA and RSA keys can sign".into(),
        )),
    }
}

impl Signer {
    /// Uses a certificate, followed by those of its issuers, and its private
    /// key in PKCS#8 form.
    ///
    /// # Errors
    /// Fails when the key cannot sign, is too short or belongs to another
    /// certificate.
    pub fn new(chain: &str, key: &[u8]) -> Result<Self, CmsError> {
        let mut issuers = Certificate::read_all(chain.as_bytes())?;
        let certificate = issuers.remove(0);
        check_strength(&certificate)?;
        let private = load(key)?;
        let own = match &private {
            Private::MlDsa(pair, _) => pair.public_key().as_ref(),
            Private::Ecdsa(pair, _) => pair.public_key().as_ref(),
            Private::Rsa(pair) => pair.public_key().as_ref(),
        };
        if own != public_key(&certificate)?.1 {
            return Err(CmsError::WrongKey(one_line(&certificate.name)));
        }
        Ok(Self {
            certificate,
            issuers,
            private,
        })
    }

    /// The certificate that others see.
    #[must_use]
    pub const fn certificate(&self) -> &Certificate {
        &self.certificate
    }

    /// Name of the hash function, for [`super::mail::write_signed`].
    #[must_use]
    pub const fn mail_hash(&self) -> &'static str {
        self.hash().mail_name()
    }

    /// Number of the hash function in the messages of `gpgsm`.
    #[must_use]
    pub const fn gpg_hash(&self) -> u8 {
        self.hash().gpg_number()
    }

    pub(super) fn issuers(&self) -> &[Certificate] {
        &self.issuers
    }

    pub(super) const fn hash(&self) -> Hash {
        match &self.private {
            // RFC 9882 recommends it for every size of ML-DSA.
            Private::MlDsa(..) => Hash::Sha512,
            Private::Ecdsa(_, hash) => *hash,
            Private::Rsa(_) => Hash::Sha256,
        }
    }

    pub(super) fn algorithm(&self) -> AlgorithmIdentifierOwned {
        let (oid, parameters) = match &self.private {
            Private::MlDsa(_, oid) => (*oid, None),
            Private::Ecdsa(_, Hash::Sha256) => (ECDSA_SHA256, None),
            Private::Ecdsa(..) => (ECDSA_SHA384, None),
            Private::Rsa(_) => (RSA_SHA256, Some(Null.into())),
        };
        AlgorithmIdentifierOwned { oid, parameters }
    }

    pub(super) fn sign(&self, data: &[u8]) -> Result<Vec<u8>, CmsError> {
        let failed = |_| CmsError::Failed("sign");
        let random = SystemRandom::new();
        match &self.private {
            Private::MlDsa(pair, _) => {
                let mut signature = vec![0; pair.algorithm().signature_len()];
                let length = pair.sign(data, &mut signature).map_err(failed)?;
                signature.truncate(length);
                Ok(signature)
            }
            Private::Ecdsa(pair, _) => {
                Ok(pair.sign(&random, data).map_err(failed)?.as_ref().to_vec())
            }
            Private::Rsa(pair) => {
                let mut signature = vec![0; pair.public_modulus_len()];
                pair.sign(&sig::RSA_PKCS1_SHA256, &random, data, &mut signature)
                    .map_err(failed)?;
                Ok(signature)
            }
        }
    }
}

/// Whether a signature algorithm uses SHA-1.
pub fn uses_sha1(algorithm: &AlgorithmIdentifierOwned) -> bool {
    weak::is_sha1(&algorithm.oid.to_string())
}

/// Checks a signature over `data`. Returns whether it is right. The caller has
/// to ask whether the user accepts it if it is [`Weak`].
pub fn verify(
    certificate: &Certificate,
    algorithm: &AlgorithmIdentifierOwned,
    hash: Hash,
    data: &[u8],
    signature: &[u8],
) -> Result<bool, CmsError> {
    let candidates: Vec<&dyn SignatureVerificationAlgorithm> = if algorithm.oid == RSA {
        // Here the hash function is only named elsewhere.
        vec![weak::any_length(hash)]
    } else {
        let mut wanted = algorithm.oid.to_der()?;
        if let Some(parameters) = &algorithm.parameters {
            wanted.extend(parameters.to_der()?);
        }
        weak::algorithms(Weak::BOTH)
            .into_iter()
            .filter(|candidate| candidate.signature_alg_id().as_ref() == wanted)
            .collect()
    };
    let der = CertificateDer::from(certificate.der());
    let owner = EndEntityCert::try_from(&der).map_err(|_| ChainError::Certificate)?;
    for candidate in candidates {
        match owner.verify_signature(candidate, data, signature) {
            Ok(()) => return Ok(true),
            Err(webpki::Error::InvalidSignatureForPublicKey) => return Ok(false),
            // Meant for keys of another kind.
            Err(_) => {}
        }
    }
    Err(CmsError::Unsupported(format!(
        "the signature algorithm {} with a key of the kind {}",
        algorithm.oid, certificate.algorithm
    )))
}
