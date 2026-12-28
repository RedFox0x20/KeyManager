//! Certificates for ML-KEM keys, which can only encrypt (RFC 9935).
//!
//! The library that builds certificates does not know these keys. It makes a
//! certificate that names another algorithm for the key, and this module puts
//! in the right one before the authority signs it for good.

use crate::ca::CertError;
use crate::issue::Usage;
use der::asn1::{BitString, ObjectIdentifier, OctetStringRef};
use der::{Any, Decode, Encode, Sequence};
use km_core::algorithm::CertAlgorithm;
use ml_kem::{DecapsulationKey768, DecapsulationKey1024, KeyExport, Seed};
use pkcs8::PrivateKeyInfoRef;
use rcgen::{PublicKeyData, SignatureAlgorithm};
use x509_cert::spki::{
    AlgorithmIdentifierOwned, AlgorithmIdentifierRef, SubjectPublicKeyInfoOwned,
};
use zeroize::Zeroizing;

const ML_KEM_768: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.2");
const ML_KEM_1024: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.3");

/// Explains why a certificate cannot have a key of this kind.
///
/// `issued_for` is what the certificate is used for if an authority issues it.
/// `None` stands for everything that the key has to sign itself: authorities,
/// requests and self-signed certificates.
///
/// # Errors
/// Fails when the key can only encrypt, but would have to sign.
pub fn check(algorithm: CertAlgorithm, issued_for: Option<&[Usage]>) -> Result<(), CertError> {
    match issued_for {
        _ if algorithm.can_sign() => Ok(()),
        None => Err(CertError::CannotSign(algorithm.label())),
        Some([Usage::Email]) => Ok(()),
        Some(_) => Err(CertError::OnlyForEmail(algorithm.label())),
    }
}

/// A new pair of keys.
pub(crate) struct KeyPair {
    oid: ObjectIdentifier,
    public: Vec<u8>,
    /// Everything about the private key follows from this.
    seed: Zeroizing<[u8; 64]>,
}

impl KeyPair {
    pub fn generate(algorithm: CertAlgorithm) -> Result<Self, CertError> {
        let mut seed = Zeroizing::new([0; 64]);
        aws_lc_rs::rand::fill(&mut *seed).map_err(|_| CertError::Random)?;
        let short = Zeroizing::new(Seed::from(*seed));
        let (oid, public) = match algorithm {
            CertAlgorithm::MlKem768 => {
                let key = DecapsulationKey768::from_seed(*short);
                (ML_KEM_768, key.encapsulation_key().to_bytes().to_vec())
            }
            CertAlgorithm::MlKem1024 => {
                let key = DecapsulationKey1024::from_seed(*short);
                (ML_KEM_1024, key.encapsulation_key().to_bytes().to_vec())
            }
            _ => return Err(CertError::OnlyForEmail(algorithm.label())),
        };
        Ok(Self { oid, public, seed })
    }

    /// The private key in PKCS#8 format, as the seed only.
    pub fn to_pkcs8(&self) -> Result<Zeroizing<Vec<u8>>, CertError> {
        // An OCTET STRING of 64 bytes with the tag [0].
        let key = Zeroizing::new([&[0x80, 64], &self.seed[..]].concat());
        let algorithm = AlgorithmIdentifierRef {
            oid: self.oid,
            parameters: None,
        };
        let info = PrivateKeyInfoRef::new(algorithm, OctetStringRef::new(&key)?);
        Ok(Zeroizing::new(info.to_der()?))
    }

    fn info(&self) -> Result<SubjectPublicKeyInfoOwned, der::Error> {
        Ok(SubjectPublicKeyInfoOwned {
            algorithm: AlgorithmIdentifierOwned {
                oid: self.oid,
                parameters: None,
            },
            subject_public_key: BitString::from_bytes(&self.public)?,
        })
    }
}

impl PublicKeyData for KeyPair {
    fn subject_public_key_info(&self) -> Vec<u8> {
        // Encoding a key of fixed length cannot fail.
        let encoded = self.info().and_then(|info| info.to_der());
        encoded.unwrap_or_default()
    }

    fn der_bytes(&self) -> &[u8] {
        &self.public
    }

    /// Only a placeholder, which [`complete`] replaces.
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &rcgen::PKCS_ML_DSA_65
    }
}

/// The signed part of a certificate. Everything but the key stays as it is.
#[derive(Sequence)]
struct Contents {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    version: Any,
    serial: Any,
    signature: AlgorithmIdentifierOwned,
    issuer: Any,
    validity: Any,
    subject: Any,
    key: SubjectPublicKeyInfoOwned,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT")]
    extensions: Any,
}

#[derive(Sequence)]
struct Certificate {
    contents: Contents,
    algorithm: AlgorithmIdentifierOwned,
    signature: BitString,
}

/// Puts the right key into a certificate (DER) and has it signed again.
pub(crate) fn complete(
    certificate: &[u8],
    key: &KeyPair,
    sign: impl FnOnce(&[u8]) -> Result<Vec<u8>, rcgen::Error>,
) -> Result<Vec<u8>, CertError> {
    let mut certificate = Certificate::from_der(certificate)?;
    certificate.contents.key = key.info()?;
    let signature = sign(&certificate.contents.to_der()?)?;
    certificate.signature = BitString::from_bytes(&signature)?;
    Ok(certificate.to_der()?)
}
