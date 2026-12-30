//! Encrypting for the owners of certificates, and decrypting.

use super::key::{self, EC, Hash, P256, P384, RSA};
use super::short_rsa::{self, Padding};
use super::{
    CmsError, ID_AUTH_ENVELOPED, ID_DATA, ID_ENVELOPED, read_info, triple_des, write_info,
};
use crate::chain::{Certificate, ChainError};
use crate::inspect::SHORTEST_RSA;
use crate::text::one_line;
use aes_kw::{KeyInit, KwAes192};
use aws_lc_rs::aead::{AES_128_GCM, AES_192_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, agree};
use aws_lc_rs::cipher::{
    AES_128, AES_192, AES_256, DecryptionContext, EncryptionContext, PaddedBlockDecryptingKey,
    PaddedBlockEncryptingKey, UnboundCipherKey,
};
use aws_lc_rs::digest::{self, SHA1_FOR_LEGACY_USE_ONLY, SHA256, SHA384, SHA512};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Salt};
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::kem::{self, DecapsulationKey, EncapsulationKey};
use aws_lc_rs::key_wrap::{self, AesKek, KeyWrap};
use aws_lc_rs::rsa::{
    OAEP_SHA1_MGF1SHA1, OAEP_SHA256_MGF1SHA256, OAEP_SHA384_MGF1SHA384, OAEP_SHA512_MGF1SHA512,
    OaepAlgorithm, OaepPrivateDecryptingKey, OaepPublicEncryptingKey, Pkcs1PrivateDecryptingKey,
    PrivateDecryptingKey, PublicEncryptingKey,
};
use cms::authenveloped_data::AuthEnvelopedData;
use cms::cert::IssuerAndSerialNumber;
use cms::content_info::CmsVersion;
use cms::enveloped_data::{
    EncryptedContentInfo, EnvelopedData, KeyAgreeRecipientIdentifier, KeyAgreeRecipientInfo,
    KeyTransRecipientInfo, OriginatorIdentifierOrKey, OriginatorPublicKey, OtherRecipientInfo,
    RecipientEncryptedKey, RecipientIdentifier, RecipientInfo, RecipientInfos,
};
use cms::kemri::{CmsOriForKemOtherInfo, ID_ORI_KEM, KemRecipientInfo};
use der::asn1::{BitString, ContextSpecific, Null, ObjectIdentifier, OctetString};
use der::{Any, Decode, Encode, Sequence, SliceReader, TagNumber};
use km_core::algorithm::Strength;
use km_core::outdated::Outdated;
use ml_kem::{DecapsulationKey512, DecapsulationKey768, DecapsulationKey1024, Seed};
use pkcs8::PrivateKeyInfoRef;
use x509_cert::ext::pkix::SubjectKeyIdentifier;
use x509_cert::spki::AlgorithmIdentifierOwned;
use zeroize::Zeroizing;

const fn oid(text: &str) -> ObjectIdentifier {
    ObjectIdentifier::new_unwrap(text)
}

const ML_KEM_512: ObjectIdentifier = oid("2.16.840.1.101.3.4.4.1");
const ML_KEM_768: ObjectIdentifier = oid("2.16.840.1.101.3.4.4.2");
const ML_KEM_1024: ObjectIdentifier = oid("2.16.840.1.101.3.4.4.3");
const AES128_CBC: ObjectIdentifier = oid("2.16.840.1.101.3.4.1.2");
const AES128_WRAP: ObjectIdentifier = oid("2.16.840.1.101.3.4.1.5");
const AES128_GCM: ObjectIdentifier = oid("2.16.840.1.101.3.4.1.6");
const AES192_CBC: ObjectIdentifier = oid("2.16.840.1.101.3.4.1.22");
const AES192_WRAP: ObjectIdentifier = oid("2.16.840.1.101.3.4.1.25");
const AES192_GCM: ObjectIdentifier = oid("2.16.840.1.101.3.4.1.26");
const AES256_CBC: ObjectIdentifier = oid("2.16.840.1.101.3.4.1.42");
const AES256_WRAP: ObjectIdentifier = oid("2.16.840.1.101.3.4.1.45");
const AES256_GCM: ObjectIdentifier = oid("2.16.840.1.101.3.4.1.46");
const DES3_CBC: ObjectIdentifier = oid("1.2.840.113549.3.7");
const DES3_WRAP: ObjectIdentifier = oid("1.2.840.113549.1.9.16.3.6");
const HKDF_WITH_SHA256: ObjectIdentifier = oid("1.2.840.113549.1.9.16.3.28");
const RSA_OAEP: ObjectIdentifier = oid("1.2.840.113549.1.1.7");
const MGF1: ObjectIdentifier = oid("1.2.840.113549.1.1.8");
const ECDH_SHA1: ObjectIdentifier = oid("1.3.133.16.840.63.0.2");
const ECDH_SHA256: ObjectIdentifier = oid("1.3.132.1.11.1");
const ECDH_SHA384: ObjectIdentifier = oid("1.3.132.1.11.2");
const ECDH_SHA512: ObjectIdentifier = oid("1.3.132.1.11.3");

/// Length of the authentication code of AES-GCM.
const TAG: u8 = 16;
/// Length of the key for the contents.
const KEY: usize = 32;

type Secret = Zeroizing<Vec<u8>>;

/// How the contents are encrypted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Cipher {
    /// AES-256-GCM, which notices every change.
    #[default]
    Authenticated,
    /// AES-256-CBC for software that knows nothing better. It does not notice
    /// changes.
    Older,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Ecdh(ObjectIdentifier),
    Rsa,
    MlKem(ObjectIdentifier),
}

/// Someone who can read a message.
#[derive(Debug, Clone)]
pub struct Recipient {
    certificate: Certificate,
    method: Method,
    public: Vec<u8>,
    id: IssuerAndSerialNumber,
}

fn method(algorithm: &AlgorithmIdentifierOwned) -> Option<Method> {
    match algorithm.oid {
        EC => key::curve(algorithm.parameters.as_ref())
            .filter(|curve| matches!(*curve, P256 | P384))
            .map(Method::Ecdh),
        RSA => Some(Method::Rsa),
        oid @ (ML_KEM_512 | ML_KEM_768 | ML_KEM_1024) => Some(Method::MlKem(oid)),
        _ => None,
    }
}

impl Recipient {
    /// Uses the key in a certificate.
    ///
    /// # Errors
    /// Fails when the key is not for encryption, or too short.
    pub fn new(certificate: Certificate) -> Result<Self, CmsError> {
        key::check_strength(&certificate)?;
        Self::read(certificate)
    }

    /// Like [`Self::new`], but also takes a key that is only good enough to open
    /// old messages.
    fn read(certificate: Certificate) -> Result<Self, CmsError> {
        let parsed = key::parse(&certificate)?;
        let (algorithm, public) = key::public_key(&certificate)?;
        let Some(method) = method(&algorithm) else {
            return Err(CmsError::CannotEncrypt {
                name: one_line(&certificate.name),
                algorithm: certificate.algorithm,
            });
        };
        let id = IssuerAndSerialNumber {
            issuer: parsed.tbs_certificate().issuer().clone(),
            serial_number: parsed.tbs_certificate().serial_number().clone(),
        };
        Ok(Self {
            certificate,
            method,
            public,
            id,
        })
    }

    /// The certificate.
    #[must_use]
    pub const fn certificate(&self) -> &Certificate {
        &self.certificate
    }

    /// Whether a quantum computer could open messages for this recipient.
    #[must_use]
    pub const fn strength(&self) -> Strength {
        match self.method {
            Method::MlKem(_) => Strength::PostQuantum,
            Method::Ecdh(_) | Method::Rsa => Strength::Classical,
        }
    }

    /// Whether the certificate says that its key is for encryption. One
    /// without this restriction is for everything.
    #[must_use]
    pub fn is_meant_for_encryption(&self) -> bool {
        use x509_parser::prelude::{FromDer, X509Certificate};
        let Ok((_, parsed)) = X509Certificate::from_der(self.certificate.der()) else {
            return false;
        };
        parsed.key_usage().is_ok_and(|usage| {
            usage.is_none_or(|usage| match self.method {
                Method::Ecdh(_) => usage.value.key_agreement(),
                Method::Rsa | Method::MlKem(_) => usage.value.key_encipherment(),
            })
        })
    }

    fn wrap(&self, key: &[u8]) -> Result<RecipientInfo, CmsError> {
        match self.method {
            Method::Ecdh(curve) => self.wrap_ecdh(curve, key),
            Method::Rsa => self.wrap_rsa(key),
            Method::MlKem(oid) => self.wrap_ml_kem(oid, key),
        }
    }

    fn wrap_ecdh(&self, curve: ObjectIdentifier, key: &[u8]) -> Result<RecipientInfo, CmsError> {
        let failed = |_| CmsError::Failed("agree on a key");
        let algorithm = agreement_algorithm(curve)?;
        let own = PrivateKey::generate(algorithm).map_err(failed)?;
        let public = own.compute_public_key().map_err(failed)?;
        let wrap = plain(AES256_WRAP);
        let length = wrap_length(&wrap)?;
        let info = shared_info(&wrap, None, length)?;
        let kek = shared_key(&own, &self.public, &SHA256, &info, length)?;
        let originator = OriginatorPublicKey {
            algorithm: AlgorithmIdentifierOwned {
                oid: EC,
                parameters: Some(Any::encode_from(&curve)?),
            },
            public_key: BitString::from_bytes(public.as_ref())?,
        };
        Ok(RecipientInfo::Kari(KeyAgreeRecipientInfo {
            version: CmsVersion::V3,
            originator: OriginatorIdentifierOrKey::OriginatorKey(originator),
            ukm: None,
            key_enc_alg: AlgorithmIdentifierOwned {
                oid: ECDH_SHA256,
                parameters: Some(Any::encode_from(&wrap)?),
            },
            recipient_enc_keys: vec![RecipientEncryptedKey {
                rid: KeyAgreeRecipientIdentifier::IssuerAndSerialNumber(self.id.clone()),
                enc_key: OctetString::new(wrap_key(&kek, key)?)?,
            }],
        }))
    }

    fn wrap_rsa(&self, key: &[u8]) -> Result<RecipientInfo, CmsError> {
        let failed = |_| CmsError::Failed("encrypt with the RSA key");
        // The library wants the key together with its algorithm.
        let parsed = key::parse(&self.certificate)?;
        let info = parsed
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()?;
        let public = PublicEncryptingKey::from_der(&info)
            .map_err(|error| CmsError::Key(error.to_string()))?;
        let public = OaepPublicEncryptingKey::new(public).map_err(failed)?;
        let mut output = vec![0; public.ciphertext_size()];
        public
            .encrypt(&OAEP_SHA256_MGF1SHA256, key, &mut output, None)
            .map_err(failed)?;
        let hash = with_null(Hash::Sha256.oid());
        let parameters = OaepParameters {
            hash: Some(hash.clone()),
            mask: Some(AlgorithmIdentifierOwned {
                oid: MGF1,
                parameters: Some(Any::encode_from(&hash)?),
            }),
            label: None,
        };
        Ok(RecipientInfo::Ktri(KeyTransRecipientInfo {
            version: CmsVersion::V0,
            rid: RecipientIdentifier::IssuerAndSerialNumber(self.id.clone()),
            key_enc_alg: AlgorithmIdentifierOwned {
                oid: RSA_OAEP,
                parameters: Some(Any::encode_from(&parameters)?),
            },
            enc_key: OctetString::new(output)?,
        }))
    }

    fn wrap_ml_kem(&self, oid: ObjectIdentifier, key: &[u8]) -> Result<RecipientInfo, CmsError> {
        let public = EncapsulationKey::new(ml_kem(oid)?, &self.public)
            .map_err(|_| ChainError::Certificate)?;
        let (ciphertext, secret) = public
            .encapsulate()
            .map_err(|_| CmsError::Failed("encrypt with the ML-KEM key"))?;
        let wrap = plain(AES256_WRAP);
        let length = wrap_length(&wrap)?;
        let kek = kem_key(secret.as_ref(), &wrap, length, None)?;
        let info = KemRecipientInfo {
            version: CmsVersion::V0,
            rid: RecipientIdentifier::IssuerAndSerialNumber(self.id.clone()),
            kem: plain(oid),
            kem_ct: OctetString::new(ciphertext.as_ref())?,
            kdf: plain(HKDF_WITH_SHA256),
            kek_length: length,
            ukm: None,
            wrap,
            encrypted_key: OctetString::new(wrap_key(&kek, key)?)?,
        };
        Ok(RecipientInfo::Ori(OtherRecipientInfo {
            ori_type: ID_ORI_KEM,
            ori_value: Any::encode_from(&info)?,
        }))
    }
}

/// What both sides mix into a key that they agreed on, from RFC 5753.
#[derive(Sequence)]
struct SharedInfo {
    key_info: AlgorithmIdentifierOwned,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    entity: Option<OctetString>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT")]
    bits: OctetString,
}

/// Parameters of RSA-OAEP. What is missing means SHA-1.
#[derive(Sequence)]
struct OaepParameters {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    hash: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    mask: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT", optional = "true")]
    label: Option<AlgorithmIdentifierOwned>,
}

/// Parameters of AES-GCM.
#[derive(Sequence)]
struct GcmParameters {
    nonce: OctetString,
    #[asn1(default = "usual_tag_length")]
    tag_length: u8,
}

const fn usual_tag_length() -> u8 {
    12
}

const fn plain(oid: ObjectIdentifier) -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid,
        parameters: None,
    }
}

fn with_null(oid: ObjectIdentifier) -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid,
        parameters: Some(Null.into()),
    }
}

fn agreement_algorithm(curve: ObjectIdentifier) -> Result<&'static agreement::Algorithm, CmsError> {
    match curve {
        P256 => Ok(&agreement::ECDH_P256),
        P384 => Ok(&agreement::ECDH_P384),
        other => Err(CmsError::Unsupported(format!("the curve {other}"))),
    }
}

fn shared_info(
    wrap: &AlgorithmIdentifierOwned,
    extra: Option<OctetString>,
    length: u16,
) -> Result<Vec<u8>, CmsError> {
    let info = SharedInfo {
        key_info: wrap.clone(),
        entity: extra,
        bits: OctetString::new((u32::from(length) * 8).to_be_bytes())?,
    };
    Ok(info.to_der()?)
}

/// Agrees on a key and derives another one from it as in ANSI X9.63.
fn shared_key(
    own: &PrivateKey,
    other: &[u8],
    hash: &'static digest::Algorithm,
    info: &[u8],
    length: u16,
) -> Result<Secret, CmsError> {
    let length = usize::from(length);
    let other = UnparsedPublicKey::new(own.algorithm(), other);
    agree(own, other, CmsError::CannotOpen, |secret| {
        let mut key = Zeroizing::new(Vec::with_capacity(length + hash.output_len()));
        for counter in 1_u32.. {
            if key.len() >= length {
                break;
            }
            let mut context = digest::Context::new(hash);
            context.update(secret);
            context.update(&counter.to_be_bytes());
            context.update(info);
            key.extend_from_slice(context.finish().as_ref());
        }
        key.truncate(length);
        Ok(key)
    })
}

fn kek(key: &[u8]) -> Result<AesKek, CmsError> {
    let cipher = if key.len() == 16 {
        &key_wrap::AES_128
    } else {
        &key_wrap::AES_256
    };
    AesKek::new(cipher, key).map_err(|_| CmsError::CannotOpen)
}

fn wrap_key(wrapping: &[u8], key: &[u8]) -> Result<Vec<u8>, CmsError> {
    let mut output = vec![0; key.len() + 8];
    kek(wrapping)?
        .wrap(key, &mut output)
        .map_err(|_| CmsError::Failed("wrap a key"))?;
    Ok(output)
}

fn unwrap_key(
    wrap: &AlgorithmIdentifierOwned,
    wrapping: &[u8],
    key: &[u8],
) -> Result<Secret, CmsError> {
    if wrap.oid == DES3_WRAP {
        return triple_des::unwrap(wrapping, key);
    }
    let mut output = Zeroizing::new(vec![0; key.len()]);
    if wrap.oid == AES192_WRAP {
        // The usual library wraps keys only with the other lengths of AES.
        let length = KwAes192::new_from_slice(wrapping)
            .map_err(|_| CmsError::CannotOpen)?
            .unwrap_key(key, &mut output)
            .map_err(|_| CmsError::CannotOpen)?
            .len();
        output.truncate(length);
        return Ok(output);
    }
    let length = kek(wrapping)?
        .unwrap(key, &mut output)
        .map_err(|_| CmsError::CannotOpen)?
        .len();
    output.truncate(length);
    Ok(output)
}

/// Length in bytes of the key that wraps another one.
fn wrap_length(wrap: &AlgorithmIdentifierOwned) -> Result<u16, CmsError> {
    match wrap.oid {
        AES128_WRAP => Ok(16),
        // Only for messages of others. We always wrap with AES-256.
        AES192_WRAP | DES3_WRAP => Ok(24),
        AES256_WRAP => Ok(32),
        other => Err(CmsError::Unsupported(format!("the key wrapping {other}"))),
    }
}

struct Length(usize);

impl KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

/// Derives the wrapping key from the secret of ML-KEM as in RFC 9629.
fn kem_key(
    secret: &[u8],
    wrap: &AlgorithmIdentifierOwned,
    length: u16,
    ukm: Option<OctetString>,
) -> Result<Secret, CmsError> {
    let info = CmsOriForKemOtherInfo {
        wrap: wrap.clone(),
        kek_length: length,
        ukm,
    }
    .to_der()?;
    let length = usize::from(length);
    let mut key = Zeroizing::new(vec![0; length]);
    Salt::new(HKDF_SHA256, &[])
        .extract(secret)
        .expand(&[&info], Length(length))
        .and_then(|output| output.fill(&mut key))
        .map_err(|_| CmsError::Failed("derive a key"))?;
    Ok(key)
}

fn ml_kem(oid: ObjectIdentifier) -> Result<&'static kem::Algorithm, CmsError> {
    match oid {
        ML_KEM_512 => Ok(&kem::ML_KEM_512),
        ML_KEM_768 => Ok(&kem::ML_KEM_768),
        ML_KEM_1024 => Ok(&kem::ML_KEM_1024),
        other => Err(CmsError::Unsupported(format!("the key {other}"))),
    }
}

/// Private key of ML-KEM as a seed together with the key made from it.
#[derive(Sequence)]
struct BothForms {
    seed: OctetString,
    expanded: OctetString,
}

/// Reads a private key of ML-KEM in one of the three forms of RFC 9935, and
/// returns it in the long form.
fn expanded_key(oid: ObjectIdentifier, key: &[u8]) -> Option<Secret> {
    let secret = |bytes: OctetString| Zeroizing::new(bytes.into_bytes().into_vec());
    let seed = match key.first()? {
        0x80 => secret(
            ContextSpecific::<OctetString>::decode_implicit(
                &mut SliceReader::new(key).ok()?,
                TagNumber(0),
            )
            .ok()??
            .value,
        ),
        0x30 => secret(BothForms::from_der(key).ok()?.seed),
        _ => return Some(secret(OctetString::from_der(key).ok()?)),
    };
    let seed = Zeroizing::new(Seed::try_from(&seed[..]).ok()?);
    #[expect(deprecated, reason = "the other library knows only the long form")]
    let expanded = {
        use ml_kem::ExpandedKeyEncoding;
        match oid {
            ML_KEM_512 => DecapsulationKey512::from_seed(*seed)
                .to_expanded_bytes()
                .to_vec(),
            ML_KEM_768 => DecapsulationKey768::from_seed(*seed)
                .to_expanded_bytes()
                .to_vec(),
            _ => DecapsulationKey1024::from_seed(*seed)
                .to_expanded_bytes()
                .to_vec(),
        }
    };
    Some(Zeroizing::new(expanded))
}

/// The public key that belongs to a private key of ML-KEM in PKCS#8 form.
/// `None` if it is another kind of key, or damaged.
pub fn ml_kem_public(key: &[u8]) -> Option<Vec<u8>> {
    let private = PrivateKeyInfoRef::try_from(key).ok()?;
    let oid = private.algorithm.oid;
    let rank = match oid {
        ML_KEM_512 => 2,
        ML_KEM_768 => 3,
        ML_KEM_1024 => 4,
        _ => return None,
    };
    let expanded = expanded_key(oid, private.private_key.as_bytes())?;
    // The long form has the secret part, the public key, its hash and a random
    // value, see FIPS 203.
    let secret = 384 * rank;
    let public = secret + 32;
    (expanded.len() == secret + public + 64)
        .then(|| expanded.get(secret..secret + public).map(<[u8]>::to_vec))
        .flatten()
}

fn gcm(key: &[u8]) -> Result<LessSafeKey, CmsError> {
    let algorithm = match key.len() {
        16 => &AES_128_GCM,
        24 => &AES_192_GCM,
        _ => &AES_256_GCM,
    };
    UnboundKey::new(algorithm, key)
        .map(LessSafeKey::new)
        .map_err(|_| CmsError::CannotOpen)
}

fn random<const N: usize>() -> Zeroizing<[u8; N]> {
    Zeroizing::new(rand::random())
}

/// Encrypts contents for one or more recipients. The result is in DER format.
///
/// # Errors
/// Fails without recipients, or when a certificate is damaged.
pub fn encrypt(
    recipients: &[Recipient],
    content: &[u8],
    cipher: Cipher,
) -> Result<Vec<u8>, CmsError> {
    if recipients.is_empty() {
        return Err(CmsError::NoRecipient);
    }
    let key = random::<KEY>();
    let infos: Result<Vec<_>, _> = recipients.iter().map(|r| r.wrap(&key[..])).collect();
    let infos = infos?;
    // Version numbers as RFC 5652 prescribes them.
    let version = if infos.iter().any(|i| matches!(i, RecipientInfo::Ori(_))) {
        CmsVersion::V3
    } else if infos.iter().any(|i| matches!(i, RecipientInfo::Kari(_))) {
        CmsVersion::V2
    } else {
        CmsVersion::V0
    };
    let recip_infos = RecipientInfos::try_from(infos)?;
    let mut data = Zeroizing::new(Vec::with_capacity(content.len() + usize::from(TAG)));
    data.extend_from_slice(content);
    let failed = |_| CmsError::Failed("encrypt");
    match cipher {
        Cipher::Authenticated => {
            let nonce = random::<12>();
            let tag = gcm(&key[..])?
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(*nonce),
                    Aad::empty(),
                    &mut data,
                )
                .map_err(failed)?;
            let parameters = GcmParameters {
                nonce: OctetString::new(&nonce[..])?,
                tag_length: TAG,
            };
            let message = AuthEnvelopedData {
                version: CmsVersion::V0,
                originator_info: None,
                recip_infos,
                auth_encrypted_content_info: EncryptedContentInfo {
                    content_type: ID_DATA,
                    content_enc_alg: AlgorithmIdentifierOwned {
                        oid: AES256_GCM,
                        parameters: Some(Any::encode_from(&parameters)?),
                    },
                    encrypted_content: Some(OctetString::new(&data[..])?),
                },
                auth_attrs: None,
                mac: OctetString::new(tag.as_ref())?,
                unauth_attrs: None,
            };
            write_info(ID_AUTH_ENVELOPED, &message)
        }
        Cipher::Older => {
            let iv = random::<16>();
            let start = EncryptionContext::Iv128(FixedLength::from(&*iv));
            UnboundCipherKey::new(&AES_256, &key[..])
                .and_then(PaddedBlockEncryptingKey::cbc_pkcs7)
                .and_then(|key| key.less_safe_encrypt(&mut *data, start))
                .map_err(failed)?;
            let message = EnvelopedData {
                version,
                originator_info: None,
                recip_infos,
                encrypted_content: EncryptedContentInfo {
                    content_type: ID_DATA,
                    content_enc_alg: AlgorithmIdentifierOwned {
                        oid: AES256_CBC,
                        parameters: Some(Any::encode_from(&OctetString::new(&iv[..])?)?),
                    },
                    encrypted_content: Some(OctetString::new(&data[..])?),
                },
                unprotected_attrs: None,
            };
            write_info(ID_ENVELOPED, &message)
        }
    }
}

/// An encrypted message that was not opened yet.
#[derive(Debug)]
pub struct Envelope {
    recipients: RecipientInfos,
    content: EncryptedContentInfo,
    /// Authentication code and what it covers besides the contents. `None` if
    /// the message has no such protection.
    authentication: Option<(Vec<u8>, Vec<u8>)>,
}

/// Whether an entry of a message is for this certificate.
fn names(id: &RecipientIdentifier, recipient: &Recipient) -> bool {
    match id {
        RecipientIdentifier::IssuerAndSerialNumber(id) => *id == recipient.id,
        RecipientIdentifier::SubjectKeyIdentifier(id) => has_key_id(id, recipient),
    }
}

fn has_key_id(id: &SubjectKeyIdentifier, recipient: &Recipient) -> bool {
    key::parse(&recipient.certificate).is_ok_and(|parsed| {
        matches!(
            parsed.tbs_certificate().get_extension::<SubjectKeyIdentifier>(),
            Ok(Some((_, own))) if own == *id
        )
    })
}

/// The encrypted key for this certificate in an entry for key agreement.
fn agreed_key<'a>(
    info: &'a KeyAgreeRecipientInfo,
    recipient: &Recipient,
) -> Option<&'a OctetString> {
    info.recipient_enc_keys
        .iter()
        .find(|key| match &key.rid {
            KeyAgreeRecipientIdentifier::IssuerAndSerialNumber(id) => *id == recipient.id,
            KeyAgreeRecipientIdentifier::RKeyId(id) => {
                has_key_id(&id.subject_key_identifier, recipient)
            }
        })
        .map(|key| &key.enc_key)
}

fn kem_info(info: &OtherRecipientInfo) -> Option<KemRecipientInfo> {
    (info.ori_type == ID_ORI_KEM)
        .then(|| info.ori_value.decode_as().ok())
        .flatten()
}

fn is_for(info: &RecipientInfo, recipient: &Recipient) -> bool {
    match info {
        RecipientInfo::Ktri(info) => names(&info.rid, recipient),
        RecipientInfo::Kari(info) => agreed_key(info, recipient).is_some(),
        RecipientInfo::Ori(info) => kem_info(info).is_some_and(|info| names(&info.rid, recipient)),
        RecipientInfo::Kekri(_) | RecipientInfo::Pwri(_) => false,
    }
}

fn unwrap_ecdh(
    info: &KeyAgreeRecipientInfo,
    wrapped: &[u8],
    key: &[u8],
) -> Result<Secret, CmsError> {
    let private = PrivateKeyInfoRef::try_from(key).map_err(|e| CmsError::Key(e.to_string()))?;
    let curve = private
        .algorithm
        .parameters
        .and_then(|p| p.decode_as().ok());
    let algorithm = agreement_algorithm(curve.unwrap_or(EC))?;
    let own = PrivateKey::from_private_key_der(algorithm, key)
        .map_err(|error| CmsError::Key(error.to_string()))?;
    let OriginatorIdentifierOrKey::OriginatorKey(other) = &info.originator else {
        return Err(CmsError::Unsupported(
            "a permanent key of the sender".into(),
        ));
    };
    let hash = match info.key_enc_alg.oid {
        ECDH_SHA1 => &SHA1_FOR_LEGACY_USE_ONLY,
        ECDH_SHA256 => &SHA256,
        ECDH_SHA384 => &SHA384,
        ECDH_SHA512 => &SHA512,
        other => {
            return Err(CmsError::Unsupported(format!("the key agreement {other}")));
        }
    };
    let wrap: AlgorithmIdentifierOwned = info
        .key_enc_alg
        .parameters
        .as_ref()
        .and_then(|parameters| parameters.decode_as().ok())
        .ok_or(CmsError::Unreadable)?;
    let length = wrap_length(&wrap)?;
    let extra = shared_info(&wrap, info.ukm.clone(), length)?;
    let kek = shared_key(&own, other.public_key.raw_bytes(), hash, &extra, length)?;
    unwrap_key(&wrap, &kek, wrapped)
}

/// The hash function that OAEP uses for everything.
fn oaep(parameters: Option<&Any>) -> Result<Hash, CmsError> {
    let unsupported = || CmsError::Unsupported("RSA-OAEP with unusual parameters".into());
    let parameters: OaepParameters = parameters
        .ok_or(CmsError::Unreadable)?
        .decode_as()
        .map_err(|_| CmsError::Unreadable)?;
    let mask: Option<AlgorithmIdentifierOwned> = match &parameters.mask {
        Some(mask) if mask.oid == MGF1 => mask.parameters.as_ref().and_then(|p| p.decode_as().ok()),
        Some(_) => return Err(unsupported()),
        None => None,
    };
    let hash = parameters.hash.map(|hash| hash.oid);
    if parameters.label.is_some() || hash != mask.map(|mask| mask.oid) {
        return Err(unsupported());
    }
    let sha1 = oid("1.3.14.3.2.26");
    match hash {
        Some(hash) if hash != sha1 => Hash::from_oid(hash),
        _ => Ok(Hash::Sha1),
    }
}

const fn oaep_algorithm(hash: Hash) -> &'static OaepAlgorithm {
    match hash {
        Hash::Sha1 => &OAEP_SHA1_MGF1SHA1,
        Hash::Sha256 => &OAEP_SHA256_MGF1SHA256,
        Hash::Sha384 => &OAEP_SHA384_MGF1SHA384,
        Hash::Sha512 => &OAEP_SHA512_MGF1SHA512,
    }
}

/// `short` is the length of the key if it is too short for the usual library.
fn unwrap_rsa(
    info: &KeyTransRecipientInfo,
    key: &[u8],
    short: Option<usize>,
) -> Result<Secret, CmsError> {
    let wrapped = info.enc_key.as_bytes();
    let padding = match info.key_enc_alg.oid {
        RSA_OAEP => Padding::Oaep(oaep(info.key_enc_alg.parameters.as_ref())?),
        RSA => Padding::Pkcs1,
        other => return Err(CmsError::Unsupported(format!("the key encryption {other}"))),
    };
    if let Some(bits) = short {
        if bits < SHORTEST_RSA {
            return Err(CmsError::Key(format!(
                "an RSA key of only {bits} bits is too short for any use"
            )));
        }
        return short_rsa::decrypt(key, padding, wrapped);
    }
    let private =
        PrivateDecryptingKey::from_pkcs8(key).map_err(|e| CmsError::Key(e.to_string()))?;
    let failed = |_| CmsError::CannotOpen;
    let mut output = Zeroizing::new(vec![0; private.key_size_bytes()]);
    let length = match padding {
        Padding::Oaep(hash) => {
            let algorithm = oaep_algorithm(hash);
            OaepPrivateDecryptingKey::new(private)
                .and_then(|key| Ok(key.decrypt(algorithm, wrapped, &mut output, None)?.len()))
                .map_err(failed)?
        }
        Padding::Pkcs1 => Pkcs1PrivateDecryptingKey::new(private)
            .and_then(|key| Ok(key.decrypt(wrapped, &mut output)?.len()))
            .map_err(failed)?,
    };
    output.truncate(length);
    Ok(output)
}

fn unwrap_ml_kem(info: &KemRecipientInfo, key: &[u8]) -> Result<Secret, CmsError> {
    let private = PrivateKeyInfoRef::try_from(key).map_err(|e| CmsError::Key(e.to_string()))?;
    let oid = private.algorithm.oid;
    let algorithm = ml_kem(oid)?;
    if info.kem.oid != oid {
        return Err(CmsError::CannotOpen);
    }
    if info.kdf.oid != HKDF_WITH_SHA256 {
        return Err(CmsError::Unsupported(format!(
            "the key derivation {}",
            info.kdf.oid
        )));
    }
    let length = wrap_length(&info.wrap)?;
    if info.kek_length != length {
        return Err(CmsError::Unreadable);
    }
    let expanded = expanded_key(oid, private.private_key.as_bytes())
        .ok_or_else(|| CmsError::Key("its format is not known".into()))?;
    let secret = DecapsulationKey::new(algorithm, &expanded)
        .map_err(|error| CmsError::Key(error.to_string()))?
        .decapsulate(info.kem_ct.as_bytes().into())
        .map_err(|_| CmsError::CannotOpen)?;
    let kek = kem_key(secret.as_ref(), &info.wrap, length, info.ukm.clone())?;
    unwrap_key(&info.wrap, &kek, info.encrypted_key.as_bytes())
}

impl Envelope {
    /// Reads an encrypted message in DER format.
    ///
    /// # Errors
    /// Fails when it is something else or damaged.
    pub fn read(message: &[u8]) -> Result<Self, CmsError> {
        let info = read_info(message)?;
        let unreadable = |_| CmsError::Unreadable;
        match info.content_type {
            ID_ENVELOPED => {
                let data: EnvelopedData = info.content.decode_as().map_err(unreadable)?;
                Ok(Self {
                    recipients: data.recip_infos,
                    content: data.encrypted_content,
                    authentication: None,
                })
            }
            ID_AUTH_ENVELOPED => {
                let data: AuthEnvelopedData = info.content.decode_as().map_err(unreadable)?;
                let covered = match &data.auth_attrs {
                    Some(attributes) => attributes.to_der()?,
                    None => Vec::new(),
                };
                Ok(Self {
                    recipients: data.recip_infos,
                    content: data.auth_encrypted_content_info,
                    authentication: Some((data.mac.as_bytes().to_vec(), covered)),
                })
            }
            _ => Err(CmsError::WrongKind("encrypted")),
        }
    }

    /// Whether changes to the contents are noticed when it is opened.
    #[must_use]
    pub const fn is_authenticated(&self) -> bool {
        self.authentication.is_some()
    }

    /// Warns about encryption that is no longer secure, of the message or of the
    /// key in the certificate that opens it.
    #[must_use]
    pub fn outdated(&self, certificate: &Certificate) -> Vec<Outdated> {
        let cipher = (self.content.content_enc_alg.oid == DES3_CBC).then(Outdated::triple_des);
        let key = certificate
            .rsa_bits()
            .and_then(|bits| Outdated::rsa_certificate(&one_line(&certificate.name), bits));
        cipher.into_iter().chain(key).collect()
    }

    /// Whether the owner of a certificate can open it.
    #[must_use]
    pub fn is_for(&self, certificate: &Certificate) -> bool {
        Recipient::read(certificate.clone()).is_ok_and(|recipient| {
            self.recipients
                .0
                .iter()
                .any(|info| is_for(info, &recipient))
        })
    }

    /// Decrypts the contents with the private key of a certificate, in PKCS#8
    /// form.
    ///
    /// Nothing is returned if an authenticated message was changed. For other
    /// messages, changes can go unnoticed, see [`Self::is_authenticated`].
    ///
    /// # Errors
    /// Fails when the message is not for this certificate, the key is wrong,
    /// or the message was changed.
    pub fn open(&self, certificate: &Certificate, key: &[u8]) -> Result<Secret, CmsError> {
        let recipient = Recipient::read(certificate.clone())?;
        let info = self
            .recipients
            .0
            .iter()
            .find(|info| is_for(info, &recipient))
            .ok_or_else(|| CmsError::NotForYou(one_line(&certificate.name)))?;
        // First, because its errors must not tell anyone that the key was right.
        let contents = self.contents()?;
        let key = match info {
            RecipientInfo::Ktri(info) => unwrap_rsa(info, key, certificate.short_rsa_bits())?,
            RecipientInfo::Kari(info) => {
                let wrapped = agreed_key(info, &recipient).ok_or(CmsError::Unreadable)?;
                unwrap_ecdh(info, wrapped.as_bytes(), key)?
            }
            RecipientInfo::Ori(info) => {
                unwrap_ml_kem(&kem_info(info).ok_or(CmsError::Unreadable)?, key)?
            }
            RecipientInfo::Kekri(_) | RecipientInfo::Pwri(_) => return Err(CmsError::Unreadable),
        };
        contents.open(&key)
    }

    /// Checks everything about the contents that needs no key.
    fn contents(&self) -> Result<Contents<'_>, CmsError> {
        let algorithm = &self.content.content_enc_alg;
        let data = self.content.encrypted_content.as_ref();
        let data = data.ok_or(CmsError::Unreadable)?.as_bytes();
        let parameters = algorithm.parameters.as_ref().ok_or(CmsError::Unreadable)?;
        let key = match algorithm.oid {
            AES128_CBC | AES128_GCM => 16,
            AES192_CBC | AES192_GCM => 24,
            AES256_CBC | AES256_GCM => 32,
            DES3_CBC => triple_des::KEY,
            other => return Err(CmsError::Unsupported(format!("the cipher {other}"))),
        };
        let start = || -> Result<OctetString, CmsError> {
            parameters.decode_as().map_err(|_| CmsError::Unreadable)
        };
        let mode = match (algorithm.oid, &self.authentication) {
            (AES128_GCM | AES192_GCM | AES256_GCM, Some((tag, covered))) => {
                let parameters: GcmParameters =
                    parameters.decode_as().map_err(|_| CmsError::Unreadable)?;
                // A shorter code would make it easier to guess one.
                if tag.len() != usize::from(TAG) || parameters.tag_length != TAG {
                    return Err(CmsError::Unsupported(
                        "a shortened authentication code".to_owned(),
                    ));
                }
                let nonce = Nonce::try_assume_unique_for_key(parameters.nonce.as_bytes())
                    .map_err(|_| CmsError::Unreadable)?;
                Mode::Gcm {
                    nonce,
                    tag,
                    covered,
                }
            }
            (AES128_CBC | AES192_CBC | AES256_CBC, None) => {
                let start = start()?.as_bytes().try_into();
                Mode::Cbc(start.map_err(|_| CmsError::Unreadable)?)
            }
            (DES3_CBC, None) => {
                let start = start()?.as_bytes().try_into();
                Mode::TripleDes(start.map_err(|_| CmsError::Unreadable)?)
            }
            // Contents without the protection that the cipher is for.
            _ => return Err(CmsError::Unreadable),
        };
        Ok(Contents { data, key, mode })
    }
}

/// How the contents are encrypted, with everything but the key.
enum Mode<'a> {
    Gcm {
        nonce: Nonce,
        tag: &'a [u8],
        /// What the code covers besides the contents.
        covered: &'a [u8],
    },
    Cbc([u8; 16]),
    TripleDes([u8; triple_des::BLOCK]),
}

/// Encrypted contents that are ready for their key.
struct Contents<'a> {
    data: &'a [u8],
    /// Length of the key in bytes.
    key: usize,
    mode: Mode<'a>,
}

impl Contents<'_> {
    /// Every failure looks the same, see [`triple_des::open`].
    fn open(self, key: &[u8]) -> Result<Secret, CmsError> {
        if key.len() != self.key {
            return Err(CmsError::CannotOpen);
        }
        let mut data = Zeroizing::new(self.data.to_vec());
        let length = match self.mode {
            Mode::Gcm {
                nonce,
                tag,
                covered,
            } => {
                data.extend_from_slice(tag);
                gcm(key)?
                    .open_in_place(nonce, Aad::from(covered), &mut data)
                    .map_err(|_| CmsError::CannotOpen)?
                    .len()
            }
            Mode::Cbc(start) => {
                let context = DecryptionContext::Iv128(FixedLength::from(&start));
                let cipher = match self.key {
                    16 => &AES_128,
                    24 => &AES_192,
                    _ => &AES_256,
                };
                UnboundCipherKey::new(cipher, key)
                    .and_then(PaddedBlockDecryptingKey::cbc_pkcs7)
                    .and_then(|key| Ok(key.decrypt(&mut data, context)?.len()))
                    .map_err(|_| CmsError::CannotOpen)?
            }
            Mode::TripleDes(start) => triple_des::open(key, &start, &mut data)?,
        };
        data.truncate(length);
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// OpenSSL encrypts with ML-KEM only since version 3.6, so this makes the
    /// message itself.
    #[test]
    fn key_for_ml_kem_can_be_wrapped_with_aes_192() {
        let private = DecapsulationKey::generate(&kem::ML_KEM_768).unwrap();
        let public = private.encapsulation_key().unwrap();
        let (ciphertext, secret) = public.encapsulate().unwrap();
        let wrap = plain(AES192_WRAP);
        let length = wrap_length(&wrap).unwrap();
        assert_eq!(length, 24);
        let kek = kem_key(secret.as_ref(), &wrap, length, None).unwrap();
        let mut wrapped = [0; 32];
        KwAes192::new_from_slice(&kek)
            .unwrap()
            .wrap_key(&[7; 24], &mut wrapped)
            .unwrap();
        let info = |wrapped: &[u8], wrap| KemRecipientInfo {
            version: CmsVersion::V0,
            rid: RecipientIdentifier::SubjectKeyIdentifier(SubjectKeyIdentifier(
                OctetString::new([1]).unwrap(),
            )),
            kem: plain(ML_KEM_768),
            kem_ct: OctetString::new(ciphertext.as_ref()).unwrap(),
            kdf: plain(HKDF_WITH_SHA256),
            kek_length: 24,
            ukm: None,
            wrap,
            encrypted_key: OctetString::new(wrapped).unwrap(),
        };
        let long = OctetString::new(private.key_bytes().unwrap().as_ref()).unwrap();
        let key = pkcs8::PrivateKeyInfoOwned::new(
            plain(ML_KEM_768),
            OctetString::new(long.to_der().unwrap()).unwrap(),
        );
        let key = key.to_der().unwrap();
        let opened = unwrap_ml_kem(&info(&wrapped, wrap.clone()), &key).unwrap();
        assert_eq!(opened[..], [7; 24]);
        wrapped[5] ^= 1;
        let damaged = unwrap_ml_kem(&info(&wrapped, wrap), &key);
        assert!(matches!(damaged, Err(CmsError::CannotOpen)));
    }
}
