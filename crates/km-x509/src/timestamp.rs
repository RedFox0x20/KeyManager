//! Timestamps from a trusted server, which prove when a file existed
//! (RFC 3161).
//!
//! Everything about the crate `x509-tsp` stays in this module. The server sees
//! only a hash of the file.

use crate::chain::{Certificate, Purpose};
use crate::cms::{CmsError, Hash as Digest, Judge, Verdict, attribute, verify_for};
use crate::inspect::hex;
use crate::text::one_line;
use crate::trust::{Revocation, Trusted, Voucher};
use crate::weak::Weak;
use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use der::asn1::{Int, ObjectIdentifier, OctetString};
use der::{Any, Decode, Encode, Sequence};
use km_core::outdated::Outdated;
use km_platform::http::{HttpError, Transport, post};
use x509_cert::ext::pkix::name::GeneralNames;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::AlgorithmIdentifier;
use x509_tsp::{MessageImprint, TimeStampReq, TimeStampResp, TspVersion, TstInfo};

const TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
const SIGNING_CERTIFICATE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.12");
const SIGNING_CERTIFICATE_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");
const WEAK_HASH: &str = "it knows the file only by SHA-1, which is no longer secure, because others can make two files with the same hash";
/// More than any server sends.
const LIMIT: u64 = 1 << 20;

/// Servers that anyone can use, as suggestions. None is contacted unless the
/// user names it.
pub const SERVERS: &[(&str, &str)] = &[
    ("DigiCert", "http://timestamp.digicert.com"),
    ("Sectigo", "http://timestamp.sectigo.com"),
    ("freeTSA", "https://freetsa.org/tsr"),
];

/// A timestamp cannot be obtained or read.
#[derive(Debug, thiserror::Error)]
pub enum TimestampError {
    /// The server could not be reached.
    #[error(transparent)]
    Http(#[from] HttpError),
    /// The server refused.
    #[error("the time server refused the request{0}")]
    Refused(String),
    /// The answer belongs to another request.
    #[error("the answer does not fit the request: {0}")]
    Mismatch(&'static str),
    /// The data is something else, or damaged.
    #[error("this is not a readable timestamp")]
    Unreadable,
    /// The signature could not be checked.
    #[error(transparent)]
    Cms(#[from] CmsError),
    /// The request could not be written.
    #[error("the request cannot be encoded: {0}")]
    Encoding(#[from] der::Error),
}

/// Hash of the file that is sent to the server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Hash {
    /// SHA-256, which every server accepts.
    #[default]
    Sha256,
    /// SHA-512.
    Sha512,
}

impl From<Hash> for Digest {
    fn from(hash: Hash) -> Self {
        match hash {
            Hash::Sha256 => Self::Sha256,
            Hash::Sha512 => Self::Sha512,
        }
    }
}

/// A question to a time server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request(TimeStampReq);

impl Request {
    /// Asks for a timestamp of `data`, with a random number that makes the
    /// answer fit only this request.
    ///
    /// # Errors
    /// Fails when the request cannot be encoded.
    pub fn new(data: &[u8], hash: Hash) -> Result<Self, TimestampError> {
        let hash = Digest::from(hash);
        let mut nonce: [u8; 16] = rand::random();
        // Positive, and as short as the format demands.
        nonce[0] = nonce[0] & 0x7f | 0x40;
        Ok(Self(TimeStampReq {
            version: TspVersion::V1,
            message_imprint: MessageImprint {
                hash_algorithm: AlgorithmIdentifier {
                    oid: hash.oid(),
                    parameters: Some(Any::null()),
                },
                hashed_message: OctetString::new(hash.digest(data).as_ref())?,
            },
            req_policy: None,
            nonce: Some(Int::new(&nonce)?),
            cert_req: true,
            extensions: None,
        }))
    }

    /// Reads a request that was saved.
    ///
    /// # Errors
    /// Fails when it is something else or damaged.
    pub fn read(data: &[u8]) -> Result<Self, TimestampError> {
        TimeStampReq::from_der(data)
            .map(Self)
            .map_err(|_| TimestampError::Unreadable)
    }

    /// The request in the format that servers and `openssl ts` read.
    ///
    /// # Errors
    /// Fails when it cannot be encoded.
    pub fn to_der(&self) -> Result<Vec<u8>, TimestampError> {
        Ok(self.0.to_der()?)
    }
}

/// A timestamp that was checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timestamp {
    /// The confirmed time in seconds since 1970.
    pub time: u64,
    /// Number that the server gave it, in hexadecimal digits.
    pub serial: String,
    /// Rules that the server follows, as a registered number.
    pub policy: String,
    /// Certificate of the server, if it is known.
    pub certificate: Option<Certificate>,
    /// What it is worth.
    pub verdict: Verdict,
    /// What is known about the revocation of the certificate.
    pub revocation: Revocation,
    /// The authority that vouches for the server, if one does.
    pub voucher: Option<Voucher>,
    /// What the user would have to accept, if it was refused only because of
    /// weak signatures.
    pub needs: Weak,
    /// What the result relies on although it should be replaced.
    pub outdated: Vec<Outdated>,
}

/// Reference to the certificate that signed, as it was in the beginning.
#[derive(Sequence)]
struct CertificateId {
    hash: OctetString,
    #[asn1(optional = "true")]
    issuer: Option<IssuerSerial>,
}

#[derive(Sequence)]
struct CertificateIdV2 {
    #[asn1(optional = "true")]
    algorithm: Option<AlgorithmIdentifier<Any>>,
    hash: OctetString,
    #[asn1(optional = "true")]
    issuer: Option<IssuerSerial>,
}

#[derive(Sequence)]
struct IssuerSerial {
    issuer: GeneralNames,
    serial: SerialNumber,
}

#[derive(Sequence)]
struct References<T: for<'a> Decode<'a, Error = der::Error> + Encode> {
    certificates: Vec<T>,
    #[asn1(optional = "true")]
    policies: Option<Any>,
}

/// Whether the signature names this certificate, so that it cannot be
/// exchanged for another one with the same key. The old form of the attribute
/// has a hash with SHA-1. That is enough here, because nobody can make another
/// certificate that has the same hash as an existing one.
fn names_certificate(signature: &crate::cms::Signature, certificate: &Certificate) -> bool {
    if let Some(value) = attribute(&signature.attributes, SIGNING_CERTIFICATE_V2) {
        let list: Option<References<CertificateIdV2>> = value.decode_as().ok();
        return list
            .and_then(|list| list.certificates.into_iter().next())
            .is_some_and(|id| {
                let hash = id.algorithm.map_or(Ok(Digest::Sha256), |algorithm| {
                    Digest::from_old_oid(algorithm.oid)
                });
                hash.is_ok_and(|hash| hash.digest(certificate.der()).as_ref() == id.hash.as_bytes())
            });
    }
    let list: Option<References<CertificateId>> =
        attribute(&signature.attributes, SIGNING_CERTIFICATE).and_then(|v| v.decode_as().ok());
    list.and_then(|list| list.certificates.into_iter().next())
        .is_some_and(|id| {
            digest(&SHA1_FOR_LEGACY_USE_ONLY, certificate.der()).as_ref() == id.hash.as_bytes()
        })
}

/// Takes the timestamp out of the answer of a server.
fn token(answer: &[u8]) -> Result<Vec<u8>, TimestampError> {
    if crate::cms::kind(answer).is_some() {
        // It was taken out already.
        return Ok(answer.to_vec());
    }
    let answer = TimeStampResp::from_der(answer).map_err(|_| TimestampError::Unreadable)?;
    match answer.time_stamp_token {
        // Granted, or granted with changes.
        Some(token) if answer.status.status as u8 <= 1 => Ok(token.to_der()?),
        _ => {
            let reasons = answer.status.status_string.unwrap_or_default();
            let reasons: Vec<_> = reasons.iter().map(ToString::to_string).collect();
            let text = if reasons.is_empty() {
                String::new()
            } else {
                format!(": {}", one_line(&reasons.join(" ")))
            };
            Err(TimestampError::Refused(text))
        }
    }
}

/// Asks a server for a timestamp and returns its answer, which should be
/// saved. It fits the request but is not checked otherwise.
///
/// # Errors
/// Fails when the server cannot be reached, refuses, or sends something else.
pub fn fetch(server: &str, request: &Request) -> Result<Vec<u8>, TimestampError> {
    let answer = post(
        server,
        "application/timestamp-query",
        &request.to_der()?,
        // The answer is signed, and many servers offer nothing else.
        Transport::Any,
        LIMIT,
    )?;
    let judge = Judge {
        trusted: &Trusted::default(),
        purpose: Purpose::Timestamp,
        now: 0,
        accepted: Weak::NONE,
    };
    let signed = verify_for(&token(&answer)?, None, &judge)?;
    fits(&read_info(&signed)?, request)?;
    Ok(answer)
}

fn read_info(signed: &crate::cms::Signed) -> Result<TstInfo, TimestampError> {
    let content = signed.content.as_deref();
    match content {
        Some(content) if signed.content_type == TST_INFO => {
            TstInfo::from_der(content).map_err(|_| TimestampError::Unreadable)
        }
        _ => Err(TimestampError::Unreadable),
    }
}

/// Checks that a timestamp answers a request.
fn fits(info: &TstInfo, request: &Request) -> Result<(), TimestampError> {
    let (own, wanted) = (&info.message_imprint, &request.0.message_imprint);
    if own.hash_algorithm.oid != wanted.hash_algorithm.oid
        || own.hashed_message != wanted.hashed_message
    {
        return Err(TimestampError::Mismatch("it is for another file"));
    }
    if info.nonce != request.0.nonce {
        return Err(TimestampError::Mismatch("its random number is different"));
    }
    Ok(())
}

/// Checks a timestamp, or the answer of a server that contains it.
///
/// `request` is the request that it must answer, if that was kept.
/// `trusted` says who can vouch for time servers, and `now` is the
/// current time in seconds since 1970. `accepted` says which weak
/// signatures the user accepts, and whether hashes with SHA-1.
///
/// # Errors
/// Fails when it cannot be read or does not answer the request. A timestamp
/// that proves nothing about the data is no error but a [`Verdict`].
pub fn verify(
    timestamp: &[u8],
    data: &[u8],
    request: Option<&Request>,
    trusted: &Trusted,
    now: u64,
    accepted: Weak,
) -> Result<Timestamp, TimestampError> {
    let judge = Judge {
        trusted,
        purpose: Purpose::Timestamp,
        now,
        accepted,
    };
    let signed = verify_for(&token(timestamp)?, None, &judge)?;
    let info = read_info(&signed)?;
    if let Some(request) = request {
        fits(&info, request)?;
    }
    let [signature] = &signed.signatures[..] else {
        return Err(TimestampError::Unreadable);
    };
    let time = info.gen_time.to_unix_duration().as_secs();
    let imprint = &info.message_imprint;
    let hash = Digest::from_old_oid(imprint.hash_algorithm.oid);
    let is_weak = matches!(hash, Ok(Digest::Sha1));
    let named = signature
        .certificate
        .as_ref()
        .is_some_and(|certificate| names_certificate(signature, certificate));
    let fits_file = hash
        .as_ref()
        .is_ok_and(|hash| hash.digest(data).as_ref() == imprint.hashed_message.as_bytes());
    let invalid = |reason: &str| Verdict::Invalid(reason.to_owned());
    let verdict = match (&signature.verdict, hash) {
        (_, Err(error)) => Verdict::Invalid(error.to_string()),
        _ if !fits_file => invalid("it was made for another file, or the file was changed"),
        (Verdict::Revoked(reason), _) => Verdict::Revoked(reason.clone()),
        (Verdict::Invalid(reason), _) => Verdict::Invalid(reason.clone()),
        _ if is_weak && !accepted.sha1 => invalid(WEAK_HASH),
        _ if !named => invalid("it does not name the certificate of the time server"),
        _ if time > now.saturating_add(300) => invalid("it states a time in the future"),
        (verdict, _) => match (verdict, &signature.certificate) {
            // What the server states about the time, not what it claims about
            // its own signature.
            (Verdict::Expired { .. }, Some(certificate)) => Verdict::Expired {
                when_signed: certificate.is_valid_at(time),
            },
            // The clock of the server is wrong, or somebody else has its key.
            (Verdict::Trusted, Some(certificate)) if !certificate.is_valid_at(time) => invalid(
                "it states a time at which the certificate of the time server was not valid",
            ),
            _ => verdict.clone(),
        },
    };
    Ok(Timestamp {
        time,
        serial: hex(info.serial_number.as_bytes()),
        policy: info.policy.to_string(),
        certificate: signature.certificate.clone(),
        voucher: signature
            .voucher
            .clone()
            .filter(|_| verdict == Verdict::Trusted),
        needs: if fits_file
            && (!signature.needs.is_none()
                || matches!(&verdict, Verdict::Invalid(reason) if reason == WEAK_HASH))
        {
            signature.weak.and(Weak::new(is_weak, false))
        } else {
            Weak::NONE
        },
        outdated: is_weak
            .then(|| Outdated::sha1("this timestamp"))
            .into_iter()
            .chain(signature.outdated.iter().cloned())
            .collect(),
        verdict,
        revocation: signature.revocation.clone(),
    })
}
