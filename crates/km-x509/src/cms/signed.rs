//! Signing, and checking signatures.

use super::key::{self, Hash, Signer};
use super::{CmsError, ID_DATA, ID_SIGNED, read_info, write_info};
use crate::chain::{Certificate, Purpose, Trust, check, check_path};
use crate::inspect::SHORTEST_RSA;
use crate::text::one_line;
use crate::trust::{Revocation, Trusted, Voucher};
use crate::weak::Weak;
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::CmsVersion;
use cms::signed_data::{
    CertificateSet, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo, SignerInfos,
};
use der::asn1::{ObjectIdentifier, OctetString, SetOfVec, UtcTime};
use der::{Any, DateTime, Decode, Encode};
use km_core::outdated::Outdated;
use std::time::Duration;
use x509_cert::attr::{Attribute, Attributes};
use x509_cert::ext::pkix::SubjectKeyIdentifier;
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_cert::time::Time;

const CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const SIGNING_TIME: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.5");

/// Where the signed contents go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    /// They stay a file of their own.
    Detached,
    /// They become a part of the message.
    Attached,
}

/// What a signature is worth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Intact, and an authority that you trust vouches for the signer.
    Trusted,
    /// Intact, but nobody you trust vouches for the signer.
    UnknownSigner,
    /// Intact and once trusted, but a certificate has expired.
    Expired {
        /// Whether the certificates were valid at the time of signing, which
        /// only the signer confirms.
        when_signed: bool,
    },
    /// Intact, but the certificate or an authority above it was revoked, as the
    /// text says. The time of signing is no excuse, because only the signer
    /// confirms it.
    Revoked(String),
    /// The contents were changed, or the signature is not acceptable for the
    /// reason given.
    Invalid(String),
}

/// A signature and the result of checking it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// Certificate of the signer, if it is known.
    pub certificate: Option<Certificate>,
    /// Time of signing in seconds since 1970, according to the signer.
    pub time: Option<u64>,
    /// What it is worth.
    pub verdict: Verdict,
    /// Whether it fits the contents. It may still be worthless.
    pub intact: bool,
    /// What is known about the revocation of the certificate.
    pub revocation: Revocation,
    /// The authority that vouches for the signer, if one does.
    pub voucher: Option<Voucher>,
    /// What the user would have to accept, if it was refused only because of
    /// weak signatures.
    pub needs: Weak,
    /// What the result relies on although it should be replaced.
    pub outdated: Vec<Outdated>,
    /// Everything weak in it and above its certificate, accepted or not.
    pub(crate) weak: Weak,
    pub(crate) attributes: Vec<Attribute>,
}

/// A signed message that was checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    /// What was signed and checked, if it came from the message itself and not
    /// from a separate file.
    pub content: Option<Vec<u8>>,
    /// Kind of the contents.
    pub(crate) content_type: ObjectIdentifier,
    /// All signatures.
    pub signatures: Vec<Signature>,
}

/// The only value of an attribute, if it is there exactly once.
pub fn attribute(attributes: &[Attribute], oid: ObjectIdentifier) -> Option<&Any> {
    let mut found = attributes.iter().filter(|attribute| attribute.oid == oid);
    let (attribute, None) = (found.next()?, found.next()) else {
        return None;
    };
    match attribute.values.as_slice() {
        [value] => Some(value),
        _ => None,
    }
}

fn new_attribute(oid: ObjectIdentifier, value: &impl Encode) -> Result<Attribute, der::Error> {
    let mut values = SetOfVec::new();
    values.insert(Any::from_der(&value.to_der()?)?)?;
    Ok(Attribute { oid, values })
}

fn encode_time(seconds: u64) -> Result<Time, der::Error> {
    let time = DateTime::from_unix_duration(Duration::from_secs(seconds))?;
    Ok(match UtcTime::from_date_time(time) {
        Ok(time) => Time::UtcTime(time),
        Err(_) => Time::GeneralTime(time.into()),
    })
}

/// Signs contents. `time` is in seconds since 1970. The result is in DER
/// format.
///
/// # Errors
/// Fails when the key cannot be used.
pub fn sign(
    signer: &Signer,
    content: &[u8],
    placement: Placement,
    time: u64,
) -> Result<Vec<u8>, CmsError> {
    let hash = signer.hash();
    let digest = OctetString::new(hash.digest(content).as_ref())?;
    let attributes = SetOfVec::try_from(vec![
        new_attribute(CONTENT_TYPE, &ID_DATA)?,
        new_attribute(SIGNING_TIME, &encode_time(time)?)?,
        new_attribute(MESSAGE_DIGEST, &digest)?,
    ])?;
    let signature = signer.sign(&attributes.to_der()?)?;
    let certificate = key::parse(signer.certificate())?;
    let digest_alg = AlgorithmIdentifierOwned {
        oid: hash.oid(),
        parameters: None,
    };
    let info = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: certificate.tbs_certificate().issuer().clone(),
            serial_number: certificate.tbs_certificate().serial_number().clone(),
        }),
        digest_alg: digest_alg.clone(),
        signed_attrs: Some(attributes),
        signature_algorithm: signer.algorithm(),
        signature: OctetString::new(signature)?,
        unsigned_attrs: None,
    };
    let mut certificates = vec![CertificateChoices::Certificate(certificate)];
    for issuer in signer.issuers() {
        if issuer != signer.certificate() {
            certificates.push(CertificateChoices::Certificate(key::parse(issuer)?));
        }
    }
    let econtent = match placement {
        Placement::Detached => None,
        Placement::Attached => Some(Any::encode_from(&OctetString::new(content)?)?),
    };
    let message = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: SetOfVec::try_from(vec![digest_alg])?,
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: ID_DATA,
            econtent,
        },
        certificates: Some(CertificateSet::try_from(certificates)?),
        crls: None,
        signer_infos: SignerInfos::try_from(vec![info])?,
    };
    write_info(ID_SIGNED, &message)
}

fn is_signer(certificate: &Certificate, id: &SignerIdentifier) -> bool {
    let Ok(parsed) = key::parse(certificate) else {
        return false;
    };
    let parsed = parsed.tbs_certificate();
    match id {
        SignerIdentifier::IssuerAndSerialNumber(id) => {
            *parsed.issuer() == id.issuer && *parsed.serial_number() == id.serial_number
        }
        SignerIdentifier::SubjectKeyIdentifier(id) => matches!(
            parsed.get_extension::<SubjectKeyIdentifier>(),
            Ok(Some((_, own))) if own == *id
        ),
    }
}

/// Whether contents without signed attributes could be the attributes of
/// another signature, presented as contents.
fn looks_like_attributes(content: &[u8]) -> bool {
    content.first() == Some(&0x31)
        && Attributes::from_der(content)
            .is_ok_and(|list| list.iter().any(|a| a.oid == MESSAGE_DIGEST))
}

/// Checks that the signature fits the contents. Returns why others may be able to
/// forge it, so that the caller can refuse it.
fn check_contents(
    info: &SignerInfo,
    certificate: &Certificate,
    content_type: ObjectIdentifier,
    content: &[u8],
) -> Result<Weak, String> {
    const CHANGED: &str = "the contents or the signature were changed";
    let text = |error: CmsError| error.to_string();
    if certificate
        .rsa_bits()
        .is_some_and(|bits| bits < SHORTEST_RSA)
    {
        return Err(refusal(Weak::SHORT_RSA, certificate));
    }
    let hash = Hash::from_old_oid(info.digest_alg.oid).map_err(text)?;
    let signed = match &info.signed_attrs {
        Some(attributes) => {
            let list = attributes.as_slice();
            let kind = attribute(list, CONTENT_TYPE).and_then(|value| value.decode_as().ok());
            if kind != Some(content_type) {
                return Err("it was made for another kind of contents".to_owned());
            }
            let digest = attribute(list, MESSAGE_DIGEST)
                .and_then(|value| value.decode_as::<OctetString>().ok());
            if digest.is_none_or(|digest| digest.as_bytes() != hash.digest(content).as_ref()) {
                return Err(CHANGED.to_owned());
            }
            attributes.to_der().map_err(|error| error.to_string())?
        }
        None if content_type != ID_DATA || looks_like_attributes(content) => {
            return Err("it does not say what it was made for".to_owned());
        }
        None => content.to_vec(),
    };
    let algorithm = &info.signature_algorithm;
    let signature = info.signature.as_bytes();
    match key::verify(certificate, algorithm, hash, &signed, signature) {
        Ok(true) => Ok(Weak::new(
            hash == Hash::Sha1 || key::uses_sha1(algorithm),
            certificate.short_rsa_bits().is_some(),
        )),
        Ok(false) => Err(CHANGED.to_owned()),
        Err(error) => Err(text(error)),
    }
}

/// What to compare signatures with.
pub(crate) struct Judge<'a> {
    pub trusted: &'a Trusted,
    pub purpose: Purpose,
    /// Seconds since 1970.
    pub now: u64,
    /// Which weak signatures the user accepts.
    pub accepted: Weak,
}

/// Why a signature by this certificate is refused that is weak for the given
/// reasons.
fn refusal(weak: Weak, certificate: &Certificate) -> String {
    let bits = certificate.rsa_bits().unwrap_or_default();
    let name = one_line(&certificate.name);
    match (weak.sha1, weak.short_rsa) {
        (true, true) => format!(
            "it was made with SHA-1 and with the RSA key of {name}, which has only {bits} bits, \
             so others can forge it"
        ),
        (false, true) => format!(
            "it was made with the RSA key of {name}, which has only {bits} bits and can be broken"
        ),
        _ => "the signature uses SHA-1, which is no longer secure, because others can forge it"
            .to_owned(),
    }
}

fn check_signature(
    info: &SignerInfo,
    certificates: &[Certificate],
    content_type: ObjectIdentifier,
    content: &[u8],
    judge: &Judge<'_>,
) -> Signature {
    let attributes = info
        .signed_attrs
        .as_ref()
        .map_or_else(Vec::new, |list| list.as_slice().to_vec());
    let time = attribute(&attributes, SIGNING_TIME)
        .and_then(|value| value.decode_as::<Time>().ok())
        .map(|time| time.to_unix_duration().as_secs());
    let certificate = certificates
        .iter()
        .chain(&judge.trusted.authorities)
        .chain(&judge.trusted.issuers)
        .find(|certificate| is_signer(certificate, &info.sid))
        .cloned();
    let Some(signer) = &certificate else {
        return Signature {
            certificate: None,
            time,
            verdict: Verdict::Invalid(
                "the certificate of the signer is missing, so it cannot be checked".to_owned(),
            ),
            intact: false,
            revocation: Revocation::Unknown,
            voucher: None,
            needs: Weak::NONE,
            weak: Weak::NONE,
            outdated: Vec::new(),
            attributes,
        };
    };
    let contents = check_contents(info, signer, content_type, content);
    let own_weak = contents.as_ref().copied().unwrap_or_default();
    let fits = contents.is_ok();
    let refused = own_weak.without(judge.accepted);
    let contents = contents.and_then(|_| {
        if refused.is_none() {
            Ok(())
        } else {
            Err(refusal(refused, signer))
        }
    });
    let intact = contents.is_ok();
    let judgement = check(
        signer,
        certificates,
        judge.trusted,
        judge.purpose,
        judge.now,
        judge.accepted,
    );
    let was_trusted = |time| {
        let path = check_path(
            signer,
            certificates,
            judge.trusted,
            judge.purpose,
            time,
            judge.accepted,
        );
        path.trust == Trust::Trusted
    };
    let verdict = match contents {
        Err(reason) => Verdict::Invalid(reason),
        Ok(()) => match judgement.trust {
            Trust::Trusted => Verdict::Trusted,
            Trust::Unknown => Verdict::UnknownSigner,
            Trust::Expired => Verdict::Expired {
                when_signed: time.is_some_and(|time| time <= judge.now && was_trusted(time)),
            },
            // The time in the signature is no proof that it is older.
            Trust::Revoked(reason) => Verdict::Revoked(reason),
            Trust::Refused(reason) => {
                Verdict::Invalid(format!("the certificate is not acceptable: {reason}"))
            }
        },
    };
    // Everything at once, so that the user is not asked again for the next reason.
    let weak = if fits {
        own_weak.and(judgement.needs).and(judgement.accepted)
    } else {
        Weak::NONE
    };
    let is_refused = !refused.is_none() || !judgement.needs.is_none();
    Signature {
        certificate,
        time,
        verdict,
        voucher: judgement.voucher.filter(|_| intact),
        needs: if is_refused { weak } else { Weak::NONE },
        weak,
        outdated: own_weak
            .sha1
            .then(|| Outdated::sha1("these contents"))
            .into_iter()
            .chain(judgement.outdated)
            .collect(),
        intact,
        revocation: judgement.revocation,
        attributes,
    }
}

pub(crate) fn verify_for(
    message: &[u8],
    detached: Option<&[u8]>,
    judge: &Judge<'_>,
) -> Result<Signed, CmsError> {
    let info = read_info(message)?;
    if info.content_type != ID_SIGNED {
        return Err(CmsError::WrongKind("signed"));
    }
    let data: SignedData = info.content.decode_as().map_err(|_| CmsError::Unreadable)?;
    let own = match &data.encap_content_info.econtent {
        Some(content) => Some(
            content
                .decode_as::<OctetString>()
                .map_err(|_| CmsError::Unreadable)?
                .into_bytes()
                .into_vec(),
        ),
        None => None,
    };
    // A given file counts, so that a message cannot vouch for another one.
    let content = detached.or(own.as_deref());
    let content = content.ok_or(CmsError::ContentNeeded)?;
    let mut certificates = Vec::new();
    for choice in data.certificates.iter().flat_map(|set| set.0.iter()) {
        if let CertificateChoices::Certificate(certificate) = choice {
            certificates.push(Certificate::from_der(&certificate.to_der()?)?);
        }
    }
    let content_type = data.encap_content_info.econtent_type;
    let signatures = data
        .signer_infos
        .0
        .iter()
        .map(|info| check_signature(info, &certificates, content_type, content, judge))
        .collect();
    Ok(Signed {
        // Contents that nobody checked are never handed out.
        content: own.filter(|_| detached.is_none()),
        content_type,
        signatures,
    })
}

/// Checks all signatures of a message in DER format.
///
/// `detached` are the signed contents if they are not in the message.
/// `trusted` says who can vouch for signers, and `now` is the current
/// time in seconds since 1970. `accepted` says which weak signatures the user
/// accepts. A message without any signature gives an empty list, which proves
/// nothing.
///
/// # Errors
/// Fails when the message cannot be read. A wrong signature is no error but a
/// [`Verdict`].
pub fn verify(
    message: &[u8],
    detached: Option<&[u8]>,
    trusted: &Trusted,
    now: u64,
    accepted: Weak,
) -> Result<Signed, CmsError> {
    let judge = Judge {
        trusted,
        purpose: Purpose::Message,
        now,
        accepted,
    };
    verify_for(message, detached, &judge)
}
