//! Checks certificates against the authorities that the user trusts.

use crate::ca::CertError;
use crate::chain::Certificate;
use crate::inspect::{
    self, SAFE_RSA, SHORTEST_RSA, addresses, comparable_names, parse, rsa_bits, seconds, serial,
};
use crate::issue::Usage;
use crate::name::Name;
use crate::revocation::{Reason, Record};
use crate::text::one_line;
use crate::trust::TrustedBy;
use crate::weak::{self, Weak, is_sha1};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA512_ASN1, ECDSA_P384_SHA512_ASN1, ECDSA_P521_SHA256_ASN1, ECDSA_P521_SHA384_ASN1,
    ECDSA_P521_SHA512_ASN1, ML_DSA_44, ML_DSA_65, ML_DSA_87, UnparsedPublicKey,
    VerificationAlgorithm,
};
use km_core::outdated::Outdated;
use std::net::IpAddr;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::{GeneralName, IssuingDistributionPoint, ParsedExtension};
use x509_parser::parse_x509_crl;
use x509_parser::revocation_list::CertificateRevocationList;
use x509_parser::x509::{AlgorithmIdentifier, SubjectPublicKeyInfo};

/// More levels than this do not occur in practice.
const LONGEST: usize = 10;

/// Why a signature was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SignatureError {
    /// It does not belong to the data and the key.
    #[error("the signature is wrong")]
    Wrong,
    /// It cannot be checked here.
    #[error("the signature uses an algorithm that cannot be checked here")]
    Unsupported,
    /// It fits, but proves nothing any more.
    #[error("the signature uses SHA-1, which is no longer secure, because others can forge it")]
    Weak,
    /// Anyone can forge it, so it is never accepted.
    #[error("the signature uses {0}, which anyone can forge")]
    Broken(&'static str),
    /// The RSA key of the signer has this many bits.
    #[error("the signature was made with an RSA key of only {0} bits, which can be broken")]
    ShortKey(usize),
    /// It uses SHA-1, and the RSA key of the signer has this many bits.
    #[error(
        "the signature uses SHA-1 and was made with an RSA key of only {0} bits, so others can \
         forge it"
    )]
    WeakShortKey(usize),
}

impl SignatureError {
    /// What the user would have to accept.
    const fn reasons(self) -> Weak {
        match self {
            Self::Weak => Weak::SHA1,
            Self::ShortKey(bits) if bits >= SHORTEST_RSA => Weak::SHORT_RSA,
            Self::WeakShortKey(_) => Weak::BOTH,
            _ => Weak::NONE,
        }
    }
}

/// Checks a signature that others may be able to forge, for these reasons. It has
/// to fit in any case, so that the user is asked to accept only what would be
/// accepted then.
fn check_weak(
    key: &SubjectPublicKeyInfo,
    algorithm: &AlgorithmIdentifier,
    signature: &[u8],
    data: &[u8],
    refused: Weak,
) -> Result<(), SignatureError> {
    let ours = weak::find(key, algorithm).ok_or(SignatureError::Unsupported)?;
    ours.verify_signature(&key.subject_public_key.data, data, signature)
        .map_err(|_| SignatureError::Wrong)?;
    let bits = rsa_bits(key).unwrap_or_default();
    match (refused.sha1, refused.short_rsa) {
        (false, false) => Ok(()),
        (true, false) => Err(SignatureError::Weak),
        (false, true) => Err(SignatureError::ShortKey(bits)),
        (true, true) => Err(SignatureError::WeakShortKey(bits)),
    }
}

/// Checks a signature over `data`, including ML-DSA. `accepted` says which weak
/// signatures the user accepts.
///
/// # Errors
/// Fails when it is wrong, weak or of an unknown kind.
pub fn check_signature(
    key: &SubjectPublicKeyInfo,
    algorithm: &AlgorithmIdentifier,
    signature: &[u8],
    data: &[u8],
    accepted: Weak,
) -> Result<(), SignatureError> {
    let id = algorithm.algorithm.to_id_string();
    let bits = rsa_bits(key);
    if let Some(bits) = bits.filter(|bits| *bits < SHORTEST_RSA) {
        return Err(SignatureError::ShortKey(bits));
    }
    match id.as_str() {
        "1.2.840.113549.1.1.2" => return Err(SignatureError::Broken("MD2")),
        "1.2.840.113549.1.1.3" => return Err(SignatureError::Broken("MD4")),
        "1.2.840.113549.1.1.4" => return Err(SignatureError::Broken("MD5")),
        _ => {}
    }
    let weak = Weak::new(is_sha1(&id), bits.is_some_and(|bits| bits < SAFE_RSA));
    if !weak.is_none() {
        let refused = weak.without(accepted);
        return check_weak(key, algorithm, signature, data, refused);
    }
    let own: Option<&'static dyn VerificationAlgorithm> = match id.as_str() {
        "2.16.840.1.101.3.4.3.17" => Some(&ML_DSA_44),
        "2.16.840.1.101.3.4.3.18" => Some(&ML_DSA_65),
        "2.16.840.1.101.3.4.3.19" => Some(&ML_DSA_87),
        _ => None,
    };
    if own.is_some() && key.algorithm.algorithm != algorithm.algorithm {
        return Err(SignatureError::Wrong);
    }
    if let Some(own) = own.or_else(|| rare_curve(key, &id)) {
        return UnparsedPublicKey::new(own, &key.subject_public_key.data)
            .verify(data, signature)
            .map_err(|_| SignatureError::Wrong);
    }
    let signature = x509_parser::asn1_rs::BitString::new(0, signature);
    x509_parser::verify::verify_signature(key, algorithm, &signature, data).map_err(|error| {
        match error {
            x509_parser::error::X509Error::SignatureUnsupportedAlgorithm => {
                SignatureError::Unsupported
            }
            _ => SignatureError::Wrong,
        }
    })
}

/// Combinations of curves and hash functions that `x509_parser` lacks.
fn rare_curve(
    key: &SubjectPublicKeyInfo,
    signature: &str,
) -> Option<&'static dyn VerificationAlgorithm> {
    let curve = key.algorithm.parameters.as_ref()?.as_oid().ok()?;
    Some(match (curve.to_id_string().as_str(), signature) {
        ("1.2.840.10045.3.1.7", "1.2.840.10045.4.3.4") => &ECDSA_P256_SHA512_ASN1,
        ("1.3.132.0.34", "1.2.840.10045.4.3.4") => &ECDSA_P384_SHA512_ASN1,
        ("1.3.132.0.35", "1.2.840.10045.4.3.2") => &ECDSA_P521_SHA256_ASN1,
        ("1.3.132.0.35", "1.2.840.10045.4.3.3") => &ECDSA_P521_SHA384_ASN1,
        ("1.3.132.0.35", "1.2.840.10045.4.3.4") => &ECDSA_P521_SHA512_ASN1,
        _ => return None,
    })
}

/// Something that makes a certificate unusable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Problem {
    /// The signature of its issuer.
    #[error("{0}")]
    Signature(#[from] SignatureError),
    /// It ended.
    #[error("it has expired")]
    Expired,
    /// Its validity begins later.
    #[error("it is not valid yet")]
    NotYetValid,
    /// It issued a certificate without the right to do so.
    #[error("it is not allowed to issue certificates")]
    NotAuthority,
    /// There are more levels below than it allows.
    #[error("it does not allow so many levels of authorities below it")]
    PathTooLong,
    /// The certificate is for something else.
    #[error("it is not meant for this use")]
    Usage,
    /// The name is not in the certificate.
    #[error("it is not valid for the name {0}")]
    Name(Name),
    /// An authority above allows only other names.
    #[error("an authority above it does not allow the name {0}")]
    ForbiddenName(String),
    /// It has rules that we do not know, so it has to be refused.
    #[error("it has an extension that cannot be checked here ({0})")]
    UnknownExtension(String),
    /// It was withdrawn.
    #[error("it was revoked: {0}")]
    Revoked(String),
    /// The newest revocation list that we have is too old.
    #[error("the revocation list is out of date")]
    OldRevocationList,
}

/// What is known about revocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revocation {
    /// It is a root, which nobody could revoke.
    NotApplicable,
    /// There is no list from the issuer.
    Unknown,
    /// A current list does not have it.
    NotListed,
    /// A list has it, or it is out of date.
    Problem,
}

/// One certificate on the way to the root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// Name of the owner.
    pub subject: String,
    /// SHA-256 of the certificate.
    pub fingerprint: String,
    /// Everything that is wrong with it.
    pub problems: Vec<Problem>,
    /// Whether it was revoked.
    pub revocation: Revocation,
}

/// Result of a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// It is valid, and the user or this system trusts its authority.
    Trusted,
    /// Nothing is wrong, but the authority is not known.
    UnknownAuthority,
    /// Something is wrong.
    Invalid,
}

/// Everything found out about a certificate and its issuers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The certificate first, and the authority at the top last.
    pub links: Vec<Link>,
    /// Who trusts the last one.
    pub trusted_by: Option<TrustedBy>,
    /// The authority that the user chose not to trust, if the way leads to one.
    pub distrusted: Option<Certificate>,
    /// The issuer that was not found, if the way ends early.
    pub missing_issuer: Option<String>,
    /// The certificate (DER) at the end, if it signed itself and nobody chose to
    /// trust it.
    pub untrusted_root: Option<Vec<u8>>,
    /// What still works, but should be replaced.
    pub outdated: Vec<Outdated>,
    /// What the user would have to accept, if a signature was refused only
    /// because it is weak.
    pub needs: Weak,
}

impl Report {
    /// The root (DER) that the user would have to trust, if nothing else is
    /// wrong.
    #[must_use]
    pub fn root_to_trust(&self) -> Option<&[u8]> {
        let is_reason = self.outcome() == Outcome::UnknownAuthority;
        self.untrusted_root.as_deref().filter(|_| is_reason)
    }

    /// Sums up the report.
    #[must_use]
    pub fn outcome(&self) -> Outcome {
        if self.links.iter().any(|link| !link.problems.is_empty()) {
            Outcome::Invalid
        } else if self.trusted_by.is_some() {
            Outcome::Trusted
        } else {
            Outcome::UnknownAuthority
        }
    }
}

/// What to check, and with what. All certificates and lists are DER.
#[derive(Debug, Clone, Default)]
pub struct Check {
    /// The certificate, followed by others that may lead to an authority.
    pub chain: Vec<Vec<u8>>,
    /// Certificates that the user trusts.
    pub trusted: Vec<Vec<u8>>,
    /// Certificates that this system trusts. Unreadable ones are ignored.
    pub system: Vec<Vec<u8>>,
    /// Authorities that the user does not trust, no matter who else does.
    pub distrusted: Vec<Certificate>,
    /// Revocation lists. Those with a wrong signature are ignored.
    pub lists: Vec<Vec<u8>>,
    /// Our own authorities (DER) and what they revoked.
    pub records: Vec<(Vec<u8>, Record)>,
    /// The time to check for, in seconds since 1970.
    pub time: u64,
    /// What the certificate should be good for.
    pub usage: Option<Usage>,
    /// The name it should be valid for.
    pub name: Option<Name>,
    /// Which weak signatures the user accepts in this check. They never count for
    /// revocation lists.
    pub accepted: Weak,
}

struct Path<'a> {
    certificates: Vec<&'a X509Certificate<'a>>,
    trusted_by: Option<TrustedBy>,
    distrusted: Option<Certificate>,
    /// What is wrong with the signature of the last one.
    signature: Option<SignatureError>,
    missing_issuer: Option<String>,
}

/// Whether the certificate names the key of another issuer of the same name.
fn names_other_key(certificate: &X509Certificate, issuer: &X509Certificate) -> bool {
    let wanted =
        certificate
            .iter_extensions()
            .find_map(|extension| match extension.parsed_extension() {
                ParsedExtension::AuthorityKeyIdentifier(id) => id.key_identifier.as_ref(),
                _ => None,
            });
    let own = issuer
        .iter_extensions()
        .find_map(|extension| match extension.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(id) => Some(id),
            _ => None,
        });
    wanted.zip(own).is_some_and(|(wanted, own)| wanted != own)
}

pub(crate) fn check_issuer(
    certificate: &X509Certificate,
    issuer: &X509Certificate,
    accepted: Weak,
) -> Result<(), SignatureError> {
    // The algorithm is written twice, and only one of them is signed.
    if certificate.signature_algorithm != certificate.tbs_certificate.signature {
        return Err(SignatureError::Wrong);
    }
    check_signature(
        issuer.public_key(),
        &certificate.signature_algorithm,
        &certificate.signature_value.data,
        certificate.tbs_certificate.as_ref(),
        accepted,
    )
}

/// Whether an authority signed a certificate.
pub(crate) fn issued_by(certificate: &X509Certificate, authority: &X509Certificate) -> bool {
    certificate.issuer().as_raw() == authority.subject().as_raw()
        && certificate.as_raw() != authority.as_raw()
        && check_issuer(certificate, authority, Weak::NONE).is_ok()
}

fn is_valid_at(certificate: &X509Certificate, time: u64) -> bool {
    let validity = certificate.validity();
    (seconds(validity.not_before)..=seconds(validity.not_after)).contains(&time)
}

/// Whom to trust and whom not.
struct Known<'a> {
    trusted: Vec<X509Certificate<'a>>,
    system: Vec<X509Certificate<'a>>,
    distrusted: &'a [Certificate],
}

impl Known<'_> {
    fn trusted_by(&self, certificate: &X509Certificate) -> Option<TrustedBy> {
        let has = |list: &[X509Certificate]| {
            list.iter()
                .any(|root| root.as_raw() == certificate.as_raw())
        };
        if has(&self.trusted) {
            Some(TrustedBy::You)
        } else {
            has(&self.system).then_some(TrustedBy::System)
        }
    }

    fn distrusted(&self, certificate: &X509Certificate) -> Option<&Certificate> {
        self.distrusted
            .iter()
            .find(|other| is_same_authority(other.der(), certificate))
    }
}

/// Follows the issuers until a trusted certificate or the end.
fn find_path<'a>(
    chain: &'a [X509Certificate<'a>],
    known: &'a Known<'a>,
    time: u64,
    accepted: Weak,
) -> Path<'a> {
    let mut path = Path {
        certificates: vec![&chain[0]],
        trusted_by: None,
        distrusted: None,
        signature: None,
        missing_issuer: None,
    };
    while let Some(&last) = path.certificates.last() {
        path.distrusted = known.distrusted(last).cloned();
        if path.distrusted.is_some() {
            break;
        }
        path.trusted_by = known.trusted_by(last);
        if path.trusted_by.is_some() {
            break;
        }
        if last.subject().as_raw() == last.issuer().as_raw() {
            path.signature = check_issuer(last, last, accepted).err();
            break;
        }
        let used = |found: &X509Certificate| {
            path.certificates
                .iter()
                .any(|c| c.as_raw() == found.as_raw())
        };
        let mut candidates: Vec<_> = known
            .trusted
            .iter()
            .chain(&known.system)
            .chain(&chain[1..])
            .filter(|found| found.subject().as_raw() == last.issuer().as_raw())
            .filter(|found| !used(found) && !names_other_key(last, found))
            .collect();
        // Authorities renew their certificates, so prefer one that is valid.
        // One that signed itself leads no further, unless it is trusted. One that
        // the user does not trust is the last resort, to name it.
        candidates.sort_by_key(|found| {
            let is_end = found.subject().as_raw() == found.issuer().as_raw()
                && known.trusted_by(found).is_none();
            let is_distrusted = known.distrusted(found).is_some();
            (is_distrusted, !is_valid_at(found, time), is_end)
        });
        if candidates.is_empty() || path.certificates.len() >= LONGEST {
            path.missing_issuer = Some(last.issuer().to_string());
            break;
        }
        let good = candidates
            .iter()
            .find(|found| check_issuer(last, found, accepted).is_ok());
        let Some(issuer) = good else {
            // An issuer whose signature is only weak says more than a wrong one.
            let mut errors: Vec<_> = candidates
                .iter()
                .filter_map(|found| check_issuer(last, found, accepted).err())
                .collect();
            errors.sort_by_key(|error| *error == SignatureError::Wrong);
            path.signature = errors.first().copied();
            break;
        };
        path.certificates.push(issuer);
    }
    path
}

fn check_dates(certificate: &X509Certificate, time: u64) -> Option<Problem> {
    if seconds(certificate.validity().not_after) < time {
        Some(Problem::Expired)
    } else if seconds(certificate.validity().not_before) > time {
        Some(Problem::NotYetValid)
    } else {
        None
    }
}

/// Finds rules that we do not know but must not ignore.
fn check_extensions(certificate: &X509Certificate, problems: &mut Vec<Problem>) {
    let repeated = certificate.extensions_map().is_err();
    if repeated {
        problems.push(Problem::UnknownExtension("repeated".to_owned()));
    }
    for extension in certificate.extensions() {
        let known = match extension.parsed_extension() {
            ParsedExtension::KeyUsage(_)
            | ParsedExtension::SubjectAlternativeName(_)
            | ParsedExtension::BasicConstraints(_)
            | ParsedExtension::ExtendedKeyUsage(_)
            | ParsedExtension::CertificatePolicies(_)
            | ParsedExtension::NameConstraints(_) => true,
            ParsedExtension::ParseError { .. } => false,
            _ => !extension.critical,
        };
        if !known {
            problems.push(Problem::UnknownExtension(extension.oid.to_id_string()));
        }
    }
}

/// Checks that a certificate may issue others, with `below` authorities under
/// it.
pub(crate) fn check_authority(certificate: &X509Certificate, below: usize) -> Option<Problem> {
    let constraints = certificate.basic_constraints().ok().flatten();
    let Some(constraints) = constraints.filter(|found| found.value.ca) else {
        return Some(Problem::NotAuthority);
    };
    let usage = certificate.key_usage().ok().flatten();
    if usage.is_some_and(|usage| !usage.value.key_cert_sign()) {
        return Some(Problem::NotAuthority);
    }
    let limit = constraints.value.path_len_constraint;
    limit
        .is_some_and(|limit| usize::try_from(limit).is_ok_and(|limit| below > limit))
        .then_some(Problem::PathTooLong)
}

/// Whether the certificate, or an authority above it, allows a use.
fn allows(certificate: &X509Certificate, usage: Usage, is_owner: bool) -> bool {
    let purposes = certificate.extended_key_usage().ok().flatten();
    let purpose = purposes.is_none_or(|found| {
        let found = found.value;
        found.any
            || match usage {
                Usage::Server => found.server_auth,
                Usage::Client => found.client_auth,
                Usage::Email => found.email_protection,
                Usage::CodeSigning => found.code_signing,
            }
    });
    let keys = certificate.key_usage().ok().flatten();
    let key = !is_owner
        || keys.is_none_or(|found| {
            let found = found.value;
            let signs = found.digital_signature();
            let encrypts = found.key_encipherment() || found.key_agreement();
            match usage {
                Usage::Client => signs || found.key_agreement(),
                Usage::CodeSigning => signs,
                Usage::Email => signs || found.non_repudiation() || encrypts,
                Usage::Server => signs || encrypts,
            }
        });
    purpose && key
}

pub(crate) fn own_names(certificate: &X509Certificate) -> Vec<Name> {
    let extensions = certificate.extensions().iter();
    comparable_names(extensions.map(x509_parser::extensions::X509Extension::parsed_extension))
}

fn in_network(address: IpAddr, network: &[u8]) -> bool {
    let bytes = match address {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    };
    let (base, mask) = network.split_at(network.len() / 2);
    let matches = |((own, base), mask): ((&u8, &u8), &u8)| own & mask == base & mask;
    base.len() == bytes.len() && bytes.iter().zip(base).zip(mask).all(matches)
}

/// Whether a name is in a part of the name space. `None` means that the rule is
/// for names of another kind.
fn is_within(name: &Name, rule: &GeneralName) -> Option<bool> {
    let below = |host: &str, rule: &str| {
        let (host, rule) = (host.to_ascii_lowercase(), rule.to_ascii_lowercase());
        let suffix = rule.strip_prefix('.').unwrap_or(&rule);
        let parent = host.strip_suffix(suffix);
        rule.is_empty()
            || parent.is_some_and(|rest| {
                rest.ends_with('.') || rest.is_empty() && !rule.starts_with('.')
            })
    };
    match (name, rule) {
        (Name::Dns(name), GeneralName::DNSName(rule)) => Some(below(name, rule)),
        (Name::Email(name), GeneralName::RFC822Name(rule)) => {
            let host = name.rsplit('@').next().unwrap_or_default();
            Some(if rule.contains('@') {
                name.eq_ignore_ascii_case(rule)
            } else if rule.starts_with('.') {
                below(host, rule)
            } else {
                host.eq_ignore_ascii_case(rule)
            })
        }
        (Name::Ip(name), GeneralName::IPAddress(rule)) => Some(in_network(*name, rule)),
        _ => None,
    }
}

/// Whether an exception is about a name, or about one that it covers.
fn is_excluded(name: &Name, rule: &GeneralName) -> bool {
    is_within(name, rule) == Some(true)
        || matches!(rule, GeneralName::DNSName(host) if name.covers(&Name::Dns((*host).to_owned())))
}

/// Checks the names against the rules of an authority above.
pub(crate) fn check_constraints(
    authority: &X509Certificate,
    names: &[Name],
    problems: &mut Vec<Problem>,
) {
    let rules =
        authority
            .iter_extensions()
            .find_map(|extension| match extension.parsed_extension() {
                ParsedExtension::NameConstraints(rules) => Some(rules),
                _ => None,
            });
    let Some(rules) = rules else { return };
    let permitted = rules.permitted_subtrees.as_deref().unwrap_or_default();
    let excluded = rules.excluded_subtrees.as_deref().unwrap_or_default();
    let checkable = |rule: &GeneralName| match rule {
        GeneralName::DNSName(_) | GeneralName::RFC822Name(_) => true,
        // An address and its mask.
        GeneralName::IPAddress(network) => matches!(network.len(), 8 | 32),
        _ => false,
    };
    if permitted
        .iter()
        .chain(excluded)
        .any(|rule| !checkable(&rule.base))
    {
        problems.push(Problem::UnknownExtension("name constraints".to_owned()));
    }
    for name in names {
        let forbidden = excluded.iter().any(|rule| is_excluded(name, &rule.base));
        let mut allowed = permitted
            .iter()
            .filter_map(|rule| is_within(name, &rule.base))
            .peekable();
        if forbidden || allowed.peek().is_some() && !allowed.any(|within| within) {
            problems.push(Problem::ForbiddenName(name.to_string()));
        }
    }
}

/// What a list covers.
#[derive(PartialEq, Eq)]
enum Scope {
    /// Everything that the authority issued.
    All,
    /// Not everything, so a certificate that is missing may still be revoked.
    Part,
    /// The list follows rules that we do not know.
    Unknown,
}

fn scope(list: &CertificateRevocationList, certificate: &X509Certificate) -> Scope {
    let mut scope = Scope::All;
    for extension in list.extensions() {
        match extension.parsed_extension() {
            ParsedExtension::IssuingDistributionPoint(point) => {
                scope = point_scope(point, certificate);
            }
            _ if extension.critical => return Scope::Unknown,
            _ => {}
        }
    }
    scope
}

fn point_scope(point: &IssuingDistributionPoint, certificate: &X509Certificate) -> Scope {
    if point.indirect_crl || point.only_contains_attribute_certs {
        return Scope::Unknown;
    }
    let other_kind = if certificate.is_ca() {
        point.only_contains_user_certs
    } else {
        point.only_contains_ca_certs
    };
    let published: Vec<_> = point
        .distribution_point
        .iter()
        .flat_map(addresses)
        .collect();
    let elsewhere = point.distribution_point.is_some() && {
        let own = certificate.iter_extensions().filter_map(|extension| {
            match extension.parsed_extension() {
                ParsedExtension::CRLDistributionPoints(points) => Some(points.iter()),
                _ => None,
            }
        });
        let own = own
            .flatten()
            .filter_map(|point| point.distribution_point.as_ref());
        !own.flat_map(addresses).any(|own| published.contains(&own))
    };
    if other_kind || elsewhere || point.only_some_reasons.is_some() {
        Scope::Part
    } else {
        Scope::All
    }
}

fn revoked(reason: &str) -> (Revocation, Option<Problem>) {
    (
        Revocation::Problem,
        Some(Problem::Revoked(reason.to_owned())),
    )
}

/// Whether two certificates belong to the same authority and the same key. An
/// authority that renews its certificate still answers for the older ones.
pub(crate) fn is_same_authority(der: &[u8], issuer: &X509Certificate) -> bool {
    der == issuer.as_raw()
        || parse(der).is_ok_and(|other| {
            other.subject().as_raw() == issuer.subject().as_raw()
                && other.public_key().raw == issuer.public_key().raw
        })
}

/// Looks a certificate up in the lists of its issuer.
pub(crate) fn check_revocation(
    certificate: &X509Certificate,
    issuer: &X509Certificate,
    records: &[(Vec<u8>, Record)],
    lists: &[Vec<u8>],
    time: u64,
) -> (Revocation, Option<Problem>) {
    let mut state = Revocation::Unknown;
    let own = records
        .iter()
        .filter(|(der, _)| is_same_authority(der, issuer));
    for (_, record) in own {
        if let Some(entry) = record.find(&serial(&certificate.serial)) {
            return revoked(entry.reason.label());
        }
        state = Revocation::NotListed;
    }
    let usage = issuer.key_usage().ok().flatten();
    let may_sign = usage.is_none_or(|usage| usage.value.crl_sign());
    let mut outdated = false;
    for der in lists {
        let Ok((_, list)) = parse_x509_crl(der) else {
            continue;
        };
        let signature = check_signature(
            issuer.public_key(),
            &list.signature_algorithm,
            &list.signature_value.data,
            list.tbs_cert_list.as_ref(),
            Weak::NONE,
        );
        let scope = scope(&list, certificate);
        if !may_sign
            || list.issuer().as_raw() != issuer.subject().as_raw()
            || signature.is_err()
            || scope == Scope::Unknown
        {
            continue;
        }
        let mut entries = list.iter_revoked_certificates();
        if let Some(entry) = entries.find(|entry| entry.serial() == &certificate.serial) {
            let code = entry.reason_code().map_or(0, |(_, code)| code.0);
            return revoked(&Reason::describe(code));
        }
        let current = list.next_update().is_none_or(|next| seconds(next) >= time);
        if scope == Scope::All && current {
            state = Revocation::NotListed;
        }
        outdated |= !current;
    }
    if outdated && state == Revocation::Unknown {
        return (Revocation::Problem, Some(Problem::OldRevocationList));
    }
    (state, None)
}

/// Finds what the result relies on although it should be replaced.
fn find_outdated(path: &Path<'_>) -> Vec<Outdated> {
    let mut outdated = Vec::new();
    let last = path.certificates.len() - 1;
    for (index, certificate) in path.certificates.iter().enumerate() {
        let name = one_line(&certificate.subject().to_string());
        let bits = rsa_bits(certificate.public_key());
        outdated.extend(bits.and_then(|bits| Outdated::rsa_certificate(&name, bits)));
        // Nothing depends on the signature of the last one, or it is a problem.
        let id = certificate.signature_algorithm.algorithm.to_id_string();
        if index < last && is_sha1(&id) {
            outdated.push(Outdated::sha1(&format!("the certificate of {name}")));
        }
    }
    outdated
}

/// Reads the certificates that can be read.
fn read_all(list: &[Vec<u8>]) -> Vec<X509Certificate<'_>> {
    list.iter().filter_map(|der| parse(der).ok()).collect()
}

impl Check {
    /// Follows the certificate to its root and checks everything on the way.
    ///
    /// # Errors
    /// Fails when a certificate cannot be read. Everything else is part of the
    /// report.
    pub fn run(&self) -> Result<Report, CertError> {
        let parse_all = |list: &'_ [Vec<u8>]| -> Result<(), CertError> {
            list.iter().try_for_each(|der| parse(der).map(|_| ()))
        };
        parse_all(&self.chain)?;
        parse_all(&self.trusted)?;
        let chain: Vec<_> = self
            .chain
            .iter()
            .filter_map(|der| parse(der).ok())
            .collect();
        let known = Known {
            trusted: read_all(&self.trusted),
            system: read_all(&self.system),
            distrusted: &self.distrusted,
        };
        if chain.is_empty() {
            return Err(CertError::Missing("certificate"));
        }
        let path = find_path(&chain, &known, self.time, self.accepted);
        let is_weak = path
            .signature
            .is_some_and(|error| !error.reasons().is_none());
        // Further up, something else may be wrong or weak too.
        let needs = Weak::CHOICES
            .into_iter()
            .filter(|_| is_weak)
            .find(|weak| {
                let path = find_path(&chain, &known, self.time, *weak);
                path.signature.is_none()
            })
            .unwrap_or_default();
        let names = own_names(&chain[0]);
        let last = path.certificates.len() - 1;
        let mut links = Vec::new();
        for (index, certificate) in path.certificates.iter().enumerate() {
            let mut problems = Vec::new();
            problems.extend(check_dates(certificate, self.time));
            check_extensions(certificate, &mut problems);
            if index > 0 {
                problems.extend(check_authority(certificate, index - 1));
                check_constraints(certificate, &names, &mut problems);
            }
            if let Some(usage) = self.usage
                && !allows(certificate, usage, index == 0)
            {
                problems.push(Problem::Usage);
            }
            if let Some(wanted) = self.name.as_ref().filter(|_| index == 0)
                && !names.iter().any(|name| name.covers(wanted))
            {
                problems.push(Problem::Name(wanted.clone()));
            }
            let mut revocation = Revocation::Unknown;
            if let Some(issuer) = path.certificates.get(index + 1) {
                let (state, problem) =
                    check_revocation(certificate, issuer, &self.records, &self.lists, self.time);
                revocation = state;
                problems.extend(problem);
            } else if certificate.subject().as_raw() == certificate.issuer().as_raw() {
                revocation = Revocation::NotApplicable;
            }
            if index == last {
                problems.extend(path.signature.map(Problem::Signature));
            }
            links.push(Link {
                subject: certificate.subject().to_string(),
                fingerprint: inspect::fingerprint(certificate.as_raw()),
                problems,
                revocation,
            });
        }
        let outdated = find_outdated(&path);
        let is_open = path.trusted_by.is_none() && path.distrusted.is_none();
        let has_untrusted_root = is_open && path.missing_issuer.is_none();
        let root = path.certificates.last().filter(|_| has_untrusted_root);
        Ok(Report {
            untrusted_root: root.map(|root| root.as_raw().to_vec()),
            links,
            trusted_by: path.trusted_by,
            distrusted: path.distrusted,
            missing_issuer: path.missing_issuer,
            outdated,
            needs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspect::address;

    fn name(text: &str) -> Name {
        text.parse().unwrap()
    }

    #[test]
    fn host_rules_cover_whole_labels() {
        let within = |host, rule| is_within(&name(host), &GeneralName::DNSName(rule));
        assert_eq!(within("www.example.org", "example.org"), Some(true));
        assert_eq!(within("example.org", "example.org"), Some(true));
        assert_eq!(within("example.org", ".example.org"), Some(false));
        assert_eq!(within("badexample.org", "example.org"), Some(false));
        assert_eq!(within("me@example.org", "example.org"), None);
    }

    #[test]
    fn network_rules_use_their_mask() {
        let rule = GeneralName::IPAddress(&[10, 0, 0, 0, 255, 0, 0, 0]);
        assert_eq!(is_within(&name("10.1.2.3"), &rule), Some(true));
        assert_eq!(is_within(&name("11.1.2.3"), &rule), Some(false));
        assert_eq!(is_within(&name("::1"), &rule), Some(false));
        let network = [192, 168, 1, 0, 255, 255, 255, 0];
        assert_eq!(address(&network), None);
    }

    #[test]
    fn email_rules_cover_a_mailbox_a_host_or_its_children() {
        let within = |rule| is_within(&name("me@mail.example.org"), &GeneralName::RFC822Name(rule));
        assert_eq!(within("me@mail.example.org"), Some(true));
        assert_eq!(within("mail.example.org"), Some(true));
        assert_eq!(within(".example.org"), Some(true));
        assert_eq!(within("example.org"), Some(false));
    }

    #[test]
    fn exceptions_apply_to_everything_that_a_name_covers() {
        let rules = |excluded: &str| {
            let mut params = rcgen::CertificateParams::default();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params.name_constraints = Some(rcgen::NameConstraints {
                permitted_subtrees: Vec::new(),
                excluded_subtrees: vec![rcgen::GeneralSubtree::DnsName(excluded.to_owned())],
            });
            let key = rcgen::KeyPair::generate().unwrap();
            params.self_signed(&key).unwrap().der().to_vec()
        };
        let problems = |own: &str, excluded: &str| {
            let der = rules(excluded);
            let mut problems = Vec::new();
            check_constraints(&parse(&der).unwrap(), &[name(own)], &mut problems);
            problems.len()
        };
        assert_eq!(problems("*.example.org", "www.example.org"), 1);
        assert_eq!(problems("*.example.org", "WWW.example.org"), 1);
        assert_eq!(problems("a.example.org", "www.example.org"), 0);
        assert_eq!(problems("*.example.org", "a.www.example.org"), 0);
        assert_eq!(problems("*.example.org", "example.com"), 0);
    }
}
