//! Checks certificates against the authorities that the user trusts.

use crate::ca::CertError;
use crate::chain::Certificate;
use crate::inspect::{
    self, SAFE_RSA, SHORTEST_RSA, addresses, comparable_names, parse, rsa_bits, seconds, serial,
};
use crate::issue::Usage;
use crate::name::Name;
use crate::path::{self, Answer, End, Known, Revoked, Search, Step, TooMany, Way, is_weak};
use crate::revocation::{Reason, Record};
use crate::text::one_line;
use crate::trust::{self, TrustedBy};
use crate::weak::{self, Weak, is_sha1};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA512_ASN1, ECDSA_P384_SHA512_ASN1, ECDSA_P521_SHA256_ASN1, ECDSA_P521_SHA384_ASN1,
    ECDSA_P521_SHA512_ASN1, ML_DSA_44, ML_DSA_65, ML_DSA_87, UnparsedPublicKey,
    VerificationAlgorithm,
};
use km_core::outdated::Outdated;
use std::collections::HashMap;
use x509_parser::asn1_rs::{Any, Class, FromDer, Oid, Tag, oid};
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::{DistributionPointName, ParsedExtension};
use x509_parser::parse_x509_crl;
use x509_parser::revocation_list::CertificateRevocationList;
use x509_parser::x509::{AlgorithmIdentifier, SubjectPublicKeyInfo};

const DISTRIBUTION_POINT: Oid<'static> = oid!(2.5.29.28);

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
    /// Why a signature that fits is refused, if it is.
    pub(crate) const fn for_weak(refused: Weak, bits: usize) -> Option<Self> {
        match (refused.sha1, refused.short_rsa) {
            (false, false) => None,
            (true, false) => Some(Self::Weak),
            (false, true) => Some(Self::ShortKey(bits)),
            (true, true) => Some(Self::WeakShortKey(bits)),
        }
    }

    /// What the user would have to accept.
    pub(crate) const fn reasons(self) -> Weak {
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
    SignatureError::for_weak(refused, bits).map_or(Ok(()), Err)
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
    /// It has a name that cannot be compared with the rules of an authority above.
    #[error("a certificate below it has a name that cannot be read")]
    UnreadableName,
    /// It has an old version, which cannot say what it is for.
    #[error("it has the old version {0}, which does not say what it may be used for")]
    Version(u32),
    /// There are more authorities above it than ever needed.
    #[error("there are too many authorities above it")]
    TooManyLevels,
    /// Checking everything that came with it would take too long.
    #[error("it comes with too many other certificates")]
    TooManyIssuers,
    /// The library that checks everything a second time found something else.
    #[error("a second check refused it ({0})")]
    SecondCheck(String),
    /// It was withdrawn.
    #[error("it was revoked: {0}")]
    Revoked(String),
    /// An authority that is not on the way was withdrawn, although it signed one of
    /// these certificates. The text says which one.
    #[error("{0}")]
    RevokedAuthority(String),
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

/// How many authorities may be below a certificate. Nothing if it may not issue
/// others at all.
pub(crate) fn levels_below(certificate: &X509Certificate) -> Option<usize> {
    let constraints = certificate.basic_constraints().ok().flatten()?;
    let usage = certificate.key_usage().ok().flatten();
    let may_issue = constraints.value.ca && usage.is_none_or(|usage| usage.value.key_cert_sign());
    let limit = constraints.value.path_len_constraint;
    may_issue.then(|| {
        limit
            .and_then(|limit| usize::try_from(limit).ok())
            .unwrap_or(usize::MAX)
    })
}

/// The purposes of which a certificate has to name one, if it names any. Servers
/// need exactly theirs, as browsers demand.
const fn purposes(usage: Usage) -> &'static [&'static [usize]] {
    match usage {
        Usage::Server => &[path::SERVER],
        Usage::Client => &[path::CLIENT, path::ANY],
        Usage::Email => &[path::EMAIL, path::ANY],
        Usage::CodeSigning => &[path::CODE, path::ANY],
    }
}

/// Whether the key of a certificate may do what a use needs.
fn has_right_key(certificate: &X509Certificate, usage: Usage) -> bool {
    let keys = certificate.key_usage().ok().flatten();
    keys.is_none_or(|found| {
        let found = found.value;
        let signs = found.digital_signature();
        let encrypts = found.key_encipherment() || found.key_agreement();
        match usage {
            Usage::Client => signs || found.key_agreement(),
            Usage::CodeSigning => signs,
            Usage::Email => signs || found.non_repudiation() || encrypts,
            Usage::Server => signs || encrypts,
        }
    })
}

pub(crate) fn own_names(certificate: &X509Certificate) -> Vec<Name> {
    let extensions = certificate.extensions().iter();
    comparable_names(extensions.map(x509_parser::extensions::X509Extension::parsed_extension))
}

/// What a list covers.
#[derive(PartialEq, Eq)]
enum Scope {
    /// Everything that the authority issued.
    All,
    /// Only some reasons, so a certificate that is missing may still be revoked.
    Part,
    /// Other certificates. One that is missing may be in another list.
    Others,
    /// The list follows rules that we do not know.
    Unknown,
}

fn scope(list: &CertificateRevocationList, certificate: &X509Certificate) -> Scope {
    let mut scope = Scope::All;
    for extension in list.extensions() {
        match extension.parsed_extension() {
            point if extension.oid == DISTRIBUTION_POINT => {
                let Some(limits) = list_limits(extension.value) else {
                    return Scope::Unknown;
                };
                let name = match point {
                    ParsedExtension::IssuingDistributionPoint(point) => {
                        point.distribution_point.as_ref()
                    }
                    _ => None,
                };
                scope = point_scope(limits, name, certificate);
            }
            _ if extension.critical => return Scope::Unknown,
            _ => {}
        }
    }
    scope
}

/// Which fields of an issuing distribution point limit the list, in the order of the
/// standard. Nothing if there is one that is not known.
///
/// The usual library stops without an error at the first one that it cannot read, and
/// the others would seem to be missing.
fn list_limits(extension: &[u8]) -> Option<[bool; 6]> {
    let Ok(([], point)) = Any::from_der(extension) else {
        return None;
    };
    let mut fields = [None; 6];
    let mut rest = point.data;
    while !rest.is_empty() {
        let (more, field) = Any::from_der(rest).ok()?;
        let place = usize::try_from(field.tag().0).ok()?;
        if field.class() != Class::ContextSpecific
            || fields.get_mut(place)?.replace(field.data).is_some()
        {
            return None;
        }
        rest = more;
    }
    // Some write down that a limit does not apply, instead of leaving it out.
    let is_set = |field: Option<&[u8]>| field.is_some_and(|value| value != [0]);
    (point.tag() == Tag::Sequence).then(|| fields.map(is_set))
}

/// `published` is where the list can be found, if that can be read.
fn point_scope(
    limits: [bool; 6],
    published: Option<&DistributionPointName>,
    certificate: &X509Certificate,
) -> Scope {
    let [
        has_name,
        only_users,
        only_authorities,
        some_reasons,
        is_indirect,
        only_attributes,
    ] = limits;
    if is_indirect || only_attributes {
        return Scope::Unknown;
    }
    let other_kind = if certificate.is_ca() {
        only_users
    } else {
        only_authorities
    };
    let published: Vec<_> = published.into_iter().flat_map(addresses).collect();
    let elsewhere = has_name && {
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
    if other_kind || elsewhere {
        Scope::Others
    } else if some_reasons {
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

/// Revocation lists, which can be long. Each is read only once, and each signature is
/// checked only once for all certificates of an issuer.
pub(crate) struct Lists<'a> {
    all: Vec<CertificateRevocationList<'a>>,
    /// Whether the signature on a list fits the key of an issuer.
    signed: HashMap<(usize, usize), bool>,
}

impl<'a> Lists<'a> {
    /// Those that cannot be read are ignored.
    pub fn read(lists: &'a [Vec<u8>]) -> Self {
        let read = lists.iter().filter_map(|der| parse_x509_crl(der).ok());
        Self {
            all: read.map(|(_, list)| list).collect(),
            signed: HashMap::new(),
        }
    }
}

/// Whether an authority may sign revocation lists.
pub(crate) fn may_sign_lists(issuer: &X509Certificate) -> bool {
    let usage = issuer.key_usage().ok().flatten();
    usage.is_none_or(|usage| usage.value.crl_sign())
}

/// Looks a certificate up in the lists of its issuer. `owner` is a number for the name
/// and the key of the issuer.
pub(crate) fn check_revocation(
    certificate: &X509Certificate,
    (issuer, owner): (&X509Certificate, usize),
    records: &[(Vec<u8>, Record)],
    lists: &mut Lists<'_>,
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
    if !may_sign_lists(issuer) {
        return (state, None);
    }
    let mut outdated = false;
    for (place, list) in lists.all.iter().enumerate() {
        if list.issuer().as_raw() != issuer.subject().as_raw() {
            continue;
        }
        let is_signed = *lists.signed.entry((place, owner)).or_insert_with(|| {
            check_signature(
                issuer.public_key(),
                &list.signature_algorithm,
                &list.signature_value.data,
                list.tbs_cert_list.as_ref(),
                Weak::NONE,
            )
            .is_ok()
        });
        if !is_signed {
            continue;
        }
        let scope = scope(list, certificate);
        if scope == Scope::Unknown {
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
        // A newer list about others would say nothing about this certificate either.
        outdated |= scope != Scope::Others && !current;
    }
    if outdated && state == Revocation::Unknown {
        return (Revocation::Problem, Some(Problem::OldRevocationList));
    }
    (state, None)
}

/// Finds what the result relies on although it should be replaced.
fn find_outdated(certificates: &[&X509Certificate<'_>]) -> Vec<Outdated> {
    let mut outdated = Vec::new();
    let last = certificates.len().saturating_sub(1);
    for (index, certificate) in certificates.iter().enumerate() {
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

impl Check {
    /// Follows the certificate to its root and checks everything on the way.
    ///
    /// # Errors
    /// Fails when a certificate cannot be read. Everything else is part of the
    /// report.
    pub fn run(&self) -> Result<Report, CertError> {
        for der in self.chain.iter().chain(&self.trusted) {
            parse(der)?;
        }
        let Some((first, others)) = self.chain.split_first() else {
            return Err(CertError::Missing("certificate"));
        };
        let all = Known::all(&self.trusted, Some(TrustedBy::You))
            .chain(Known::all(&self.system, Some(TrustedBy::System)))
            .chain(Known::all(others, None));
        let purposes = self.usage.map(purposes);
        let mut search = Search::new(first, all, &self.distrusted, purposes)
            .ok_or_else(|| CertError::Unreadable("certificate".to_owned()))?;
        let mut needs = Weak::NONE;
        let mut way = match search.answer(self.time, self.accepted) {
            Ok(Answer::Found {
                way,
                weak,
                is_expired,
            }) => {
                if !is_expired && !weak.is_covered_by(self.accepted) {
                    needs = weak;
                }
                way
            }
            Ok(Answer::Nothing(way)) => way,
            Err(TooMany) => Way {
                steps: vec![Step {
                    index: 0,
                    problems: vec![Problem::TooManyIssuers],
                }],
                end: End::Broken,
            },
        };
        self.check_owner(search.certificate(0), &mut way.steps[0].problems);
        let revoked = self.check_revocations(&mut search, &mut way.steps);
        let certificates: Vec<_> = way
            .steps
            .iter()
            .map(|step| search.certificate(step.index))
            .collect();
        let mut links = Vec::new();
        for (step, certificate) in way.steps.into_iter().zip(&certificates) {
            let state = revoked.iter().find(|one| one.index == step.index);
            links.push(Link {
                subject: certificate.subject().to_string(),
                fingerprint: inspect::fingerprint(certificate.as_raw()),
                problems: step.problems,
                revocation: state.map_or(Revocation::Unknown, Revoked::state),
            });
        }
        // Nobody else could revoke a root.
        if let Some(link) = links.last_mut()
            && certificates
                .last()
                .is_some_and(|last| last.subject().as_raw() == last.issuer().as_raw())
            && link.revocation != Revocation::Problem
        {
            link.revocation = Revocation::NotApplicable;
        }
        // Accepting something weak is no use if something else is wrong as well.
        if !links.iter().flat_map(|link| &link.problems).all(is_weak) {
            needs = Weak::NONE;
        }
        let last = certificates.last();
        let is_distrusted =
            |other: &&Certificate| last.is_some_and(|last| is_same_authority(other.der(), last));
        Ok(Report {
            links,
            trusted_by: match way.end {
                End::Trusted(by) => Some(by),
                _ => None,
            },
            distrusted: self
                .distrusted
                .iter()
                .find(is_distrusted)
                .filter(|_| way.end == End::Distrusted)
                .cloned(),
            missing_issuer: last
                .filter(|_| way.end == End::Missing)
                .map(|last| last.issuer().to_string()),
            untrusted_root: last
                .filter(|_| way.end == End::Root)
                .map(|last| last.as_raw().to_vec()),
            outdated: find_outdated(&certificates),
            needs,
        })
    }

    /// Adds what was revoked to the certificates on the way. Another certificate of
    /// an authority must not hide that one of them was revoked, so the rest counts
    /// too, as a problem of the certificate itself.
    fn check_revocations(&self, search: &mut Search<'_>, steps: &mut [Step]) -> Vec<Revoked> {
        let (all, too_many) = search.revocations(&self.records, &self.lists, self.time);
        for one in &all {
            let place = steps.iter().position(|step| step.index == one.index);
            let problem = match &one.reason {
                Some(reason) if place.is_some() => Problem::Revoked(reason.clone()),
                Some(reason) => {
                    let certificate = search.certificate(one.index);
                    Problem::RevokedAuthority(trust::describe(certificate, false, reason))
                }
                None if one.state() == Revocation::Problem => Problem::OldRevocationList,
                None => continue,
            };
            let problems = &mut steps[place.unwrap_or(0)].problems;
            if !problems.contains(&problem) {
                problems.push(problem);
            }
        }
        let problems = &mut steps[0].problems;
        if too_many && !problems.contains(&Problem::TooManyIssuers) {
            problems.push(Problem::TooManyIssuers);
        }
        all
    }

    /// Checks what matters only for the certificate itself.
    fn check_owner(&self, certificate: &X509Certificate, problems: &mut Vec<Problem>) {
        if self
            .usage
            .is_some_and(|usage| !has_right_key(certificate, usage))
            && !problems.contains(&Problem::Usage)
        {
            problems.push(Problem::Usage);
        }
        let names = own_names(certificate);
        if let Some(wanted) = &self.name
            && !names.iter().any(|name| name.covers(wanted))
        {
            problems.push(Problem::Name(wanted.clone()));
        }
    }
}
