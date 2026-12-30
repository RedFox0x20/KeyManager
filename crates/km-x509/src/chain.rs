//! Certificates of others, and whether a trusted authority vouches for them.

use crate::inspect::{SAFE_RSA, address, hex, key_algorithm, parse, rsa_bits, seconds};
use crate::name::Name;
use crate::text::one_line;
use crate::trust::{Revocation, Trusted, TrustedBy, Voucher};
use crate::verify::{Problem, check_authority, check_constraints, is_same_authority, own_names};
use crate::weak::{Found, Weak, algorithms, is_sha1};
use aws_lc_rs::digest::{SHA256, digest};
use km_core::algorithm::Strength;
use km_core::outdated::Outdated;
use km_platform::fs::{Existing, WriteError, create_private_dir, write_private};
use rustls::pki_types::{CertificateDer, TrustAnchor, UnixTime};
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;
use webpki::{EndEntityCert, ExtendedKeyUsageValidator, KeyPurposeIdIter, VerifiedPath};
use x509_parser::asn1_rs::{Oid, oid};
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::{ExtendedKeyUsage, GeneralName};

/// Backups leave out files with such names.
const LOCK: &str = ".keymanager-authorities";
/// More issuers than this are not searched for an explanation.
const MOST_ISSUERS: usize = 100;
const LABEL: &str = "CERTIFICATE";
const EMAIL: &[usize] = &[1, 3, 6, 1, 5, 5, 7, 3, 4];
const CODE: &[usize] = &[1, 3, 6, 1, 5, 5, 7, 3, 3];
const DOCUMENT: &[usize] = &[1, 3, 6, 1, 5, 5, 7, 3, 36];
const DOCUMENT_SIGNING: Oid<'static> = oid!(1.3.6.1.5.5.7.3.36);
const ANY: &[usize] = &[2, 5, 29, 37, 0];
const SERVER: &[usize] = &[1, 3, 6, 1, 5, 5, 7, 3, 1];
const TIMESTAMP: &[usize] = &[1, 3, 6, 1, 5, 5, 7, 3, 8];

/// A certificate cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum ChainError {
    /// The data is something else, or damaged.
    #[error("this is not a readable certificate")]
    Certificate,
    /// The text has no certificate in it.
    #[error("there is no certificate in PEM format")]
    Empty,
    /// The list of authorities has no such entry.
    #[error("no single trusted authority has the fingerprint or name {0}")]
    NotFound(String),
    /// Only authorities can vouch for others.
    #[error("the certificate of {0} does not belong to an authority")]
    NoAuthority(String),
    /// The list could not be read.
    #[error("cannot read {path}: {source}")]
    Read {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
    /// The list could not be written.
    #[error(transparent)]
    Write(#[from] WriteError),
}

/// A certificate and what it says. That is only true if somebody trusted
/// signed it, see [`check`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    der: CertificateDer<'static>,
    /// Name of the owner.
    pub name: String,
    /// Everything about the owner, such as the organisation.
    pub subject: String,
    /// Name of who signed it.
    pub issuer: String,
    /// Mail addresses of the owner.
    pub emails: Vec<String>,
    /// Host names and network addresses.
    pub hosts: Vec<String>,
    /// Start of the validity in seconds since 1970.
    pub not_before: u64,
    /// End of the validity in seconds since 1970.
    pub not_after: u64,
    /// Kind of the public key.
    pub algorithm: String,
    /// Whether a quantum computer could break the key. An unknown kind counts
    /// as one that it could break.
    pub strength: Strength,
    /// Whether it may sign other certificates.
    pub is_authority: bool,
    /// Whether it was signed with its own key, going by the names.
    pub is_self_issued: bool,
}

/// What a certificate is used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// Signing messages, files and commits.
    Message,
    /// Receiving encrypted messages.
    Encryption,
    /// Confirming the time.
    Timestamp,
    /// Identifying a server.
    Server,
}

/// How far a certificate can be relied on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trust {
    /// A trusted authority vouches for it.
    Trusted,
    /// No trusted authority vouches for it.
    Unknown,
    /// It would be trusted, but it or one above it has expired.
    Expired,
    /// It or an authority above it was revoked, as the text says.
    Revoked(String),
    /// It must not be used, for this reason.
    Refused(String),
}

/// What was found out about a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judgement {
    /// How far it can be relied on.
    pub trust: Trust,
    /// The authority that vouches for it, if it is trusted.
    pub voucher: Option<Voucher>,
    /// What is known about its revocation.
    pub revocation: Revocation,
    /// What the user would have to accept, if it was refused only because of
    /// weak signatures.
    pub needs: Weak,
    /// What the user accepted, if the result relies on it.
    pub accepted: Weak,
    /// What the result relies on although it should be replaced.
    pub outdated: Vec<Outdated>,
}

impl Certificate {
    /// Reads a certificate in DER format.
    ///
    /// # Errors
    /// Fails when it is something else or damaged.
    pub fn from_der(der: &[u8]) -> Result<Self, ChainError> {
        let parsed = parse(der).map_err(|_| ChainError::Certificate)?;
        let subject = parsed.subject();
        let first = |mut names: Vec<&str>| {
            names.truncate(1);
            names.pop().map(str::to_owned)
        };
        let common = first(
            subject
                .iter_common_name()
                .filter_map(|a| a.as_str().ok())
                .collect(),
        );
        let organisation = first(
            subject
                .iter_organization()
                .filter_map(|a| a.as_str().ok())
                .collect(),
        );
        let mut emails: Vec<_> = subject
            .iter_email()
            .filter_map(|a| a.as_str().ok())
            .map(str::to_owned)
            .collect();
        let mut hosts = Vec::new();
        if let Ok(Some(names)) = parsed.subject_alternative_name() {
            for name in &names.value.general_names {
                match name {
                    GeneralName::RFC822Name(email) => emails.push((*email).to_owned()),
                    GeneralName::DNSName(host) => hosts.push((*host).to_owned()),
                    GeneralName::IPAddress(bytes) => {
                        hosts.extend(address(bytes).map(|ip| ip.to_string()));
                    }
                    _ => {}
                }
            }
        }
        emails.sort_unstable();
        emails.dedup();
        let algorithm = key_algorithm(parsed.public_key());
        let name = common
            .or(organisation)
            .or_else(|| emails.first().cloned())
            .or_else(|| hosts.first().cloned())
            .unwrap_or_else(|| "without a name".to_owned());
        Ok(Self {
            name,
            subject: subject.to_string(),
            issuer: parsed.issuer().to_string(),
            emails,
            hosts,
            not_before: seconds(parsed.validity().not_before),
            not_after: seconds(parsed.validity().not_after),
            strength: algorithm.strength.unwrap_or(Strength::Classical),
            algorithm: algorithm.name,
            is_authority: parsed.is_ca(),
            is_self_issued: subject.as_raw() == parsed.issuer().as_raw(),
            der: der.to_vec().into(),
        })
    }

    /// Reads all certificates in a text in PEM format, or a single one in DER
    /// format.
    ///
    /// # Errors
    /// Fails when there is none, or one is damaged.
    pub fn read_all(data: &[u8]) -> Result<Vec<Self>, ChainError> {
        if data.first() == Some(&0x30) {
            return Ok(vec![Self::from_der(data)?]);
        }
        let mut found = Vec::new();
        for block in x509_parser::pem::Pem::iter_from_buffer(data) {
            let block = block.map_err(|_| ChainError::Certificate)?;
            if matches!(block.label.as_str(), LABEL | "TRUSTED CERTIFICATE") {
                found.push(Self::from_der(&block.contents)?);
            }
        }
        if found.is_empty() {
            return Err(ChainError::Empty);
        }
        Ok(found)
    }

    /// The certificate in DER format.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// The certificate as text in PEM format.
    #[must_use]
    pub fn to_pem(&self) -> String {
        crate::cms::encode_pem(LABEL, &self.der)
    }

    /// SHA-256 of the certificate in hexadecimal digits.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        hex(digest(&SHA256, &self.der).as_ref())
    }

    /// Explains why the certificate itself rules out a use, no matter who vouches
    /// for it.
    ///
    /// # Errors
    /// Fails when it was issued for something else.
    pub fn check_use(&self, purpose: Purpose) -> Result<(), String> {
        own_limits(self, purpose)
    }

    /// Whether another certificate has the same owner and the same key.
    #[must_use]
    pub fn is_same_owner(&self, other: &Self) -> bool {
        self.der == other.der
            || self.subject == other.subject
                && parse(&self.der).is_ok_and(|parsed| is_same_authority(&other.der, &parsed))
    }

    /// Length of its key if that is an RSA key.
    #[must_use]
    pub fn rsa_bits(&self) -> Option<usize> {
        parse(&self.der)
            .ok()
            .and_then(|parsed| rsa_bits(parsed.public_key()))
    }

    /// Length of its RSA key if that is too short to protect anything new.
    #[must_use]
    pub fn short_rsa_bits(&self) -> Option<usize> {
        self.rsa_bits().filter(|bits| *bits < SAFE_RSA)
    }

    /// Whether its issuer signed it with SHA-1.
    fn has_sha1(&self) -> bool {
        parse(&self.der)
            .is_ok_and(|parsed| is_sha1(&parsed.signature_algorithm.algorithm.to_id_string()))
    }

    /// Whether it is within its validity at a time.
    #[must_use]
    pub const fn is_valid_at(&self, time: u64) -> bool {
        self.not_before <= time && time <= self.not_after
    }
}

/// Requires one of several purposes.
struct AnyOf(&'static [&'static [usize]], bool);

impl ExtendedKeyUsageValidator for AnyOf {
    fn validate(&self, present: KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        let mut empty = true;
        for id in present {
            empty = false;
            let id = id?.to_decoded_oid();
            if self.0.contains(&&id[..]) {
                return Ok(());
            }
        }
        if empty && self.1 {
            Ok(())
        } else {
            Err(webpki::Error::EmptyEkuExtension)
        }
    }
}

const fn usage(purpose: Purpose) -> AnyOf {
    match purpose {
        // Without this extension, a certificate is for every purpose.
        Purpose::Message | Purpose::Encryption => AnyOf(&[EMAIL, CODE, DOCUMENT, ANY], true),
        Purpose::Server => AnyOf(&[SERVER], true),
        // The certificate itself must have it, see `own_limits`. An authority
        // above it need not.
        Purpose::Timestamp => AnyOf(&[TIMESTAMP], true),
    }
}

/// Whether the purposes in a certificate include this one.
fn is_meant_for(usage: &ExtendedKeyUsage<'_>, purpose: Purpose) -> bool {
    match purpose {
        Purpose::Message | Purpose::Encryption => {
            usage.any
                || usage.email_protection
                || usage.code_signing
                || usage.other.contains(&DOCUMENT_SIGNING)
        }
        Purpose::Server => usage.server_auth,
        Purpose::Timestamp => usage.time_stamping,
    }
}

/// Reads what the certificate itself allows, which path validation leaves out.
fn own_limits(certificate: &Certificate, purpose: Purpose) -> Result<(), String> {
    let parsed = parse(&certificate.der).map_err(|_| "it cannot be read".to_owned())?;
    let key_usage = parsed
        .key_usage()
        .map_err(|_| "its key usage cannot be read".to_owned())?;
    if matches!(purpose, Purpose::Message | Purpose::Timestamp)
        && let Some(usage) = key_usage
        && !usage.value.digital_signature()
        && !usage.value.non_repudiation()
    {
        return Err("its key is not meant for signatures".to_owned());
    }
    let extended = parsed
        .extended_key_usage()
        .map_err(|_| "its purposes cannot be read".to_owned())?;
    if extended
        .as_ref()
        .is_some_and(|usage| !is_meant_for(usage.value, purpose))
    {
        return Err("it is meant for another purpose".to_owned());
    }
    if purpose == Purpose::Timestamp {
        // Nothing else may be possible with the key of a time server.
        let only = extended.is_some_and(|usage| {
            let value = usage.value;
            usage.critical
                && value.time_stamping
                && value.other.is_empty()
                && !(value.any
                    || value.server_auth
                    || value.client_auth
                    || value.code_signing
                    || value.email_protection
                    || value.ocsp_signing)
        });
        if !only {
            return Err("it is not a certificate for timestamps only".to_owned());
        }
    }
    Ok(())
}

const fn at(time: u64) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(time))
}

fn build_path(
    certificate: &Certificate,
    others: &[Certificate],
    authorities: &[Certificate],
    purpose: Purpose,
    time: u64,
    accepted: Weak,
) -> Result<(String, Vec<ShortKey>), webpki::Error> {
    let end = EndEntityCert::try_from(&certificate.der)?;
    let anchors: Vec<TrustAnchor<'_>> = authorities
        .iter()
        // The key of anyone else must not vouch for other certificates.
        .filter(|authority| authority.is_authority && authority.is_valid_at(time))
        .filter_map(|authority| webpki::anchor_from_trusted_cert(&authority.der).ok())
        .collect();
    let between: Vec<_> = others.iter().map(|other| other.der.clone()).collect();
    let path = end.verify_for_usage(
        &algorithms(accepted),
        &anchors,
        &between,
        at(time),
        usage(purpose),
        None,
        Some(&|path| check_issuers(path, certificate, authorities, purpose)),
    )?;
    let is_top = |authority: &&Certificate| {
        webpki::anchor_from_trusted_cert(&authority.der).is_ok_and(|own| own == *path.anchor())
    };
    let top = authorities.iter().find(is_top);
    let between = path.intermediate_certificates();
    let between = between.filter_map(|issuer| Certificate::from_der(&issuer.der()).ok());
    let short = between
        .chain(top.cloned())
        .filter_map(|issuer| {
            let bits = issuer.short_rsa_bits()?;
            let name = one_line(&issuer.name);
            Some(ShortKey { name, bits })
        })
        .collect();
    let name = top.map(|top| top.name.clone()).unwrap_or_default();
    Ok((name, short))
}

fn subject_emails(certificate: &X509Certificate<'_>) -> Vec<Name> {
    certificate
        .subject()
        .iter_email()
        .filter_map(|email| email.as_str().ok())
        .map(|email| Name::Email(email.to_owned()))
        .collect()
}

/// Explains a refusal because of the names that an issuer may vouch for. The
/// library refuses also limits that it cannot check, such as those for mail
/// addresses.
fn explain_names(certificate: &Certificate, known: &[&Certificate]) -> String {
    let names = parse(&certificate.der).map_or_else(
        |_| Vec::new(),
        |parsed| [own_names(&parsed), subject_emails(&parsed)].concat(),
    );
    // Everyone who could be above it. A message can bring any number of them.
    let mut above = vec![certificate];
    let mut index = 0;
    while let Some(current) = above.get(index).copied() {
        for issuer in known.iter().take(MOST_ISSUERS) {
            if issuer.subject == current.issuer && !above.contains(issuer) {
                above.push(issuer);
            }
        }
        index += 1;
    }
    let forbids = |issuer: &&Certificate| {
        let mut problems = Vec::new();
        if let Ok(issuer) = parse(&issuer.der) {
            check_constraints(&issuer, &names, &mut problems);
        }
        problems
            .iter()
            .any(|problem| matches!(problem, Problem::ForbiddenName(_)))
    };
    if above.iter().skip(1).any(forbids) {
        "its issuer may not vouch for this name".to_owned()
    } else {
        "its issuer may vouch only for some names, and this kind of limit cannot be checked here"
            .to_owned()
    }
}

/// Checks what every issuer in a path may do, including the trusted one at the
/// top. The library ignores the use of their keys, mail addresses in the subject
/// of the certificate, and most limits of the top.
fn check_issuers(
    path: &VerifiedPath<'_>,
    certificate: &Certificate,
    authorities: &[Certificate],
    purpose: Purpose,
) -> Result<(), webpki::Error> {
    let end = parse(&certificate.der).map_err(|_| webpki::Error::BadDer)?;
    let emails = subject_emails(&end);
    let may_issue = |der: &[u8], below| {
        let parsed = parse(der).map_err(|_| webpki::Error::BadDer)?;
        match check_authority(&parsed, below) {
            None => {}
            Some(Problem::PathTooLong) => return Err(webpki::Error::PathLenConstraintViolated),
            Some(_) => return Err(webpki::Error::EndEntityUsedAsCa),
        }
        let extended = parsed
            .extended_key_usage()
            .map_err(|_| webpki::Error::BadDer)?;
        if extended.is_some_and(|usage| !is_meant_for(usage.value, purpose)) {
            return Err(webpki::Error::EmptyEkuExtension);
        }
        if !emails.is_empty() {
            let mut problems = Vec::new();
            check_constraints(&parsed, &emails, &mut problems);
            if !problems.is_empty() {
                return Err(webpki::Error::NameConstraintViolation);
            }
        }
        Ok(())
    };
    let mut below = 0;
    for certificate in path.intermediate_certificates() {
        may_issue(&certificate.der(), below)?;
        below += 1;
    }
    let anchor = path.anchor();
    // An authority can have several certificates with the same key.
    let mut result = Err(webpki::Error::UnknownIssuer);
    for authority in authorities {
        if webpki::anchor_from_trusted_cert(&authority.der).is_ok_and(|own| own == *anchor) {
            result = may_issue(&authority.der, below);
            if result.is_ok() {
                break;
            }
        }
    }
    result
}

fn explain(error: &webpki::Error) -> String {
    use webpki::Error;
    match error {
        Error::CertNotValidYet { .. } => "it is not valid yet".to_owned(),
        Error::CaUsedAsEndEntity => {
            "it belongs to an authority, which should only sign certificates".to_owned()
        }
        Error::EmptyEkuExtension => "it is meant for another purpose".to_owned(),
        Error::UnsupportedCriticalExtension => {
            "it has a restriction that this program does not know".to_owned()
        }
        Error::EndEntityUsedAsCa | Error::PathLenConstraintViolated => {
            "its issuer may not issue certificates".to_owned()
        }
        error => format!("its chain is wrong ({error})"),
    }
}

/// Applies what is known about revocation, which counts more than anything
/// else.
pub(crate) fn apply(revocation: &Revocation, trust: Trust) -> Trust {
    match revocation {
        Revocation::Revoked(reason) => Trust::Revoked(reason.clone()),
        Revocation::Outdated => {
            Trust::Refused("the revocation list of its issuer is out of date".to_owned())
        }
        Revocation::TooManyIssuers => {
            Trust::Refused("it comes with too many other certificates".to_owned())
        }
        Revocation::NotRevoked
        | Revocation::Unknown
        | Revocation::UnknownAuthority(_)
        | Revocation::NotApplicable => trust,
    }
}

/// Finds out whether one of the authorities vouches for a certificate at a
/// time, in seconds since 1970, and what is known about its revocation.
/// `others` are certificates that may lie between them, and `accepted` says which
/// weak signatures the user accepts.
///
/// A certificate among the authorities is trusted itself, but it can vouch for
/// others only if it may sign certificates.
#[must_use]
pub fn check(
    certificate: &Certificate,
    others: &[Certificate],
    trusted: &Trusted,
    purpose: Purpose,
    time: u64,
    accepted: Weak,
) -> Judgement {
    let revocation = trusted.revocation(certificate, others, time);
    let PathResult {
        trust,
        found,
        voucher,
        short,
    } = check_path(certificate, others, trusted, purpose, time, accepted);
    let name = one_line(&certificate.name);
    let mut outdated = Vec::new();
    outdated.extend(
        certificate
            .rsa_bits()
            .and_then(|bits| Outdated::rsa_certificate(&name, bits)),
    );
    let relied_on = match found {
        Found::Accepted(weak) => weak,
        Found::Nothing | Found::Refused(_) => Weak::NONE,
    };
    if relied_on.short_rsa {
        let issuers = short.iter();
        outdated.extend(issuers.filter_map(|key| Outdated::rsa_certificate(&key.name, key.bits)));
    }
    if relied_on.sha1 {
        outdated.push(Outdated::sha1(&if certificate.has_sha1() {
            format!("the certificate of {name}")
        } else {
            format!("an authority above {name}")
        }));
    }
    let trust = apply(&revocation, trust);
    Judgement {
        needs: match found {
            Found::Refused(weak) if !matches!(trust, Trust::Revoked(_)) => weak,
            _ => Weak::NONE,
        },
        accepted: relied_on,
        voucher: voucher.filter(|_| trust == Trust::Trusted),
        trust,
        revocation,
        outdated,
    }
}

/// Where the way from a certificate leads.
pub(crate) struct PathResult {
    pub trust: Trust,
    /// How weak signatures mattered.
    pub found: Found,
    /// The authority at the end, if it is trusted.
    pub voucher: Option<Voucher>,
    /// Short RSA keys above the certificate on this way.
    pub short: Vec<ShortKey>,
}

/// An RSA key that others may break.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShortKey {
    /// Name of the owner.
    pub name: String,
    pub bits: usize,
}

/// Where one search for a way ended.
struct Way {
    trust: Trust,
    voucher: Option<Voucher>,
    short: Vec<ShortKey>,
}

impl Way {
    const fn end(trust: Trust) -> Self {
        Self {
            trust,
            voucher: None,
            short: Vec::new(),
        }
    }

    fn result(self, found: Found) -> PathResult {
        PathResult {
            trust: self.trust,
            found,
            voucher: self.voucher,
            short: self.short,
        }
    }
}

/// Says why a way is refused that relies on something weak.
fn explain_weak(weak: Weak, short: &[ShortKey]) -> String {
    let key = short.first().map_or_else(String::new, |key| {
        format!(
            "the RSA key of {}, which has only {} bits",
            key.name, key.bits
        )
    });
    match weak {
        Weak {
            sha1: true,
            short_rsa: true,
        } => format!("it relies on a signature with SHA-1 and on {key}, so others can forge it"),
        Weak {
            short_rsa: true, ..
        } => format!("it relies on {key} and can be broken"),
        _ => "it or an authority above it was signed with SHA-1, which is no longer secure, \
              because others can forge it"
            .to_owned(),
    }
}

/// Like [`check`], but without asking whether anything was revoked.
pub(crate) fn check_path(
    certificate: &Certificate,
    others: &[Certificate],
    trusted: &Trusted,
    purpose: Purpose,
    time: u64,
    accepted: Weak,
) -> PathResult {
    if trusted.is_distrusted(certificate) {
        return Way::end(Trust::Unknown).result(Found::Nothing);
    }
    let keep = |list: &[Certificate]| -> Vec<Certificate> {
        let kept = list.iter().filter(|c| !trusted.is_distrusted(c));
        kept.cloned().collect()
    };
    let others = &keep(&[others, &trusted.issuers].concat())[..];
    let own = keep(&trusted.authorities);
    let all = [&own[..], &keep(&trusted.system)].concat();
    let follow = |accepted| {
        // Those of the user come first, because the result names who vouches.
        let first = follow_path(certificate, others, &own, purpose, time, accepted);
        if all.len() == own.len() || first.trust == Trust::Trusted {
            return first;
        }
        let mut way = follow_path(certificate, others, &all, purpose, time, accepted);
        if let Some(voucher) = &mut way.voucher {
            voucher.by = TrustedBy::System;
        }
        way
    };
    let first = follow(Weak::NONE);
    if !matches!(first.trust, Trust::Unknown | Trust::Refused(_)) {
        return first.result(Found::Nothing);
    }
    let present = Weak::new(
        std::iter::once(certificate)
            .chain(others)
            .any(Certificate::has_sha1),
        others
            .iter()
            .chain(&all)
            .any(|issuer| issuer.short_rsa_bits().is_some()),
    );
    // Trying it is the only way to tell whether a weak signature is the reason,
    // and nobody should be asked to accept one for nothing. What the user accepts
    // already comes first.
    let mut choices = Weak::CHOICES;
    choices.sort_by_key(|weak| !weak.is_covered_by(accepted));
    for weak in choices {
        if !weak.is_covered_by(present) {
            continue;
        }
        let relaxed = follow(weak);
        if !matches!(relaxed.trust, Trust::Trusted | Trust::Expired) {
            continue;
        }
        if weak.is_covered_by(accepted) {
            return relaxed.result(Found::Accepted(weak));
        }
        let reason = explain_weak(weak.without(accepted), &relaxed.short);
        return Way::end(Trust::Refused(reason)).result(Found::Refused(weak));
    }
    first.result(Found::Nothing)
}

/// Looks for a way from a certificate to an authority, whose name is returned
/// if it vouches for the certificate.
fn follow_path(
    certificate: &Certificate,
    others: &[Certificate],
    authorities: &[Certificate],
    purpose: Purpose,
    time: u64,
    accepted: Weak,
) -> Way {
    let voucher = |name| {
        let by = TrustedBy::You;
        Some(Voucher { name, by })
    };
    if let Err(reason) = own_limits(certificate, purpose) {
        return Way::end(Trust::Refused(reason));
    }
    if authorities.contains(certificate) {
        let trust = if time > certificate.not_after {
            Trust::Expired
        } else if time < certificate.not_before {
            Trust::Refused("it is not valid yet".to_owned())
        } else {
            Trust::Trusted
        };
        return Way {
            voucher: voucher(certificate.name.clone()),
            ..Way::end(trust)
        };
    }
    let build = |time| build_path(certificate, others, authorities, purpose, time, accepted);
    let trust = match build(time) {
        Ok((name, short)) => {
            return Way {
                trust: Trust::Trusted,
                voucher: voucher(name),
                short,
            };
        }
        // Nobody vouches for an authority that signed itself.
        Err(webpki::Error::CaUsedAsEndEntity) if certificate.is_self_issued => Trust::Unknown,
        Err(webpki::Error::UnknownIssuer | webpki::Error::CertExpired { .. }) => {
            // Was it trusted before something expired? An expired certificate
            // of a stranger must not look better than a new one.
            let mut ends: Vec<_> = std::iter::once(certificate)
                .chain(others)
                .chain(authorities)
                .map(|c| c.not_after)
                .filter(|end| *end < time && certificate.is_valid_at(*end))
                .collect();
            ends.sort_unstable();
            ends.dedup();
            let mut ends = ends.into_iter().rev().take(16);
            if let Some((_, short)) = ends.find_map(|end| build(end).ok()) {
                return Way {
                    short,
                    ..Way::end(Trust::Expired)
                };
            }
            Trust::Unknown
        }
        Err(webpki::Error::NameConstraintViolation) => {
            // The trusted ones first, since a message cannot add to them.
            let known: Vec<_> = authorities.iter().chain(others).collect();
            Trust::Refused(explain_names(certificate, &known))
        }
        Err(error) => {
            let short = authorities.iter().chain(others).find_map(|issuer| {
                let bits = issuer.short_rsa_bits()?;
                (issuer.subject == certificate.issuer).then_some(bits)
            });
            Trust::Refused(match short {
                Some(bits) => format!(
                    "its issuer signed it with an RSA key of only {bits} bits, which can be broken"
                ),
                None => explain(&error),
            })
        }
    };
    Way::end(trust)
}

/// The authorities that the user trusts, kept in one file in PEM format. Another
/// one beside it has those that the user does not trust.
#[derive(Debug, Clone)]
pub struct Authorities {
    file: PathBuf,
    /// Those that the user does not trust, although the system may.
    distrusted: PathBuf,
}

/// Finds the only certificate with a fingerprint or name. The first 8 digits of
/// the fingerprint are enough.
#[must_use]
pub fn find_certificate<'a>(
    list: impl IntoIterator<Item = &'a Certificate>,
    query: &str,
) -> Option<&'a Certificate> {
    let digits: String = query
        .chars()
        .filter(|c| !matches!(c, ':' | ' '))
        .collect::<String>()
        .to_ascii_uppercase();
    let is_fingerprint = digits.len() >= 8 && digits.chars().all(|c| c.is_ascii_hexdigit());
    let mut found = list.into_iter().filter(|certificate| {
        certificate.name == query
            || is_fingerprint && certificate.fingerprint().starts_with(&digits)
    });
    let first = found.next()?;
    // The same one can be in several lists.
    found.all(|other| other == first).then_some(first)
}

fn read_list(file: &Path) -> Result<Vec<Certificate>, ChainError> {
    match std::fs::read(file) {
        Ok(text) if text.trim_ascii().is_empty() => Ok(Vec::new()),
        Ok(text) => Certificate::read_all(&text),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(source) => Err(ChainError::Read {
            path: file.to_owned(),
            source,
        }),
    }
}

fn save_list(file: &Path, list: &[Certificate]) -> Result<(), ChainError> {
    let text: String = list.iter().map(Certificate::to_pem).collect();
    Ok(write_private(file, text.as_bytes(), Existing::Replace)?)
}

impl Authorities {
    /// Uses this file, which need not exist.
    pub fn new(file: impl Into<PathBuf>) -> Self {
        let file = file.into();
        Self {
            distrusted: file.with_file_name("distrusted-authorities.pem"),
            file,
        }
    }

    /// The usual place below the data directory of the application.
    #[must_use]
    pub fn below(data: &Path) -> Self {
        Self::new(data.join("trusted-authorities.pem"))
    }

    /// Reads the list.
    ///
    /// # Errors
    /// Fails when the file is damaged or cannot be read.
    pub fn list(&self) -> Result<Vec<Certificate>, ChainError> {
        read_list(&self.file)
    }

    /// Reads the list of those that the user does not trust.
    ///
    /// # Errors
    /// Fails when the file is damaged or cannot be read.
    pub fn distrusted(&self) -> Result<Vec<Certificate>, ChainError> {
        read_list(&self.distrusted)
    }

    /// Remembers that the user does not trust an authority, even if the system
    /// does.
    ///
    /// # Errors
    /// Fails when a list cannot be changed.
    pub fn distrust(&self, certificate: &Certificate) -> Result<(), ChainError> {
        let _lock = self.lock()?;
        let mut distrusted = self.distrusted()?;
        if !distrusted.contains(certificate) {
            distrusted.push(certificate.clone());
            save_list(&self.distrusted, &distrusted)?;
        }
        // Only now, so that it is never trusted in between.
        let mut list = self.list()?;
        let before = list.len();
        list.retain(|own| !own.is_same_owner(certificate));
        if list.len() < before {
            save_list(&self.file, &list)?;
        }
        Ok(())
    }

    /// Forgets that the user does not trust an authority.
    ///
    /// # Errors
    /// Fails when the list cannot be changed.
    pub fn forgive(&self, certificate: &Certificate) -> Result<(), ChainError> {
        let _lock = self.lock()?;
        self.forget_distrust(certificate)
    }

    /// Needs the lock.
    fn forget_distrust(&self, certificate: &Certificate) -> Result<(), ChainError> {
        let mut list = self.distrusted()?;
        let before = list.len();
        list.retain(|other| !other.is_same_owner(certificate));
        if list.len() < before {
            save_list(&self.distrusted, &list)?;
        }
        Ok(())
    }

    /// Keeps other processes from changing the list at the same time.
    fn lock(&self) -> Result<File, ChainError> {
        let error = |path: &Path, source| ChainError::Read {
            path: path.to_owned(),
            source,
        };
        if let Some(parent) = self.file.parent() {
            create_private_dir(parent).map_err(|source| error(parent, source))?;
        }
        let path = self.file.with_file_name(LOCK);
        km_platform::fs::lock(&path).map_err(|source| error(&path, source))
    }

    /// Trusts a certificate: an authority, or a person or server that signed
    /// its own one. It is no longer distrusted then.
    ///
    /// # Errors
    /// Fails when somebody else signed it and it is no authority, or when the
    /// list cannot be changed.
    pub fn add(&self, certificate: &Certificate) -> Result<(), ChainError> {
        if !certificate.is_authority && !certificate.is_self_issued {
            return Err(ChainError::NoAuthority(one_line(&certificate.name)));
        }
        let _lock = self.lock()?;
        let mut list = self.list()?;
        if !list.contains(certificate) {
            list.push(certificate.clone());
            save_list(&self.file, &list)?;
        }
        self.forget_distrust(certificate)
    }

    /// Takes an authority from the list, by its name or fingerprint. The system
    /// may still trust it. The start of the fingerprint is enough if only one
    /// matches.
    ///
    /// # Errors
    /// Fails when not exactly one matches, or the list cannot be changed.
    pub fn remove(&self, query: &str) -> Result<Certificate, ChainError> {
        let _lock = self.lock()?;
        let mut list = self.list()?;
        let removed = find_certificate(&list, query)
            .cloned()
            .ok_or_else(|| ChainError::NotFound(one_line(query)))?;
        list.retain(|own| *own != removed);
        save_list(&self.file, &list)?;
        Ok(removed)
    }
}
