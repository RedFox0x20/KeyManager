//! Certificates of others, and whether a trusted authority vouches for them.

use crate::inspect::{SAFE_RSA, address, hex, key_algorithm, parse, rsa_bits, seconds};
use crate::path::names::NAME_LIMITS;
use crate::path::{self, Answer, End, Search, TooMany, is_meant_for};
use crate::text::one_line;
use crate::trust::{Revocation, Trusted, Voucher};
use crate::verify::{Problem, SignatureError, is_same_authority};
use crate::weak::{Found, Weak, is_sha1};
use aws_lc_rs::digest::{SHA256, digest};
use km_core::algorithm::Strength;
use km_core::outdated::Outdated;
use km_platform::fs::{Existing, WriteError, create_private_dir, write_private};
use rustls::pki_types::CertificateDer;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use x509_parser::extensions::GeneralName;

/// Backups leave out files with such names.
const LOCK: &str = ".keymanager-authorities";
const LABEL: &str = "CERTIFICATE";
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

impl AsRef<[u8]> for Certificate {
    fn as_ref(&self) -> &[u8] {
        self.der()
    }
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

/// The purposes of which a certificate has to name one, if it names any.
const fn purposes(purpose: Purpose) -> &'static [&'static [usize]] {
    match purpose {
        Purpose::Message | Purpose::Encryption => {
            &[path::EMAIL, path::CODE, path::DOCUMENT, path::ANY]
        }
        Purpose::Server => &[path::SERVER],
        // The certificate itself must have it, see `own_limits`. An authority
        // above it need not.
        Purpose::Timestamp => &[path::TIMESTAMP],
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
        .is_some_and(|usage| !is_meant_for(usage.value, Some(purposes(purpose))))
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

/// Says why a certificate must not be used.
fn explain(problem: &Problem) -> String {
    match problem {
        Problem::NotYetValid => "it is not valid yet".to_owned(),
        Problem::NotAuthority | Problem::PathTooLong => {
            "its issuer may not issue certificates".to_owned()
        }
        Problem::Usage => "it is meant for another purpose".to_owned(),
        Problem::ForbiddenName(_) => "its issuer may not vouch for this name".to_owned(),
        Problem::UnknownExtension(kind) if kind == NAME_LIMITS => {
            "its issuer may vouch only for some names, and this kind of limit cannot be checked here"
                .to_owned()
        }
        Problem::UnreadableName => {
            "its issuer may vouch only for some names, and one of them cannot be read".to_owned()
        }
        Problem::UnknownExtension(kind) => {
            format!("it has a restriction that this program does not know ({kind})")
        }
        Problem::Signature(SignatureError::ShortKey(bits)) => format!(
            "its issuer signed it with an RSA key of only {bits} bits, which can be broken"
        ),
        Problem::Signature(SignatureError::Wrong) => {
            "its chain is wrong, because a signature in it does not fit".to_owned()
        }
        Problem::Signature(error) => format!("its chain cannot be checked: {error}"),
        Problem::SecondCheck(error) => format!("its chain is wrong ({error})"),
        problem => problem.to_string(),
    }
}

const TOO_MANY: &str = "it comes with too many other certificates";

/// Applies what is known about revocation, which counts more than anything
/// else.
pub(crate) fn apply(revocation: &Revocation, trust: Trust) -> Trust {
    match revocation {
        Revocation::Revoked(reason) => Trust::Revoked(reason.clone()),
        Revocation::Outdated => {
            Trust::Refused("the revocation list of its issuer is out of date".to_owned())
        }
        Revocation::TooManyIssuers => Trust::Refused(TOO_MANY.to_owned()),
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
    let mut case = Case::new(certificate, others, trusted, purpose, accepted);
    case.judge(time)
}

/// One certificate, about which there may be several questions. Each signature is
/// checked only once for all of them.
pub(crate) struct Case<'a> {
    certificate: &'a Certificate,
    trusted: &'a Trusted,
    /// Nothing if the certificate cannot be read.
    search: Option<Search<'a>>,
    purpose: Purpose,
    accepted: Weak,
}

impl<'a> Case<'a> {
    /// Takes the same as [`check`].
    pub fn new(
        certificate: &'a Certificate,
        others: &'a [Certificate],
        trusted: &'a Trusted,
        purpose: Purpose,
        accepted: Weak,
    ) -> Self {
        Self {
            certificate,
            trusted,
            search: trusted.search(certificate, others, Some(purposes(purpose))),
            purpose,
            accepted,
        }
    }

    /// Answers [`check`] for a time.
    pub fn judge(&mut self, time: u64) -> Judgement {
        let search = self.search.as_mut();
        let revocation = search.map_or(Revocation::Unknown, |search| {
            self.trusted.sum_up(search, time)
        });
        let result = self.follow(time);
        conclude(self.certificate, revocation, result)
    }

    /// Finds out who vouches for the certificate at a time, whatever was revoked.
    pub fn follow(&mut self, time: u64) -> PathResult {
        let (certificate, purpose, accepted) = (self.certificate, self.purpose, self.accepted);
        let Some(search) = &mut self.search else {
            return PathResult::end(Trust::Refused("it cannot be read".to_owned()));
        };
        if search.is_distrusted() {
            return PathResult::end(Trust::Unknown);
        }
        if let Err(reason) = own_limits(certificate, purpose) {
            return PathResult::end(Trust::Refused(reason));
        }
        if certificate.is_authority && !search.is_trusted_itself() {
            // Nobody vouches for an authority that signed itself, and an expired
            // certificate of a stranger must not look better than a new one.
            return PathResult::end(if time < certificate.not_before {
                Trust::Refused(explain(&Problem::NotYetValid))
            } else if certificate.is_self_issued || time > certificate.not_after {
                Trust::Unknown
            } else {
                let reason = "it belongs to an authority, which should only sign certificates";
                Trust::Refused(reason.to_owned())
            });
        }
        let (way, weak, is_expired) = match search.answer(time, accepted) {
            Ok(Answer::Found {
                way,
                weak,
                is_expired,
            }) => (way, weak, is_expired),
            Ok(Answer::Nothing(way)) => {
                let mut problems = way.steps.iter().flat_map(|step| &step.problems);
                let fault = problems.find(|problem| path::is_fault(problem));
                return PathResult::end(
                    fault.map_or(Trust::Unknown, |fault| Trust::Refused(explain(fault))),
                );
            }
            Err(TooMany) => return PathResult::end(Trust::Refused(TOO_MANY.to_owned())),
        };
        let issuers = way.steps.iter().skip(1);
        let issuers = issuers.map(|step| search.certificate(step.index));
        let issuers: Vec<_> = issuers
            .filter_map(|issuer| Certificate::from_der(issuer.as_raw()).ok())
            .collect();
        let short = issuers.iter().filter_map(|issuer| {
            let bits = issuer.short_rsa_bits()?;
            let name = one_line(&issuer.name);
            Some(ShortKey { name, bits })
        });
        let short: Vec<_> = short.collect();
        if !weak.is_covered_by(accepted) {
            let reason = explain_weak(weak.without(accepted), &short);
            return PathResult {
                found: Found::Refused(weak),
                ..PathResult::end(Trust::Refused(reason))
            };
        }
        let voucher = match way.end {
            End::Trusted(by) if !is_expired => Some(Voucher {
                name: issuers.last().unwrap_or(certificate).name.clone(),
                by,
            }),
            _ => None,
        };
        PathResult {
            trust: if is_expired {
                Trust::Expired
            } else {
                Trust::Trusted
            },
            found: if weak.is_none() {
                Found::Nothing
            } else {
                Found::Accepted(weak)
            },
            voucher,
            short,
        }
    }
}

/// Puts everything that was found out into one judgement.
fn conclude(certificate: &Certificate, revocation: Revocation, result: PathResult) -> Judgement {
    let PathResult {
        trust,
        found,
        voucher,
        short,
    } = result;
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
    let from_path = trust.clone();
    let trust = apply(&revocation, trust);
    Judgement {
        needs: match found {
            // Accepting it is no use if something about revocation is wrong as well.
            Found::Refused(weak) if trust == from_path => weak,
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

impl PathResult {
    const fn end(trust: Trust) -> Self {
        Self {
            trust,
            found: Found::Nothing,
            voucher: None,
            short: Vec::new(),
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
    Case::new(certificate, others, trusted, purpose, accepted).follow(time)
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
