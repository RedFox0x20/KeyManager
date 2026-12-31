//! Builds and signs certificates and requests.

use crate::ca::CertError;
use crate::cms::short_rsa;
use crate::inspect::{
    self, CertificateInfo, SAFE_RSA, SHORTEST_RSA, parse, parse_request, rsa_bits,
};
use crate::kem;
use crate::name::Name;
use crate::path::names::{Names, check_names, has_only_names};
use crate::text::one_line;
use crate::verify::{Problem, SignatureError, check_signature, issued_by};
use crate::weak::Weak;
use rcgen::{
    BasicConstraints, CertificateParams, CrlDistributionPoint, DistinguishedName, DnType, DnValue,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PublicKeyData, SanType, SerialNumber,
    SignatureAlgorithm, SigningKey as _, SubjectPublicKeyInfo,
};
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_parser::asn1_rs::{Oid, oid};
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::{ParsedExtension, X509Extension};

/// Clocks differ, so new certificates are valid a little earlier.
const BACKDATE: u64 = 5 * 60;

const NAME_CONSTRAINTS: Oid<'static> = oid!(2.5.29.30);

/// More names and limits than any certificate has.
const MOST_COMPARISONS: usize = 250_000;

/// Start of the year 9999, which is as far as the format goes.
const LATEST: u64 = 253_370_764_800;

/// The current time in seconds since 1970.
#[must_use]
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}

/// What a certificate is used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Usage {
    /// Proves the identity of a server.
    Server,
    /// Proves the identity of a person or program to a server.
    Client,
    /// Signs and encrypts email.
    Email,
    /// Signs programs.
    CodeSigning,
}

impl Usage {
    /// Every usage.
    pub const ALL: [Self; 4] = [Self::Server, Self::Client, Self::Email, Self::CodeSigning];

    /// Name shown to the user.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Server => "Server",
            Self::Client => "Client",
            Self::Email => "Email",
            Self::CodeSigning => "Code signing",
        }
    }

    const fn purpose(self) -> ExtendedKeyUsagePurpose {
        match self {
            Self::Server => ExtendedKeyUsagePurpose::ServerAuth,
            Self::Client => ExtendedKeyUsagePurpose::ClientAuth,
            Self::Email => ExtendedKeyUsagePurpose::EmailProtection,
            Self::CodeSigning => ExtendedKeyUsagePurpose::CodeSigning,
        }
    }
}

/// The owner of a certificate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Subject {
    /// Main name. It may stay empty if there are other names.
    pub common_name: String,
    /// Company or group, or empty.
    pub organization: String,
    /// Code of two letters, or empty.
    pub country: String,
}

/// What a new certificate should say.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Template {
    /// Its owner.
    pub subject: Subject,
    /// Names it is valid for.
    pub names: Vec<Name>,
    /// What it is used for.
    pub usages: Vec<Usage>,
    /// Last second of its validity since 1970. Ignored for requests, where the
    /// issuer decides.
    pub not_after: u64,
    /// Where the issuer publishes its revocation list.
    pub revocation_list: Option<String>,
}

impl Template {
    /// Explains why no certificate can be made from this.
    ///
    /// # Errors
    /// Fails when a name is missing.
    pub fn check(&self) -> Result<(), CertError> {
        let has = |kind: fn(&Name) -> bool| self.names.iter().any(kind);
        if self.usages.contains(&Usage::Server) && !has(|n| !matches!(n, Name::Email(_))) {
            return Err(CertError::MissingName(
                "a server certificate needs a host name or an IP address",
            ));
        }
        if self.usages.contains(&Usage::Email) && !has(|n| matches!(n, Name::Email(_))) {
            return Err(CertError::MissingName(
                "an email certificate needs an email address",
            ));
        }
        self.subject.check()?;
        if self.subject.common_name.trim().is_empty() && self.names.is_empty() {
            return Err(CertError::NoSubject);
        }
        Ok(())
    }

    /// Takes over what a certificate (DER) says, for another one that replaces it.
    ///
    /// # Errors
    /// Fails when it cannot be read, or has names or purposes that a new one would
    /// lose.
    pub fn from_certificate(certificate: &[u8], not_after: u64) -> Result<Self, CertError> {
        let info = inspect::certificate(certificate)?;
        let parsed = parse(certificate)?;
        let first = |mut parts: Vec<&str>| {
            parts.truncate(1);
            parts.pop().unwrap_or_default().to_owned()
        };
        let subject = parsed.subject();
        let organization = subject.iter_organization().filter_map(|a| a.as_str().ok());
        let country = subject.iter_country().filter_map(|a| a.as_str().ok());
        let mut usages = Vec::new();
        let unreadable = |_| CertError::Unreadable("certificate".to_owned());
        if let Some(found) = parsed.extended_key_usage().map_err(unreadable)? {
            let found = found.value;
            let is_other = found.any || found.time_stamping || found.ocsp_signing;
            if is_other || !found.other.is_empty() {
                return Err(CertError::OtherPurpose);
            }
            let all = [
                (found.server_auth, Usage::Server),
                (found.client_auth, Usage::Client),
                (found.email_protection, Usage::Email),
                (found.code_signing, Usage::CodeSigning),
            ];
            usages.extend(
                all.into_iter()
                    .filter_map(|(set, usage)| set.then_some(usage)),
            );
        }
        let names = info.names.iter().map(|name| Ok(name.parse()?));
        Ok(Self {
            subject: Subject {
                common_name: info.common_name.unwrap_or_default(),
                organization: first(organization.collect()),
                country: first(country.collect()),
            },
            names: names.collect::<Result<_, CertError>>()?,
            usages,
            not_after,
            revocation_list: info.revocation_lists.into_iter().next(),
        })
    }

    fn params(&self, key: &SignatureAlgorithm) -> Result<CertificateParams, CertError> {
        self.check()?;
        let mut subject = self.subject.clone();
        if subject.common_name.trim().is_empty() {
            // Longer names are not allowed there; the list has them all.
            let mut names = self.names.iter().map(ToString::to_string);
            subject.common_name = names.find(|name| name.len() <= 64).unwrap_or_default();
        }
        let mut params = CertificateParams::default();
        params.distinguished_name = subject.build();
        params.subject_alt_names = self
            .names
            .iter()
            .map(alternative_name)
            .collect::<Result<_, CertError>>()?;
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = key_usages(&self.usages, key);
        params.extended_key_usages = self.usages.iter().map(|usage| usage.purpose()).collect();
        Ok(params)
    }
}

impl Subject {
    fn check(&self) -> Result<(), CertError> {
        let country = self.country.trim();
        let valid = country.len() == 2 && country.bytes().all(|b| b.is_ascii_alphabetic());
        if !country.is_empty() && !valid {
            return Err(CertError::Country);
        }
        Ok(())
    }

    fn build(&self) -> DistinguishedName {
        let mut name = DistinguishedName::new();
        let country = self.country.trim().to_ascii_uppercase();
        // The standard wants this simpler type for countries.
        if let Ok(country) = rcgen::string::PrintableString::try_from(country)
            && !country.as_str().is_empty()
        {
            name.push(DnType::CountryName, DnValue::PrintableString(country));
        }
        let parts = [
            (DnType::OrganizationName, &self.organization),
            (DnType::CommonName, &self.common_name),
        ];
        for (kind, text) in parts {
            if !text.trim().is_empty() {
                name.push(kind, text.trim());
            }
        }
        name
    }
}

fn alternative_name(name: &Name) -> Result<SanType, CertError> {
    Ok(match name {
        Name::Dns(name) => SanType::DnsName(name.as_str().try_into()?),
        Name::Email(name) => SanType::Rfc822Name(name.as_str().try_into()?),
        Name::Ip(address) => SanType::IpAddress(*address),
    })
}

fn key_usages(usages: &[Usage], key: &SignatureAlgorithm) -> Vec<KeyUsagePurpose> {
    let mut result = vec![KeyUsagePurpose::DigitalSignature];
    let elliptic = [
        &rcgen::PKCS_ECDSA_P256_SHA256,
        &rcgen::PKCS_ECDSA_P384_SHA384,
        &rcgen::PKCS_ECDSA_P521_SHA256,
    ];
    let encrypts = usages.contains(&Usage::Email);
    if key == &rcgen::PKCS_RSA_SHA256 {
        if encrypts || usages.contains(&Usage::Server) {
            result.push(KeyUsagePurpose::KeyEncipherment);
        }
    } else if encrypts && elliptic.contains(&key) {
        result.push(KeyUsagePurpose::KeyAgreement);
    }
    result
}

/// Random, so that nobody can predict what will be signed.
fn new_serial() -> SerialNumber {
    let mut bytes: [u8; 16] = rand::random();
    // Positive, and always of the same length.
    bytes[0] = bytes[0] & 0x7f | 0x40;
    SerialNumber::from_slice(&bytes)
}

fn set_dates(
    params: &mut CertificateParams,
    not_before: u64,
    not_after: u64,
) -> Result<(), CertError> {
    if not_after <= now() || not_after >= LATEST {
        return Err(CertError::Expiry);
    }
    let start = rcgen::date_time_ymd(1970, 1, 1);
    params.not_before = start + Duration::from_secs(not_before);
    params.not_after = start + Duration::from_secs(not_after);
    params.serial_number = Some(new_serial());
    Ok(())
}

/// A new certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    /// The certificate, followed by those of its issuers except the root.
    pub chain: String,
    /// Last second of its validity since 1970.
    pub not_after: u64,
    /// Whether it ends earlier than wanted, because its issuer does.
    pub shortened: bool,
}

/// An authority with its private key, ready to sign.
pub struct Issuer {
    name: String,
    signer: rcgen::Issuer<'static, KeyPair>,
    certificate: Vec<u8>,
    info: CertificateInfo,
    /// Its certificate and those above it, except the root.
    chain: String,
    /// How many levels of authorities may follow.
    levels: Option<u8>,
    key_identifier: Option<Vec<u8>>,
    /// Certificates (DER) that may belong to authorities above it.
    others: Vec<Vec<u8>>,
}

/// Converts to PEM.
pub(crate) fn to_pem(label: &'static str, der: &[u8]) -> String {
    use pkcs8::der::pem::{LineEnding, encode_string};
    // Fails only for labels with forbidden characters.
    encode_string(label, LineEnding::LF, der).unwrap_or_default()
}

/// Converts a certificate (DER) to PEM.
#[must_use]
pub fn certificate_pem(der: &[u8]) -> String {
    to_pem("CERTIFICATE", der)
}

/// The levels that remain below the first certificate, given those above it.
fn levels(chain: &[Vec<u8>]) -> Result<Option<u8>, CertError> {
    let mut left: Option<u32> = None;
    for (above, der) in (0..).zip(chain) {
        if let Some(limit) = inspect::certificate(der)?.path_length {
            let limit = limit.saturating_sub(above);
            left = Some(left.map_or(limit, |left| left.min(limit)));
        }
    }
    Ok(left.map(|left| u8::try_from(left).unwrap_or(u8::MAX)))
}

/// More levels above an authority are not searched for limits.
const MOST_LEVELS: u8 = 6;

/// Fails if an authority may not issue a certificate because of its own limits, or
/// those of the authorities above it. If there are several ways up, one of them
/// has to allow it.
///
/// Nobody else would accept such a certificate, and neither would we.
fn check_limits(
    issued: &X509Certificate<'_>,
    names: &Names,
    authority: &X509Certificate<'_>,
    others: &[X509Certificate<'_>],
    levels: u8,
) -> Result<(), CertError> {
    check_own_limits(issued, names, authority)?;
    let mut refused = Ok(());
    for above in others.iter().filter(|_| levels > 0) {
        if issued_by(authority, above) {
            match check_limits(issued, names, above, others, levels - 1) {
                Ok(()) => return Ok(()),
                Err(error) => refused = refused.and(Err(error)),
            }
        }
    }
    refused
}

fn check_own_limits(
    issued: &X509Certificate<'_>,
    names: &Names,
    authority: &X509Certificate<'_>,
) -> Result<(), CertError> {
    let name = || one_line(&authority.subject().to_string());
    let unreadable = |_| CertError::Unreadable("certificate of the authority".to_owned());
    let purposes = authority.extended_key_usage().map_err(unreadable)?;
    let wanted = issued.extended_key_usage().map_err(unreadable)?;
    if let (Some(allowed), Some(wanted)) = (purposes, wanted) {
        let (allowed, wanted) = (allowed.value, wanted.value);
        let others = wanted.client_auth && !allowed.client_auth
            || wanted.email_protection && !allowed.email_protection
            || wanted.code_signing && !allowed.code_signing;
        // Browsers want to see exactly this purpose.
        let server = wanted.server_auth && !allowed.server_auth;
        if server || others && !allowed.any {
            return Err(CertError::ForbiddenUsage(name()));
        }
    }
    let is_limit = |extension: &&X509Extension<'_>| extension.oid == NAME_CONSTRAINTS;
    for extension in authority.iter_extensions().filter(is_limit) {
        let ParsedExtension::NameConstraints(limits) = extension.parsed_extension() else {
            return Err(CertError::UnknownLimit(name()));
        };
        let mut left = MOST_COMPARISONS;
        let problems = check_names(limits, names, &mut left);
        match problems.as_deref() {
            Ok([]) if has_only_names(extension.value) => {}
            Ok([Problem::ForbiddenName(forbidden), ..]) => {
                return Err(CertError::ForbiddenName {
                    authority: name(),
                    name: forbidden.clone(),
                });
            }
            _ => return Err(CertError::UnknownLimit(name())),
        }
    }
    Ok(())
}

impl Issuer {
    /// Uses the first certificate in `chain` (PEM) and its private key (PKCS#8).
    /// `name` is where the authority is stored.
    ///
    /// # Errors
    /// Fails when it is not an authority, or the key is a different one.
    pub fn new(name: &str, chain: &str, key: &[u8]) -> Result<Self, CertError> {
        let certificates = inspect::read_certificates(chain.as_bytes())?;
        let der = &certificates[0];
        let info = inspect::certificate(der)?;
        let certificate = parse(der)?;
        let usage = certificate.key_usage().ok().flatten();
        if !info.authority || usage.is_some_and(|usage| !usage.value.key_cert_sign()) {
            return Err(CertError::NotAuthority(name.to_owned()));
        }
        // Nobody should rely on what such a key signs.
        if let Some(bits) = rsa_bits(certificate.public_key()).filter(|bits| *bits < SAFE_RSA) {
            return Err(CertError::ShortKey(bits));
        }
        let key = KeyPair::try_from(key)?;
        if !belongs(&key, der)? {
            return Err(CertError::KeyMismatch);
        }
        let key_identifier = certificate.iter_extensions().find_map(|extension| {
            match extension.parsed_extension() {
                ParsedExtension::SubjectKeyIdentifier(id) => Some(id.0.to_vec()),
                _ => None,
            }
        });
        let signer = rcgen::Issuer::from_ca_cert_der(&der.as_slice().into(), key)
            .map_err(|_| CertError::UnsupportedIssuer)?;
        Ok(Self {
            name: name.to_owned(),
            signer,
            chain: chain_without_root(&certificates)?,
            levels: levels(&certificates)?,
            certificate: der.clone(),
            info,
            key_identifier,
            others: certificates[1..].to_vec(),
        })
    }

    /// Also respects the limits of these authorities (DER) if they are above this
    /// one. A chain leaves out the root.
    pub(crate) fn with_others(mut self, others: Vec<Vec<u8>>) -> Self {
        self.others.extend(others);
        self
    }

    /// Where the authority is stored.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// What the certificate of the authority says.
    #[must_use]
    pub const fn info(&self) -> &CertificateInfo {
        &self.info
    }

    /// The certificate of the authority as DER.
    pub(crate) fn certificate(&self) -> &[u8] {
        &self.certificate
    }

    pub(crate) const fn signer(&self) -> &rcgen::Issuer<'static, KeyPair> {
        &self.signer
    }

    pub(crate) fn key_identifier(&self) -> Option<Vec<u8>> {
        self.key_identifier.clone()
    }

    /// Signs a certificate and returns it as DER, with the end of its validity.
    fn build(
        &self,
        mut params: CertificateParams,
        key: &impl PublicKeyData,
        not_after: u64,
    ) -> Result<(Vec<u8>, u64), CertError> {
        let now = now();
        if self.info.not_after <= now || self.info.not_before > now {
            return Err(CertError::AuthorityExpired);
        }
        let end = not_after.min(self.info.not_after);
        let start = now.saturating_sub(BACKDATE).max(self.info.not_before);
        set_dates(&mut params, start, end)?;
        params.use_authority_key_identifier_extension = true;
        let certificate = params.signed_by(key, &self.signer)?;
        let der = certificate.der();
        // Some names of foreign authorities have a form that the library
        // changes. Nobody could find the issuer of such a certificate.
        let (issued, own) = (parse(der)?, parse(&self.certificate)?);
        if issued.issuer().as_raw() != own.subject().as_raw() {
            return Err(CertError::UnsupportedIssuer);
        }
        let others = self.others.iter().filter_map(|other| parse(other).ok());
        let others: Vec<_> = others.collect();
        check_limits(&issued, &Names::read(&issued), &own, &others, MOST_LEVELS)?;
        Ok((der.to_vec(), end))
    }

    fn sign(
        &self,
        params: CertificateParams,
        key: &impl PublicKeyData,
        not_after: u64,
    ) -> Result<Issued, CertError> {
        let (der, end) = self.build(params, key, not_after)?;
        Ok(self.with_chain(&der, end, not_after))
    }

    fn with_chain(&self, der: &[u8], end: u64, not_after: u64) -> Issued {
        Issued {
            chain: to_pem("CERTIFICATE", der) + &self.chain,
            not_after: end,
            shortened: end < not_after,
        }
    }

    /// Issues a certificate for a key that can only encrypt.
    pub(crate) fn issue_for_encryption(
        &self,
        template: &Template,
        key: &kem::KeyPair,
    ) -> Result<Issued, CertError> {
        let mut params = template.params(key.algorithm())?;
        params.key_usages = vec![KeyUsagePurpose::KeyEncipherment];
        params.crl_distribution_points = distribution_points(template);
        let (der, end) = self.build(params, key, template.not_after)?;
        let der = kem::complete(&der, key, |contents| self.signer.key().sign(contents))?;
        Ok(self.with_chain(&der, end, template.not_after))
    }

    /// Issues a certificate for a key of our own.
    ///
    /// # Errors
    /// Fails when a name is missing or signing fails.
    pub fn issue(&self, template: &Template, key: &KeyPair) -> Result<Issued, CertError> {
        let mut params = template.params(key.algorithm())?;
        params.crl_distribution_points = distribution_points(template);
        self.sign(params, key, template.not_after)
    }

    /// Issues a certificate for the key in a request (DER).
    ///
    /// Only the key comes from the request. The template decides the rest, since
    /// the sender could ask for anything.
    ///
    /// # Errors
    /// Fails when the sender does not hold the private key, a name is missing or
    /// signing fails.
    pub fn issue_for_request(
        &self,
        template: &Template,
        request: &[u8],
    ) -> Result<Issued, CertError> {
        let request = parse_request(request)?;
        let info = &request.certification_request_info;
        let signature = &request.signature_value.data;
        check_signature(
            &info.subject_pki,
            &request.signature_algorithm,
            signature,
            info.raw,
            Weak::NONE,
        )
        .map_err(|error| match error {
            SignatureError::ShortKey(bits) | SignatureError::WeakShortKey(bits) => {
                CertError::ShortKey(bits)
            }
            _ => CertError::RequestSignature,
        })?;
        let key = RequestKey::new(&info.subject_pki)?;
        let mut params = template.params(key.algorithm)?;
        params.crl_distribution_points = distribution_points(template);
        self.sign(params, &key, template.not_after)
    }

    /// Creates an authority below this one, below which `path_length` further
    /// levels are possible.
    ///
    /// # Errors
    /// Fails when this authority does not allow it or signing fails.
    pub fn issue_authority(
        &self,
        subject: &Subject,
        key: &KeyPair,
        not_after: u64,
        path_length: u8,
    ) -> Result<Issued, CertError> {
        if let Some(levels) = self.levels
            && path_length >= levels
        {
            return Err(CertError::PathLength(levels));
        }
        let params = authority_params(subject, Some(path_length))?;
        self.sign(params, key, not_after)
    }
}

/// The public key of someone else.
struct RequestKey {
    algorithm: &'static SignatureAlgorithm,
    key: Vec<u8>,
}

impl RequestKey {
    fn new(info: &x509_parser::x509::SubjectPublicKeyInfo) -> Result<Self, CertError> {
        // The library does not recognise its own ML-DSA algorithms here.
        let algorithm = match info.algorithm.algorithm.to_id_string().as_str() {
            "2.16.840.1.101.3.4.3.17" => &rcgen::PKCS_ML_DSA_44,
            "2.16.840.1.101.3.4.3.18" => &rcgen::PKCS_ML_DSA_65,
            "2.16.840.1.101.3.4.3.19" => &rcgen::PKCS_ML_DSA_87,
            _ => SubjectPublicKeyInfo::from_der(info.raw)?.algorithm(),
        };
        Ok(Self {
            algorithm,
            key: info.subject_public_key.data.to_vec(),
        })
    }
}

impl PublicKeyData for RequestKey {
    fn der_bytes(&self) -> &[u8] {
        &self.key
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        self.algorithm
    }
}

fn distribution_points(template: &Template) -> Vec<CrlDistributionPoint> {
    let address = template.revocation_list.iter().cloned();
    address
        .map(|address| CrlDistributionPoint {
            uris: vec![address],
        })
        .collect()
}

fn authority_params(
    subject: &Subject,
    path_length: Option<u8>,
) -> Result<CertificateParams, CertError> {
    subject.check()?;
    if subject.common_name.trim().is_empty() {
        return Err(CertError::NoSubject);
    }
    let mut params = CertificateParams::default();
    params.distinguished_name = subject.build();
    params.is_ca = IsCa::Ca(path_length.map_or(
        BasicConstraints::Unconstrained,
        BasicConstraints::Constrained,
    ));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    Ok(params)
}

fn self_sign(
    mut params: CertificateParams,
    key: &KeyPair,
    not_after: u64,
) -> Result<Issued, CertError> {
    set_dates(&mut params, now().saturating_sub(BACKDATE), not_after)?;
    Ok(Issued {
        chain: to_pem("CERTIFICATE", params.self_signed(key)?.der()),
        not_after,
        shortened: false,
    })
}

/// Creates a root authority.
///
/// # Errors
/// Fails when the name is missing or signing fails.
pub fn root(
    subject: &Subject,
    key: &KeyPair,
    not_after: u64,
    path_length: Option<u8>,
) -> Result<Issued, CertError> {
    self_sign(authority_params(subject, path_length)?, key, not_after)
}

/// Creates a certificate that nobody vouches for.
///
/// # Errors
/// Fails when a name is missing or signing fails.
pub fn self_signed(template: &Template, key: &KeyPair) -> Result<Issued, CertError> {
    self_sign(template.params(key.algorithm())?, key, template.not_after)
}

/// Creates a request that another authority can turn into a certificate, as PEM.
///
/// # Errors
/// Fails when a name is missing or signing fails.
pub fn request(template: &Template, key: &KeyPair) -> Result<String, CertError> {
    let request = template.params(key.algorithm())?.serialize_request(key)?;
    Ok(to_pem("CERTIFICATE REQUEST", request.der()))
}

/// Creates the request for a public authority, which reads only the names.
pub(crate) fn plain_request(names: &[Name], key: &KeyPair) -> Result<Vec<u8>, CertError> {
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params.subject_alt_names = names
        .iter()
        .map(alternative_name)
        .collect::<Result<_, CertError>>()?;
    Ok(params.serialize_request(key)?.der().to_vec())
}

/// Whether the key belongs to the certificate (DER).
pub(crate) fn belongs(key: &KeyPair, certificate: &[u8]) -> Result<bool, CertError> {
    let certificate = parse(certificate)?;
    // The key itself is compared, since there are several ways to name its
    // algorithm.
    Ok(certificate.public_key().subject_public_key.data == key.public_key_raw())
}

/// Whether a private key (PKCS#8) belongs to the certificate (DER). This works
/// also for keys that can only encrypt.
///
/// # Errors
/// Fails when either cannot be read, or the kind of key is not known.
pub(crate) fn private_key_belongs(key: &[u8], certificate: &[u8]) -> Result<bool, CertError> {
    if let Some(public) = crate::cms::ml_kem_public(key) {
        let certificate = parse(certificate)?;
        return Ok(certificate.public_key().subject_public_key.data == public);
    }
    if let Some(bits) = short_rsa::length(key) {
        if bits < SHORTEST_RSA {
            return Err(CertError::UselessKey(bits));
        }
        let public =
            short_rsa::public(key).map_err(|_| CertError::Unreadable("private key".to_owned()))?;
        return Ok(parse(certificate)?.public_key().subject_public_key.data == public);
    }
    belongs(&KeyPair::try_from(key)?, certificate)
}

/// Joins certificates (DER) as PEM, except roots, which others must know
/// already.
pub(crate) fn chain_without_root(certificates: &[Vec<u8>]) -> Result<String, CertError> {
    let mut chain = String::new();
    for der in certificates {
        if !inspect::certificate(der)?.self_signed {
            chain += &to_pem("CERTIFICATE", der);
        }
    }
    Ok(chain)
}
