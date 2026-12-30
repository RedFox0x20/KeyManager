//! Reads certificates, requests and revocation lists of any origin.

use crate::ca::CertError;
use crate::name::Name;
use crate::revocation::Reason;
use crate::text::one_line;
use crate::verify::check_signature;
use crate::weak::{Weak, is_sha1};
use km_core::algorithm::Strength;
use km_core::outdated::Outdated;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::extensions::{
    DistributionPointName, ExtendedKeyUsage, GeneralName, KeyUsage, ParsedExtension, X509Extension,
};
use x509_parser::num_bigint::BigUint;
use x509_parser::pem::Pem;
use x509_parser::prelude::FromDer;
use x509_parser::public_key::PublicKey;
use x509_parser::time::ASN1Time;
use x509_parser::x509::{AlgorithmIdentifier, SubjectPublicKeyInfo, X509Name};
use x509_parser::{parse_x509_certificate, parse_x509_crl};

/// An algorithm, and how it stands up to quantum computers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Algorithm {
    /// Name shown to the user.
    pub name: String,
    /// `None` when the algorithm is not known.
    pub strength: Option<Strength>,
}

/// What a certificate says. Nothing of it is proven until it is checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CertificateInfo {
    /// Everything about the owner.
    pub subject: String,
    /// Main name of the owner.
    pub common_name: Option<String>,
    /// Everything about the issuer.
    pub issuer: String,
    /// Number that the issuer gave, in hexadecimal digits.
    pub serial: String,
    /// Start of its validity in seconds since 1970.
    pub not_before: u64,
    /// Last second of its validity since 1970.
    pub not_after: u64,
    /// Names it is valid for.
    pub names: Vec<String>,
    /// Kind of the public key.
    pub key: Algorithm,
    /// How the issuer signed.
    pub signature: Algorithm,
    /// Whether it can issue certificates.
    pub authority: bool,
    /// Number of authorities that may follow below this one.
    pub path_length: Option<u32>,
    /// What the key may be used for.
    pub usages: Vec<String>,
    /// SHA-256 of the certificate.
    pub fingerprint: String,
    /// Whether it names itself as its issuer.
    pub self_signed: bool,
    /// Where the issuer publishes its revocation list.
    pub revocation_lists: Vec<String>,
    /// What should be replaced.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub outdated: Vec<Outdated>,
}

/// What a request for a certificate says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RequestInfo {
    /// Everything about the owner.
    pub subject: String,
    /// Main name of the owner.
    pub common_name: Option<String>,
    /// Names that the certificate should be valid for.
    pub names: Vec<String>,
    /// Kind of the public key.
    pub key: Algorithm,
    /// What the key should be used for.
    pub usages: Vec<String>,
    /// Whether it asks for the right to issue certificates.
    pub authority: bool,
    /// Whether the sender holds the private key.
    pub signature_valid: bool,
    /// SHA-256 of the request.
    pub fingerprint: String,
}

/// An entry of a revocation list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RevokedInfo {
    /// Number of the certificate, in hexadecimal digits.
    pub serial: String,
    /// When it was revoked, in seconds since 1970.
    pub time: u64,
    /// Why it was revoked.
    pub reason: String,
}

/// What a list of revoked certificates says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RevocationListInfo {
    /// The authority whose certificates are listed.
    pub issuer: String,
    /// Number of the list, which increases.
    pub number: Option<String>,
    /// When it was made, in seconds since 1970.
    pub this_update: u64,
    /// When a newer one is due.
    pub next_update: Option<u64>,
    /// How the authority signed.
    pub signature: Algorithm,
    /// The revoked certificates.
    pub revoked: Vec<RevokedInfo>,
    /// SHA-256 of the list.
    pub fingerprint: String,
}

/// Something that was found in a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Item {
    /// A certificate.
    Certificate(Box<CertificateInfo>),
    /// A request for a certificate.
    Request(Box<RequestInfo>),
    /// A list of revoked certificates.
    RevocationList(RevocationListInfo),
    /// A private key, of which nothing is shown.
    PrivateKey,
}

/// RSA keys with fewer bits than this are good for nothing.
pub(crate) const SHORTEST_RSA: usize = 1024;
/// RSA keys with fewer bits than this can only open old messages. Their
/// signatures count only if the user accepts them, and they protect nothing new.
pub(crate) const SAFE_RSA: usize = 2048;

fn unreadable(what: &str) -> impl Fn() -> CertError + '_ {
    move || CertError::Unreadable(what.to_owned())
}

/// Parses all of `der` as one certificate.
pub(crate) fn parse(
    der: &[u8],
) -> Result<x509_parser::certificate::X509Certificate<'_>, CertError> {
    match parse_x509_certificate(der) {
        Ok(([], certificate)) => Ok(certificate),
        _ => Err(unreadable("certificate")()),
    }
}

pub(crate) fn parse_request(der: &[u8]) -> Result<X509CertificationRequest<'_>, CertError> {
    match X509CertificationRequest::from_der(der) {
        Ok(([], request)) => Ok(request),
        _ => Err(unreadable("certificate request")()),
    }
}

pub(crate) fn seconds(time: ASN1Time) -> u64 {
    u64::try_from(time.timestamp()).unwrap_or(0)
}

/// A serial number as OpenSSL writes it.
pub(crate) fn serial(number: &BigUint) -> String {
    let digits = number.to_str_radix(16).to_uppercase();
    if digits.len().is_multiple_of(2) {
        digits
    } else {
        format!("0{digits}")
    }
}

fn pairs(bytes: &[u8]) -> Vec<String> {
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}

/// Bytes as hexadecimal digits.
pub(crate) fn hex(bytes: &[u8]) -> String {
    pairs(bytes).concat()
}

/// SHA-256 as pairs of digits, which is how other programs show it.
#[must_use]
pub fn fingerprint(der: &[u8]) -> String {
    pairs(&Sha256::digest(der)).join(":")
}

fn known(name: &str, strength: Strength) -> Algorithm {
    Algorithm {
        name: name.to_owned(),
        strength: Some(strength),
    }
}

/// Algorithms with one identifier for keys and signatures.
fn by_identifier(id: &str) -> Algorithm {
    use Strength::{Classical, PostQuantum};
    if let Some(number) = id
        .strip_prefix("2.16.840.1.101.3.4.3.")
        .and_then(|number| number.parse::<usize>().ok())
    {
        const NAMES: [&str; 15] = [
            "ML-DSA-44",
            "ML-DSA-65",
            "ML-DSA-87",
            "SLH-DSA-SHA2-128s",
            "SLH-DSA-SHA2-128f",
            "SLH-DSA-SHA2-192s",
            "SLH-DSA-SHA2-192f",
            "SLH-DSA-SHA2-256s",
            "SLH-DSA-SHA2-256f",
            "SLH-DSA-SHAKE-128s",
            "SLH-DSA-SHAKE-128f",
            "SLH-DSA-SHAKE-192s",
            "SLH-DSA-SHAKE-192f",
            "SLH-DSA-SHAKE-256s",
            "SLH-DSA-SHAKE-256f",
        ];
        if let Some(name) = number.checked_sub(17).and_then(|index| NAMES.get(index)) {
            return known(name, PostQuantum);
        }
    }
    match id {
        "2.16.840.1.101.3.4.4.1" => known("ML-KEM-512", PostQuantum),
        "2.16.840.1.101.3.4.4.2" => known("ML-KEM-768", PostQuantum),
        "2.16.840.1.101.3.4.4.3" => known("ML-KEM-1024", PostQuantum),
        "1.3.101.110" => known("X25519", Classical),
        "1.3.101.111" => known("X448", Classical),
        "1.3.101.112" => known("Ed25519", Classical),
        "1.3.101.113" => known("Ed448", Classical),
        "1.2.840.10045.4.1" => known("ECDSA with SHA-1", Classical),
        "1.2.840.10045.4.3.2" => known("ECDSA with SHA-256", Classical),
        "1.2.840.10045.4.3.3" => known("ECDSA with SHA-384", Classical),
        "1.2.840.10045.4.3.4" => known("ECDSA with SHA-512", Classical),
        "1.2.840.113549.1.1.4" => known("RSA with MD5", Classical),
        "1.2.840.113549.1.1.5" | "1.3.14.3.2.29" => known("RSA with SHA-1", Classical),
        "1.2.840.113549.1.1.10" => known("RSA-PSS", Classical),
        "1.2.840.113549.1.1.11" => known("RSA with SHA-256", Classical),
        "1.2.840.113549.1.1.12" => known("RSA with SHA-384", Classical),
        "1.2.840.113549.1.1.13" => known("RSA with SHA-512", Classical),
        _ => Algorithm {
            name: format!("Unknown ({id})"),
            strength: None,
        },
    }
}

fn signature_algorithm(algorithm: &AlgorithmIdentifier) -> Algorithm {
    by_identifier(&algorithm.algorithm.to_id_string())
}

/// Length of the modulus of an RSA key, which can begin with zeros.
pub(crate) fn modulus_bits(modulus: &[u8]) -> usize {
    let mut bytes = modulus.iter().skip_while(|byte| **byte == 0);
    bytes.next().map_or(0, |first| {
        let first = 8 - first.leading_zeros() as usize;
        first + 8 * bytes.count()
    })
}

/// Length of an RSA key. `None` for keys of another kind.
pub(crate) fn rsa_bits(key: &SubjectPublicKeyInfo) -> Option<usize> {
    match key.parsed() {
        Ok(PublicKey::RSA(rsa)) => Some(modulus_bits(rsa.modulus)),
        _ => None,
    }
}

/// What should be replaced about a certificate, whoever relies on it.
fn find_outdated(certificate: &x509_parser::certificate::X509Certificate) -> Vec<Outdated> {
    let subject = certificate.subject();
    let name = one_line(&common_name(subject).unwrap_or_else(|| subject.to_string()));
    let bits = rsa_bits(certificate.public_key());
    let key = bits.and_then(|bits| Outdated::rsa_certificate(&name, bits));
    let id = certificate.signature_algorithm.algorithm.to_id_string();
    // Nobody relies on the signature that a root puts on itself.
    let is_root = subject.as_raw() == certificate.issuer().as_raw();
    let signature =
        (is_sha1(&id) && !is_root).then(|| Outdated::sha1(&format!("the certificate of {name}")));
    key.into_iter().chain(signature).collect()
}

pub(crate) fn key_algorithm(key: &SubjectPublicKeyInfo) -> Algorithm {
    let curve = key
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok());
    match (key.algorithm.algorithm.to_id_string().as_str(), curve) {
        ("1.2.840.10045.2.1", Some(curve)) => {
            let name = match curve.to_id_string().as_str() {
                "1.2.840.10045.3.1.7" => "ECDSA P-256".to_owned(),
                "1.3.132.0.34" => "ECDSA P-384".to_owned(),
                "1.3.132.0.35" => "ECDSA P-521".to_owned(),
                other => format!("ECDSA with the curve {other}"),
            };
            known(&name, Strength::Classical)
        }
        ("1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10", _) => match key.parsed() {
            Ok(PublicKey::RSA(rsa)) => known(
                &format!("RSA {}", modulus_bits(rsa.modulus)),
                Strength::Classical,
            ),
            _ => known("RSA", Strength::Classical),
        },
        (id, _) => by_identifier(id),
    }
}

fn common_name(name: &X509Name) -> Option<String> {
    let first = name.iter_common_name().next()?;
    first.as_str().ok().map(str::to_owned)
}

pub(crate) fn address(bytes: &[u8]) -> Option<IpAddr> {
    if let Ok(bytes) = <[u8; 4]>::try_from(bytes) {
        return Some(IpAddr::from(bytes));
    }
    <[u8; 16]>::try_from(bytes).ok().map(IpAddr::from)
}

/// The names in a form that can be compared, without those of other kinds.
pub(crate) fn comparable_names<'a>(
    extensions: impl Iterator<Item = &'a ParsedExtension<'a>>,
) -> Vec<Name> {
    let mut names = Vec::new();
    for extension in extensions {
        if let ParsedExtension::SubjectAlternativeName(list) = extension {
            names.extend(list.general_names.iter().filter_map(|name| match name {
                GeneralName::DNSName(name) => Some(Name::Dns((*name).to_owned())),
                GeneralName::RFC822Name(name) => Some(Name::Email((*name).to_owned())),
                GeneralName::IPAddress(bytes) => address(bytes).map(Name::Ip),
                _ => None,
            }));
        }
    }
    names
}

fn shown_name(name: &GeneralName) -> String {
    match name {
        GeneralName::DNSName(name) | GeneralName::RFC822Name(name) | GeneralName::URI(name) => {
            (*name).to_owned()
        }
        GeneralName::IPAddress(bytes) => {
            address(bytes).map_or_else(|| "unreadable address".to_owned(), |ip| ip.to_string())
        }
        GeneralName::DirectoryName(name) => name.to_string(),
        GeneralName::OtherName(id, _) => format!("other name ({id})"),
        _ => "name of another kind".to_owned(),
    }
}

fn key_usages(usage: KeyUsage) -> Vec<String> {
    let all = [
        (usage.digital_signature(), "digital signature"),
        (usage.non_repudiation(), "non-repudiation"),
        (usage.key_encipherment(), "key encipherment"),
        (usage.data_encipherment(), "data encipherment"),
        (usage.key_agreement(), "key agreement"),
        (usage.key_cert_sign(), "issue certificates"),
        (usage.crl_sign(), "sign revocation lists"),
    ];
    let set = all.into_iter().filter(|(set, _)| *set);
    set.map(|(_, name)| name.to_owned()).collect()
}

fn purposes(usage: &ExtendedKeyUsage) -> Vec<String> {
    let all = [
        (usage.any, "any purpose"),
        (usage.server_auth, "server"),
        (usage.client_auth, "client"),
        (usage.email_protection, "email"),
        (usage.code_signing, "code signing"),
        (usage.time_stamping, "time stamps"),
        (usage.ocsp_signing, "revocation answers"),
    ];
    let set = all.into_iter().filter(|(set, _)| *set);
    set.map(|(_, name)| name.to_owned())
        .chain(usage.other.iter().map(ToString::to_string))
        .collect()
}

/// What the extensions of a certificate or a request say.
#[derive(Default)]
struct Extensions {
    names: Vec<String>,
    usages: Vec<String>,
    authority: bool,
    path_length: Option<u32>,
    revocation_lists: Vec<String>,
}

impl Extensions {
    fn read<'a>(extensions: impl Iterator<Item = &'a ParsedExtension<'a>>) -> Self {
        let mut found = Self::default();
        for extension in extensions {
            match extension {
                ParsedExtension::SubjectAlternativeName(names) => {
                    found
                        .names
                        .extend(names.general_names.iter().map(shown_name));
                }
                ParsedExtension::KeyUsage(usage) => found.usages.extend(key_usages(*usage)),
                ParsedExtension::ExtendedKeyUsage(usage) => found.usages.extend(purposes(usage)),
                ParsedExtension::BasicConstraints(constraints) => {
                    found.authority = constraints.ca;
                    found.path_length = constraints.path_len_constraint;
                }
                ParsedExtension::CRLDistributionPoints(points) => {
                    let names = points.iter().filter_map(|p| p.distribution_point.as_ref());
                    found.revocation_lists.extend(names.flat_map(addresses));
                }
                _ => {}
            }
        }
        found
    }
}

/// Addresses from which a revocation list can be loaded.
pub(crate) fn addresses(point: &DistributionPointName) -> Vec<String> {
    let DistributionPointName::FullName(names) = point else {
        return Vec::new();
    };
    let addresses = names.iter().filter_map(|name| match name {
        GeneralName::URI(address) => Some((*address).to_owned()),
        _ => None,
    });
    addresses.collect()
}

/// Describes a certificate.
///
/// # Errors
/// Fails when it cannot be read.
pub fn certificate(der: &[u8]) -> Result<CertificateInfo, CertError> {
    let certificate = parse(der)?;
    let extensions = certificate.extensions().iter();
    let found = Extensions::read(extensions.map(X509Extension::parsed_extension));
    Ok(CertificateInfo {
        subject: certificate.subject().to_string(),
        common_name: common_name(certificate.subject()),
        issuer: certificate.issuer().to_string(),
        serial: serial(&certificate.serial),
        not_before: seconds(certificate.validity().not_before),
        not_after: seconds(certificate.validity().not_after),
        names: found.names,
        key: key_algorithm(certificate.public_key()),
        signature: signature_algorithm(&certificate.signature_algorithm),
        authority: found.authority,
        path_length: found.path_length,
        usages: found.usages,
        fingerprint: fingerprint(der),
        self_signed: certificate.subject().as_raw() == certificate.issuer().as_raw(),
        revocation_lists: found.revocation_lists,
        outdated: find_outdated(&certificate),
    })
}

/// Describes a request, and checks that its sender holds the private key.
///
/// # Errors
/// Fails when it cannot be read.
pub fn request(der: &[u8]) -> Result<RequestInfo, CertError> {
    let request = parse_request(der)?;
    let info = &request.certification_request_info;
    let found = request
        .requested_extensions()
        .map(Extensions::read)
        .unwrap_or_default();
    Ok(RequestInfo {
        subject: info.subject.to_string(),
        common_name: common_name(&info.subject),
        names: found.names,
        key: key_algorithm(&info.subject_pki),
        usages: found.usages,
        authority: found.authority,
        signature_valid: check_signature(
            &info.subject_pki,
            &request.signature_algorithm,
            &request.signature_value.data,
            info.raw,
            Weak::NONE,
        )
        .is_ok(),
        fingerprint: fingerprint(der),
    })
}

/// Describes a list of revoked certificates.
///
/// # Errors
/// Fails when it cannot be read.
pub fn revocation_list(der: &[u8]) -> Result<RevocationListInfo, CertError> {
    let Ok(([], list)) = parse_x509_crl(der) else {
        return Err(unreadable("revocation list")());
    };
    let revoked = list.iter_revoked_certificates().map(|entry| RevokedInfo {
        serial: serial(entry.serial()),
        time: seconds(entry.revocation_date),
        reason: Reason::describe(entry.reason_code().map_or(0, |(_, code)| code.0)),
    });
    Ok(RevocationListInfo {
        issuer: list.issuer().to_string(),
        number: list.crl_number().map(ToString::to_string),
        this_update: seconds(list.last_update()),
        next_update: list.next_update().map(seconds),
        signature: signature_algorithm(&list.signature_algorithm),
        revoked: revoked.collect(),
        fingerprint: fingerprint(der),
    })
}

/// Splits PEM text into its blocks, each with its label.
fn blocks(data: &[u8]) -> Result<Vec<Pem>, CertError> {
    Pem::iter_from_buffer(data)
        .collect::<Result<_, _>>()
        .map_err(|_| unreadable("PEM file")())
}

fn is_pem(data: &[u8]) -> bool {
    data.windows(11).any(|window| window == b"-----BEGIN ")
}

/// Describes everything in a PEM or DER file.
///
/// # Errors
/// Fails when there is nothing that can be read, or a part is damaged.
pub fn inspect(data: &[u8]) -> Result<Vec<Item>, CertError> {
    if !is_pem(data) {
        return certificate(data)
            .map(|info| Item::Certificate(Box::new(info)))
            .or_else(|_| request(data).map(|info| Item::Request(Box::new(info))))
            .or_else(|_| revocation_list(data).map(Item::RevocationList))
            .map(|item| vec![item])
            .map_err(|_| CertError::NothingFound);
    }
    let mut items = Vec::new();
    for block in blocks(data)? {
        let der = &block.contents;
        items.push(match block.label.as_str() {
            "CERTIFICATE" | "X509 CERTIFICATE" => Item::Certificate(Box::new(certificate(der)?)),
            "CERTIFICATE REQUEST" | "NEW CERTIFICATE REQUEST" => {
                Item::Request(Box::new(request(der)?))
            }
            "X509 CRL" => Item::RevocationList(revocation_list(der)?),
            label if label.ends_with("PRIVATE KEY") => Item::PrivateKey,
            _ => continue,
        });
    }
    if items.is_empty() {
        return Err(CertError::NothingFound);
    }
    Ok(items)
}

/// Finds the parts of one kind in a PEM or DER file, as DER.
fn find(data: &[u8], label: &str, what: &'static str) -> Result<Vec<Vec<u8>>, CertError> {
    if !is_pem(data) {
        return Ok(vec![data.to_vec()]);
    }
    let found: Vec<_> = blocks(data)?
        .into_iter()
        .filter(|block| block.label.ends_with(label))
        .map(|block| block.contents)
        .collect();
    if found.is_empty() {
        return Err(CertError::Missing(what));
    }
    Ok(found)
}

/// The certificates in a PEM or DER file, as DER.
///
/// # Errors
/// Fails when there are none or one cannot be read.
pub fn read_certificates(data: &[u8]) -> Result<Vec<Vec<u8>>, CertError> {
    let found = find(data, "CERTIFICATE", "certificate")?;
    for der in &found {
        parse(der)?;
    }
    Ok(found)
}

/// The first certificate request in a PEM or DER file, as DER.
///
/// # Errors
/// Fails when there is none or it cannot be read.
pub fn read_request(data: &[u8]) -> Result<Vec<u8>, CertError> {
    let der = find(data, "CERTIFICATE REQUEST", "certificate request")?.swap_remove(0);
    parse_request(&der)?;
    Ok(der)
}

/// The revocation lists in a PEM or DER file, as DER.
///
/// # Errors
/// Fails when there are none or one cannot be read.
pub fn read_revocation_lists(data: &[u8]) -> Result<Vec<Vec<u8>>, CertError> {
    let found = find(data, "X509 CRL", "revocation list")?;
    for der in &found {
        revocation_list(der)?;
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_of_a_key_counts_from_its_first_bit() {
        for (modulus, bits) in [
            (&[0, 0x80, 0][..], 16),
            (&[0x7f, 0xff], 15),
            (&[1, 0], 9),
            (&[0], 0),
            (&[], 0),
        ] {
            assert_eq!(modulus_bits(modulus), bits, "{modulus:?}");
        }
    }
}
