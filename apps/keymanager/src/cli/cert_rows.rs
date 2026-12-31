//! Certificates in the JSON output of `keymanager cert` and other commands.

use super::Proof;
use super::rows::{OldRow, known, outdated};
use km_core::algorithm::{CertAlgorithm, Strength};
use km_x509::acme::{self, Method};
use km_x509::inspect::{Algorithm, CertificateInfo, Item, RequestInfo, RevocationListInfo};
use km_x509::name::Name;
use km_x509::revocation::{Reason, Revoked};
use km_x509::trust::TrustedBy;
use km_x509::verify::{Link, Outcome, Report, Revocation};
use serde::Serialize;
use std::net::IpAddr;
use std::path::Path;

#[derive(Serialize)]
pub struct CertificateRow<'a> {
    subject: &'a str,
    common_name: Option<&'a str>,
    issuer: &'a str,
    serial: &'a str,
    starts: u64,
    expires: u64,
    names: &'a [String],
    algorithm: &'a str,
    strength: Option<Strength>,
    signature_algorithm: &'a str,
    signature_strength: Option<Strength>,
    authority: bool,
    path_length: Option<u32>,
    usages: &'a [String],
    fingerprint: &'a str,
    self_signed: bool,
    revocation_lists: &'a [String],
    outdated: Vec<OldRow<'a>>,
}

impl<'a> From<&'a CertificateInfo> for CertificateRow<'a> {
    fn from(info: &'a CertificateInfo) -> Self {
        Self {
            subject: &info.subject,
            common_name: info.common_name.as_deref(),
            issuer: &info.issuer,
            serial: &info.serial,
            starts: info.not_before,
            expires: info.not_after,
            names: &info.names,
            algorithm: &info.key.name,
            strength: info.key.strength,
            signature_algorithm: &info.signature.name,
            signature_strength: info.signature.strength,
            authority: info.authority,
            path_length: info.path_length,
            usages: &info.usages,
            fingerprint: &info.fingerprint,
            self_signed: info.self_signed,
            revocation_lists: &info.revocation_lists,
            outdated: outdated(&info.outdated),
        }
    }
}

#[derive(Serialize)]
pub struct RequestRow<'a> {
    subject: &'a str,
    common_name: Option<&'a str>,
    names: &'a [String],
    algorithm: &'a str,
    strength: Option<Strength>,
    authority: bool,
    usages: &'a [String],
    fingerprint: &'a str,
    signature_valid: bool,
}

impl<'a> From<&'a RequestInfo> for RequestRow<'a> {
    fn from(info: &'a RequestInfo) -> Self {
        let Algorithm { name, strength } = &info.key;
        Self {
            subject: &info.subject,
            common_name: info.common_name.as_deref(),
            names: &info.names,
            algorithm: name,
            strength: *strength,
            authority: info.authority,
            usages: &info.usages,
            fingerprint: &info.fingerprint,
            signature_valid: info.signature_valid,
        }
    }
}

/// A withdrawn certificate in a list.
#[derive(Serialize)]
struct ListedRow<'a> {
    serial: &'a str,
    time: u64,
    reason: ReasonRow<'a>,
}

/// The word that `cert revoke --reason` takes, or a text for other reasons.
#[derive(Serialize)]
#[serde(untagged)]
enum ReasonRow<'a> {
    Known(Reason),
    Other(&'a str),
}

impl<'a> From<&'a str> for ReasonRow<'a> {
    fn from(text: &'a str) -> Self {
        let reason = Reason::ALL.into_iter().find(|r| r.label() == text);
        reason.map_or(Self::Other(text), Self::Known)
    }
}

#[derive(Serialize)]
pub struct ListRow<'a> {
    issuer: &'a str,
    number: Option<&'a str>,
    created: u64,
    expires: Option<u64>,
    signature_algorithm: &'a str,
    signature_strength: Option<Strength>,
    revoked: Vec<ListedRow<'a>>,
    fingerprint: &'a str,
}

impl<'a> From<&'a RevocationListInfo> for ListRow<'a> {
    fn from(info: &'a RevocationListInfo) -> Self {
        let revoked = info.revoked.iter().map(|entry| ListedRow {
            serial: &entry.serial,
            time: entry.time,
            reason: entry.reason.as_str().into(),
        });
        Self {
            issuer: &info.issuer,
            number: info.number.as_deref(),
            created: info.this_update,
            expires: info.next_update,
            signature_algorithm: &info.signature.name,
            signature_strength: info.signature.strength,
            revoked: revoked.collect(),
            fingerprint: &info.fingerprint,
        }
    }
}

/// Something in a file. `type` says what the other fields are.
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum ItemRow<'a> {
    Certificate(CertificateRow<'a>),
    Request(RequestRow<'a>),
    RevocationList(ListRow<'a>),
    PrivateKey,
}

impl<'a> From<&'a Item> for ItemRow<'a> {
    fn from(item: &'a Item) -> Self {
        match item {
            Item::Certificate(info) => Self::Certificate((&**info).into()),
            Item::Request(info) => Self::Request((&**info).into()),
            Item::RevocationList(info) => Self::RevocationList(info.into()),
            Item::PrivateKey => Self::PrivateKey,
        }
    }
}

/// What an authority of the user remembers about a certificate that it withdrew.
#[derive(Serialize)]
pub struct RevokedRow<'a> {
    serial: &'a str,
    subject: &'a str,
    time: u64,
    reason: Reason,
}

impl<'a> From<&'a Revoked> for RevokedRow<'a> {
    fn from(revoked: &'a Revoked) -> Self {
        Self {
            serial: &revoked.serial,
            subject: &revoked.subject,
            time: revoked.time,
            reason: revoked.reason,
        }
    }
}

/// How a certificate was ordered, and will be ordered again.
#[derive(Serialize)]
pub struct OrderRow<'a> {
    server: &'a str,
    /// Root certificate (PEM) of a private server.
    root: Option<&'a str>,
    names: &'a [Name],
    algorithm: CertAlgorithm,
    /// `listen`, `webroot`, `dns-manual` or `dns-hook`. The other fields belong to
    /// one of them.
    method: &'static str,
    port: Option<u16>,
    address: Option<IpAddr>,
    directory: Option<&'a Path>,
    command: Option<&'a [String]>,
    /// Seconds until all name servers know the records.
    wait: Option<u64>,
}

impl<'a> From<&'a acme::Settings> for OrderRow<'a> {
    fn from(order: &'a acme::Settings) -> Self {
        let mut row = Self {
            server: &order.server.url,
            root: order.server.root.as_deref(),
            names: &order.names,
            algorithm: order.algorithm,
            method: "dns-manual",
            port: None,
            address: None,
            directory: None,
            command: None,
            wait: None,
        };
        match &order.method {
            Method::Listen { port, address } => {
                row.method = "listen";
                row.port = Some(*port);
                row.address = *address;
            }
            Method::Webroot { directory } => {
                row.method = "webroot";
                row.directory = Some(directory);
            }
            Method::DnsManual => {}
            Method::DnsHook { command, wait } => {
                row.method = "dns-hook";
                row.command = Some(command);
                row.wait = Some(*wait);
            }
        }
        row
    }
}

#[derive(Serialize)]
struct LinkRow<'a> {
    subject: &'a str,
    fingerprint: &'a str,
    problems: Vec<String>,
    revocation: &'static str,
}

impl<'a> From<&'a Link> for LinkRow<'a> {
    fn from(link: &'a Link) -> Self {
        Self {
            subject: &link.subject,
            fingerprint: &link.fingerprint,
            problems: link.problems.iter().map(ToString::to_string).collect(),
            revocation: match link.revocation {
                Revocation::NotApplicable => "not-applicable",
                Revocation::Unknown => "unknown",
                Revocation::NotListed => "not-revoked",
                Revocation::Problem => "problem",
            },
        }
    }
}

/// The result of checking a certificate.
#[derive(Serialize)]
pub struct CheckRow<'a> {
    outcome: &'static str,
    #[serde(flatten)]
    proof: Proof,
    trusted_by: Option<TrustedBy>,
    missing_issuer: Option<&'a str>,
    /// From the certificate up to its root.
    chain: Vec<LinkRow<'a>>,
    outdated: Vec<OldRow<'a>>,
}

impl<'a> From<&'a Report> for CheckRow<'a> {
    fn from(report: &'a Report) -> Self {
        let trusted = report.outcome() == Outcome::Trusted;
        Self {
            outcome: match report.outcome() {
                Outcome::Trusted => "valid",
                Outcome::UnknownAuthority => "unknown-authority",
                Outcome::Invalid => "invalid",
            },
            proof: Proof {
                verified: trusted,
                trusted,
            },
            trusted_by: report.trusted_by.filter(|_| trusted),
            missing_issuer: report.missing_issuer.as_deref().and_then(known),
            chain: report.links.iter().map(LinkRow::from).collect(),
            outdated: outdated(&report.outdated),
        }
    }
}
