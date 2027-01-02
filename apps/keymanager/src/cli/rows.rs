//! What several commands have in common in their JSON output.
//!
//! The rules, for every command: `data` is an object or a list of objects. A
//! field is always there, and `null` if there is nothing to say. Times are
//! seconds since 1970. The fields belong to this program and not to its files, so
//! that both can change independently.

use super::Proof;
use crate::messages::{self, Standing};
use crate::smime;
use km_core::outdated::{Outdated, Urgency};
use km_x509::trust::TrustedBy;
use serde::Serialize;
use std::path::{Path, PathBuf};

/// Something that people see as it is, such as an exported key.
#[derive(Serialize)]
pub struct Text<'a> {
    pub text: &'a str,
}

/// Where a result was written.
#[derive(Serialize)]
pub struct File<'a> {
    pub file: &'a Path,
}

/// Where several results were written.
#[derive(Serialize)]
pub struct Files<'a> {
    pub files: &'a [PathBuf],
}

/// Something that still works, but should be replaced.
#[derive(Serialize)]
pub struct OldRow<'a> {
    urgency: Urgency,
    problem: &'a str,
    solution: &'a str,
    command: Option<&'a str>,
}

impl<'a> From<&'a Outdated> for OldRow<'a> {
    fn from(outdated: &'a Outdated) -> Self {
        Self {
            urgency: outdated.urgency,
            problem: &outdated.what,
            solution: &outdated.advice,
            command: outdated.command.as_deref(),
        }
    }
}

/// Everything in a list that should be replaced.
pub fn outdated<'a>(list: impl IntoIterator<Item = &'a Outdated>) -> Vec<OldRow<'a>> {
    list.into_iter().map(OldRow::from).collect()
}

/// `None` for a text that says nothing.
pub fn known(text: &str) -> Option<&str> {
    (!text.is_empty()).then_some(text)
}

/// The result of checking a signature of OpenPGP, SSH or minisign.
#[derive(Serialize)]
pub struct SignatureRow<'a> {
    outcome: messages::Outcome,
    #[serde(flatten)]
    proof: Proof,
    summary: &'a str,
    /// Fingerprint or ID of the key.
    key: Option<&'a str>,
    trust: Standing,
    created: Option<u64>,
    /// Whether GnuPG checked it, and not this program.
    by_gnupg: bool,
    /// Whether it was refused only because of SHA-1.
    needs_sha1: bool,
    outdated: Vec<OldRow<'a>>,
}

impl<'a> From<&'a messages::Report> for SignatureRow<'a> {
    fn from(report: &'a messages::Report) -> Self {
        Self {
            outcome: report.outcome,
            proof: report.outcome.into(),
            summary: &report.summary,
            key: report.key.as_deref(),
            trust: report.trust,
            created: report.created,
            by_gnupg: report.by_gnupg,
            needs_sha1: report.needs_sha1,
            outdated: outdated(&report.warnings),
        }
    }
}

/// One row for each signature.
pub fn signatures(reports: &[messages::Report]) -> Vec<SignatureRow<'_>> {
    reports.iter().map(SignatureRow::from).collect()
}

/// The result of checking a signature or timestamp of a certificate.
#[derive(Serialize)]
pub struct CertifiedRow<'a> {
    outcome: smime::Outcome,
    #[serde(flatten)]
    proof: Proof,
    summary: &'a str,
    /// Name in the certificate.
    signer: Option<&'a str>,
    issuer: Option<&'a str>,
    /// The authority that vouches for the signer, and who trusts it.
    authority: Option<&'a str>,
    trusted_by: Option<TrustedBy>,
    /// Of the certificate.
    fingerprint: Option<&'a str>,
    created: Option<u64>,
    revocation: Option<&'a str>,
    emails: Option<&'a [String]>,
    warning: Option<&'a str>,
    outdated: Vec<OldRow<'a>>,
}

impl<'a> From<&'a smime::Report> for CertifiedRow<'a> {
    fn from(report: &'a smime::Report) -> Self {
        Self {
            outcome: report.outcome,
            proof: report.outcome.into(),
            summary: &report.summary,
            signer: report.signer.as_deref(),
            issuer: report.issuer.as_deref(),
            authority: report.authority.as_deref(),
            trusted_by: report.trusted_by,
            fingerprint: report.fingerprint.as_deref(),
            created: report.time,
            revocation: report.revocation.as_deref(),
            emails: report.emails.as_deref(),
            warning: report.warning.as_deref(),
            outdated: outdated(&report.outdated),
        }
    }
}

/// One row for each signature that was made with a certificate.
pub fn certified(reports: &[smime::Report]) -> Vec<CertifiedRow<'_>> {
    reports.iter().map(CertifiedRow::from).collect()
}

/// A number of seconds since 1970, if it is one. Some formats write 0 or the
/// largest number for a time without limit.
pub fn time(seconds: u64) -> Option<u64> {
    (seconds != 0 && seconds != u64::MAX).then_some(seconds)
}
