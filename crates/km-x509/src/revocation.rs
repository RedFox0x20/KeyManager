//! Certificates that an authority withdrew.

use crate::ca::CertError;
use crate::issue::{Issuer, now};
use crate::store::Store;
use rcgen::{
    CertificateRevocationListParams, KeyIdMethod, RevocationReason, RevokedCertParams, SerialNumber,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;

const RECORD: &str = "revoked.json";
const LIST: &str = "crl.pem";

/// How long others may use a revocation list before they need a newer one.
pub const DEFAULT_LIST_DAYS: u32 = 30;

/// The longest time until the next list. Later ones would tell others about a
/// lost key far too late.
pub const MAX_LIST_DAYS: u32 = 3650;

/// Why a certificate was withdrawn.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reason {
    /// No reason is given.
    #[default]
    Unspecified,
    /// Someone else may have the private key.
    KeyCompromise,
    /// Someone else may have the key of the authority.
    AuthorityCompromise,
    /// The owner's name or organisation changed.
    AffiliationChanged,
    /// Another certificate replaces it.
    Superseded,
    /// It is no longer needed.
    CessationOfOperation,
    /// The owner may no longer do what the certificate allows.
    PrivilegeWithdrawn,
}

impl Reason {
    /// Every reason.
    pub const ALL: [Self; 7] = [
        Self::Unspecified,
        Self::KeyCompromise,
        Self::AuthorityCompromise,
        Self::AffiliationChanged,
        Self::Superseded,
        Self::CessationOfOperation,
        Self::PrivilegeWithdrawn,
    ];

    /// Description shown to the user.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unspecified => "no reason given",
            Self::KeyCompromise => "someone else may have the key",
            Self::AuthorityCompromise => "someone else may have the key of the authority",
            Self::AffiliationChanged => "the name or organisation changed",
            Self::Superseded => "another certificate replaces it",
            Self::CessationOfOperation => "no longer needed",
            Self::PrivilegeWithdrawn => "the permission was withdrawn",
        }
    }

    const fn code(self) -> Option<RevocationReason> {
        // RFC 5280 wants an unspecified reason to be left out.
        match self {
            Self::Unspecified => None,
            Self::KeyCompromise => Some(RevocationReason::KeyCompromise),
            Self::AuthorityCompromise => Some(RevocationReason::CaCompromise),
            Self::AffiliationChanged => Some(RevocationReason::AffiliationChanged),
            Self::Superseded => Some(RevocationReason::Superseded),
            Self::CessationOfOperation => Some(RevocationReason::CessationOfOperation),
            Self::PrivilegeWithdrawn => Some(RevocationReason::PrivilegeWithdrawn),
        }
    }

    /// Describes the number of a reason in a list from anyone.
    pub(crate) fn describe(code: u8) -> String {
        let known = Self::ALL
            .into_iter()
            .find(|reason| reason.code().map_or(0, |own| own as u8) == code);
        match (known, code) {
            (Some(reason), _) => reason.label().to_owned(),
            (None, 6) => "suspended for now".to_owned(),
            (None, code) => format!("reason {code}"),
        }
    }
}

/// A withdrawn certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revoked {
    /// Its number, in hexadecimal digits.
    pub serial: String,
    /// Name of the owner.
    pub subject: String,
    /// When it was withdrawn, in seconds since 1970.
    pub time: u64,
    /// Why it was withdrawn.
    pub reason: Reason,
}

/// What an authority remembers about withdrawn certificates.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Number of the latest list.
    pub number: u64,
    /// All withdrawn certificates.
    pub revoked: Vec<Revoked>,
}

impl Record {
    /// Reads the record of an authority, which is empty at first.
    ///
    /// # Errors
    /// Fails when it exists but is damaged. It is never taken for empty then.
    pub fn load(store: &Store, authority: &str) -> Result<Self, CertError> {
        match store.read(authority, RECORD)? {
            Some(text) => serde_json::from_str(&text).map_err(|e| CertError::Record(RECORD, e)),
            None => Ok(Self::default()),
        }
    }

    /// Finds a certificate by its number.
    #[must_use]
    pub fn find(&self, serial: &str) -> Option<&Revoked> {
        self.revoked.iter().find(|entry| entry.serial == serial)
    }
}

fn bytes(serial: &str) -> Option<Vec<u8>> {
    let digit = |b: &u8| char::from(*b).to_digit(16);
    serial
        .as_bytes()
        .chunks(2)
        .map(|pair| match pair {
            [high, low] => u8::try_from(digit(high)? * 16 + digit(low)?).ok(),
            _ => None,
        })
        .collect()
}

/// Signs a new list with a higher number, and stores it beside the authority.
/// Returns it as PEM. The caller holds the lock of the store since it loaded the
/// record.
///
/// # Errors
/// Fails when the time is not usable, the authority may not sign lists or a file cannot be written.
pub(crate) fn publish(
    store: &Store,
    issuer: &Issuer,
    mut record: Record,
    days: u32,
) -> Result<String, CertError> {
    if !(1..=MAX_LIST_DAYS).contains(&days) {
        return Err(CertError::ListDays(MAX_LIST_DAYS));
    }
    record.number += 1;
    let start = rcgen::date_time_ymd(1970, 1, 1);
    let this_update = start + Duration::from_secs(now());
    let revoked = record.revoked.iter().map(|entry| {
        let serial = bytes(&entry.serial).ok_or_else(|| CertError::Unreadable("serial".into()))?;
        Ok(RevokedCertParams {
            serial_number: SerialNumber::from(serial),
            revocation_time: start + Duration::from_secs(entry.time),
            reason_code: entry.reason.code(),
            invalidity_date: None,
        })
    });
    let list = CertificateRevocationListParams {
        this_update,
        next_update: this_update + Duration::from_secs(u64::from(days) * 24 * 60 * 60),
        crl_number: SerialNumber::from(record.number),
        issuing_distribution_point: None,
        revoked_certs: revoked.collect::<Result<_, CertError>>()?,
        key_identifier_method: issuer
            .key_identifier()
            .map_or(KeyIdMethod::Sha256, KeyIdMethod::PreSpecified),
    };
    let text = list.signed_by(issuer.signer())?.pem()?;
    let json = serde_json::to_string_pretty(&record).map_err(|e| CertError::Record(RECORD, e))?;
    // The record first: a number must never be used for two lists.
    store.write(issuer.name(), RECORD, &json)?;
    store.write(issuer.name(), LIST, &text)?;
    Ok(text)
}

/// The latest list of an authority as PEM.
///
/// # Errors
/// Fails when the file cannot be read.
pub fn latest(store: &Store, authority: &str) -> Result<Option<String>, CertError> {
    Ok(store.read(authority, LIST)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_numbers_survive_as_text() {
        assert_eq!(bytes("00FF10"), Some(vec![0, 255, 16]));
        assert_eq!(bytes("0G"), None);
        assert_eq!(bytes("123"), None);
    }

    #[test]
    fn reasons_of_other_authorities_are_described() {
        assert_eq!(Reason::describe(4), Reason::Superseded.label());
        assert_eq!(Reason::describe(0), Reason::Unspecified.label());
        assert_eq!(Reason::describe(99), "reason 99");
    }
}
