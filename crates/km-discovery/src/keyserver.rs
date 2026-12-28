//! Servers that hold OpenPGP keys of everyone, asked through HTTPS (HKPS).

use crate::server::{Server, encode};
use crate::{DiscoveryError, Found, accept_address};
use km_pgp::certificate::Certificate;
use km_pgp::info::Status;

/// A server that publishes names only after their owner confirmed them.
pub const DEFAULT: &str = "keys.openpgp.org";

/// What to search for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Query {
    /// A mail address.
    Address(String),
    /// A complete fingerprint in upper case digits.
    Fingerprint(String),
}

impl std::str::FromStr for Query {
    type Err = DiscoveryError;

    fn from_str(text: &str) -> Result<Self, DiscoveryError> {
        if text.contains('@') {
            crate::wkd::servers(text.trim())?;
            return Ok(Self::Address(text.trim().to_owned()));
        }
        let digits: String = text.split_whitespace().collect::<String>().to_uppercase();
        let digits = digits.strip_prefix("0X").unwrap_or(&digits);
        if matches!(digits.len(), 40 | 64) && digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            Ok(Self::Fingerprint(digits.to_owned()))
        } else {
            Err(DiscoveryError::InvalidQuery(text.to_owned()))
        }
    }
}

/// Asks a server for keys. Everything that does not match is discarded.
///
/// # Errors
/// Fails when there is no key, or the answer does not fit the question.
pub fn find(server: &Server, query: &Query) -> Result<Vec<Found>, DiscoveryError> {
    let (search, text) = match query {
        Query::Address(address) => (encode(address), address),
        Query::Fingerprint(fingerprint) => (format!("0x{fingerprint}"), fingerprint),
    };
    let path = format!("/pks/lookup?op=get&options=mr&search={search}");
    let data = server.get(&path, text)?;
    match query {
        Query::Address(address) => accept_address(&data, address, server),
        Query::Fingerprint(fingerprint) => accept_fingerprint(&data, fingerprint, server),
    }
}

fn accept_fingerprint(
    data: &[u8],
    fingerprint: &str,
    server: &Server,
) -> Result<Vec<Found>, DiscoveryError> {
    let keys = km_pgp::certificate::read(data);
    if keys.is_empty() {
        return Err(DiscoveryError::NotAKey(server.to_string()));
    }
    let wrong = || DiscoveryError::WrongKey {
        query: fingerprint.to_owned(),
        server: server.to_string(),
    };
    let is_key = |key: &&Certificate| key.fingerprint() == fingerprint;
    let is_subkey = |key: &&Certificate| key.has_subkey(fingerprint);
    let certificate = keys.iter().find(is_key);
    let certificate = certificate.or_else(|| keys.iter().find(is_subkey));
    let certificate = certificate.ok_or_else(wrong)?.clone();
    // That a key was revoked is worth knowing even without its name.
    let usable = certificate.info().is_some_and(|info| {
        !info.user_ids.is_empty() || info.status(km_pgp::info::now()) == Status::Revoked
    });
    if !usable {
        return Err(DiscoveryError::NoName(server.to_string()));
    }
    let subkey = (certificate.fingerprint() != fingerprint).then(|| fingerprint.to_owned());
    Ok(vec![Found {
        subkey,
        certificate,
        server: server.to_string(),
    }])
}

/// Publishes a public key, given as text. This cannot be undone.
///
/// # Errors
/// Fails when the server does not accept the key.
pub fn publish(server: &Server, public_key: &str) -> Result<(), DiscoveryError> {
    let body = format!("keytext={}", encode(public_key));
    server.post_form("/pks/add", &body).map(|_| ())
}
