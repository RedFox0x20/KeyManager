//! Finding the public keys of other people, and remembering whom they belong
//! to.
//!
//! Nothing here contacts a server on its own. Every search needs a [`Server`]
//! or an address, whose servers [`wkd::servers`] names beforehand.
#![deny(missing_docs)]

pub mod contacts;
pub mod forge;
pub mod keyserver;
pub mod server;
pub mod wkd;

use km_pgp::certificate::Certificate;
use km_platform::http::HttpError;
use server::Server;

/// More than any honest key needs, even with many post-quantum signatures.
const MAX_ANSWER: u64 = 1024 * 1024;

/// A search failed.
#[derive(Debug, thiserror::Error)]
pub enum DiscoveryError {
    /// The text is not usable as a mail address.
    #[error("`{0}` is not a mail address; write it like anna@example.org")]
    InvalidAddress(String),
    /// Servers can hold a different key with the same short ID.
    #[error("`{0}` is neither a mail address nor a complete fingerprint of 40 or 64 digits")]
    InvalidQuery(String),
    /// The text does not name a server.
    #[error("`{0}` is not the name of a server; write it like keys.openpgp.org")]
    InvalidServer(String),
    /// The text cannot be the name of an account.
    #[error("`{0}` is not a user name")]
    InvalidUser(String),
    /// The server cannot be reached or refuses.
    #[error(transparent)]
    Http(#[from] HttpError),
    /// The server answered that there is nothing.
    #[error("{server} has no key for {query}")]
    NotFound {
        /// What was searched for.
        query: String,
        /// The server.
        server: String,
    },
    /// The answer is a web page or something else.
    #[error("{0} sent something that is not a key")]
    NotAKey(String),
    /// The answer has nothing to do with the question.
    #[error("{server} sent a key that does not belong to {query}, so it was discarded")]
    WrongKey {
        /// What was searched for.
        query: String,
        /// The server.
        server: String,
    },
    /// Without a name and its signature, nobody can tell whose key it is.
    #[error(
        "{0} has the key but leaves out the name, because the owner did not confirm the address \
         there; ask the owner for the key file"
    )]
    NoName(String),
}

/// A key that a server returned for a search.
#[derive(Debug, Clone)]
pub struct Found {
    /// The key, reduced to what was asked for.
    pub certificate: Certificate,
    /// The server.
    pub server: String,
    /// The fingerprint that was searched for, if it belongs to a subkey. The
    /// fingerprint of the key itself is another one.
    pub subkey: Option<String>,
}

/// Keeps the keys with this address, and of those only the matching names.
fn accept_address(
    data: &[u8],
    address: &str,
    server: &Server,
) -> Result<Vec<Found>, DiscoveryError> {
    let keys = km_pgp::certificate::read(data);
    if keys.is_empty() {
        return Err(DiscoveryError::NotAKey(server.to_string()));
    }
    let nameless = keys
        .iter()
        .all(|key| key.info().is_none_or(|info| info.user_ids.is_empty()));
    let found: Vec<_> = keys
        .iter()
        .filter_map(|key| key.limited_to(address))
        .map(|certificate| Found {
            certificate,
            server: server.to_string(),
            subkey: None,
        })
        .collect();
    if !found.is_empty() {
        Ok(found)
    } else if nameless {
        Err(DiscoveryError::NoName(server.to_string()))
    } else {
        Err(DiscoveryError::WrongKey {
            query: address.to_owned(),
            server: server.to_string(),
        })
    }
}
