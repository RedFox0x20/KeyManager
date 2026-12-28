//! Web Key Directory: the owner of a mail domain publishes the keys of its
//! addresses on its own web server.

use crate::server::{Server, encode, is_host};
use crate::{DiscoveryError, Found, accept_address};
use sha1::{Digest, Sha1};

/// Alphabet of z-base-32.
const ALPHABET: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";

/// Where a server keeps its directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// On a server of its own, named `openpgpkey`.
    Advanced,
    /// On the web server of the domain.
    Direct,
}

fn split(address: &str) -> Result<(&str, String), DiscoveryError> {
    let invalid = || DiscoveryError::InvalidAddress(address.to_owned());
    let (local, domain) = address.rsplit_once('@').ok_or_else(invalid)?;
    let domain = domain.to_ascii_lowercase();
    let usable = !local.is_empty()
        && !local.contains(|c: char| c.is_whitespace() || c.is_control() || "<>@".contains(c))
        && domain.contains('.')
        && is_host(&domain);
    if usable {
        Ok((local, domain))
    } else {
        Err(invalid())
    }
}

fn z_base_32(data: &[u8]) -> String {
    let mut text = String::new();
    let (mut buffer, mut bits) = (0_u16, 0);
    for &byte in data {
        buffer = (buffer << 8) | u16::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            text.push(ALPHABET[usize::from((buffer >> bits) & 31)].into());
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        text.push(ALPHABET[usize::from((buffer << (5 - bits)) & 31)].into());
    }
    text
}

fn path(address: &str, method: Method) -> Result<String, DiscoveryError> {
    let (local, domain) = split(address)?;
    let hash = z_base_32(&Sha1::digest(local.to_ascii_lowercase()));
    let folder = match method {
        Method::Advanced => format!("{domain}/hu"),
        Method::Direct => "hu".to_owned(),
    };
    let local = encode(local);
    Ok(format!("/.well-known/openpgpkey/{folder}/{hash}?l={local}"))
}

/// The servers that a search for this address contacts, in this order.
///
/// # Errors
/// Fails when the text is not a mail address.
pub fn servers(address: &str) -> Result<[(Server, Method); 2], DiscoveryError> {
    let (_, domain) = split(address)?;
    Ok([
        (format!("openpgpkey.{domain}").parse()?, Method::Advanced),
        (domain.parse()?, Method::Direct),
    ])
}

/// Asks one server for the keys of an address.
///
/// # Errors
/// Fails when there is no key, or the answer is not a key for this address.
pub fn find_on(
    server: &Server,
    method: Method,
    address: &str,
) -> Result<Vec<Found>, DiscoveryError> {
    let data = server.get(&path(address, method)?, address)?;
    accept_address(&data, address, server)
}

/// Asks the servers of an address one after the other, until one has a key.
///
/// # Errors
/// Fails with the last problem when no server has a usable key.
pub fn find(address: &str) -> Result<Vec<Found>, DiscoveryError> {
    let [(first, advanced), (second, direct)] = servers(address)?;
    match find_on(&first, advanced, address) {
        // The first server exists only where the owner set it up.
        Err(DiscoveryError::Http(_) | DiscoveryError::NotFound { .. }) => {
            find_on(&second, direct, address)
        }
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example from the specification of the directory.
    #[test]
    fn paths_match_the_specification() {
        let hash = "iy9q119eutrkn8s1mk4r39qejnbu3n5q?l=Joe.Doe";
        assert_eq!(
            path("Joe.Doe@Example.ORG", Method::Advanced).unwrap(),
            format!("/.well-known/openpgpkey/example.org/hu/{hash}")
        );
        assert_eq!(
            path("Joe.Doe@Example.ORG", Method::Direct).unwrap(),
            format!("/.well-known/openpgpkey/hu/{hash}")
        );
        let [first, second] = servers("Joe.Doe@Example.ORG").unwrap();
        assert_eq!(first.0.to_string(), "openpgpkey.example.org");
        assert_eq!(second.0.to_string(), "example.org");
    }

    #[test]
    fn other_texts_are_refused() {
        for text in [
            "",
            "anna",
            "@x.org",
            "a@",
            "a@localhost",
            "a@x.org/path",
            "a b@x.org",
            "a@x.org:80",
            "a@b@x.org",
        ] {
            assert!(servers(text).is_err(), "{text}");
        }
    }
}
