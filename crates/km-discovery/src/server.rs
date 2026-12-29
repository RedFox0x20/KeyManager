//! Names of servers.

use crate::{DiscoveryError, MAX_ANSWER};
use km_platform::http::{self, HttpError, Transport};
use std::fmt::{self, Write as _};
use std::str::FromStr;

/// A server that is reached through HTTPS.
///
/// Plain HTTP is possible only on this computer, for tests and tunnels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    host: String,
    local: bool,
}

/// Whether the text has the form of a host name in lower case.
pub(crate) fn is_host(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

impl FromStr for Server {
    type Err = DiscoveryError;

    fn from_str(text: &str) -> Result<Self, DiscoveryError> {
        let invalid = || DiscoveryError::InvalidServer(text.to_owned());
        let name = text.trim().trim_end_matches('/').to_ascii_lowercase();
        let (name, local) = match name.split_once("://") {
            None => (name.as_str(), false),
            Some(("https" | "hkps", name)) => (name, false),
            Some(("http", name)) => (name, true),
            Some(_) => return Err(invalid()),
        };
        let (host, port) = match name.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (name, None),
        };
        let usable_port = port.is_none_or(|port| port.parse::<u16>().is_ok_and(|p| p != 0));
        let is_local = matches!(host, "127.0.0.1" | "localhost");
        if !is_host(host) || !usable_port || (local && !is_local) {
            return Err(invalid());
        }
        Ok(Self {
            host: name.to_owned(),
            local,
        })
    }
}

impl fmt::Display for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.host)
    }
}

impl Server {
    fn url(&self, path: &str) -> String {
        let scheme = if self.local { "http" } else { "https" };
        format!("{scheme}://{}{path}", self.host)
    }

    const fn transport(&self) -> Transport {
        if self.local {
            Transport::Any
        } else {
            Transport::Encrypted
        }
    }

    /// Loads a document. `query` is what the user searches for.
    pub(crate) fn get(&self, path: &str, query: &str) -> Result<Vec<u8>, DiscoveryError> {
        match http::get(&self.url(path), self.transport(), MAX_ANSWER) {
            Err(HttpError::NotFound(_)) => Err(DiscoveryError::NotFound {
                query: query.to_owned(),
                server: self.to_string(),
            }),
            result => Ok(result?),
        }
    }

    pub(crate) fn post_form(&self, path: &str, body: &str) -> Result<Vec<u8>, DiscoveryError> {
        let kind = "application/x-www-form-urlencoded";
        let answer = http::post(
            &self.url(path),
            kind,
            body.as_bytes(),
            self.transport(),
            MAX_ANSWER,
        );
        Ok(answer?)
    }
}

/// Encodes a value for use in an address.
pub(crate) fn encode(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            encoded.push(byte.into());
        } else {
            // Writing to a string cannot fail.
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_names_of_servers_are_accepted() {
        for (text, url) in [
            ("keys.openpgp.org", "https://keys.openpgp.org/x"),
            ("hkps://Keys.OpenPGP.org/", "https://keys.openpgp.org/x"),
            ("https://git.example:8443", "https://git.example:8443/x"),
            ("http://127.0.0.1:80", "http://127.0.0.1:80/x"),
        ] {
            assert_eq!(text.parse::<Server>().unwrap().url("/x"), url);
        }
        for text in [
            "",
            "a b",
            "-x",
            "ftp://a.org",
            "http://keys.openpgp.org",
            "http://localhost@evil.org",
            "a.org/path",
            "a..org",
            "a.org:0",
            "a.org:port",
            "user@a.org",
        ] {
            assert!(text.parse::<Server>().is_err(), "{text}");
        }
    }

    #[test]
    fn special_characters_are_encoded() {
        assert_eq!(encode("a+b@x.org&é"), "a%2Bb%40x.org%26%C3%A9");
    }
}
