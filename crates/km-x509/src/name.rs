//! Names that a certificate is valid for.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

/// The text is not a name for a certificate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "`{0}` is not a host name, an IP address or an email address; write names with other letters \
     in their xn-- form"
)]
pub struct InvalidName(String);

/// A name that a certificate is valid for.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Name {
    /// A host name in lower case, which can start with `*.` to cover all names
    /// one level below.
    Dns(String),
    /// An address of a computer.
    Ip(IpAddr),
    /// An email address.
    Email(String),
}

fn is_label(label: &str) -> bool {
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    (1..=63).contains(&label.len())
        && label.bytes().all(allowed)
        && !label.starts_with('-')
        && !label.ends_with('-')
}

fn is_host(name: &str) -> bool {
    // A last label of digits only would be a mistyped IP address.
    let last = name.rsplit('.').next().unwrap_or_default();
    name.len() <= 253 && name.split('.').all(is_label) && !last.bytes().all(|b| b.is_ascii_digit())
}

fn is_mailbox(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_graphic() && b != b'@')
        && !name.starts_with('-')
}

impl FromStr for Name {
    type Err = InvalidName;

    fn from_str(text: &str) -> Result<Self, InvalidName> {
        let text = text.trim();
        let invalid = || InvalidName(text.to_owned());
        if let Ok(address) = text.parse() {
            return Ok(Self::Ip(address));
        }
        if let Some((mailbox, host)) = text.rsplit_once('@') {
            let host = host.to_ascii_lowercase();
            return (is_mailbox(mailbox) && is_host(&host))
                .then(|| Self::Email(format!("{mailbox}@{host}")))
                .ok_or_else(invalid);
        }
        let name = text.strip_suffix('.').unwrap_or(text).to_ascii_lowercase();
        is_host(name.strip_prefix("*.").unwrap_or(&name))
            .then_some(Self::Dns(name))
            .ok_or_else(invalid)
    }
}

impl TryFrom<String> for Name {
    type Error = InvalidName;

    fn try_from(text: String) -> Result<Self, InvalidName> {
        text.parse()
    }
}

impl From<Name> for String {
    fn from(name: Name) -> Self {
        name.to_string()
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dns(name) | Self::Email(name) => f.write_str(name),
            Self::Ip(address) => address.fmt(f),
        }
    }
}

impl Name {
    /// Whether this name in a certificate is good for the name `wanted`. A
    /// wildcard stands for exactly one label.
    #[must_use]
    pub fn covers(&self, wanted: &Self) -> bool {
        match (self, wanted) {
            (Self::Dns(own), Self::Dns(wanted)) => {
                let below = own.strip_prefix("*.").zip(wanted.split_once('.'));
                own.eq_ignore_ascii_case(wanted)
                    || below.is_some_and(|(own, (_, wanted))| own.eq_ignore_ascii_case(wanted))
            }
            (Self::Email(own), Self::Email(wanted)) => {
                let parts = own.rsplit_once('@').zip(wanted.rsplit_once('@'));
                parts.is_some_and(|((own, own_host), (wanted, host))| {
                    own == wanted && own_host.eq_ignore_ascii_case(host)
                })
            }
            (own, wanted) => own == wanted,
        }
    }

    /// Whether this stands for several host names.
    #[must_use]
    pub fn is_wildcard(&self) -> bool {
        matches!(self, Self::Dns(name) if name.starts_with("*."))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name {
        text.parse().unwrap()
    }

    #[test]
    fn kinds_of_names_are_recognised() {
        assert_eq!(
            name("WWW.Example.org."),
            Name::Dns("www.example.org".into())
        );
        assert_eq!(name("::1"), Name::Ip("::1".parse().unwrap()));
        assert_eq!(name("Me@Example.org"), Name::Email("Me@example.org".into()));
        assert!(name("*.example.org").is_wildcard());
    }

    #[test]
    fn unusable_names_are_refused() {
        let names = [
            "", " ", "-x", "a..b", "a b", "a/b", "*", "a.*.b", "**.b", "ä.de", "1.2.3", "@a.de",
            "a@", "a b@c.de", "x-.de",
        ];
        for text in names {
            assert!(text.parse::<Name>().is_err(), "{text}");
        }
    }

    #[test]
    fn wildcard_covers_one_level_only() {
        let wildcard = name("*.example.org");
        assert!(wildcard.covers(&name("www.example.org")));
        assert!(!wildcard.covers(&name("example.org")));
        assert!(!wildcard.covers(&name("a.b.example.org")));
        assert!(!wildcard.covers(&name("www.example.com")));
    }

    #[test]
    fn names_of_another_kind_do_not_match() {
        assert!(!name("example.org").covers(&name("me@example.org")));
        assert!(!name("127.0.0.1").covers(&name("::1")));
    }
}
