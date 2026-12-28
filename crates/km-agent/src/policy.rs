//! What a key in the agent may be used for, and who decides.

use crate::wire::string;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::Duration;

/// Who decides about each use of a key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Approval {
    /// Every program of the user may use the key.
    #[default]
    Always,
    /// The user is asked each time.
    Ask,
    /// The user is asked, and the answer holds for this long. It covers the same
    /// purpose for the same program on this computer.
    Remember(Duration),
}

impl Approval {
    /// The one of the two that asks more often.
    #[must_use]
    pub fn stricter(self, other: Self) -> Self {
        match (self, other) {
            (Self::Ask, _) | (_, Self::Ask) => Self::Ask,
            (Self::Remember(one), Self::Remember(two)) => Self::Remember(one.min(two)),
            (Self::Always, limited) | (limited, Self::Always) => limited,
        }
    }
}

/// Limits on a key in the agent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// Who decides.
    pub approval: Approval,
    /// Time after which the agent forgets the key.
    pub lifetime: Option<Duration>,
    /// The only purposes allowed: `login`, or the namespace of an SSH
    /// signature such as `git`. Empty means any purpose.
    pub only: Vec<String>,
}

/// Word in [`Policy::only`] that stands for logging in to a host.
pub const LOGIN: &str = "login";

/// What a program wants to have signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Purpose {
    /// Log in to a host as this user.
    Login(String),
    /// An SSH signature with this namespace, such as `git` or `file`.
    Signature(String),
    /// An OpenPGP signature. What it is for cannot be told from the data.
    OpenPgp,
    /// Data in a format that is not known.
    Unknown,
}

fn text(data: &mut &[u8]) -> Option<String> {
    String::from_utf8(string(data)?.to_vec()).ok()
}

fn byte(data: &mut &[u8]) -> Option<u8> {
    let (&first, rest) = data.split_first()?;
    *data = rest;
    Some(first)
}

/// Reads data in the format of `ssh-keygen -Y sign`.
fn signature_namespace(data: &[u8]) -> Option<String> {
    let mut data = data.strip_prefix(b"SSHSIG")?;
    let namespace = text(&mut data)?;
    let _reserved = string(&mut data)?;
    let _hash_name = string(&mut data)?;
    let _hash = string(&mut data)?;
    data.is_empty().then_some(namespace)
}

/// Reads data that proves to a host who logs in, as in RFC 4252, section 7.
fn login_user(mut data: &[u8]) -> Option<String> {
    const USERAUTH_REQUEST: u8 = 50;
    let data = &mut data;
    let _session = string(data)?;
    if byte(data)? != USERAUTH_REQUEST {
        return None;
    }
    let user = text(data)?;
    let service = string(data)?;
    let method = string(data)?;
    let signed = byte(data)?;
    let _algorithm = string(data)?;
    let _key = string(data)?;
    if method == b"publickey-hostbound-v00@openssh.com" {
        let _host_key = string(data)?;
    } else if method != b"publickey" {
        return None;
    }
    (service == b"ssh-connection" && signed == 1 && data.is_empty()).then_some(user)
}

impl Purpose {
    /// Finds out what the data of a request to an SSH agent is for.
    ///
    /// The formats cannot be confused with each other: the whole input has to
    /// fit, and the start of a signature would be an impossible length.
    pub fn of(data: &[u8]) -> Self {
        signature_namespace(data)
            .map(Self::Signature)
            .or_else(|| login_user(data).map(Self::Login))
            .unwrap_or(Self::Unknown)
    }
}

impl fmt::Display for Purpose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Login(user) => write!(f, "log in to a host as {user}"),
            Self::Signature(namespace) if namespace == "git" => f.write_str("sign for git"),
            Self::Signature(namespace) => write!(f, "make a signature for `{namespace}`"),
            Self::OpenPgp => f.write_str("make an OpenPGP signature"),
            Self::Unknown => f.write_str("sign data of an unknown kind"),
        }
    }
}

impl Policy {
    /// Whether the key may be used for this at all.
    pub fn permits(&self, purpose: &Purpose) -> bool {
        self.only.is_empty()
            || self.only.iter().any(|only| match purpose {
                Purpose::Login(_) => only == LOGIN,
                Purpose::Signature(namespace) => only != LOGIN && only == namespace,
                Purpose::OpenPgp | Purpose::Unknown => false,
            })
    }
}

/// A question for the user: may this program use this key?
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    /// Comment or name of the key.
    pub key: String,
    /// Fingerprint of the key.
    pub fingerprint: String,
    /// What the signature is for.
    pub purpose: Purpose,
    /// Name of the program that asks, as far as the system tells. A program
    /// can choose its name, so this proves nothing.
    pub program: Option<String>,
    /// Whether the request comes from another computer, through a connection
    /// with agent forwarding.
    pub forwarded: bool,
    /// How long a yes will hold, or `None` for this one time.
    pub remember: Option<Duration>,
}

/// Asks the user. Called outside the threads that serve other requests, one
/// question at a time.
pub trait Approver: Send + Sync {
    /// Whether the user agrees. When nobody can be asked, the answer is no.
    fn approve(&self, request: &Request) -> bool;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(parts: &[&[u8]]) -> Vec<u8> {
        let mut data = Vec::new();
        for part in parts {
            data.extend(u32::try_from(part.len()).unwrap().to_be_bytes());
            data.extend(*part);
        }
        data
    }

    fn signature(namespace: &[u8]) -> Vec<u8> {
        [
            b"SSHSIG".to_vec(),
            encode(&[namespace, b"", b"sha512", &[7; 64]]),
        ]
        .concat()
    }

    fn login() -> Vec<u8> {
        [
            encode(&[&[1; 32]]),
            vec![50],
            encode(&[b"me", b"ssh-connection", b"publickey"]),
            vec![1],
            encode(&[b"ssh-ed25519", b"key"]),
        ]
        .concat()
    }

    #[test]
    fn purpose_is_read_from_the_data() {
        assert_eq!(
            Purpose::of(&signature(b"git")),
            Purpose::Signature("git".to_owned())
        );
        assert_eq!(Purpose::of(&login()), Purpose::Login("me".to_owned()));
    }

    #[test]
    fn stricter_approval_asks_more_often() {
        let minutes = |n: u64| Approval::Remember(Duration::from_secs(n * 60));
        for (one, two, stricter) in [
            (Approval::Always, Approval::Ask, Approval::Ask),
            (Approval::Always, minutes(5), minutes(5)),
            (minutes(15), minutes(5), minutes(5)),
            (minutes(5), Approval::Ask, Approval::Ask),
            (Approval::Always, Approval::Always, Approval::Always),
        ] {
            assert_eq!(one.stricter(two), stricter);
            assert_eq!(two.stricter(one), stricter);
        }
    }

    #[test]
    fn incomplete_or_longer_data_has_an_unknown_purpose() {
        for whole in [signature(b"git"), login()] {
            for length in 0..whole.len() {
                assert_eq!(Purpose::of(&whole[..length]), Purpose::Unknown, "{length}");
            }
            assert_eq!(Purpose::of(&[&whole[..], b"x"].concat()), Purpose::Unknown);
        }
    }

    #[test]
    fn key_for_git_cannot_be_used_to_log_in() {
        let policy = |only: &str| Policy {
            only: vec![only.to_owned()],
            ..Policy::default()
        };
        let git = Purpose::Signature("git".to_owned());
        let login = Purpose::Login("me".to_owned());
        assert!(policy("git").permits(&git));
        assert!(!policy("git").permits(&login));
        assert!(!policy("git").permits(&Purpose::Unknown));
        assert!(!policy("git").permits(&Purpose::OpenPgp));
        assert!(policy(LOGIN).permits(&login));
        assert!(!policy(LOGIN).permits(&Purpose::Signature(LOGIN.to_owned())));
        assert!(Policy::default().permits(&Purpose::Unknown));
    }
}
