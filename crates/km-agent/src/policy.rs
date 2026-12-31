//! What a key in the agent may be used for, and who decides.

use crate::wire::string;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};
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

/// Stands for "until the agent forgets the key". The answer goes with the key, so
/// this only has to be longer than any agent runs. An agent of an older version
/// reads it as a time, and both kinds of clocks can count so far on all systems.
const UNTIL_FORGOTTEN: Duration = Duration::from_hours(100 * 365 * 24);

/// Whether this time stands for "until the agent forgets the key".
#[must_use]
pub fn is_until_forgotten(time: Duration) -> bool {
    time >= UNTIL_FORGOTTEN
}

impl Approval {
    /// The user is asked at the first use, and the answer holds until the agent
    /// forgets the key. This is the usual choice for keys that the user adds.
    pub const FIRST: Self = Self::Remember(UNTIL_FORGOTTEN);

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
    /// The only ways on which the key may log in, as with `ssh-add -h`. Empty
    /// means any use.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destinations: Vec<Destination>,
}

/// Name of [`Policy::destinations`] in the list of what an agent has to know.
const DESTINATIONS: &str = "destinations";

impl Policy {
    /// The limits here that not every agent knows. One that does not would drop them
    /// without a word, so it has to refuse the key. A new kind of limit needs a name
    /// here and in [`unknown_limit`].
    pub(crate) fn needs(&self) -> Vec<String> {
        let destinations = (!self.destinations.is_empty()).then(|| DESTINATIONS.to_owned());
        destinations.into_iter().collect()
    }
}

/// The first of these limits that this agent does not know.
pub(crate) fn unknown_limit(needed: &[String]) -> Option<&str> {
    needed
        .iter()
        .map(String::as_str)
        .find(|name| *name != DESTINATIONS)
}

/// A step from one host to another that a key may take.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Destination {
    /// Where the step starts, or `None` for the computer of the agent.
    pub from: Option<Stop>,
    /// The host to log in to.
    pub to: Stop,
}

/// A host on the way of a key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stop {
    /// Pattern for the user names allowed there. Empty means all.
    pub user: String,
    /// Name of the host.
    pub host: String,
    /// Keys by which the host is recognized.
    pub keys: Vec<HostKey>,
}

/// A key by which a host is recognized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostKey {
    /// The public key in the format of the SSH protocol.
    pub blob: Vec<u8>,
    /// Whether it signs certificates of hosts, and is not that of a host.
    pub authority: bool,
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
    /// Open a message that is encrypted to the user.
    OpenPgpDecrypt,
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

/// Data that proves to a host who logs in.
#[derive(Debug)]
pub(crate) struct Login<'a> {
    pub session: &'a [u8],
    pub user: String,
    /// The key of the host, if the program included it.
    pub host_key: Option<&'a [u8]>,
}

impl<'a> Login<'a> {
    /// Reads the format of RFC 4252, section 7.
    pub fn read(mut data: &'a [u8]) -> Option<Self> {
        const USERAUTH_REQUEST: u8 = 50;
        let data = &mut data;
        let session = string(data)?;
        if byte(data)? != USERAUTH_REQUEST {
            return None;
        }
        let user = text(data)?;
        let service = string(data)?;
        let method = string(data)?;
        let signed = byte(data)?;
        let _algorithm = string(data)?;
        let _key = string(data)?;
        let host_key = match method {
            b"publickey" => None,
            b"publickey-hostbound-v00@openssh.com" => Some(string(data)?),
            _ => return None,
        };
        (service == b"ssh-connection" && signed == 1 && data.is_empty()).then_some(Self {
            session,
            user,
            host_key,
        })
    }
}

impl Purpose {
    /// Finds out what the data of a request to an SSH agent is for.
    ///
    /// The formats cannot be confused with each other: the whole input has to
    /// fit, and the start of a signature would be an impossible length.
    pub fn of(data: &[u8]) -> Self {
        signature_namespace(data)
            .map(Self::Signature)
            .or_else(|| Login::read(data).map(|login| Self::Login(login.user)))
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
            Self::OpenPgpDecrypt => f.write_str("open an OpenPGP message"),
            Self::Unknown => f.write_str("sign data of an unknown kind"),
        }
    }
}

impl Policy {
    /// Whether the key may be used for this at all.
    #[must_use]
    pub fn permits(&self, purpose: &Purpose) -> bool {
        self.only.is_empty()
            || self.only.iter().any(|only| match purpose {
                Purpose::Login(_) => only == LOGIN,
                Purpose::Signature(namespace) => only != LOGIN && only == namespace,
                Purpose::OpenPgp | Purpose::OpenPgpDecrypt | Purpose::Unknown => false,
            })
    }
}

/// The kind of key that the user is asked about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyKind {
    /// An SSH key.
    Ssh,
    /// An OpenPGP key, even if one of its subkeys logs in over SSH.
    OpenPgp,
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
    /// Name of the host to log in to, if the key is limited to some hosts.
    #[serde(default)]
    pub host: Option<String>,
    /// Name of the program that asks, as far as the system tells. A program
    /// can choose its name, so this proves nothing.
    pub program: Option<String>,
    /// Whether the request comes from another computer, through a connection
    /// with agent forwarding.
    pub forwarded: bool,
    /// How long a yes will hold, or `None` for this one time. See
    /// [`is_until_forgotten`].
    pub remember: Option<Duration>,
    /// The card whose PIN is needed instead of a passphrase.
    #[serde(default)]
    pub card: Option<CardPin>,
    /// The kind of key. An older agent does not tell it.
    #[serde(default)]
    pub kind: Option<KeyKind>,
    /// The file of an SSH key, if it is known.
    #[serde(default)]
    pub file: Option<String>,
    /// Whether the signature will use SHA-1. For a login, an old server accepts
    /// nothing else. For an OpenPGP signature, `gpg` chooses it for the oldest DSA
    /// keys.
    #[serde(default)]
    pub sha1: bool,
}

/// A card that wants its PIN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardPin {
    /// Manufacturer and serial number.
    pub name: String,
    /// How many tries are left before the card blocks itself.
    pub tries: u8,
}

/// Why the user was not asked. This is no refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CannotAsk {
    /// There is no terminal or display.
    Nowhere,
    /// There is one, but the question could not be shown there, or its answer not
    /// be read.
    Failed,
}

/// Asks the user. Called outside the threads that serve other requests, one
/// question at a time.
pub trait Approver: Send + Sync {
    /// Whether the user agrees.
    ///
    /// # Errors
    /// Tells why the user could not be asked. The key is not used then either.
    fn approve(&self, request: &Request) -> Result<bool, CannotAsk>;

    /// Asks for the passphrase of a key that was forgotten, or for the PIN of the
    /// card if the request names one. `wrong` tells that the answer before was
    /// wrong. Returns `None` when the user refuses.
    ///
    /// # Errors
    /// Tells why the user could not be asked.
    fn passphrase(
        &self,
        _request: &Request,
        _wrong: bool,
    ) -> Result<Option<SecretString>, CannotAsk> {
        Err(CannotAsk::Nowhere)
    }

    /// Whether anybody can be asked now.
    fn can_ask(&self) -> bool {
        false
    }

    /// Tells the user to touch the card with this key. The message goes away
    /// together with the result.
    fn touch_now(&self, _key: &str) -> Box<dyn Send> {
        Box::new(())
    }

    /// Variables for the programs of OpenSSH that ask for the PIN of a security
    /// key, or for a touch. By default, they ask nobody.
    fn device_prompts(&self) -> Vec<(OsString, OsString)> {
        vec![("SSH_ASKPASS_REQUIRE".into(), "never".into())]
    }

    /// Asks in this terminal from now on, or no longer in a terminal.
    ///
    /// # Errors
    /// Explains why that is not possible.
    fn use_terminal(&self, _terminal: Option<PathBuf>) -> Result<(), String> {
        Err("this agent cannot ask in a terminal".to_owned())
    }

    /// No longer asks in this terminal. A choice of another one stays.
    fn leave_terminal(&self, _terminal: &Path) {}

    /// Learns whether the answer to [`Self::passphrase`] was right.
    fn unlocked(&self, _request: &Request, _success: bool) {}

    /// Learns that a key made a signature with SHA-1, for an old server or since
    /// it is an old DSA key.
    fn signed_with_sha1(&self, _key: &str, _purpose: &Purpose) {}

    /// Ends the open question without an answer, because nobody waits for it any
    /// more.
    fn withdraw(&self) {}

    /// The agent ends, even if a question is still open. Nobody is asked from now
    /// on.
    fn end(&self) {}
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
    fn agent_has_to_know_every_limit_that_a_key_needs() {
        assert_eq!(Policy::default().needs(), Vec::<String>::new());
        let host = Stop {
            user: String::new(),
            host: "server".to_owned(),
            keys: Vec::new(),
        };
        let policy = Policy {
            destinations: vec![Destination {
                from: None,
                to: host,
            }],
            ..Policy::default()
        };
        assert_eq!(unknown_limit(&policy.needs()), None);
        let newer = [policy.needs(), vec!["office hours".to_owned()]].concat();
        assert_eq!(unknown_limit(&newer), Some("office hours"));
    }

    #[test]
    fn stricter_approval_asks_more_often() {
        let minutes = |n: u64| Approval::Remember(Duration::from_secs(n * 60));
        for (one, two, stricter) in [
            (Approval::Always, Approval::Ask, Approval::Ask),
            (Approval::Always, minutes(5), minutes(5)),
            (minutes(15), minutes(5), minutes(5)),
            (Approval::FIRST, minutes(5), minutes(5)),
            (Approval::FIRST, Approval::Always, Approval::FIRST),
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
