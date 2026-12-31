//! What our own client and server say to each other, inside an extension of the
//! SSH agent protocol.
//!
//! After an update, an agent of the version before may still be running. So new
//! fields need a default, and names that are in use must not change.

use crate::policy::{Policy, Purpose};
use crate::wire::{self, Message};
use serde::de::{SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use ssh_agent_lib::proto::Extension;
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::time::Duration;
use zeroize::Zeroizing;

pub const NAME: &str = "request@keymanager";

/// A secret text, which is erased at its end. Looks like any other in a message.
#[derive(Deserialize)]
#[serde(from = "String")]
pub struct SecretText(pub Zeroizing<String>);

impl From<String> for SecretText {
    fn from(text: String) -> Self {
        Self(Zeroizing::new(text))
    }
}

impl Serialize for SecretText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

/// The same for bytes.
pub struct SecretBytes(pub Message);

impl Serialize for SecretBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'a> Deserialize<'a> for SecretBytes {
    fn deserialize<D: Deserializer<'a>>(deserializer: D) -> Result<Self, D::Error> {
        struct Bytes;
        impl<'a> Visitor<'a> for Bytes {
            type Value = SecretBytes;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bytes")
            }

            fn visit_seq<A: SeqAccess<'a>>(self, mut bytes: A) -> Result<SecretBytes, A::Error> {
                let mut all = Message::default();
                while let Some(byte) = bytes.next_element()? {
                    wire::add(&mut all, &[byte]);
                }
                Ok(SecretBytes(all))
            }
        }
        deserializer.deserialize_seq(Bytes)
    }
}

/// Not `Debug`, because it can contain secrets.
#[derive(Serialize, Deserialize)]
pub enum Command {
    Status,
    AddSsh {
        /// Shown when the key has no comment.
        name: String,
        /// An unlocked private key in the format of OpenSSH.
        key: SecretText,
        /// A certificate for the key, in the format of OpenSSH.
        certificate: Option<String>,
        policy: Policy,
        /// Where the key can be read again after the agent forgot it.
        #[serde(default)]
        file: Option<PathBuf>,
        /// What the agent has to know to respect the limits. It refuses the key if a
        /// name is new to it.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        needs: Vec<String>,
    },
    AddPgp {
        fingerprint: String,
        passphrase: Option<SecretText>,
        policy: Policy,
        /// The passphrase is the PIN of this card, which has accepted it.
        #[serde(default)]
        card: Option<String>,
        /// The user has typed the secret for this just now. That counts as the
        /// answer of a key which asks at its first use.
        #[serde(default)]
        used_for: Option<Purpose>,
        /// As for an SSH key.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        needs: Vec<String>,
    },
    /// The PIN of this card has changed, so the agent has to ask for it again.
    ForgetCard {
        card: String,
    },
    SignPgp {
        fingerprint: String,
        data: Vec<u8>,
    },
    /// Signs a digest with the part of a key that [`HeldKey::signs_with`] names.
    SignPgpDigest {
        fingerprint: String,
        part: String,
        hash: u8,
        digest: Vec<u8>,
    },
    /// Opens the encrypted session key of a message.
    OpenPgpSessionKey {
        fingerprint: String,
        packet: Vec<u8>,
    },
    /// Asks the user in this terminal, or no longer in one.
    Terminal(Option<PathBuf>),
    /// No longer asks in this terminal, if it is still the chosen one.
    LeaveTerminal(PathBuf),
    Remove {
        fingerprint: String,
    },
    /// Offers the keys of another agent as well.
    Join(PathBuf),
    Leave(PathBuf),
    /// Tells an agent that the requests on this connection have come through
    /// these ones of ours, so that agents that joined each other do not ask in a
    /// circle. An older agent refuses this, which does no harm.
    Through(Vec<u64>),
    Stop,
}

/// A key held by the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
// Each is shown on its own and any mix of them can occur, so there is no
// combination that could be mistaken for another.
#[expect(clippy::struct_excessive_bools, reason = "independent facts")]
pub struct HeldKey {
    /// Comment or name.
    pub name: String,
    /// Algorithm name in the SSH protocol, or `openpgp`.
    pub algorithm: String,
    /// Fingerprint, in the usual form for its kind.
    pub fingerprint: String,
    /// Whether this is an OpenPGP key.
    pub openpgp: bool,
    /// What its certificate says that it is for, if this entry has one.
    pub certificate: Option<String>,
    /// Limits on its use. The lifetime is what is left of it.
    pub policy: Policy,
    /// The lifetime that the user chose. An older agent does not tell it.
    #[serde(default)]
    pub lifetime: Option<Duration>,
    /// Whether the agent forgot the secret, and asks for the passphrase at the
    /// next use.
    #[serde(default)]
    pub waiting: bool,
    /// Fingerprint of the part of an OpenPGP key that signs.
    #[serde(default)]
    pub signs_with: Option<String>,
    /// Whether this is an OpenPGP key that opens messages.
    #[serde(default)]
    pub opens: bool,
    /// SSH fingerprints of the subkeys of an OpenPGP key that log in.
    #[serde(default)]
    pub logs_in_with: Vec<String>,
    /// The device that holds the secret, if one does.
    #[serde(default)]
    pub device: Option<String>,
    /// Whether it made a signature with SHA-1, because an old server accepted
    /// nothing else.
    #[serde(default)]
    pub sha1: bool,
    /// Whether it made an OpenPGP signature with SHA-1, which `gpg` chooses for the
    /// oldest DSA keys. An older agent never does that.
    #[serde(default)]
    pub sha1_openpgp: bool,
}

impl HeldKey {
    /// The limits to add the key with again. What is left of its time would
    /// otherwise become its limit.
    #[must_use]
    pub fn limits(&self) -> Policy {
        Policy {
            lifetime: self.lifetime.or(self.policy.lifetime),
            ..self.policy.clone()
        }
    }
}

/// Another agent whose keys ours offers as well.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtherAgent {
    /// Where it is.
    pub socket: PathBuf,
    /// How many keys it has, or `None` when it does not answer.
    pub keys: Option<usize>,
}

/// State of the agent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
// Each is a line of the display that says something else, and any mix of them can
// occur, so there is no combination that could be mistaken for another.
#[expect(clippy::struct_excessive_bools, reason = "independent facts")]
pub struct Status {
    /// Whether the agent is locked. Then it does not tell its keys.
    pub locked: bool,
    /// The keys, in the order in which they were added.
    pub keys: Vec<HeldKey>,
    /// Other agents whose keys are offered as well. Not told while locked.
    pub others: Vec<OtherAgent>,
    /// Whether keys should be forgotten when the screen is locked, but the
    /// agent cannot notice that on this system.
    pub misses_lock: bool,
    /// Whether its memory can get into a swap space that is not encrypted.
    pub can_be_swapped: bool,
    /// Whether it has nowhere to ask the user, and so refuses keys that need an
    /// answer.
    pub cannot_ask: bool,
    /// Whether it stands in for the agent of `GnuPG`.
    pub gnupg: Option<GnupgStatus>,
}

/// How the agent stands in for that of `GnuPG`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GnupgStatus {
    /// Where `gpg` looks for its agent.
    pub socket: PathBuf,
    /// Why it does not work.
    pub problem: Option<String>,
    /// Why it does not work for other computers. The rest does.
    pub extra_problem: Option<String>,
    /// The socket under which SSH programs know the agent of `GnuPG`. Our agent
    /// reaches that one behind it, if the user has joined it.
    pub ssh: Option<PathBuf>,
}

#[derive(Serialize, Deserialize)]
pub enum Reply {
    Done,
    Status(Status),
    Signature(String),
    RawSignature {
        parts: Vec<Vec<u8>>,
        native: bool,
    },
    SessionKey {
        version: u8,
        cipher: u8,
        key: SecretBytes,
    },
    Failed(String),
    /// The passphrase or PIN is missing or wrong. Another one may work.
    WrongSecret(String),
}

/// Time for the user to see, in whole seconds.
pub fn whole_seconds(time: Duration) -> Duration {
    Duration::from_secs(time.as_secs())
}

/// The whole message with a command.
pub fn request(command: &Command) -> io::Result<Message> {
    let mut message = Zeroizing::new(vec![wire::EXTENSION]);
    wire::put(&mut message, NAME.as_bytes())?;
    serde_json::to_writer(wire::Writer(&mut message), command)?;
    Ok(message)
}

/// Reads the answer to [`request`]. Returns `None` for something else.
pub fn read_reply(message: &[u8]) -> Option<Reply> {
    let mut rest = message.strip_prefix(&[wire::EXTENSION_RESPONSE])?;
    let name = wire::string(&mut rest)?;
    (name == NAME.as_bytes()).then(|| serde_json::from_slice(rest).ok())?
}

/// Packs a reply into the form of the library, which does not erase it.
pub fn pack(reply: &Reply) -> serde_json::Result<Extension> {
    let mut details = Message::default();
    serde_json::to_writer(wire::Writer(&mut details), reply)?;
    Ok(Extension {
        name: NAME.to_owned(),
        details: std::mem::take(&mut *details).into(),
    })
}

/// Reads a command. Returns `None` for something else.
pub fn unpack(extension: Extension) -> Option<Command> {
    let details = Zeroizing::new(extension.details.into_bytes());
    if extension.name != NAME {
        return None;
    }
    serde_json::from_slice(&details).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answer_of_an_older_agent_is_understood() {
        let text = r#"{"Status":{"locked":false,"keys":[{"name":"me","algorithm":"openpgp",
            "fingerprint":"AB","openpgp":true,
            "policy":{"approval":"always","lifetime":null,"only":[]}}]}}"#;
        let Reply::Status(status) = serde_json::from_str(text).unwrap() else {
            panic!("another reply");
        };
        assert_eq!(status.keys[0].fingerprint, "AB");
        assert!(!status.misses_lock && !status.cannot_ask);
    }

    #[test]
    fn secrets_look_like_any_other_text_and_bytes() {
        let command = Command::AddPgp {
            fingerprint: "AB".to_owned(),
            passphrase: Some("a \"b\"\n".to_owned().into()),
            policy: Policy::default(),
            card: None,
            used_for: None,
            needs: Vec::new(),
        };
        let message = request(&command).unwrap();
        let text = r#""passphrase":"a \"b\"\n","policy""#;
        let message = String::from_utf8(message.to_vec()).unwrap();
        assert!(message.contains(text), "{message}");

        // Longer than what a message has room for at first.
        let key: Vec<u8> = (0..=255).cycle().take(1000).collect();
        let reply = Reply::SessionKey {
            version: 6,
            cipher: 0,
            key: SecretBytes(Zeroizing::new(key.clone())),
        };
        let json = serde_json::to_string(&reply).unwrap();
        assert!(json.contains(r#""key":[0,1,2,"#), "{json}");
        let Reply::SessionKey { key: read, .. } = serde_json::from_str(&json).unwrap() else {
            panic!("another reply");
        };
        assert_eq!(*read.0, key);
    }

    #[test]
    fn key_is_added_again_with_its_whole_time() {
        let text = r#"{"name":"me","algorithm":"openpgp","fingerprint":"AB","openpgp":true,
            "policy":{"approval":"always","lifetime":{"secs":5,"nanos":0},"only":[]}}"#;
        let mut key: HeldKey = serde_json::from_str(text).unwrap();
        // An older agent tells only what is left.
        assert_eq!(key.limits().lifetime, Some(Duration::from_secs(5)));
        key.lifetime = Some(Duration::from_secs(600));
        assert_eq!(key.limits().lifetime, Some(Duration::from_secs(600)));
    }
}
