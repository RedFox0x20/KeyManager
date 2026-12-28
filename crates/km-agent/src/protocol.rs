//! What our own client and server say to each other, inside an extension of the
//! SSH agent protocol. Both are always of the same version.

use crate::policy::Policy;
use serde::{Deserialize, Serialize};
use ssh_agent_lib::proto::Extension;
use std::time::Duration;

const NAME: &str = "request@keymanager";

/// Not `Debug`, because it can contain secrets.
#[derive(Serialize, Deserialize)]
pub enum Command {
    Status,
    AddSsh {
        /// Shown when the key has no comment.
        name: String,
        /// An unlocked private key in the format of OpenSSH.
        key: String,
        policy: Policy,
    },
    AddPgp {
        fingerprint: String,
        passphrase: Option<String>,
        policy: Policy,
    },
    SignPgp {
        fingerprint: String,
        data: Vec<u8>,
    },
    Remove {
        fingerprint: String,
    },
    Stop,
}

/// A key held by the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldKey {
    /// Comment or name.
    pub name: String,
    /// Algorithm name in the SSH protocol, or `openpgp`.
    pub algorithm: String,
    /// Fingerprint, in the usual form for its kind.
    pub fingerprint: String,
    /// Whether this is an OpenPGP key.
    pub openpgp: bool,
    /// Limits on its use. The lifetime is what is left of it.
    pub policy: Policy,
}

/// State of the agent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// Whether the agent is locked. Then it does not tell its keys.
    pub locked: bool,
    /// The keys, in the order in which they were added.
    pub keys: Vec<HeldKey>,
}

#[derive(Serialize, Deserialize)]
pub enum Reply {
    Done,
    Status(Status),
    Signature(String),
    Failed(String),
}

/// Time for the user to see, in whole seconds.
pub fn whole_seconds(time: Duration) -> Duration {
    Duration::from_secs(time.as_secs())
}

pub fn pack(message: &impl Serialize) -> serde_json::Result<Extension> {
    Ok(Extension {
        name: NAME.to_owned(),
        details: serde_json::to_vec(message)?.into(),
    })
}

/// Returns `None` for something else.
pub fn unpack<T: for<'a> Deserialize<'a>>(extension: &Extension) -> Option<T> {
    if extension.name != NAME {
        return None;
    }
    serde_json::from_slice(extension.details.as_ref()).ok()
}
