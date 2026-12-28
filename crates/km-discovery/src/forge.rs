//! The SSH keys that people registered at GitHub, GitLab and similar services.

use crate::DiscoveryError;
use crate::server::Server;
use km_ssh::key::{PublicInfo, describe_public};

/// Host name of GitHub.
pub const GITHUB: &str = "github.com";
/// Host name of the public GitLab service.
pub const GITLAB: &str = "gitlab.com";

/// Keys of an account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshKeys {
    /// The keys, in the order of the server.
    pub keys: Vec<PublicInfo>,
    /// Number of keys that could not be read.
    pub skipped: usize,
}

/// Loads the SSH keys of an account from `https://SERVER/USER.keys`.
///
/// # Errors
/// Fails when there is no such account, it has no keys, or the answer is
/// something else.
pub fn find(server: &Server, user: &str) -> Result<SshKeys, DiscoveryError> {
    let usable = !user.is_empty()
        && user.len() <= 255
        && !user.starts_with(['-', '.'])
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
    if !usable {
        return Err(DiscoveryError::InvalidUser(user.to_owned()));
    }
    let data = server.get(&format!("/{user}.keys"), user)?;
    let text = String::from_utf8_lossy(&data);
    let lines: Vec<_> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.is_empty() {
        return Err(DiscoveryError::NotFound {
            query: user.to_owned(),
            server: server.to_string(),
        });
    }
    let keys: Vec<_> = lines
        .iter()
        .filter_map(|line| describe_public(line).ok())
        .collect();
    if keys.is_empty() {
        return Err(DiscoveryError::NotAKey(server.to_string()));
    }
    Ok(SshKeys {
        skipped: lines.len() - keys.len(),
        keys,
    })
}
