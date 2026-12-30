//! What the command line and the graphical interface have in common for SSH keys in
//! older formats and with older algorithms.

use crate::activity::record;
use crate::messages::shell_quote;
use anyhow::Result;
use km_core::outdated::Outdated;
use km_platform::paths::Paths;
use km_ssh::health::{old_algorithm, old_file};
use km_ssh::store::{KeyEntry, KeyStore, StoreError};
use std::path::Path;

/// A name or path as one word of a command that the user copies into a shell.
pub fn word(text: &str) -> String {
    // Elsewhere, a shell would drop the backslash.
    let is_plain =
        |c: char| c.is_alphanumeric() || "/._-@+:".contains(c) || (cfg!(windows) && c == '\\');
    if !text.is_empty() && text.chars().all(is_plain) {
        text.to_owned()
    } else {
        shell_quote(text)
    }
}

/// The command that gives a key the current format.
pub fn convert_command(name: &str) -> String {
    format!("keymanager ssh convert {}", word(name))
}

/// What the user should change about a key, with the commands for it.
pub fn warnings(key: &KeyEntry) -> Vec<Outdated> {
    let rotate = format!("keymanager keys rotate {}", word(&key.name));
    let algorithm = old_algorithm(key).map(|found| found.with_command(rotate));
    let file = key.private.is_old().then(|| old_file(&key.path));
    let file = file.map(|found| found.with_command(convert_command(&key.name)));
    algorithm.into_iter().chain(file).collect()
}

/// Like [`warnings`], also for a key about which nothing else is known before it is
/// unlocked.
pub fn warnings_for(keys: &KeyStore, name: &str) -> Vec<Outdated> {
    match keys.get(name) {
        Ok(key) => warnings(&key),
        Err(StoreError::Locked(_)) => vec![locked(name)],
        // Whatever uses the key reports this.
        Err(_) => Vec::new(),
    }
}

/// What is wrong with an encrypted key in an old format without a public file.
pub fn locked(name: &str) -> Outdated {
    Outdated::key_file().with_command(convert_command(name))
}

/// Gives a key the current format. Returns a message for the user, or `None` if the
/// key has that format already.
pub fn convert(
    paths: &Paths,
    name: &str,
    passphrase: Option<&secrecy::SecretString>,
) -> Result<Option<String>> {
    let original = KeyStore::new(paths.ssh()).convert(name, passphrase)?;
    Ok(original.map(|original| {
        record(paths, "Converted an SSH key", name);
        format!("Converted {name}. {}", kept(&original))
    }))
}

/// Tells about the original of a key that was converted.
pub fn kept(original: &Path) -> String {
    format!(
        "The original is in {} and still has the old protection. Delete it as soon as you have \
         tested the key.",
        original.display()
    )
}

/// Tells that a passphrase was changed, and where the original of the key is if the
/// key was converted at the same time.
pub fn changed_passphrase(name: &str, original: Option<&Path>) -> String {
    let done = format!("Changed the passphrase of {name}.");
    match original {
        Some(original) => format!(
            "{done} The key has the current format now. {}",
            kept(original)
        ),
        None => done,
    }
}
