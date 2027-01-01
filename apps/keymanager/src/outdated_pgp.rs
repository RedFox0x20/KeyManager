//! Warnings about OpenPGP keys with old algorithms.

use crate::messages::{printable, shell_quote};
use km_core::algorithm::PgpProfile;
use km_core::outdated::Outdated;
use km_pgp::info::now;
use km_pgp::store::KeyEntry;

/// The command that creates a key with the same name.
pub fn new_key(name: &str) -> String {
    let name = printable(name);
    format!("keymanager pgp generate {}", shell_quote(&name))
}

/// The same for a key that is post-quantum, whatever new keys usually are.
pub fn new_post_quantum_key(name: &str) -> String {
    let algorithm = PgpProfile::default().id();
    format!("{} --algorithm {algorithm}", new_key(name))
}

/// Adds the command that replaces the old part.
fn with_command(key: &KeyEntry, list: Vec<Outdated>) -> Vec<Outdated> {
    let info = &key.info;
    // Without the primary key, such as with one on a card, nothing can be added.
    let command = if info.has_outdated_primary() || !key.has_primary() {
        new_key(info.name())
    } else {
        format!("keymanager pgp rotate-encryption {}", info.fingerprint)
    };
    let list = list.into_iter();
    list.map(|old| old.with_command(command.clone())).collect()
}

/// What is outdated about a key. Only the owner can do something about it, so
/// there is no command for the keys of others.
pub fn of_key(key: &KeyEntry) -> Vec<Outdated> {
    let list = key.info.outdated(now());
    if key.has_secret() {
        with_command(key, list)
    } else {
        list
    }
}

/// What is outdated about the parts that the user is using now.
pub fn of_parts(key: &KeyEntry, parts: &[String]) -> Vec<Outdated> {
    with_command(key, key.info.outdated_parts(parts))
}
