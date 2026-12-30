//! Signing, checking and decrypting with keys that only GnuPG has. Some of them
//! use algorithms that this program does not know.

use crate::messages::printable;
use crate::outdated_pgp;
use anyhow::{Context as _, Result, bail};
use km_core::algorithm::Strength;
use km_core::outdated::Outdated;
use km_pgp::gnupg::{Gnupg, GnupgError, GnupgKey};
use km_pgp::key::KeyError;
use km_pgp::message::{MessageError, Recipient, Sealed};
use km_platform::paths::Paths;
use secrecy::SecretString;

/// Tells who did the work.
pub const SIGNED: &str = "GnuPG made the signature, because only GnuPG has the key.";
pub const ENCRYPTED: &str = "GnuPG signed and encrypted, because only GnuPG has the signing key.";
pub const DECRYPTED: &str = "GnuPG decrypted the message, because only GnuPG has the key.";
const MISSING: &str = "GnuPG, which may have the key, is not installed";

/// `GnuPG`, if the user has it and has used it.
pub fn gnupg(paths: &Paths) -> Option<Gnupg> {
    let gnupg = Gnupg::new(paths.gnupg());
    gnupg.is_in_use().then_some(gnupg)
}

/// The keys whose secret `GnuPG` has. None if the user does not use it.
pub fn own_keys(paths: &Paths) -> Result<Vec<GnupgKey>> {
    match gnupg(paths) {
        Some(gnupg) => Ok(gnupg.own_keys()?),
        None => Ok(Vec::new()),
    }
}

/// Finds a key by fingerprint, key ID or a part of its name.
pub fn find(paths: &Paths, query: &str) -> Result<Option<GnupgKey>> {
    let mut keys = own_keys(paths)?;
    keys.retain(|key| key.matches(query));
    if keys.len() > 1 {
        let ids: Vec<_> = keys.into_iter().map(|key| key.fingerprint).collect();
        bail!(
            "GnuPG has several keys that match `{query}`; use one of these fingerprints: {}",
            ids.join(", ")
        );
    }
    Ok(keys.pop())
}

/// Finds a key that opens a message, if the message says for whom it is.
pub fn opener(paths: &Paths, sealed: &Sealed<'_>) -> Result<Option<GnupgKey>> {
    let ids = sealed.addressees();
    let mut ids = ids.iter().map(|(id, _)| id).peekable();
    if ids.peek().is_none() {
        return Ok(None);
    }
    let keys = own_keys(paths)?;
    let mut keys = keys.into_iter();
    // An ID of zeros fits no key.
    Ok(ids.find_map(|id| keys.by_ref().find(|key| key.opens(id))))
}

/// Whether GnuPG can encrypt what it signs. It has to do both at once, since the
/// signature is inside of the encrypted part.
///
/// # Errors
/// Explains what GnuPG cannot do.
pub fn check_encryption(signer: &str, recipients: &[Recipient], password: bool) -> Result<()> {
    let signer = printable(signer);
    let instead = "Sign first, and then encrypt the signed file.";
    if password {
        bail!(
            "only GnuPG has the key of {signer}, and it cannot sign and use a password here. \
             {instead}"
        );
    }
    let mut recipients = recipients.iter();
    let modern = recipients.find(|r| r.strength().is_some_and(Strength::is_quantum_safe));
    if let Some(recipient) = modern {
        bail!(
            "only GnuPG has the key of {signer}, and it cannot encrypt for the post-quantum key \
             of {}. {instead}",
            printable(recipient.name())
        );
    }
    Ok(())
}

/// Adds to an error about a missing key that `GnuPG` might have it.
pub fn explain_missing(error: anyhow::Error) -> anyhow::Error {
    if km_platform::tools::find_program("gpg").is_some() {
        error
    } else {
        error.context(MISSING)
    }
}

/// What is outdated about a key, for the user who wants to use it.
pub fn outdated(key: &GnupgKey) -> Vec<Outdated> {
    let command = outdated_pgp::new_key(key.name());
    let list = key.outdated().into_iter();
    list.map(|old| old.with_command(command.clone())).collect()
}

/// Asks for a passphrase only if `GnuPG` needs one that it does not remember.
/// `work` may be called twice.
pub fn unlock<T>(
    given: Option<&SecretString>,
    ask: impl FnOnce() -> Result<SecretString>,
    mut work: impl FnMut(Option<&SecretString>) -> Result<T>,
) -> Result<T> {
    if given.is_some() {
        return work(given);
    }
    match work(None) {
        Err(error) if needs_passphrase(&error) => work(Some(&ask()?)),
        result => result,
    }
}

fn needs_passphrase(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref(),
        Some(MessageError::Key(KeyError::PassphraseNeeded))
    )
}

/// `GnuPG`, for a key that it has.
pub fn required(paths: &Paths) -> Result<Gnupg> {
    gnupg(paths)
        .ok_or(GnupgError::NotInstalled)
        .context("only GnuPG has this key")
}
