//! Reading key files and combining what two files say about the same key.

use crate::edit::{SecretHalf, has_locked, has_open};
use crate::info::{BoundKey as _, hex};
use crate::key::KeyError;
use crate::numbers::normalise;
use pgp::armor::Dearmor;
use pgp::composed::{PublicOrSecret, SignedKeyDetails, SignedPublicKey, SignedSecretKey};
use pgp::packet::{Packet, PacketParser, Signature, SignatureType};
use std::collections::BTreeSet;
use std::io::{BufReader, Read};
use zeroize::Zeroizing;

/// Contents of a key file.
#[derive(Debug, Default)]
pub struct Contents {
    pub keys: Vec<PublicOrSecret>,
    /// Revocations that come without the key they belong to.
    pub revocations: Vec<Signature>,
    /// Parts that could not be read.
    pub problems: Vec<pgp::errors::Error>,
}

const ARMOR: &[u8] = b"-----BEGIN PGP ";

/// Splits a text at every armor header, since a file can hold several blocks.
fn blocks(data: &[u8]) -> Vec<&[u8]> {
    let mut starts: Vec<_> = data
        .windows(ARMOR.len())
        .enumerate()
        .filter(|(_, window)| *window == ARMOR)
        .map(|(index, _)| index)
        .collect();
    if starts.is_empty() {
        return vec![data];
    }
    starts.push(data.len());
    starts
        .windows(2)
        .map(|pair| &data[pair[0]..pair[1]])
        .collect()
}

/// Reads a key file in text or binary form. Damage in one place does not hide
/// the other keys.
pub fn read(data: &[u8]) -> Contents {
    let mut contents = Contents::default();
    for block in blocks(data) {
        // Large enough from the start, so that no copy of a secret is left behind.
        let mut binary = Zeroizing::new(Vec::new());
        let bytes = if block.starts_with(ARMOR) {
            binary.reserve(block.len());
            if let Err(error) = Dearmor::new(BufReader::new(block)).read_to_end(&mut binary) {
                contents.problems.push(error.into());
                continue;
            }
            &binary[..]
        } else {
            block
        };
        let normal = normalise(bytes);
        let bytes = normal.as_ref().map_or(bytes, |normal| &normal[..]);
        if let Some(Ok(Packet::Signature(signature))) = PacketParser::new(bytes).next() {
            if signature.typ() == Some(SignatureType::KeyRevocation) {
                contents.revocations.push(signature);
            }
            continue;
        }
        match PublicOrSecret::from_bytes_many(bytes) {
            Ok(keys) => {
                for key in keys {
                    match key {
                        Ok(key) => contents.keys.push(key),
                        Err(error) => contents.problems.push(error),
                    }
                }
            }
            Err(error) => contents.problems.push(error),
        }
    }
    contents
}

pub fn to_public(key: &PublicOrSecret) -> SignedPublicKey {
    match key {
        PublicOrSecret::Public(key) => key.clone(),
        PublicOrSecret::Secret(key) => key.to_public_key(),
    }
}

fn add_signatures(target: &mut Vec<Signature>, new: Vec<Signature>) {
    for signature in new {
        if !target.contains(&signature) {
            target.push(signature);
        }
    }
}

fn merge_details(target: &mut SignedKeyDetails, new: SignedKeyDetails) {
    add_signatures(&mut target.revocation_signatures, new.revocation_signatures);
    add_signatures(&mut target.direct_signatures, new.direct_signatures);
    for user in new.users {
        match target
            .users
            .iter_mut()
            .find(|old| old.id.id() == user.id.id())
        {
            Some(old) => add_signatures(&mut old.signatures, user.signatures),
            None => target.users.push(user),
        }
    }
    for attribute in new.user_attributes {
        let same = target
            .user_attributes
            .iter_mut()
            .find(|old| old.attr == attribute.attr);
        match same {
            Some(old) => add_signatures(&mut old.signatures, attribute.signatures),
            None => target.user_attributes.push(attribute),
        }
    }
}

fn merge_into_secret(target: &mut SignedSecretKey, new: PublicOrSecret) {
    let (details, public, secret) = match new {
        PublicOrSecret::Public(key) => (key.details, key.public_subkeys, Vec::new()),
        PublicOrSecret::Secret(key) => {
            if !target.primary_key.is_here() && key.primary_key.is_here() {
                target.primary_key = key.primary_key;
            }
            (key.details, key.public_subkeys, key.secret_subkeys)
        }
    };
    merge_details(&mut target.details, details);
    for mut subkey in secret {
        let id = hex(&subkey.key);
        if let Some(old) = target.secret_subkeys.iter_mut().find(|s| hex(&s.key) == id) {
            // Our own copy stays, unless it only says that there is one.
            if !old.key.is_here() && subkey.key.is_here() {
                old.key = subkey.key;
            }
            add_signatures(&mut old.signatures, subkey.signatures);
            continue;
        }
        if let Some(index) = target.public_subkeys.iter().position(|s| hex(&s.key) == id) {
            let old = target.public_subkeys.remove(index);
            add_signatures(&mut subkey.signatures, old.signatures);
        }
        target.secret_subkeys.push(subkey);
    }
    for subkey in public {
        let id = hex(&subkey.key);
        if let Some(old) = target.secret_subkeys.iter_mut().find(|s| hex(&s.key) == id) {
            add_signatures(&mut old.signatures, subkey.signatures);
        } else if let Some(old) = target.public_subkeys.iter_mut().find(|s| hex(&s.key) == id) {
            add_signatures(&mut old.signatures, subkey.signatures);
        } else {
            target.public_subkeys.push(subkey);
        }
    }
}

/// Fingerprints of the parts whose secret is here.
fn secrets(key: &SignedSecretKey) -> BTreeSet<String> {
    let primary = key.primary_key.is_here().then(|| hex(&key.primary_key));
    let subkeys = key.secret_subkeys.iter().filter(|s| s.key.is_here());
    primary
        .into_iter()
        .chain(subkeys.map(|s| hex(&s.key)))
        .collect()
}

/// Drops secret subkeys that the primary key did not sign and that we do not
/// have as such. Anyone can put them into a file, where they would make it look
/// like the more complete one, whose secret parts replace ours.
fn drop_unproven(new: &mut SignedSecretKey, old: &SignedSecretKey) {
    let known: BTreeSet<_> = old.secret_subkeys.iter().map(|s| hex(&s.key)).collect();
    let primary = new.primary_key.public_key();
    new.secret_subkeys.retain(|subkey| {
        known.contains(&hex(&subkey.key))
            || subkey.signatures.iter().any(|signature| {
                signature.typ() == Some(SignatureType::SubkeyBinding)
                    && subkey.key.public_key().is_bound(signature, primary)
            })
    });
}

/// A combined key.
pub struct Merged {
    pub key: PublicOrSecret,
    /// Whether the passphrase is now the one of the new file.
    pub new_protection: bool,
}

/// Combines two versions of the same key. Nothing gets lost: secret parts stay,
/// and signatures from both sides are kept.
///
/// All secret parts come from the same side if they are protected, because one
/// key cannot have two passphrases.
pub fn merge(old: PublicOrSecret, new: PublicOrSecret) -> Result<Merged, KeyError> {
    let mut new_protection = false;
    let key = match (old, new) {
        (PublicOrSecret::Secret(mut old), PublicOrSecret::Secret(mut new)) => {
            drop_unproven(&mut new, &old);
            let (ours, theirs) = (secrets(&old), secrets(&new));
            if theirs.is_subset(&ours) || (!has_locked(&old) && !has_locked(&new)) {
                merge_into_secret(&mut old, PublicOrSecret::Secret(new));
                PublicOrSecret::Secret(old)
            } else if ours.is_subset(&theirs) && (!has_locked(&old) || !has_open(&new)) {
                new_protection = !ours.is_empty();
                merge_into_secret(&mut new, PublicOrSecret::Secret(old));
                PublicOrSecret::Secret(new)
            } else {
                return Err(KeyError::MixedProtection);
            }
        }
        (PublicOrSecret::Secret(mut key), other) | (other, PublicOrSecret::Secret(mut key)) => {
            merge_into_secret(&mut key, other);
            PublicOrSecret::Secret(key)
        }
        (PublicOrSecret::Public(mut old), PublicOrSecret::Public(new)) => {
            merge_details(&mut old.details, new.details);
            for subkey in new.public_subkeys {
                let id = hex(&subkey.key);
                match old.public_subkeys.iter_mut().find(|s| hex(&s.key) == id) {
                    Some(old) => add_signatures(&mut old.signatures, subkey.signatures),
                    None => old.public_subkeys.push(subkey),
                }
            }
            PublicOrSecret::Public(old)
        }
    };
    Ok(Merged {
        key,
        new_protection,
    })
}
