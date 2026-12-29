//! Markers for secret keys that are on a smart card.
//!
//! The stored key says which card holds a part, in the same way as `GnuPG`. So
//! nobody has to ask a card to find out what it is good for.

use crate::edit::SecretHalf;
use crate::info::hex;
use crate::key::KeyError;
use pgp::composed::{SignedPublicKey, SignedPublicSubKey, SignedSecretKey, SignedSecretSubKey};
use pgp::packet::{PublicKey, PublicSubkey, SecretKey, SecretSubkey};
use pgp::types::{KeyDetails, S2kParams, SecretParams, StringToKey};

/// Start of the marker, after the type of the key derivation.
const GNU: &[u8] = b"\0GNU";
const MISSING: u8 = 1;
const ON_CARD: u8 = 2;

/// Number that identifies an OpenPGP card everywhere.
pub type CardId = [u8; 16];

/// A part of a key whose secret is on a card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardPart {
    /// Fingerprint of the primary key or subkey.
    pub fingerprint: String,
    /// The card that holds it.
    pub card: CardId,
}

impl CardPart {
    /// Manufacturer and serial number, as they are printed for the user.
    #[must_use]
    pub fn card_name(&self) -> String {
        card_name(&self.card)
    }
}

/// Manufacturer and serial number of a card, such as `0006:12345678`.
#[must_use]
pub fn card_name(card: &CardId) -> String {
    let maker = u16::from_be_bytes([card[8], card[9]]);
    let serial = u32::from_be_bytes([card[10], card[11], card[12], card[13]]);
    format!("{maker:04X}:{serial:08X}")
}

/// Reads the marker in place of a secret.
fn card_of(params: &SecretParams) -> Option<CardId> {
    let SecretParams::Encrypted(params) = params else {
        return None;
    };
    let (S2kParams::Cfb { s2k, .. } | S2kParams::MalleableCfb { s2k, .. }) =
        params.string_to_key_params()
    else {
        return None;
    };
    let StringToKey::Private { typ: 101, unknown } = s2k else {
        return None;
    };
    // The first byte is a hash algorithm without meaning.
    let marker = unknown.get(1..)?.strip_prefix(&GNU[1..])?;
    match marker {
        [ON_CARD, 16, id @ ..] => id.get(..16)?.try_into().ok(),
        _ => None,
    }
}

/// The parts of a key that are on cards.
pub(crate) fn parts(key: &SignedSecretKey) -> Vec<CardPart> {
    let primary = card_of(key.primary_key.secret_params()).map(|card| CardPart {
        fingerprint: hex(&key.primary_key),
        card,
    });
    let subkeys = key.secret_subkeys.iter().filter_map(|subkey| {
        Some(CardPart {
            fingerprint: hex(&subkey.key),
            card: card_of(subkey.key.secret_params())?,
        })
    });
    primary.into_iter().chain(subkeys).collect()
}

/// Makes the marker for a secret that is on a card, or nowhere.
fn marker(key: &impl KeyDetails, card: Option<&CardId>) -> Result<SecretParams, KeyError> {
    let mut bytes = vec![255, 0, 101];
    bytes.extend_from_slice(GNU);
    match card {
        Some(card) => {
            bytes.extend([ON_CARD, 16]);
            bytes.extend_from_slice(card);
        }
        None => bytes.push(MISSING),
    }
    Ok(SecretParams::from_slice(
        &bytes,
        key.version(),
        key.algorithm(),
        key.public_params(),
    )?)
}

fn mark_primary(key: PublicKey, card: Option<&CardId>) -> Result<SecretKey, KeyError> {
    let params = marker(&key, card)?;
    Ok(SecretKey::new(key, params)?)
}

fn mark_subkey(key: PublicSubkey, card: Option<&CardId>) -> Result<SecretSubkey, KeyError> {
    let params = marker(&key, card)?;
    Ok(SecretSubkey::new(key, params)?)
}

/// Turns a public key into one that can say where its secret parts are.
pub(crate) fn without_secrets(key: SignedPublicKey) -> Result<SignedSecretKey, KeyError> {
    Ok(SignedSecretKey::new(
        mark_primary(key.primary_key, None)?,
        key.details,
        key.public_subkeys,
        Vec::new(),
    ))
}

/// Notes that parts of a key are on a card. A secret that is here stays, unless
/// `replace` is set.
pub(crate) fn mark(
    key: &mut SignedSecretKey,
    card: &CardId,
    parts: &[String],
    replace: bool,
) -> Result<(), KeyError> {
    let wanted = |here: bool, id: &String| parts.contains(id) && (replace || !here);
    if wanted(key.primary_key.is_here(), &hex(&key.primary_key)) {
        key.primary_key = mark_primary(key.primary_key.public_key().clone(), Some(card))?;
    }
    for subkey in &mut key.secret_subkeys {
        if wanted(subkey.key.is_here(), &hex(&subkey.key)) {
            subkey.key = mark_subkey(subkey.key.public_key().clone(), Some(card))?;
        }
    }
    let (marked, public): (Vec<_>, Vec<_>) = std::mem::take(&mut key.public_subkeys)
        .into_iter()
        .partition(|subkey| parts.contains(&hex(&subkey.key)));
    key.public_subkeys = public;
    for SignedPublicSubKey {
        key: subkey,
        signatures,
    } in marked
    {
        let subkey = mark_subkey(subkey, Some(card))?;
        key.secret_subkeys
            .push(SignedSecretSubKey::new(subkey, signatures));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::store::{KeyStore, SecretPart};
    use km_core::algorithm::PgpProfile;

    const CARD: [u8; 16] = [
        0xD2, 0x76, 0, 1, 0x24, 1, 3, 4, 0, 6, 0x12, 0x34, 0x56, 0x78, 0, 0,
    ];

    fn store() -> (tempfile::TempDir, KeyStore, String, String) {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::new(dir.path().join("openpgp"));
        let key = store.generate(
            PgpProfile::GnupgCompatible,
            "Me <me@example.org>",
            None,
            None,
        );
        let info = key.unwrap().info;
        let subkey = info.subkeys[0].fingerprint.clone();
        (dir, store, info.fingerprint, subkey)
    }

    #[test]
    fn moved_subkey_is_only_on_the_card() {
        let (_dir, store, key, subkey) = store();
        let entry = store
            .move_to_card(&key, &CARD, std::slice::from_ref(&subkey))
            .unwrap();
        assert_eq!(entry, store.find(&key).unwrap());
        assert_eq!(entry.on_card[0].fingerprint, subkey);
        assert_eq!(entry.on_card[0].card_name(), "0006:12345678");
        assert_eq!(entry.secret, SecretPart::Unencrypted);
        assert!(store.secret_part(&key, &subkey).is_err());
        assert!(store.secret_part(&key, &key).is_ok());
    }

    #[test]
    fn linking_a_card_keeps_a_secret_that_is_here() {
        let (_dir, store, key, subkey) = store();
        let entry = store
            .link_card(&key, &CARD, std::slice::from_ref(&subkey))
            .unwrap();
        assert_eq!(entry.on_card, [] as [super::CardPart; 0]);
        assert!(store.secret_part(&key, &subkey).is_ok());
    }

    #[test]
    fn public_key_can_say_that_its_secret_is_on_a_card() {
        let (_dir, store, key, subkey) = store();
        let public = store.export_public(&key).unwrap();
        store.delete(&key).unwrap();
        store.import(public.as_bytes()).unwrap();
        let entry = store
            .link_card(&key, &CARD, std::slice::from_ref(&subkey))
            .unwrap();
        assert_eq!(entry.on_card.len(), 1);
        assert_eq!(entry.secret, SecretPart::Missing);
        assert_eq!(store.export_public(&key).unwrap(), public);
        // An update of the public key does not lose the card.
        store.import(public.as_bytes()).unwrap();
        assert_eq!(store.find(&key).unwrap(), entry);
    }
}
