//! Public keys from elsewhere, looked at before anything is stored.

use crate::info::{KeyInfo, hex, inspect};
use crate::key::KeyError;
use crate::transfer;
use pgp::composed::{ArmorOptions, PublicOrSecret, SignedPublicKey};

/// A public key that is not stored yet.
#[derive(Debug, Clone)]
pub struct Certificate {
    key: SignedPublicKey,
    fingerprint: String,
    info: Option<KeyInfo>,
}

/// Reads all public keys in a text or binary file. Secret halves are dropped,
/// and parts that cannot be read are left out.
#[must_use]
pub fn read(data: &[u8]) -> Vec<Certificate> {
    let keys = transfer::read(data).keys;
    keys.iter()
        .map(|key| Certificate::new(transfer::to_public(key)))
        .collect()
}

/// The mail address in a name such as `Anna <anna@example.org>`.
pub fn address(user_id: &str) -> Option<&str> {
    let address = match user_id.rsplit_once('<') {
        Some((_, rest)) => rest.strip_suffix('>')?,
        None => user_id,
    };
    let address = address.trim();
    (address.contains('@') && !address.contains(char::is_whitespace)).then_some(address)
}

impl Certificate {
    fn new(key: SignedPublicKey) -> Self {
        Self {
            fingerprint: hex(&key.primary_key),
            info: inspect(&key),
            key,
        }
    }

    /// Fingerprint in upper case hexadecimal digits.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// What the key proves about itself, or `None` if that is nothing. Some
    /// servers leave out the names, and with them the proof.
    pub const fn info(&self) -> Option<&KeyInfo> {
        self.info.as_ref()
    }

    /// Whether a subkey with this fingerprint confirms that it belongs to the
    /// key. Anyone can add the subkeys of others to a key, so the signature by
    /// the subkey itself matters, which only signing subkeys can make.
    pub fn has_subkey(&self, fingerprint: &str) -> bool {
        let mut subkeys = self.info.iter().flat_map(|info| &info.subkeys);
        subkeys.any(|subkey| subkey.signs && !subkey.revoked && subkey.fingerprint == fingerprint)
    }

    /// Keeps only the names with this mail address. Returns `None` when the
    /// key has no such name in use.
    #[must_use]
    pub fn limited_to(&self, wanted: &str) -> Option<Self> {
        let fits = |name: &str| address(name).is_some_and(|a| a.eq_ignore_ascii_case(wanted));
        let names = &self.info.as_ref()?.user_ids;
        if !names.iter().any(|user| !user.revoked && fits(&user.name)) {
            return None;
        }
        let mut key = self.key.clone();
        key.details
            .users
            .retain(|user| fits(&String::from_utf8_lossy(user.id.id())));
        key.details.user_attributes.clear();
        let limited = Self::new(key);
        limited.info.is_some().then_some(limited)
    }

    /// Whether this copy of a key has news for another one, such as a new subkey, a
    /// later end or a revocation. What only the other one has does not count.
    ///
    /// # Errors
    /// Fails when they are different keys.
    pub fn has_news_for(&self, other: &Self) -> Result<bool, KeyError> {
        let copy = |key: &Self| PublicOrSecret::Public(key.key.clone());
        let merged = transfer::merge(copy(other), copy(self))?;
        Ok(inspect(&transfer::to_public(&merged.key)) != other.info)
    }

    /// The key as text.
    ///
    /// # Errors
    /// Fails when the key cannot be written.
    pub fn to_text(&self) -> Result<String, KeyError> {
        Ok(self.key.to_armored_string(ArmorOptions::default())?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{edit, store::KeyStore};
    use km_core::algorithm::PgpProfile;

    #[test]
    fn address_is_found_in_names() {
        assert_eq!(address("Anna <anna@x.org>"), Some("anna@x.org"));
        assert_eq!(address("anna@x.org"), Some("anna@x.org"));
        for name in ["Anna", "Anna <anna>", "a b@x.org", "<a@x.org> Anna"] {
            assert_eq!(address(name), None, "{name}");
        }
    }

    #[test]
    fn only_the_older_copy_gets_news() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::new(dir.path());
        let compatible = PgpProfile::GnupgCompatible;
        let key = store.generate(compatible, "Me", None, None).unwrap();
        let id = key.info.fingerprint;
        let copy = || read(store.export_public(&id).unwrap().as_bytes()).remove(0);
        let old = copy();
        assert!(!old.has_news_for(&old).unwrap());
        store
            .edit(&id, None, |key, secret| {
                edit::add_encryption_subkey(key, secret, None)
            })
            .unwrap();
        let new = copy();
        assert!(new.has_news_for(&old).unwrap());
        assert!(!old.has_news_for(&new).unwrap());
        store
            .revoke(&id, None, edit::Reason::Unspecified, "")
            .unwrap();
        assert!(copy().has_news_for(&new).unwrap());
    }

    #[test]
    fn other_names_are_removed() {
        for profile in [PgpProfile::GnupgCompatible, PgpProfile::default()] {
            let dir = tempfile::tempdir().unwrap();
            let store = KeyStore::new(dir.path());
            let key = store.generate(profile, "A <a@x.org>", None, None).unwrap();
            let id = &key.info.fingerprint;
            let add = |key: &mut _, password: &_| edit::add_user_id(key, password, "B <b@x.org>");
            store.edit(id, None, add).unwrap();
            let text = store.export_public(id).unwrap();
            let all = read(text.as_bytes());
            let [key] = &all[..] else {
                panic!("{}", all.len())
            };
            assert_eq!(key.fingerprint(), id);
            let limited = key.limited_to("B@x.org").unwrap();
            let again = read(limited.to_text().unwrap().as_bytes()).remove(0);
            let names = &again.info().unwrap().user_ids;
            assert_eq!(names.len(), 1);
            assert_eq!(names[0].name, "B <b@x.org>");
            assert!(key.limited_to("c@x.org").is_none());
        }
    }

    #[test]
    fn nonsense_holds_no_key() {
        assert!(read(b"<html><body>Not found</body></html>").is_empty());
        assert!(read(b"").is_empty());
    }
}
