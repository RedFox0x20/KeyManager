//! Changes to keys one owns.
//!
//! A key describes itself through signatures. Every change replaces the newest
//! of them with a new one that keeps everything else it said.

use crate::elgamal;
use crate::info::{Seconds, direct_signature, hex, inspect, now, subkey_signature, user_signature};
use crate::key::{KeyError, check_user_id};
use pgp::armor::{self, BlockType};
use pgp::composed::{
    ArmorOptions, KeyType, PlainSessionKey, SignedKeyDetails, SignedPublicKey, SignedSecretKey,
    SignedSecretSubKey,
};
use pgp::crypto::ecc_curve::ECCCurve;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::packet::{
    KeyFlags, Packet, PubKeyInner, PublicSubkey, RevocationCode, SecretKey, SecretSubkey,
    Signature, SignatureConfig, SignatureType, Subpacket, SubpacketData, UserId,
};
use pgp::types::{
    DecryptionKey, EskType, ExpirationDuration, KeyDetails, KeyVersion, PacketHeaderVersion,
    Password, PkeskBytes, S2kParams, SecretParams, StringToKey, Tag, Timestamp,
};
use secrecy::{ExposeSecret, SecretString};
use std::time::Duration;

/// Why a key is withdrawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Reason {
    /// Nothing is said about the reason.
    #[default]
    Unspecified,
    /// Another key takes its place.
    Superseded,
    /// Someone else may have the key. Old signatures become doubtful too.
    Compromised,
    /// The key is no longer needed.
    Retired,
}

impl From<Reason> for RevocationCode {
    fn from(reason: Reason) -> Self {
        match reason {
            Reason::Unspecified => Self::NoReason,
            Reason::Superseded => Self::KeySuperseded,
            Reason::Compromised => Self::KeyCompromised,
            Reason::Retired => Self::KeyRetired,
        }
    }
}

/// The primary key or a subkey, with its secret half.
pub(crate) trait SecretHalf {
    fn params(&self) -> &SecretParams;
    fn opens_with(&self, password: &Password) -> bool;

    /// Opens an encrypted session key. All failures look the same.
    fn open_session_key(
        &self,
        password: &Password,
        values: &PkeskBytes,
        kind: EskType,
    ) -> Option<PlainSessionKey>;

    /// Whether the secret is really here. `GnuPG` leaves a marker in its place
    /// when it is on a smart card or was left out on purpose.
    fn is_here(&self) -> bool {
        let SecretParams::Encrypted(params) = self.params() else {
            return true;
        };
        !matches!(
            params.string_to_key_params(),
            S2kParams::Cfb { s2k, .. }
            | S2kParams::MalleableCfb { s2k, .. }
            | S2kParams::Aead { s2k, .. } if matches!(s2k, StringToKey::Private { .. })
        )
    }

    fn unlock_with(&self, passphrase: Option<&SecretString>) -> Result<Password, KeyError> {
        if !self.is_here() {
            return Err(KeyError::Elsewhere);
        }
        let password = match passphrase {
            _ if !self.params().is_encrypted() => Password::empty(),
            Some(passphrase) => Password::from(passphrase.expose_secret()),
            None => return Err(KeyError::PassphraseNeeded),
        };
        if self.opens_with(&password) {
            Ok(password)
        } else {
            Err(KeyError::WrongPassphrase)
        }
    }
}

impl SecretHalf for SecretKey {
    fn params(&self) -> &SecretParams {
        self.secret_params()
    }

    fn opens_with(&self, password: &Password) -> bool {
        matches!(self.unlock(password, |_, _| Ok(())), Ok(Ok(())))
    }

    fn open_session_key(
        &self,
        password: &Password,
        values: &PkeskBytes,
        kind: EskType,
    ) -> Option<PlainSessionKey> {
        if matches!(values, PkeskBytes::Elgamal { .. }) {
            let open = |public: &_, secret: &_| Ok(elgamal::open(public, secret, values, kind));
            return self.unlock(password, open).ok()?.ok()?;
        }
        self.decrypt(password, values, kind).ok()?.ok()
    }
}

impl SecretHalf for SecretSubkey {
    fn params(&self) -> &SecretParams {
        self.secret_params()
    }

    fn opens_with(&self, password: &Password) -> bool {
        matches!(self.unlock(password, |_, _| Ok(())), Ok(Ok(())))
    }

    fn open_session_key(
        &self,
        password: &Password,
        values: &PkeskBytes,
        kind: EskType,
    ) -> Option<PlainSessionKey> {
        if matches!(values, PkeskBytes::Elgamal { .. }) {
            let open = |public: &_, secret: &_| Ok(elgamal::open(public, secret, values, kind));
            return self.unlock(password, open).ok()?.ok()?;
        }
        self.decrypt(password, values, kind).ok()?.ok()
    }
}

/// The parts whose secret is here, the primary key first.
pub(crate) fn secret_halves(key: &SignedSecretKey) -> impl Iterator<Item = &dyn SecretHalf> {
    let primary: &SecretKey = &key.primary_key;
    let subkeys = key
        .secret_subkeys
        .iter()
        .map(|s| -> &dyn SecretHalf { &s.key });
    std::iter::once(primary as &dyn SecretHalf)
        .chain(subkeys)
        .filter(|half| half.is_here())
}

/// Whether a secret part is here that needs a passphrase.
pub(crate) fn has_locked(key: &SignedSecretKey) -> bool {
    secret_halves(key).any(|half| half.params().is_encrypted())
}

/// Whether a secret part is here that anyone can read.
pub(crate) fn has_open(key: &SignedSecretKey) -> bool {
    secret_halves(key).any(|half| !half.params().is_encrypted())
}

/// The primary key or a subkey, with its secret half.
#[derive(Debug, Clone)]
pub enum SecretPacket {
    /// The primary key.
    Primary(SecretKey),
    /// A subkey.
    Subkey(SecretSubkey),
}

/// Finds a part by its fingerprint, if its secret is here.
pub(crate) fn secret_packet(key: &SignedSecretKey, part: &str) -> Option<SecretPacket> {
    let primary: &SecretKey = &key.primary_key;
    if primary.is_here() && hex(primary) == part {
        return Some(SecretPacket::Primary(primary.clone()));
    }
    key.secret_subkeys
        .iter()
        .find(|subkey| subkey.key.is_here() && hex(&subkey.key) == part)
        .map(|subkey| SecretPacket::Subkey(subkey.key.clone()))
}

/// Checks the passphrase and turns it into the form the library needs.
///
/// If only some parts have a passphrase, it is checked with one of those. The
/// library ignores it for the others.
///
/// # Errors
/// Fails when a passphrase is missing or wrong, or no secret part is here.
pub fn unlock(
    key: &SignedSecretKey,
    passphrase: Option<&SecretString>,
) -> Result<Password, KeyError> {
    secret_halves(key)
        .find(|half| half.params().is_encrypted())
        .or_else(|| secret_halves(key).next())
        .ok_or(KeyError::Elsewhere)?
        .unlock_with(passphrase)
}

/// Like [`unlock`], for changes that only the primary key can make.
///
/// # Errors
/// Also fails when only the subkeys are here.
pub fn unlock_primary(
    key: &SignedSecretKey,
    passphrase: Option<&SecretString>,
) -> Result<Password, KeyError> {
    let primary: &SecretKey = &key.primary_key;
    primary.unlock_with(passphrase)
}

/// Changes, adds or removes the passphrase of a key and all its subkeys.
///
/// # Errors
/// Fails when the old passphrase is wrong or the new one is empty.
pub fn change_passphrase(
    key: &mut SignedSecretKey,
    old: Option<&SecretString>,
    new: Option<&SecretString>,
) -> Result<(), KeyError> {
    if new.is_some_and(|new| new.expose_secret().is_empty()) {
        return Err(KeyError::EmptyPassphrase);
    }
    let old = unlock(key, old)?;
    let new = new.map(|new| Password::from(new.expose_secret()));
    let mut rng = rand::rng();
    // The two key types share no trait with these functions.
    macro_rules! change {
        ($key:expr) => {
            if $key.is_here() {
                if $key.secret_params().is_encrypted() {
                    $key.remove_password(&old)
                        .map_err(|_| KeyError::WrongPassphrase)?;
                }
                if let Some(new) = &new {
                    $key.set_password(&mut rng, new)?;
                }
            }
        };
    }
    change!(key.primary_key);
    for subkey in &mut key.secret_subkeys {
        change!(subkey.key);
    }
    Ok(())
}

/// Time for a signature that has to count as newer than `previous`.
fn time_after(previous: Option<&Signature>) -> Timestamp {
    let previous = previous.and_then(Signature::created);
    let earliest = previous.map_or(0, |time| time.as_secs().saturating_add(1));
    Timestamp::from_secs(Timestamp::now().as_secs().max(earliest))
}

fn new_config(
    signer: &SecretKey,
    kind: SignatureType,
    time: Timestamp,
) -> Result<SignatureConfig, KeyError> {
    let mut config = SignatureConfig::from_key(&mut rand::rng(), signer, kind)?;
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(time))?,
        Subpacket::regular(SubpacketData::IssuerFingerprint(signer.fingerprint()))?,
    ];
    if signer.version() <= KeyVersion::V4 {
        let issuer = SubpacketData::IssuerKeyId(signer.legacy_key_id());
        config.unhashed_subpackets = vec![Subpacket::regular(issuer)?];
    }
    Ok(config)
}

/// Prepares a signature that says the same as `previous`, apart from the time
/// and whatever `keep` drops.
fn renewed(
    signer: &SecretKey,
    previous: &Signature,
    keep: impl Fn(&SubpacketData) -> bool,
) -> Result<SignatureConfig, KeyError> {
    let kind = previous.typ().unwrap_or(SignatureType::Key);
    let mut config = new_config(signer, kind, time_after(Some(previous)))?;
    let old = previous.config().into_iter();
    config.hashed_subpackets.extend(
        old.flat_map(|old| {
            // Anyone can change the unhashed part. Only the consent of a
            // signing subkey is taken from there: it proves itself.
            let consent = old
                .unhashed_subpackets()
                .filter(|subpacket| matches!(subpacket.data, SubpacketData::EmbeddedSignature(_)));
            old.hashed_subpackets().chain(consent)
        })
        .filter(|subpacket| {
            !matches!(
                subpacket.data,
                SubpacketData::SignatureCreationTime(_)
                    | SubpacketData::SignatureExpirationTime(_)
                    | SubpacketData::IssuerFingerprint(_)
                    | SubpacketData::IssuerKeyId(_)
            ) && keep(&subpacket.data)
        })
        .cloned(),
    );
    Ok(config)
}

fn lifetime(created: Timestamp, expires: Seconds) -> Result<ExpirationDuration, KeyError> {
    let seconds = expires
        .checked_sub(created.as_secs().into())
        .filter(|_| expires > now())
        .ok_or(KeyError::InvalidExpiry)?;
    ExpirationDuration::try_from(Duration::from_secs(seconds)).map_err(|_| KeyError::InvalidExpiry)
}

fn with_expiry(
    signer: &SecretKey,
    previous: &Signature,
    created: Timestamp,
    expires: Option<Seconds>,
) -> Result<SignatureConfig, KeyError> {
    let mut config = renewed(signer, previous, |data| {
        !matches!(data, SubpacketData::KeyExpirationTime(_))
    })?;
    if let Some(expires) = expires {
        let data = SubpacketData::KeyExpirationTime(lifetime(created, expires)?);
        config.hashed_subpackets.push(Subpacket::regular(data)?);
    }
    Ok(config)
}

fn replace(signatures: &mut Vec<Signature>, old: &Signature, new: Signature) {
    signatures.retain(|signature| signature != old);
    signatures.push(new);
}

fn ensure_not_revoked(key: &SignedSecretKey) -> Result<(), KeyError> {
    let info = inspect(&key.to_public_key());
    if info.is_some_and(|info| info.revoked.is_some()) {
        return Err(KeyError::Revoked);
    }
    Ok(())
}

/// Sets when the key expires; `None` means never.
///
/// Subkeys that had an expiry date of their own get the new one.
///
/// # Errors
/// Fails when the key is revoked or the date is not in the future.
pub fn set_expiry(
    key: &mut SignedSecretKey,
    password: &Password,
    expires: Option<Seconds>,
) -> Result<(), KeyError> {
    ensure_not_revoked(key)?;
    let signer = &key.primary_key;
    let primary = signer.public_key();
    let created = primary.created_at();

    let direct = &mut key.details.direct_signatures;
    if let Some(old) = direct_signature(primary, direct).cloned() {
        let new = with_expiry(signer, &old, created, expires)?;
        replace(direct, &old, new.sign_key(signer, password, primary)?);
    }
    // Version 6 keys state this only in the direct signature.
    if primary.version() != KeyVersion::V6 {
        for user in &mut key.details.users {
            let Some((old, false)) = user_signature(primary, user) else {
                continue;
            };
            let old = old.clone();
            let new = with_expiry(signer, &old, created, expires)?.sign_certification(
                signer,
                primary,
                password,
                Tag::UserId,
                &user.id,
            )?;
            replace(&mut user.signatures, &old, new);
        }
    }
    let here = key.secret_subkeys.iter_mut();
    let here = here.map(|subkey| (subkey.key.public_key(), &mut subkey.signatures));
    let elsewhere = key.public_subkeys.iter_mut();
    let elsewhere = elsewhere.map(|subkey| (&subkey.key, &mut subkey.signatures));
    for (public, signatures) in here.chain(elsewhere) {
        let Some((old, false)) = subkey_signature(primary, public, signatures) else {
            continue;
        };
        if old
            .key_expiration_time()
            .and_then(pgp::types::ExpirationDuration::as_secs)
            .is_none()
        {
            continue;
        }
        let old = old.clone();
        let new = with_expiry(signer, &old, public.created_at(), expires)?
            .sign_subkey_binding(signer, primary, password, public)?;
        replace(signatures, &old, new);
    }
    Ok(())
}

/// Adds a name to the key.
///
/// # Errors
/// Fails when the name is unusable or already present.
pub fn add_user_id(
    key: &mut SignedSecretKey,
    password: &Password,
    name: &str,
) -> Result<(), KeyError> {
    check_user_id(name)?;
    ensure_not_revoked(key)?;
    let signer = &key.primary_key;
    let primary = signer.public_key();
    let users = &mut key.details.users;
    let existing = users
        .iter()
        .position(|user| user.id.id() == name.as_bytes());
    if let Some(index) = existing
        && matches!(user_signature(primary, &users[index]), Some((_, false)))
    {
        return Err(KeyError::InvalidUserId("the key already has it"));
    }

    // Older keys repeat their preferences with every name.
    let template = users
        .iter()
        .filter_map(|user| user_signature(primary, user))
        .find(|(_, revoked)| !revoked)
        .map(|(signature, _)| signature.clone());
    let mut config = match &template {
        Some(template) if primary.version() != KeyVersion::V6 => {
            renewed(signer, template, |data| {
                !matches!(data, SubpacketData::IsPrimary(_))
            })?
        }
        _ => new_config(signer, SignatureType::CertPositive, time_after(None))?,
    };
    config.typ = SignatureType::CertPositive;
    // A revoked name comes back only with a signature newer than that. Nothing
    // else matters here, least of all the time of the template.
    let previous = existing.and_then(|index| crate::info::newest(&users[index].signatures));
    let time = SubpacketData::SignatureCreationTime(time_after(previous));
    config.hashed_subpackets[0] = Subpacket::regular(time)?;
    let id = UserId::from_str(PacketHeaderVersion::default(), name)?;
    let signature = config.sign_certification(signer, primary, password, Tag::UserId, &id)?;
    match existing {
        Some(index) => users[index].signatures.push(signature),
        None => users.push(id.into_signed(signature)),
    }
    Ok(())
}

/// Withdraws a name. It stays visible, so that others learn about it.
///
/// # Errors
/// Fails when the key does not have the name, or no other one.
pub fn revoke_user_id(
    key: &mut SignedSecretKey,
    password: &Password,
    name: &str,
) -> Result<(), KeyError> {
    ensure_not_revoked(key)?;
    let signer = &key.primary_key;
    let primary = signer.public_key();
    let valid: Vec<_> = key
        .details
        .users
        .iter()
        .enumerate()
        .filter(|(_, user)| matches!(user_signature(primary, user), Some((_, false))))
        .map(|(index, user)| (index, user.id.id() == name.as_bytes()))
        .collect();
    let Some(&(index, _)) = valid.iter().find(|(_, matches)| *matches) else {
        return Err(KeyError::NoSuchUserId(name.to_owned()));
    };
    if valid.len() == 1 {
        return Err(KeyError::LastUserId);
    }
    let user = &mut key.details.users[index];
    let time = time_after(crate::info::newest(&user.signatures));
    let mut config = new_config(signer, SignatureType::CertRevocation, time)?;
    let reason = SubpacketData::RevocationReason(RevocationCode::CertUserIdInvalid, "".into());
    config.hashed_subpackets.push(Subpacket::regular(reason)?);
    let signature = config.sign_certification(signer, primary, password, Tag::UserId, &user.id)?;
    user.signatures.push(signature);
    Ok(())
}

/// Encryption algorithm that belongs to a signing algorithm.
fn encryption_type(primary: &impl KeyDetails) -> KeyType {
    use PublicKeyAlgorithm as A;
    match primary.algorithm() {
        A::MlDsa87Ed448 | A::SlhDsaShake256s => KeyType::MlKem1024X448,
        // Older software can read messages to version 4 keys only this way.
        _ if primary.version() == KeyVersion::V4 => KeyType::ECDH(ECCCurve::Curve25519Legacy),
        _ => KeyType::MlKem768X25519,
    }
}

/// Adds a new encryption subkey, which others will use from then on.
///
/// The old ones stay, because they are needed to read older messages.
///
/// # Errors
/// Fails when the key is revoked.
pub fn add_encryption_subkey(
    key: &mut SignedSecretKey,
    password: &Password,
    expires: Option<Seconds>,
) -> Result<(), KeyError> {
    let mut flags = KeyFlags::default();
    flags.set_encrypt_comms(true);
    flags.set_encrypt_storage(true);
    let kind = encryption_type(&key.primary_key);
    add_subkey(key, password, &kind, flags, expires)
}

/// Adds a subkey that logs in over SSH. It is always a classical one, because
/// SSH has other hybrid algorithms than OpenPGP.
///
/// # Errors
/// Fails when the key is revoked.
pub fn add_login_subkey(
    key: &mut SignedSecretKey,
    password: &Password,
    expires: Option<Seconds>,
) -> Result<(), KeyError> {
    let mut flags = KeyFlags::default();
    flags.set_authentication(true);
    let kind = if key.primary_key.version() == KeyVersion::V4 {
        KeyType::Ed25519Legacy
    } else {
        KeyType::Ed25519
    };
    add_subkey(key, password, &kind, flags, expires)
}

fn add_subkey(
    key: &mut SignedSecretKey,
    password: &Password,
    kind: &KeyType,
    flags: KeyFlags,
    expires: Option<Seconds>,
) -> Result<(), KeyError> {
    ensure_not_revoked(key)?;
    let mut rng = rand::rng();
    let signer = &key.primary_key;
    let primary = signer.public_key();
    let (public, secret) = kind.generate(&mut rng)?;
    // Others prefer the newest subkey, so it must not share a time with one.
    let here = key.secret_subkeys.iter().map(|s| s.key.created_at());
    let elsewhere = key.public_subkeys.iter().map(|s| s.key.created_at());
    let latest = here.chain(elsewhere).map(Timestamp::as_secs);
    let created = latest.max().map_or(0, |time| time.saturating_add(1));
    let created = Timestamp::from_secs(created.max(Timestamp::now().as_secs()));
    let public = PubKeyInner::new(primary.version(), kind.to_alg(), created, None, public)?;
    let mut subkey = SecretSubkey::new(PublicSubkey::from_inner(public)?, secret)?;

    let mut config = new_config(signer, SignatureType::SubkeyBinding, created)?;
    let flags = Subpacket::regular(SubpacketData::KeyFlags(flags))?;
    config.hashed_subpackets.push(flags);
    if let Some(expires) = expires {
        let data = SubpacketData::KeyExpirationTime(lifetime(created, expires)?);
        config.hashed_subpackets.push(Subpacket::regular(data)?);
    }
    let binding = config.sign_subkey_binding(signer, primary, password, subkey.public_key())?;
    if signer.secret_params().is_encrypted() {
        subkey.set_password(&mut rng, password)?;
    }
    key.secret_subkeys
        .push(SignedSecretSubKey::new(subkey, vec![binding]));
    Ok(())
}

/// Creates a revocation without applying it.
///
/// # Errors
/// Fails when signing fails.
pub fn revocation(
    key: &SignedSecretKey,
    password: &Password,
    reason: Reason,
    explanation: &str,
) -> Result<Signature, KeyError> {
    let signer: &SecretKey = &key.primary_key;
    let mut config = new_config(signer, SignatureType::KeyRevocation, time_after(None))?;
    let reason = SubpacketData::RevocationReason(reason.into(), explanation.to_owned().into());
    config.hashed_subpackets.push(Subpacket::regular(reason)?);
    Ok(config.sign_key(signer, password, signer.public_key())?)
}

/// Withdraws the key for good.
///
/// # Errors
/// Fails when signing fails.
pub fn revoke(
    key: &mut SignedSecretKey,
    password: &Password,
    reason: Reason,
    explanation: &str,
) -> Result<(), KeyError> {
    let revocation = revocation(key, password, reason, explanation)?;
    key.details.revocation_signatures.push(revocation);
    Ok(())
}

/// Turns a revocation into a file that can be kept for emergencies.
///
/// # Errors
/// Fails when the key format is unsupported.
pub fn revocation_certificate(
    key: &SignedSecretKey,
    revocation: Signature,
) -> Result<String, KeyError> {
    let primary = key.primary_key.public_key();
    let mut text = Vec::new();
    if primary.version() == KeyVersion::V6 {
        // The current standard wants the primary key in the same file.
        let details = SignedKeyDetails::new(vec![revocation], vec![], vec![], vec![]);
        SignedPublicKey::new(primary.clone(), details, vec![])
            .to_armored_writer(&mut text, ArmorOptions::default())?;
    } else {
        let packet = Packet::from(revocation);
        armor::write(&packet, BlockType::PublicKey, &mut text, None, true)?;
    }
    Ok(String::from_utf8_lossy(&text).into_owned())
}
