//! What a key claims about itself, as far as its own signatures prove it.
//!
//! A key file can contain anything. Only names, dates and subkeys that carry a
//! valid signature by the key itself are reported.

use km_core::algorithm::Strength;
use km_core::outdated::Outdated;
use pgp::composed::{SignedPublicKey, SignedPublicSubKey};
use pgp::crypto::ecc_curve::ECCCurve;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::packet::{
    KeyFlags, PublicKey, RevocationCode, Signature, SignatureConfig, SignatureType, Subpacket,
    SubpacketData, SubpacketType,
};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, KeyVersion, PublicParams, SignedUser, Tag, Timestamp};

/// Curves that few OpenPGP programs know.
const RARE_CURVES: [&str; 2] = ["secp256k1", "brainpoolP512r1"];

/// Remarks on signatures that this program understands, or may ignore although
/// the signer marked them as critical. `GnuPG` accepts the same.
const KNOWN_REMARKS: [&[u8]; 1] = [b"preferred-email-encoding@pgp.com"];

/// Seconds since 1970.
pub type Seconds = u64;

/// Description of a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    /// Fingerprint in upper case hexadecimal digits.
    pub fingerprint: String,
    /// Version of the OpenPGP key format: 4 for GnuPG, 6 for the current one.
    pub version: u8,
    /// Algorithm of the primary key.
    pub algorithm: String,
    /// Number of that algorithm in the OpenPGP standard.
    pub algorithm_number: u8,
    /// Size of the primary key as programs state it, if there is a usual one.
    pub bits: Option<u32>,
    /// Whether the primary key makes signatures, and not only certifies.
    pub signs: bool,
    /// Weakest algorithm for signing and encrypting, or `None` when one is
    /// unknown.
    pub strength: Option<Strength>,
    /// Creation time.
    pub created: Seconds,
    /// Time after which the key must not be used.
    pub expires: Option<Seconds>,
    /// Why the key was revoked, if it was.
    pub revoked: Option<String>,
    /// Who else claims to have revoked the key, if the owner allowed that person
    /// to do so. Only a hint, because nobody checked that signature.
    pub revoked_by: Option<String>,
    /// Names, with the primary one first.
    pub user_ids: Vec<UserIdInfo>,
    /// Subkeys, in the order of the file.
    pub subkeys: Vec<SubkeyInfo>,
}

/// A name on a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserIdInfo {
    /// The name, usually `Name <address>`.
    pub name: String,
    /// Whether the owner withdrew it.
    pub revoked: bool,
}

/// A subkey.
#[derive(Debug, Clone, PartialEq, Eq)]
// A key can have any combination of these uses, revoked or not, so there is no
// state that a check could forget.
#[expect(clippy::struct_excessive_bools, reason = "independent facts")]
pub struct SubkeyInfo {
    /// Fingerprint in upper case hexadecimal digits.
    pub fingerprint: String,
    /// Algorithm name.
    pub algorithm: String,
    /// Number of the algorithm in the OpenPGP standard.
    pub algorithm_number: u8,
    /// Size of the key as programs state it, if there is a usual one.
    pub bits: Option<u32>,
    /// Resistance to quantum computers, or `None` for an unknown algorithm.
    pub strength: Option<Strength>,
    /// Creation time.
    pub created: Seconds,
    /// Time after which the subkey must not be used.
    pub expires: Option<Seconds>,
    /// Whether the owner withdrew it.
    pub revoked: bool,
    /// Whether messages can be encrypted to it.
    pub encrypts: bool,
    /// Whether it makes signatures.
    pub signs: bool,
    /// Whether it proves who someone is, such as when logging in over SSH.
    pub authenticates: bool,
}

/// Whether a key can be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Usable.
    Valid,
    /// The expiry date has passed.
    Expired,
    /// The owner withdrew the key.
    Revoked,
}

impl KeyInfo {
    /// Whether the key can be used at the given time.
    #[must_use]
    pub fn status(&self, now: Seconds) -> Status {
        if self.revoked.is_some() {
            Status::Revoked
        } else if self.expires.is_some_and(|time| time <= now) {
            Status::Expired
        } else {
            Status::Valid
        }
    }

    /// What is outdated about the parts that are in use. Subkeys that only open
    /// old messages do not count.
    #[must_use]
    pub fn outdated(&self, now: Seconds) -> Vec<Outdated> {
        let subkeys = self.subkeys.iter();
        let subkeys = subkeys.filter(|s| !s.revoked && s.expires.is_none_or(|end| end > now));
        let primary = outdated(self.algorithm_number, self.bits, curve(&self.algorithm));
        let subkeys = subkeys.filter_map(SubkeyInfo::outdated);
        distinct(primary.into_iter().chain(subkeys))
    }

    /// What is outdated about the parts with these fingerprints.
    #[must_use]
    pub fn outdated_parts(&self, parts: &[String]) -> Vec<Outdated> {
        let primary = parts.contains(&self.fingerprint);
        let primary = primary
            .then(|| outdated(self.algorithm_number, self.bits, curve(&self.algorithm)))
            .flatten();
        let subkeys = self.subkeys.iter();
        let subkeys = subkeys.filter(|subkey| parts.contains(&subkey.fingerprint));
        distinct(
            primary
                .into_iter()
                .chain(subkeys.filter_map(SubkeyInfo::outdated)),
        )
    }

    /// Whether the primary key itself should be replaced, and not only a subkey.
    #[must_use]
    pub fn has_outdated_primary(&self) -> bool {
        outdated(self.algorithm_number, self.bits, curve(&self.algorithm)).is_some()
    }

    /// The main name on the key.
    #[must_use]
    pub fn name(&self) -> &str {
        self.user_ids.first().map_or("(no name)", |user| &user.name)
    }
}

impl SubkeyInfo {
    fn outdated(&self) -> Option<Outdated> {
        outdated(self.algorithm_number, self.bits, curve(&self.algorithm))
    }
}

/// The curve in the name of an algorithm.
fn curve(algorithm: &str) -> Option<&str> {
    algorithm.rsplit(' ').next()
}

/// Tells whether an algorithm is outdated. `algorithm` is its number in the
/// OpenPGP standard.
pub(crate) fn outdated(algorithm: u8, bits: Option<u32>, curve: Option<&str>) -> Option<Outdated> {
    use PublicKeyAlgorithm as A;
    match algorithm.into() {
        A::RSA | A::RSAEncrypt | A::RSASign => Outdated::rsa(bits?.try_into().ok()?),
        A::DSA => Some(Outdated::dsa()),
        A::Elgamal | A::ElgamalEncrypt => Some(Outdated::elgamal()),
        A::ECDSA | A::ECDH => {
            let is_rare = |name: &&str| RARE_CURVES.contains(name);
            curve.filter(is_rare).map(Outdated::rare_curve)
        }
        _ => None,
    }
}

/// Each warning once.
pub(crate) fn distinct(found: impl Iterator<Item = Outdated>) -> Vec<Outdated> {
    let mut list = Vec::new();
    for outdated in found {
        if !list.contains(&outdated) {
            list.push(outdated);
        }
    }
    list
}

/// Whether messages for a key with this algorithm would be encrypted in a way
/// that is no longer secure.
#[must_use]
pub fn is_elgamal(algorithm: u8) -> bool {
    use PublicKeyAlgorithm as A;
    matches!(algorithm.into(), A::Elgamal | A::ElgamalEncrypt)
}

/// The current time.
#[must_use]
pub fn now() -> Seconds {
    Timestamp::now().as_secs().into()
}

pub(crate) fn hex(key: &impl KeyDetails) -> String {
    format!("{:X}", key.fingerprint())
}

/// Key ID of a fingerprint: its end for version 4, its start for version 6.
#[must_use]
pub fn key_id(fingerprint: &str) -> &str {
    let part = match fingerprint.len() {
        40 => fingerprint.get(24..),
        64 => fingerprint.get(..16),
        _ => None,
    };
    part.unwrap_or(fingerprint)
}

fn rsa_size(params: &PublicParams) -> Option<u32> {
    match params {
        // The modulus comes first, and starts with its length in bits.
        PublicParams::RSA(rsa) => match rsa.to_bytes().ok()?[..] {
            [high, low, ..] => Some(u32::from(u16::from_be_bytes([high, low]))),
            _ => None,
        },
        _ => None,
    }
}

fn bits(key: &impl KeyDetails) -> Option<u32> {
    use PublicKeyAlgorithm as A;
    let curve = match key.public_params() {
        PublicParams::ECDH(params) => params.curve_params.curve(),
        PublicParams::ECDSA(params) => params.curve(),
        params => {
            return match key.algorithm() {
                A::EdDSALegacy | A::Ed25519 | A::X25519 => Some(255),
                A::Ed448 | A::X448 => Some(448),
                _ => rsa_size(params),
            };
        }
    };
    Some(curve.nbits().into())
}

const fn strength(algorithm: PublicKeyAlgorithm) -> Option<Strength> {
    use PublicKeyAlgorithm as A;
    match algorithm {
        A::MlDsa65Ed25519 | A::MlDsa87Ed448 | A::MlKem768X25519 | A::MlKem1024X448 => {
            Some(Strength::Hybrid)
        }
        A::SlhDsaShake128s | A::SlhDsaShake128f | A::SlhDsaShake256s => Some(Strength::PostQuantum),
        A::RSA
        | A::RSAEncrypt
        | A::RSASign
        | A::ElgamalEncrypt
        | A::Elgamal
        | A::DSA
        | A::ECDH
        | A::ECDSA
        | A::EdDSALegacy
        | A::X25519
        | A::X448
        | A::Ed25519
        | A::Ed448 => Some(Strength::Classical),
        _ => None,
    }
}

fn algorithm_name(key: &impl KeyDetails) -> String {
    use PublicKeyAlgorithm as A;
    let name = match key.algorithm() {
        A::MlDsa65Ed25519 => "ML-DSA-65 + Ed25519",
        A::MlDsa87Ed448 => "ML-DSA-87 + Ed448",
        A::MlKem768X25519 => "ML-KEM-768 + X25519",
        A::MlKem1024X448 => "ML-KEM-1024 + X448",
        A::SlhDsaShake128s => "SLH-DSA-128s",
        A::SlhDsaShake128f => "SLH-DSA-128f",
        A::SlhDsaShake256s => "SLH-DSA-256s",
        A::RSA | A::RSAEncrypt | A::RSASign => "RSA",
        A::ElgamalEncrypt | A::Elgamal => "Elgamal",
        A::EdDSALegacy | A::Ed25519 => "Ed25519",
        A::ECDH => match key.public_params() {
            PublicParams::ECDH(params) => match params.curve_params.curve() {
                ECCCurve::Curve25519Legacy => "X25519",
                curve => return format!("ECDH {}", curve.name()),
            },
            _ => "ECDH",
        },
        A::ECDSA => match key.public_params() {
            PublicParams::ECDSA(params) => return format!("ECDSA {}", params.curve().name()),
            _ => "ECDSA",
        },
        other => return format!("{other:?}"),
    };
    name.to_owned()
}

/// Returns the newest of the given signatures.
pub(crate) fn newest<'a>(
    signatures: impl IntoIterator<Item = &'a Signature>,
) -> Option<&'a Signature> {
    signatures
        .into_iter()
        .max_by_key(|signature| signature.created().map(Timestamp::as_secs))
}

/// What a signature says about itself, as far as it protects that from changes.
pub(crate) fn protected_parts(signature: &Signature) -> impl Iterator<Item = &Subpacket> {
    let config = signature.config().into_iter();
    config.flat_map(SignatureConfig::hashed_subpackets)
}

/// Whether a signature has a condition that this program does not know. Its maker
/// wants it to be refused then, whatever else it says.
pub(crate) fn has_unknown_condition(signature: &Signature) -> bool {
    protected_parts(signature).any(|part| {
        part.is_critical
            && match (&part.data, part.typ()) {
                (SubpacketData::Notation(remark), _) => {
                    !KNOWN_REMARKS.contains(&remark.name.as_ref())
                }
                (_, SubpacketType::Other(_) | SubpacketType::Experimental(_)) => true,
                _ => false,
            }
    })
}

/// Whether the signature itself is still in force.
fn in_force(signature: &Signature) -> bool {
    if has_unknown_condition(signature) {
        return false;
    }
    let lifetime = signature.signature_expiration_time();
    match (
        signature.created(),
        lifetime.and_then(pgp::types::ExpirationDuration::as_secs),
    ) {
        (Some(created), Some(lifetime)) => {
            u64::from(created.as_secs()) + u64::from(lifetime) > now()
        }
        (Some(_), None) => true,
        (None, _) => false,
    }
}

/// Newest signature with which the key describes itself directly.
pub(crate) fn direct_signature<'a>(
    primary: &PublicKey,
    signatures: &'a [Signature],
) -> Option<&'a Signature> {
    newest(signatures.iter().filter(|s| {
        s.typ() == Some(SignatureType::Key) && in_force(s) && s.verify_key(primary).is_ok()
    }))
}

/// Newest signature with which the key confirms a name, and whether the name
/// was revoked afterwards.
pub(crate) fn user_signature<'a>(
    primary: &PublicKey,
    user: &'a SignedUser,
) -> Option<(&'a Signature, bool)> {
    let own = |s: &&Signature| {
        s.verify_certification(primary, Tag::UserId, &user.id)
            .is_ok()
    };
    let is_revocation = |s: &&Signature| s.typ() == Some(SignatureType::CertRevocation);
    let binding = newest(
        user.signatures
            .iter()
            .filter(|s| !is_revocation(s) && in_force(s))
            .filter(own),
    )?;
    let revoked = user
        .signatures
        .iter()
        .filter(is_revocation)
        .filter(own)
        .any(|s| s.created() >= binding.created());
    Some((binding, revoked))
}

/// Newest signature that binds a subkey, and whether the subkey was revoked.
pub(crate) fn subkey_signature<'a>(
    primary: &PublicKey,
    subkey: &impl BoundKey,
    signatures: &'a [Signature],
) -> Option<(&'a Signature, bool)> {
    let own = |kind| {
        signatures
            .iter()
            .filter(move |s: &&Signature| s.typ() == Some(kind) && subkey.is_bound(s, primary))
    };
    let binding = newest(own(SignatureType::SubkeyBinding).filter(|s| in_force(s)))?;
    let revoked = own(SignatureType::SubkeyRevocation).next().is_some();
    Some((binding, revoked))
}

/// A subkey, with or without its secret half.
pub(crate) trait BoundKey {
    fn is_bound(&self, signature: &Signature, primary: &PublicKey) -> bool;
}

impl BoundKey for pgp::packet::PublicSubkey {
    fn is_bound(&self, signature: &Signature, primary: &PublicKey) -> bool {
        signature.verify_subkey_binding(primary, self).is_ok()
    }
}

/// The signature on the main name.
fn main_signature(key: &SignedPublicKey) -> Option<&Signature> {
    let primary = &key.primary_key;
    let users: Vec<_> = key
        .details
        .users
        .iter()
        .filter_map(|user| user_signature(primary, user))
        .filter(|(_, revoked)| !revoked)
        .map(|(signature, _)| signature)
        .collect();
    let main = newest(users.iter().copied().filter(|s| s.is_primary()));
    main.or_else(|| newest(users))
}

/// The signature that states how long the primary key is valid.
fn validity_signature(key: &SignedPublicKey) -> Option<&Signature> {
    let primary = &key.primary_key;
    let direct = direct_signature(primary, &key.details.direct_signatures);
    if primary.version() == KeyVersion::V6 {
        return direct;
    }
    let user = main_signature(key);
    user.filter(|s| s.key_expiration_time().is_some())
        .or(direct)
        .or(user)
}

fn expiry(created: Timestamp, signature: &Signature) -> Option<Seconds> {
    let lifetime = signature.key_expiration_time()?.as_secs()?;
    Some(Seconds::from(created.as_secs()) + Seconds::from(lifetime))
}

fn revocation_reason(signature: &Signature) -> String {
    let reason = match signature.revocation_reason_code() {
        Some(RevocationCode::KeySuperseded) => "Replaced by another key",
        Some(RevocationCode::KeyCompromised) => "The key was compromised",
        Some(RevocationCode::KeyRetired) => "No longer used",
        _ => "No reason given",
    };
    let text = signature.revocation_reason_string();
    let text = text.map(|text| String::from_utf8_lossy(text).into_owned());
    match text.filter(|text| !text.is_empty()) {
        Some(text) => format!("{reason}: {text}"),
        None => reason.to_owned(),
    }
}

/// What the owner says the primary key is for, wherever it is said.
fn primary_flags(key: &SignedPublicKey) -> Option<KeyFlags> {
    let direct = direct_signature(&key.primary_key, &key.details.direct_signatures);
    let places = [validity_signature(key), main_signature(key), direct];
    places.into_iter().flatten().find_map(|signature| {
        protected_parts(signature).find_map(|part| match &part.data {
            SubpacketData::KeyFlags(flags) => Some(flags.clone()),
            _ => None,
        })
    })
}

/// Fingerprint of somebody else who seems to have revoked the key and may do so.
fn other_revoker(key: &SignedPublicKey) -> Option<String> {
    let primary = &key.primary_key;
    let details = &key.details;
    let direct = details.direct_signatures.iter().filter(|s| {
        s.typ() == Some(SignatureType::Key) && in_force(s) && s.verify_key(primary).is_ok()
    });
    let users = details.users.iter();
    let named = users.filter_map(|user| Some(user_signature(primary, user)?.0));
    let parts = direct.chain(named).flat_map(protected_parts);
    let allowed: Vec<_> = parts
        .filter_map(|part| match &part.data {
            SubpacketData::RevocationKey(revoker) => Some(&revoker.fingerprint),
            _ => None,
        })
        .map(|bytes| {
            let digits: Vec<_> = bytes.iter().map(|byte| format!("{byte:02X}")).collect();
            digits.concat()
        })
        .collect();
    let mut revocations = details.revocation_signatures.iter().filter(|s| {
        s.typ() == Some(SignatureType::KeyRevocation) && s.verify_key(primary).is_err()
    });
    revocations.find_map(|signature| {
        let fingerprint = signature
            .issuer_fingerprint()
            .first()
            .map(|id| format!("{id:X}"));
        let id = signature.issuer_key_id().first().map(ToString::to_string);
        let issuer = fingerprint.or(id)?;
        let mut allowed = allowed.iter();
        let found = allowed
            .find(|revoker| **revoker == issuer || key_id(revoker).eq_ignore_ascii_case(&issuer));
        found.cloned()
    })
}

fn describe_subkey(primary: &PublicKey, subkey: &SignedPublicSubKey) -> Option<SubkeyInfo> {
    let (binding, revoked) = subkey_signature(primary, &subkey.key, &subkey.signatures)?;
    let flags = binding.key_flags();
    // Without the subkey's own consent, someone could claim its signatures.
    let consents = binding
        .embedded_signature()
        .is_some_and(|s| s.verify_primary_key_binding(&subkey.key, primary).is_ok());
    Some(SubkeyInfo {
        fingerprint: hex(&subkey.key),
        algorithm: algorithm_name(&subkey.key),
        algorithm_number: subkey.key.algorithm().into(),
        bits: bits(&subkey.key),
        strength: strength(subkey.key.algorithm()),
        created: subkey.key.created_at().as_secs().into(),
        expires: expiry(subkey.key.created_at(), binding),
        revoked,
        encrypts: flags.encrypt_comms() || flags.encrypt_storage(),
        signs: flags.sign() && consents,
        authenticates: flags.authentication(),
    })
}

/// Describes a key. Returns `None` when the key does not vouch for itself.
pub fn inspect(key: &SignedPublicKey) -> Option<KeyInfo> {
    let primary = &key.primary_key;
    let mut users: Vec<_> = key
        .details
        .users
        .iter()
        .filter_map(|user| {
            let (signature, revoked) = user_signature(primary, user)?;
            let name = String::from_utf8_lossy(user.id.id()).into_owned();
            let order = (revoked, !signature.is_primary());
            Some((order, UserIdInfo { name, revoked }))
        })
        .collect();
    users.sort_by_key(|(order, _)| *order);

    let validity = validity_signature(key);
    let revocation = newest(key.details.revocation_signatures.iter().filter(|s| {
        s.typ() == Some(SignatureType::KeyRevocation) && s.verify_key(primary).is_ok()
    }));
    if validity.is_none() && revocation.is_none() {
        return None;
    }
    let subkeys: Vec<_> = key
        .public_subkeys
        .iter()
        .filter_map(|subkey| describe_subkey(primary, subkey))
        .collect();
    // A login cannot be broken afterwards, unlike a message.
    let only_logs_in = |s: &SubkeyInfo| s.authenticates && !s.signs && !s.encrypts;
    let in_use = subkeys.iter().filter(|s| !s.revoked && !only_logs_in(s));
    let in_use = in_use.map(|s| s.strength);
    let strength = in_use
        .chain([strength(primary.algorithm())])
        .reduce(weakest)
        .flatten();
    Some(KeyInfo {
        fingerprint: hex(primary),
        version: primary.version().into(),
        algorithm: algorithm_name(primary),
        algorithm_number: primary.algorithm().into(),
        bits: bits(primary),
        signs: primary_signs(key),
        strength,
        created: primary.created_at().as_secs().into(),
        expires: validity.and_then(|s| expiry(primary.created_at(), s)),
        revoked: revocation.map(revocation_reason),
        revoked_by: other_revoker(key),
        user_ids: users.into_iter().map(|(_, user)| user).collect(),
        subkeys,
    })
}

/// A key is only as strong as its weakest part.
fn weakest(a: Option<Strength>, b: Option<Strength>) -> Option<Strength> {
    let rank = |strength| match strength {
        Strength::Classical => 0,
        Strength::Hybrid => 1,
        Strength::PostQuantum => 2,
    };
    Some(if rank(a?) <= rank(b?) { a? } else { b? })
}

/// Whether the owner allows the primary key to sign messages.
pub(crate) fn primary_signs(key: &SignedPublicKey) -> bool {
    use PublicKeyAlgorithm as A;
    let algorithm = key.primary_key.algorithm();
    if matches!(algorithm, A::RSAEncrypt | A::ElgamalEncrypt | A::ECDH) {
        return false;
    }
    // Keys from the last century do not say what they are for.
    validity_signature(key).is_some() && primary_flags(key).is_none_or(|flags| flags.sign())
}

/// Whether the owner's software reads the current message format, which
/// protects messages better.
pub(crate) fn reads_modern_format(key: &SignedPublicKey) -> bool {
    validity_signature(key)
        .and_then(Signature::features)
        .is_some_and(pgp::packet::Features::seipd_v2)
}
