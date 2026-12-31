//! Signing, verifying, encrypting and decrypting messages.
//!
//! Decryption and verification write their output while they are still
//! checking. **Callers must hold the output back until the function returns
//! successfully**, because an attacker may have changed it.

use crate::edit::{SecretHalf, unlock};
use crate::gnupg::GnupgError;
use crate::info::{self, KeyInfo, Seconds, hex, inspect, is_elgamal, now};
use crate::key::KeyError;
use crate::remote::{RawSignature, SessionKey};
use km_core::algorithm::Strength;
use pgp::armor::{BlockType, Dearmor};
use pgp::composed::{
    ArmorOptions, CleartextSignedMessage, DecryptionOptions, DetachedSignature, Encryption, Esk,
    Message, MessageBuilder, PlainSessionKey, SignedPublicKey, SignedPublicSubKey, SignedSecretKey,
    TheRing,
};
use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{
    Packet, PacketParser, PacketTrait, PublicKey, PublicKeyEncryptedSessionKey, PublicSubkey,
    SecretKey, Signature, SubpacketType,
};

use pgp::types::{
    DecryptionKey, EcdsaPublicParams, EskType, KeyDetails, KeyId, KeyVersion, Password, PkeskBytes,
    PkeskVersion, PublicParams, Seipdv1ReadMode, SigningKey, StringToKey, VerifyingKey,
};
use secrecy::{ExposeSecret, SecretString};
use std::fmt::Debug;
use std::io::{self, BufRead, BufReader, Read, Write};

/// Clocks of two computers may differ by this many seconds.
const CLOCK_TOLERANCE: Seconds = 300;
/// For signatures over data, separate or in a message.
const MESSAGE_HASH: HashAlgorithm = HashAlgorithm::Sha512;
/// Messages wrapped more often than this are not from ordinary software.
const MAX_LAYERS: usize = 8;

/// A message could not be processed.
#[derive(Debug, thiserror::Error)]
pub enum MessageError {
    /// The input is something else.
    #[error("this is not an OpenPGP {0}")]
    Unrecognized(&'static str),
    /// Nobody could open the message.
    #[error("choose at least one recipient or a password")]
    NoRecipient,
    /// A key must not be used any more.
    #[error("the key of {0} has expired or was revoked")]
    KeyNotValid(String),
    /// A key cannot receive encrypted messages.
    #[error("the key of {0} cannot be used for encryption")]
    CannotEncrypt(String),
    /// A key cannot sign.
    #[error("the key of {0} cannot make signatures")]
    CannotSign(String),
    /// No key or password opens the message.
    #[error("none of the given keys or passwords opens this message")]
    CannotOpen,
    /// A key outside this process, such as on a smart card, did not work.
    #[error("the card did not open the message: {0}")]
    Outside(String),
    /// The older format cannot tell these two cases apart.
    #[error("the password is wrong, or the beginning of the message is damaged")]
    WrongPassword,
    /// The message was changed, cut off, or damaged on the way.
    #[error("the message is damaged or was changed: {0}")]
    Damaged(String),
    /// The key itself is at fault.
    #[error(transparent)]
    Key(#[from] KeyError),
    /// GnuPG, which did the work, failed.
    #[error(transparent)]
    Gnupg(#[from] GnupgError),
    /// The recipient has only a key that is no longer secure.
    #[error(
        "the key of {0} can only receive messages that are encrypted with ElGamal, which is \
         outdated and insecure; ask for a new key"
    )]
    OutdatedRecipient(String),
    /// Reading or writing failed.
    #[error("cannot read or write: {0}")]
    Io(#[from] io::Error),
}

impl From<pgp::errors::Error> for MessageError {
    fn from(error: pgp::errors::Error) -> Self {
        Self::Key(error.into())
    }
}

// Taking the error itself lets this function be handed to `map_err` directly.
// It only turns the error into text, so the ownership has no other effect.
#[expect(clippy::needless_pass_by_value, reason = "used with `map_err`")]
fn damaged(error: impl ToString) -> MessageError {
    MessageError::Damaged(error.to_string())
}

/// The current format leaves out the old checksum, which protects nothing.
fn armor(modern: bool) -> ArmorOptions<'static> {
    ArmorOptions {
        include_checksum: !modern,
        ..ArmorOptions::default()
    }
}

fn describe_valid(key: &SignedPublicKey) -> Result<KeyInfo, MessageError> {
    let info = inspect(key).ok_or_else(|| MessageError::KeyNotValid(hex(&key.primary_key)))?;
    if info.status(now()) == info::Status::Valid {
        Ok(info)
    } else {
        Err(MessageError::KeyNotValid(info.name().to_owned()))
    }
}

/// Newest subkey that is valid now and fits the purpose.
fn current_subkey(
    info: &KeyInfo,
    fits: impl Fn(&info::SubkeyInfo) -> bool,
) -> Option<&info::SubkeyInfo> {
    info.subkeys
        .iter()
        .filter(|s| fits(s) && !s.revoked && s.expires.is_none_or(|time| time > now()))
        .max_by_key(|subkey| subkey.created)
}

/// Someone who can read a message.
#[derive(Debug, Clone)]
pub struct Recipient {
    subkey: SignedPublicSubKey,
    modern: bool,
    name: String,
    strength: Option<Strength>,
}

impl Recipient {
    /// Chooses the encryption key of a person.
    ///
    /// # Errors
    /// Fails when the key has expired, was revoked, or cannot encrypt.
    pub fn new(key: &SignedPublicKey) -> Result<Self, MessageError> {
        let info = describe_valid(key)?;
        let cannot = || MessageError::CannotEncrypt(info.name().to_owned());
        let chosen = current_subkey(&info, |s| s.encrypts && !is_elgamal(s.algorithm_number));
        let Some(chosen) = chosen else {
            return Err(match current_subkey(&info, |s| s.encrypts) {
                Some(_) => MessageError::OutdatedRecipient(info.name().to_owned()),
                None => cannot(),
            });
        };
        let subkey = key
            .public_subkeys
            .iter()
            .find(|subkey| hex(&subkey.key) == chosen.fingerprint)
            .ok_or_else(cannot)?;
        Ok(Self {
            subkey: subkey.clone(),
            modern: key.primary_key.version() == KeyVersion::V6 || info::reads_modern_format(key),
            name: info.name().to_owned(),
            strength: chosen.strength,
        })
    }

    /// The main name on the key.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Resistance of the encryption key to quantum computers.
    pub const fn strength(&self) -> Option<Strength> {
        self.strength
    }
}

/// A key that signs outside this process, such as on a smart card.
pub type OutsideSigningKey = Box<dyn SigningKey + Send + Sync>;
/// A key that opens messages outside this process, such as on a smart card.
pub type OutsideDecryptionKey = Box<dyn DecryptionKey + Send + Sync>;

/// Fingerprints of the parts of a key that can sign now, the best one first.
///
/// # Errors
/// Fails when the key has expired or was revoked.
pub fn signing_parts(key: &SignedPublicKey) -> Result<Vec<String>, MessageError> {
    let info = describe_valid(key)?;
    let valid =
        |s: &&info::SubkeyInfo| s.signs && !s.revoked && s.expires.is_none_or(|time| time > now());
    let mut subkeys: Vec<_> = info.subkeys.iter().filter(valid).collect();
    subkeys.sort_by_key(|subkey| std::cmp::Reverse(subkey.created));
    let mut parts: Vec<_> = subkeys.iter().map(|s| s.fingerprint.clone()).collect();
    if info::primary_signs(key) {
        parts.push(info.fingerprint);
    }
    Ok(parts)
}

#[derive(Debug)]
enum SignerKind {
    Here {
        key: Box<SignedSecretKey>,
        passphrase: Option<SecretString>,
        /// The signing subkey, or `None` for the primary key.
        subkey: Option<usize>,
    },
    Outside(OutsideSigningKey),
}

/// A key that is ready to sign.
#[derive(Debug)]
pub struct Signer(SignerKind);

impl Signer {
    /// Chooses the part of a key that signs, and unlocks it.
    ///
    /// # Errors
    /// Fails when the passphrase is missing or wrong, or the key must not sign.
    pub fn new(
        key: SignedSecretKey,
        passphrase: Option<&SecretString>,
    ) -> Result<Self, MessageError> {
        let public = key.to_public_key();
        let info = describe_valid(&public)?;
        let position = |wanted: &info::SubkeyInfo| {
            key.secret_subkeys
                .iter()
                .position(|s| s.key.is_here() && hex(&s.key) == wanted.fingerprint)
        };
        let subkey = current_subkey(&info, |s| s.signs && position(s).is_some());
        let subkey = subkey.and_then(position);
        match subkey.and_then(|index| key.secret_subkeys.get(index)) {
            Some(subkey) => subkey.key.unlock_with(passphrase)?,
            None if info::primary_signs(&public) => crate::edit::unlock_primary(&key, passphrase)?,
            None => return Err(MessageError::CannotSign(info.name().to_owned())),
        };
        Ok(Self(SignerKind::Here {
            key: Box::new(key),
            passphrase: passphrase.cloned(),
            subkey,
        }))
    }

    /// Uses a secret that is not in this process. `key` says to whom it belongs.
    ///
    /// # Errors
    /// Fails when `outside` is not a part of the key that can sign now.
    pub fn outside(
        key: &SignedPublicKey,
        outside: OutsideSigningKey,
    ) -> Result<Self, MessageError> {
        if !signing_parts(key)?.contains(&format!("{:X}", outside.fingerprint())) {
            let name = describe_valid(key)?.name().to_owned();
            return Err(MessageError::CannotSign(name));
        }
        Ok(Self(SignerKind::Outside(outside)))
    }

    fn signing_key(&self) -> &dyn SigningKey {
        match &self.0 {
            SignerKind::Here { key, subkey, .. } => {
                match subkey.and_then(|index| key.secret_subkeys.get(index)) {
                    Some(subkey) => &subkey.key,
                    None => &key.primary_key,
                }
            }
            SignerKind::Outside(key) => &**key,
        }
    }

    /// Fingerprint of the part that signs.
    #[must_use]
    pub fn part(&self) -> String {
        format!("{:X}", self.signing_key().fingerprint())
    }

    /// Signs a digest that another program computed. `hash` is the number of the
    /// algorithm.
    ///
    /// # Errors
    /// Fails when the digest does not have the length of the algorithm. Other
    /// data could be a login to a server, for example.
    pub fn sign_digest(&self, hash: u8, digest: &[u8]) -> Result<RawSignature, MessageError> {
        let hash = HashAlgorithm::from(hash);
        if hash.digest_size() != Some(digest.len()) {
            return Err(MessageError::Unrecognized("digest"));
        }
        let signature = self.signing_key().sign(&self.password(), hash, digest)?;
        Ok(signature.into())
    }

    /// Describes the signature that this key would put into a message now.
    /// Inside an encrypted one, it cannot be read afterwards.
    #[must_use]
    pub fn details(&self) -> Details {
        Details {
            issuer: Some(self.part()),
            key_algorithm: self.signing_key().algorithm().into(),
            hash_algorithm: MESSAGE_HASH.into(),
            version: self.signing_key().version().into(),
            created: Some(now()),
            expires: None,
        }
    }

    fn password(&self) -> Password {
        match &self.0 {
            SignerKind::Here {
                passphrase: Some(passphrase),
                ..
            } => passphrase.expose_secret().into(),
            _ => Password::empty(),
        }
    }

    fn is_modern(&self) -> bool {
        self.signing_key().version() == KeyVersion::V6
    }
}

/// How to encrypt a message.
#[derive(Debug, Default)]
pub struct Options {
    /// Who can read the message.
    pub recipients: Vec<Recipient>,
    /// Passwords that open the message as well.
    pub passwords: Vec<SecretString>,
    /// Who signs the message.
    pub signer: Option<Signer>,
    /// Produce text instead of binary data.
    pub armor: bool,
    /// Use the older format that GnuPG 2.4 reads. This happens anyway when a
    /// recipient needs it.
    pub for_gnupg: bool,
}

/// Encrypts data.
///
/// # Errors
/// Fails without a recipient or password, or when reading or writing fails.
pub fn encrypt(
    options: &Options,
    input: impl Read,
    output: impl Write,
) -> Result<(), MessageError> {
    if options.recipients.is_empty() && options.passwords.is_empty() {
        return Err(MessageError::NoRecipient);
    }
    if options
        .passwords
        .iter()
        .any(|password| password.expose_secret().is_empty())
    {
        return Err(KeyError::EmptyPassphrase.into());
    }
    let mut rng = rand::rng();
    let cipher = SymmetricKeyAlgorithm::AES256;
    // The name of a file can be confidential, so it is left out.
    let builder = MessageBuilder::from_reader("", input);
    let modern = !options.for_gnupg && options.recipients.iter().all(|r| r.modern);
    if modern {
        let aead = AeadAlgorithm::Ocb;
        let mut builder = builder.seipd_v2(&mut rng, cipher, aead, ChunkSize::C64KiB);
        for recipient in &options.recipients {
            builder.encrypt_to_key(&mut rng, &recipient.subkey.key)?;
        }
        for password in &options.passwords {
            // Recommended by RFC 9106 where 2 GiB of memory are too much.
            let hash = StringToKey::new_argon2(&mut rng, 3, 4, 16);
            let password = password.expose_secret().into();
            builder.encrypt_with_password(&mut rng, hash, &password)?;
        }
        finish(builder, options, output, true)
    } else {
        let mut builder = builder.seipd_v1(&mut rng, cipher);
        for recipient in &options.recipients {
            builder.encrypt_to_key(&mut rng, &recipient.subkey.key)?;
        }
        for password in &options.passwords {
            // The highest work factor of this older method.
            let hash = StringToKey::new_iterated(&mut rng, HashAlgorithm::Sha256, 255);
            builder.encrypt_with_password(hash, &password.expose_secret().into())?;
        }
        finish(builder, options, output, false)
    }
}

fn finish<'a, R: Read, E: Encryption>(
    mut builder: MessageBuilder<'a, R, E>,
    options: &'a Options,
    mut output: impl Write,
    modern: bool,
) -> Result<(), MessageError> {
    if let Some(signer) = &options.signer {
        builder.sign(signer.signing_key(), signer.password(), MESSAGE_HASH);
    }
    let mut rng = rand::rng();
    if options.armor {
        builder.to_armored_writer(&mut rng, armor(modern), &mut output)?;
    } else {
        builder.to_writer(&mut rng, &mut output)?;
    }
    Ok(output.flush()?)
}

/// Signs data and puts the signature around it, without encryption. Of
/// `options`, only the signer and the armor count.
///
/// # Errors
/// Fails without a signer, or when reading or writing fails.
pub fn sign_message(
    options: &Options,
    input: impl Read,
    output: impl Write,
) -> Result<(), MessageError> {
    let signer = options
        .signer
        .as_ref()
        .ok_or(MessageError::Unrecognized("signing key"))?;
    let builder = MessageBuilder::from_reader("", input);
    finish(builder, options, output, signer.is_modern())
}

/// Signs data and returns the signature as separate text.
///
/// # Errors
/// Fails when the data cannot be read.
pub fn sign(signer: &Signer, data: impl Read) -> Result<String, MessageError> {
    let signature = DetachedSignature::sign_binary_data(
        &mut rand::rng(),
        &Box::new(signer.signing_key()),
        &signer.password(),
        MESSAGE_HASH,
        data,
    )?;
    Ok(signature.to_armored_string(armor(signer.is_modern()))?)
}

/// The shorter form of separate signatures, which is not text.
///
/// # Errors
/// Fails when the input holds anything else.
pub fn without_armor(signature: &str) -> Result<Vec<u8>, MessageError> {
    let mut bytes = Vec::new();
    for signature in read_signatures(signature.as_bytes())? {
        signature.to_writer_with_header(&mut bytes)?;
    }
    Ok(bytes)
}

/// Signs text so that it stays readable, with the signature below it.
///
/// Spaces at the end of a line are removed, because this format cannot protect
/// them.
///
/// # Errors
/// Fails when signing fails.
pub fn sign_text(signer: &Signer, text: &str) -> Result<String, MessageError> {
    let key = Box::new(signer.signing_key());
    let text: String = text
        .split_inclusive('\n')
        .map(|line| {
            let end = if line.ends_with('\n') { "\n" } else { "" };
            line.trim_end_matches([' ', '\t', '\r', '\n']).to_owned() + end
        })
        .collect();
    let message = CleartextSignedMessage::sign(&mut rand::rng(), &text, &key, &signer.password())?;
    Ok(message.to_armored_string(armor(signer.is_modern()))?)
}

/// What a signature is worth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Made by the given key, over exactly this data.
    Valid,
    /// The key is not among the given ones, so nothing can be said.
    UnknownKey,
    /// Made by the given key, which its owner has withdrawn.
    Revoked,
    /// The signature, or the key at that time, had expired.
    Expired,
    /// Everything fits, but the hash algorithm is broken, so that others can make
    /// such a signature too. [`Details::hash_algorithm`] names it.
    Weak,
    /// The signer attached a condition that this program does not know, and wants
    /// the signature to be refused in that case.
    UnknownCondition,
    /// The data or the signature was changed, or the key must not sign.
    Invalid,
}

/// Number of SHA-1 in the OpenPGP standard.
pub const SHA1: u8 = 2;

/// Name of a hash algorithm in which others can find a second text for a
/// signature. `None` for all others.
#[must_use]
pub const fn broken_hash(number: u8) -> Option<&'static str> {
    match number {
        1 => Some("MD5"),
        SHA1 => Some("SHA-1"),
        3 => Some("RIPEMD-160"),
        _ => None,
    }
}

/// Result of checking one signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// What the signature is worth.
    pub verdict: Verdict,
    /// Description of the key, if it is known.
    pub signer: Option<KeyInfo>,
    /// What the signature says about itself, which proves nothing.
    pub details: Details,
}

/// The part of a key that made a signature.
enum Candidate<'a> {
    Primary(&'a PublicKey),
    Subkey(&'a PublicSubkey),
}

impl Candidate<'_> {
    fn key(&self) -> &dyn VerifyingKey {
        match self {
            Self::Primary(key) => *key,
            Self::Subkey(key) => *key,
        }
    }

    fn verify(&self, signature: &Signature, data: impl Read) -> bool {
        match self {
            Self::Primary(key) => signature.verify(*key, data),
            Self::Subkey(key) => signature.verify(*key, data),
        }
        .is_ok()
    }
}

fn key_id(id: KeyId) -> String {
    id.to_string().to_uppercase()
}

/// Fingerprints and key IDs that a signature names, fingerprints first.
fn issuers(signature: &Signature) -> Vec<String> {
    let fingerprints = signature.issuer_fingerprint().into_iter();
    let ids = signature.issuer_key_id().into_iter();
    fingerprints
        .map(|fingerprint| format!("{fingerprint:X}"))
        .chain(ids.copied().map(key_id))
        .collect()
}

fn is_named(key: &impl KeyDetails, issuers: &[String]) -> bool {
    let (fingerprint, id) = (hex(key), key_id(key.legacy_key_id()));
    // A fingerprint says more than the short ID, which can be imitated.
    issuers
        .first()
        .is_some_and(|issuer| *issuer == fingerprint || *issuer == id)
}

fn candidate<'a>(key: &'a SignedPublicKey, issuers: &[String]) -> Option<Candidate<'a>> {
    if is_named(&key.primary_key, issuers) {
        return Some(Candidate::Primary(&key.primary_key));
    }
    let subkey = key
        .public_subkeys
        .iter()
        .find(|subkey| is_named(&subkey.key, issuers))?;
    Some(Candidate::Subkey(&subkey.key))
}

/// Whether the key and its part name each other. Anyone can add the subkeys of
/// others to a key.
fn is_proven(key: &SignedPublicKey, candidate: &Candidate<'_>) -> bool {
    let Candidate::Subkey(subkey) = candidate else {
        return true;
    };
    let fingerprint = hex(*subkey);
    inspect(key).is_some_and(|info| {
        let mut subkeys = info.subkeys.iter();
        subkeys.any(|subkey| subkey.signs && subkey.fingerprint == fingerprint)
    })
}

/// Whether the library refuses half of the genuine signatures by such a key. For
/// secp256k1 it accepts only the smaller of two equal forms, and `GnuPG` writes
/// both.
fn is_refused_without_reason(key: &PublicParams) -> bool {
    matches!(
        key,
        PublicParams::ECDSA(EcdsaPublicParams::Secp256k1 { .. })
    )
}

/// Whether the library refuses a signature without a look at the data, because of
/// a part that it does not know.
fn is_never_checked(signature: &Signature) -> bool {
    info::protected_parts(signature)
        .any(|part| part.is_critical && matches!(part.typ(), SubpacketType::Other(_)))
}

/// Judges a signature. `matches` tells whether it fits the data and the key.
fn judge(
    signature: &Signature,
    keys: &[SignedPublicKey],
    matches: impl FnOnce(&Candidate<'_>) -> Result<bool, MessageError>,
) -> Result<Checked, MessageError> {
    let issuers = issuers(signature);
    let mut checked = Checked {
        verdict: Verdict::UnknownKey,
        signer: None,
        details: Details::of(signature),
    };
    let conditional = info::has_unknown_condition(signature);
    if conditional {
        // Also without the key, since that would not help.
        checked.verdict = Verdict::UnknownCondition;
    }
    let mut found: Vec<_> = keys
        .iter()
        .filter_map(|key| Some((key, candidate(key, &issuers)?)))
        .collect();
    if found.is_empty() {
        return Ok(checked);
    }
    let proven = found.iter().position(|(key, part)| is_proven(key, part));
    let (key, candidate) = found.swap_remove(proven.unwrap_or(0));
    let Some(info) = inspect(key) else {
        return Ok(checked);
    };
    let verdict = if matches(&candidate)? {
        match verdict(signature, key, &info, &candidate, checked.details.created) {
            Verdict::Valid if conditional => Verdict::UnknownCondition,
            // The library accepts these.
            Verdict::Valid if broken_hash(checked.details.hash_algorithm).is_some() => {
                Verdict::Weak
            }
            verdict => verdict,
        }
    } else if is_refused_without_reason(candidate.key().public_params())
        || is_never_checked(signature)
    {
        return Ok(checked);
    } else {
        Verdict::Invalid
    };
    checked.verdict = verdict;
    checked.signer = Some(info);
    Ok(checked)
}

/// Judges a signature that fits the data, by the state of the key.
fn verdict(
    signature: &Signature,
    key: &SignedPublicKey,
    info: &KeyInfo,
    candidate: &Candidate<'_>,
    created: Option<Seconds>,
) -> Verdict {
    let (allowed, revoked, key_created, key_expires) = match candidate {
        Candidate::Primary(_) => (info::primary_signs(key), false, info.created, None),
        Candidate::Subkey(subkey) => {
            let fingerprint = hex(*subkey);
            // Subkeys that the primary key does not vouch for are not listed.
            match info.subkeys.iter().find(|s| s.fingerprint == fingerprint) {
                Some(s) => (s.signs, s.revoked, s.created, s.expires),
                None => return Verdict::Invalid,
            }
        }
    };
    let Some(created) = created else {
        return Verdict::Invalid;
    };
    if !allowed || created < key_created || created > now() + CLOCK_TOLERANCE {
        return Verdict::Invalid;
    }
    if revoked || info.revoked.is_some() {
        return Verdict::Revoked;
    }
    let lifetime = signature
        .signature_expiration_time()
        .and_then(pgp::types::ExpirationDuration::as_secs);
    let ends = lifetime.map(|lifetime| created + Seconds::from(lifetime));
    let expired_before = |time: Option<Seconds>, moment| time.is_some_and(|time| time <= moment);
    if expired_before(ends, now())
        || expired_before(info.expires, created)
        || expired_before(key_expires, created)
    {
        return Verdict::Expired;
    }
    Verdict::Valid
}

/// Reads a separate signature file, which can hold several signatures.
fn read_signatures(data: &[u8]) -> Result<Vec<Signature>, MessageError> {
    let unrecognized = || MessageError::Unrecognized("signature");
    let mut bytes = Vec::new();
    let data = if data.first().is_some_and(|first| first & 0x80 != 0) {
        data
    } else {
        let mut reader = Dearmor::new(BufReader::new(data));
        reader.read_header().map_err(|_| unrecognized())?;
        if reader.typ != Some(BlockType::Signature) {
            return Err(unrecognized());
        }
        reader.read_to_end(&mut bytes).map_err(damaged)?;
        &bytes
    };
    let signatures: Vec<_> = PacketParser::new(data)
        .map(|packet| match packet {
            Ok(Packet::Signature(signature)) => Ok(signature),
            Ok(_) => Err(unrecognized()),
            Err(error) => Err(damaged(error)),
        })
        .collect::<Result<_, _>>()?;
    if signatures.is_empty() {
        return Err(unrecognized());
    }
    Ok(signatures)
}

/// Technical details of a signature, which say nothing about its worth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Details {
    /// Fingerprint or key ID that the signature names.
    pub issuer: Option<String>,
    /// Number of the key's algorithm in the OpenPGP standard.
    pub key_algorithm: u8,
    /// Number of the hash algorithm in the OpenPGP standard.
    pub hash_algorithm: u8,
    /// Version of the signature format.
    pub version: u8,
    /// When the signature was made, according to the signer.
    pub created: Option<Seconds>,
    /// When the signature expires.
    pub expires: Option<Seconds>,
}

impl Details {
    fn of(signature: &Signature) -> Self {
        let created = signature.created().map(|time| time.as_secs().into());
        let lifetime = signature
            .signature_expiration_time()
            .and_then(pgp::types::ExpirationDuration::as_secs);
        let config = signature.config();
        Self {
            issuer: issuers(signature).into_iter().next(),
            key_algorithm: config.map_or(0, |config| config.pub_alg.into()),
            hash_algorithm: config.map_or(0, |config| config.hash_alg.into()),
            version: signature.version().into(),
            created,
            expires: created
                .zip(lifetime)
                .map(|(created, lifetime): (Seconds, _)| created + Seconds::from(lifetime)),
        }
    }
}

/// Reads the details of separate signatures, in the order of [`verify`].
///
/// # Errors
/// Fails when the input holds anything else.
pub fn details(signature: &[u8]) -> Result<Vec<Details>, MessageError> {
    let signatures = read_signatures(signature)?;
    Ok(signatures.iter().map(Details::of).collect())
}

/// Checks separate signatures over data, which `open` starts to read from the
/// beginning each time.
///
/// # Errors
/// Fails when the signature or the data cannot be read. A wrong signature is
/// not an error but a [`Verdict`].
pub fn verify<R: Read>(
    signature: &[u8],
    open: impl Fn() -> io::Result<R>,
    keys: &[SignedPublicKey],
) -> Result<Vec<Checked>, MessageError> {
    read_signatures(signature)?
        .iter()
        .map(|signature| {
            judge(signature, keys, |candidate| {
                let mut failure = None;
                let reader = Watched {
                    reader: open()?,
                    failure: &mut failure,
                };
                let matches = candidate.verify(signature, reader);
                failure.map_or(Ok(matches), |error| Err(MessageError::Io(error)))
            })
        })
        .collect()
}

/// Remembers a read error, which must not look like a wrong signature.
struct Watched<'a, R> {
    reader: R,
    failure: &'a mut Option<io::Error>,
}

impl<R: Read> Read for Watched<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.reader.read(buffer).inspect_err(|error| {
            if error.kind() != io::ErrorKind::Interrupted {
                *self.failure = Some(io::Error::new(error.kind(), error.to_string()));
            }
        })
    }
}

/// Checks text with a signature below it. Returns the text that was signed,
/// which can differ from what surrounds it.
///
/// # Errors
/// Fails when the input has another format.
pub fn verify_text(
    message: &str,
    keys: &[SignedPublicKey],
) -> Result<(Vec<Checked>, String), MessageError> {
    let (message, _) =
        CleartextSignedMessage::from_string(message.trim_start()).map_err(damaged)?;
    let text = message.signed_text();
    let checked = message
        .signatures()
        .iter()
        .map(|signature| {
            judge(signature, keys, |candidate| {
                Ok(candidate.verify(signature, text.as_bytes()))
            })
        })
        .collect::<Result<_, _>>()?;
    Ok((checked, text.replace("\r\n", "\n")))
}

/// Kind of an OpenPGP input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A signature without the data.
    Signature,
    /// Readable text with a signature below it.
    SignedText,
    /// An encrypted message, or data with a signature around it.
    Message,
    /// A public or secret key.
    Key,
}

/// Recognises an input by its first bytes.
#[must_use]
pub fn detect(start: &[u8]) -> Option<Kind> {
    let &first = start.first()?;
    if first & 0x80 != 0 {
        // New and old formats store the packet type at different places.
        let tag = if first & 0x40 == 0 {
            (first >> 2) & 0x0f
        } else {
            first & 0x3f
        };
        return match tag {
            2 => Some(Kind::Signature),
            1 | 3 | 4 | 8 | 9 | 11 | 18 | 20 => Some(Kind::Message),
            5 | 6 => Some(Kind::Key),
            _ => None,
        };
    }
    let text = String::from_utf8_lossy(start);
    let header = text.lines().find(|line| line.starts_with("-----BEGIN"))?;
    match header.trim_end() {
        "-----BEGIN PGP SIGNATURE-----" => Some(Kind::Signature),
        "-----BEGIN PGP SIGNED MESSAGE-----" => Some(Kind::SignedText),
        "-----BEGIN PGP MESSAGE-----" => Some(Kind::Message),
        "-----BEGIN PGP PUBLIC KEY BLOCK-----" | "-----BEGIN PGP PRIVATE KEY BLOCK-----" => {
            Some(Kind::Key)
        }
        _ => None,
    }
}

/// A message of which only the outside is known so far.
#[derive(Debug)]
pub struct Sealed<'a>(Message<'a>);

#[derive(Debug)]
enum OpenerKind {
    Here {
        key: Box<SignedSecretKey>,
        password: Password,
    },
    Outside(OutsideDecryptionKey),
    /// What another program got out of the message.
    Session(PlainSessionKey),
}

/// Fingerprints of the parts of a key that an encrypted session key names.
fn named_parts(esk: &PublicKeyEncryptedSessionKey, key: &SignedPublicKey) -> Vec<String> {
    if hides_recipient(esk) {
        return Vec::new();
    }
    let primary = esk.match_identity(&key.primary_key);
    let primary = primary.then(|| hex(&key.primary_key));
    let subkeys = key.public_subkeys.iter();
    let subkeys = subkeys.filter(|subkey| esk.match_identity(&subkey.key));
    primary
        .into_iter()
        .chain(subkeys.map(|subkey| hex(&subkey.key)))
        .collect()
}

/// Like [`Sealed::named_parts`], but for a packet from [`Sealed::packets_for`].
pub fn parts_for_packet(packet: &[u8], key: &SignedPublicKey) -> Vec<String> {
    match PacketParser::new(packet).next() {
        Some(Ok(Packet::PublicKeyEncryptedSessionKey(esk))) => named_parts(&esk, key),
        _ => Vec::new(),
    }
}

/// Whether some secret that is here signs, opens messages or logs in. That of
/// the primary key alone may only change the key.
pub fn works_here(key: &SignedSecretKey) -> bool {
    let public = key.to_public_key();
    let Some(info) = inspect(&public) else {
        return false;
    };
    let is_used = |id: &str| {
        let mut subkeys = info.subkeys.iter();
        subkeys.any(|s| s.fingerprint == id && (s.signs || s.encrypts || s.authenticates))
    };
    let mut subkeys = key.secret_subkeys.iter();
    (key.primary_key.is_here() && info::primary_signs(&public))
        || subkeys.any(|subkey| subkey.key.is_here() && is_used(&hex(&subkey.key)))
}

/// A key that opens messages.
#[derive(Debug)]
pub struct Opener(OpenerKind);

impl Opener {
    /// Unlocks a key.
    ///
    /// # Errors
    /// Fails when the passphrase is missing or wrong.
    pub fn new(
        key: SignedSecretKey,
        passphrase: Option<&SecretString>,
    ) -> Result<Self, MessageError> {
        // An expired or revoked key still opens old messages.
        let password = unlock(&key, passphrase)?;
        let key = Box::new(key);
        Ok(Self(OpenerKind::Here { key, password }))
    }

    /// Uses a secret that is not in this process.
    #[must_use]
    pub fn outside(key: OutsideDecryptionKey) -> Self {
        Self(OpenerKind::Outside(key))
    }

    pub(crate) const fn session(key: PlainSessionKey) -> Self {
        Self(OpenerKind::Session(key))
    }

    /// Opens the session key of a message for another program. `packet` comes
    /// from [`Sealed::packets_for`].
    ///
    /// # Errors
    /// Fails when the packet is damaged or not for this key.
    pub fn open_session_key(&self, packet: &[u8]) -> Result<SessionKey, MessageError> {
        let unrecognized = || MessageError::Unrecognized("session key");
        let mut packets = PacketParser::new(packet);
        let Some(Ok(Packet::PublicKeyEncryptedSessionKey(esk))) = packets.next() else {
            return Err(unrecognized());
        };
        let kind = esk_type(&esk).ok_or_else(unrecognized)?;
        match &self.0 {
            OpenerKind::Here { key, password } => {
                let values = esk.values()?;
                matching_parts(&esk, key)
                    .find_map(|part| part.open_session_key(password, values, kind))
                    .map(SessionKey::from)
                    .ok_or(MessageError::CannotOpen)
            }
            OpenerKind::Outside(key) => open_outside(&esk, key)
                .ok_or(MessageError::CannotOpen)?
                .map(SessionKey::from),
            OpenerKind::Session(_) => Err(MessageError::CannotOpen),
        }
    }
}

/// Lets a key outside this process open the message.
fn open_outside(
    esk: &PublicKeyEncryptedSessionKey,
    key: &OutsideDecryptionKey,
) -> Option<Result<PlainSessionKey, MessageError>> {
    if !matches_outside(esk, key) {
        return None;
    }
    let kind = esk_type(esk)?;
    let failed = |error: pgp::errors::Error| MessageError::Outside(error.to_string());
    Some(
        esk.values()
            .and_then(|values| key.decrypt(&Password::empty(), values, kind).flatten())
            .map_err(failed),
    )
}

fn matches_outside(esk: &PublicKeyEncryptedSessionKey, key: &OutsideDecryptionKey) -> bool {
    hides_recipient(esk)
        || esk.id().is_ok_and(|id| *id == key.legacy_key_id())
        || esk
            .fingerprint()
            .is_ok_and(|id| id.is_some_and(|id| *id == key.fingerprint()))
}

fn esk_type(esk: &PublicKeyEncryptedSessionKey) -> Option<EskType> {
    match esk.version() {
        PkeskVersion::V3 => Some(EskType::V3_4),
        PkeskVersion::V6 => Some(EskType::V6),
        PkeskVersion::Other(_) => None,
    }
}

impl<'a> Sealed<'a> {
    /// Reads the start of a message in text or binary form.
    ///
    /// # Errors
    /// Fails when the input is not an OpenPGP message.
    pub fn read(input: impl BufRead + Debug + Send + 'a) -> Result<Self, MessageError> {
        let (message, _) =
            Message::from_reader(input).map_err(|_| MessageError::Unrecognized("message"))?;
        Ok(Self(message))
    }

    /// Whether the message is encrypted, and not only signed.
    pub const fn is_encrypted(&self) -> bool {
        matches!(self.0, Message::Encrypted { .. })
    }

    fn session_keys(&self) -> &[Esk] {
        match &self.0 {
            Message::Encrypted { esk, .. } => esk,
            _ => &[],
        }
    }

    /// Whether a password opens the message.
    pub fn accepts_password(&self) -> bool {
        self.session_keys()
            .iter()
            .any(|esk| matches!(esk, Esk::SymKeyEncryptedSessionKey(_)))
    }

    fn sealed_keys(&self) -> impl Iterator<Item = &PublicKeyEncryptedSessionKey> {
        self.session_keys().iter().filter_map(|esk| match esk {
            Esk::PublicKeyEncryptedSessionKey(esk) => Some(esk),
            Esk::SymKeyEncryptedSessionKey(_) => None,
        })
    }

    /// Whether the message is, or may be, for this key.
    pub fn is_for(&self, key: &SignedSecretKey) -> bool {
        self.sealed_keys()
            .any(|esk| matching_parts(esk, key).next().is_some())
    }

    /// Whether the message says that it is for this key. Messages can also hide
    /// who receives them.
    pub fn names(&self, key: &SignedSecretKey) -> bool {
        self.sealed_keys()
            .any(|esk| !hides_recipient(esk) && matching_parts(esk, key).next().is_some())
    }

    /// Fingerprints of the parts of a key that the message says it is for.
    pub fn named_parts(&self, key: &SignedPublicKey) -> Vec<String> {
        self.sealed_keys()
            .flat_map(|esk| named_parts(esk, key))
            .collect()
    }

    /// The encrypted session keys that the message says are for this key, each
    /// as a packet of its own.
    pub fn packets_for(&self, key: &SignedPublicKey) -> Vec<Vec<u8>> {
        self.sealed_keys()
            .filter(|esk| {
                let mut subkeys = key.public_subkeys.iter();
                !hides_recipient(esk)
                    && (esk.match_identity(&key.primary_key)
                        || subkeys.any(|subkey| esk.match_identity(&subkey.key)))
            })
            .filter_map(|esk| {
                let mut packet = Vec::new();
                esk.to_writer_with_header(&mut packet).ok()?;
                Some(packet)
            })
            .collect()
    }

    /// Key IDs that the message is for, with the numbers of their algorithms.
    /// The ID consists of zeros if the message hides it.
    pub fn addressees(&self) -> Vec<(String, u8)> {
        self.sealed_keys()
            .map(|esk| {
                let id = match (esk.id(), esk.fingerprint()) {
                    (Ok(id), _) => key_id(*id),
                    (_, Ok(Some(fingerprint))) => {
                        info::key_id(&format!("{fingerprint:X}")).to_owned()
                    }
                    _ => "0".repeat(16),
                };
                (id, esk.algorithm().map_or(0, u8::from))
            })
            .collect()
    }

    /// Whether the message does not say for whom it is.
    pub fn hides_recipient(&self) -> bool {
        self.sealed_keys().any(hides_recipient)
    }

    /// Tries whether a key opens the message.
    pub fn opens_with(&self, opener: &Opener) -> bool {
        self.sealed_keys().any(|esk| match &opener.0 {
            OpenerKind::Outside(key) => matches!(open_outside(esk, key), Some(Ok(_))),
            OpenerKind::Session(_) => true,
            OpenerKind::Here { key, password } => esk_type(esk).is_some_and(|kind| {
                esk.values().is_ok_and(|values| {
                    matching_parts(esk, key)
                        .any(|part| part.open_session_key(password, values, kind).is_some())
                })
            }),
        })
    }

    /// Lets the keys outside this process open the message.
    fn outside_session_keys(
        &self,
        openers: &[Opener],
    ) -> Result<Vec<PlainSessionKey>, MessageError> {
        let mut failure = None;
        for opener in openers {
            let key = match &opener.0 {
                OpenerKind::Outside(key) => key,
                OpenerKind::Session(key) => return Ok(vec![key.clone()]),
                OpenerKind::Here { .. } => continue,
            };
            for esk in self.sealed_keys() {
                match open_outside(esk, key) {
                    Some(Ok(session_key)) => return Ok(vec![session_key]),
                    Some(Err(error)) => failure = Some(error),
                    None => {}
                }
            }
        }
        failure.map_or_else(|| Ok(Vec::new()), Err)
    }

    /// Opens the message with `ElGamal` keys, which the library cannot use.
    fn elgamal_session_key(&self, openers: &[Opener]) -> Option<PlainSessionKey> {
        self.sealed_keys().find_map(|esk| {
            let kind = esk_type(esk)?;
            let values = esk.values().ok()?;
            if !matches!(values, PkeskBytes::Elgamal { .. }) {
                return None;
            }
            openers.iter().find_map(|opener| {
                let OpenerKind::Here { key, password } = &opener.0 else {
                    return None;
                };
                matching_parts(esk, key)
                    .find_map(|part| part.open_session_key(password, values, kind))
            })
        })
    }

    /// Decrypts the message if necessary, writes its contents and checks its
    /// signatures against `keys`.
    ///
    /// # Errors
    /// Fails when no key or password fits, or the message was changed. What was
    /// written until then must be discarded.
    pub fn open(
        self,
        openers: &[Opener],
        passwords: &[SecretString],
        keys: &[SignedPublicKey],
        output: &mut impl Write,
    ) -> Result<Vec<Checked>, MessageError> {
        let mut session_keys = self.outside_session_keys(openers)?;
        if session_keys.is_empty() {
            session_keys.extend(self.elgamal_session_key(openers));
        }
        let here = || {
            openers.iter().filter_map(|opener| match &opener.0 {
                OpenerKind::Here { key, password } => Some((&**key, password)),
                OpenerKind::Outside(_) | OpenerKind::Session(_) => None,
            })
        };
        let mut message = self.0;
        if matches!(message, Message::Encrypted { .. }) {
            let passwords: Vec<Password> = passwords
                .iter()
                .map(|password| password.expose_secret().into())
                .collect();
            let ring = TheRing {
                secret_keys: here().map(|(key, _)| key).collect(),
                key_passwords: here().map(|(_, password)| password).collect(),
                message_password: passwords.iter().collect(),
                session_keys,
                decrypt_options: DecryptionOptions::new()
                    // GnuPG 2.4 uses its own format between its own keys.
                    .enable_gnupg_aead()
                    // Large files do not fit into memory. The output is held
                    // back until the end, where the check happens.
                    .set_seipdv1_read_mode(Seipdv1ReadMode::Streaming),
            };
            message = match message.decrypt_the_ring(ring, true) {
                Ok((message, _)) => message,
                Err(pgp::errors::Error::MissingKey) => return Err(MessageError::CannotOpen),
                // The older format accepts every password at first, and then
                // finds only nonsense.
                Err(_) if openers.is_empty() && !passwords.is_empty() => {
                    return Err(MessageError::WrongPassword);
                }
                Err(error) => return Err(damaged(error)),
            };
        }
        for _ in 0..MAX_LAYERS {
            if !contains_compressed(&message) {
                break;
            }
            message = message.decompress().map_err(damaged)?;
        }
        copy(&mut message, output)?;
        check_signatures(&message, keys)
    }
}

fn hides_recipient(esk: &PublicKeyEncryptedSessionKey) -> bool {
    esk.id().is_ok_and(KeyId::is_wildcard) || esk.fingerprint().is_ok_and(|id| id.is_none())
}

/// The parts of a key that may open a session key, if their secret is here.
fn matching_parts<'a>(
    esk: &'a PublicKeyEncryptedSessionKey,
    key: &'a SignedSecretKey,
) -> impl Iterator<Item = &'a dyn SecretHalf> {
    let primary: &SecretKey = &key.primary_key;
    let primary =
        (primary.is_here() && esk.match_identity(primary)).then_some(primary as &dyn SecretHalf);
    let subkeys = key
        .secret_subkeys
        .iter()
        .filter(|subkey| subkey.key.is_here() && esk.match_identity(&subkey.key))
        .map(|subkey| -> &dyn SecretHalf { &subkey.key });
    primary.into_iter().chain(subkeys)
}

fn contains_compressed(message: &Message<'_>) -> bool {
    match message {
        Message::Compressed { .. } => true,
        Message::Signed { reader, .. } => reader.get_ref().is_ok_and(contains_compressed),
        _ => false,
    }
}

/// Copies the contents. Errors from the message mean that it was changed;
/// errors from the output, that it cannot be written.
fn copy(plain: &mut Message<'_>, output: &mut impl Write) -> Result<(), MessageError> {
    if !is_plain(plain) {
        return Err(damaged("unexpected contents"));
    }
    let mut buffer = zeroize::Zeroizing::new(vec![0; 64 * 1024]);
    loop {
        let size = plain.by_ref().read(&mut buffer).map_err(damaged)?;
        if size == 0 {
            return Ok(output.flush()?);
        }
        output.write_all(&buffer[..size])?;
    }
}

/// Whether reading the message returns the data, and not another layer.
fn is_plain(message: &Message<'_>) -> bool {
    match message {
        Message::Literal { .. } => true,
        Message::Signed { reader, .. } => reader.get_ref().is_ok_and(is_plain),
        _ => false,
    }
}

fn check_signatures(
    message: &Message<'_>,
    keys: &[SignedPublicKey],
) -> Result<Vec<Checked>, MessageError> {
    let Message::Signed { reader, .. } = message else {
        return Ok(Vec::new());
    };
    (0..reader.num_signatures()?)
        .map(|index| {
            let missing = || damaged("a signature is missing");
            let signature = reader.signature(index)?.ok_or_else(missing)?;
            judge(signature, keys, |candidate| {
                Ok(message
                    .verify_nested_explicit(index, candidate.key())
                    .is_ok())
            })
        })
        .collect()
}
