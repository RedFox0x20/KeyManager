//! Reads private keys in the formats that OpenSSL and OpenSSH wrote before the
//! current ones.
//!
//! This crate only reads. Whoever stores such a key again has to choose a modern
//! format, since the old ones protect the passphrase badly.
#![deny(missing_docs)]

mod curve;
mod decrypt;
mod pem;

use der::asn1::{AnyRef, BitStringRef, ObjectIdentifier, OctetStringRef};
use der::{Decode, Encode, Sequence, Tag, Tagged};
use pkcs8::spki::AlgorithmIdentifierRef;
use pkcs8::{EncryptedPrivateKeyInfoRef, PrivateKeyInfoRef};
use secrecy::SecretString;
use zeroize::Zeroizing;

const RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const EC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const DSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10040.4.1");

/// A key in an older format cannot be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LegacyError {
    /// The text is something else, such as a key in the format of OpenSSH.
    #[error("there is no private key in an older format")]
    NotFound,
    /// The key is encrypted and no passphrase was given.
    #[error("the key needs a passphrase")]
    PassphraseNeeded,
    /// The passphrase does not match.
    #[error("the passphrase is wrong")]
    WrongPassphrase,
    /// Finding out whether the passphrase is right would take unreasonably long.
    #[error("the key file demands too much work to check a passphrase, so it was not opened")]
    ExcessiveWork,
    /// Current programs do not accept such keys any more.
    #[error("this is a DSA key, which is insecure and which OpenSSH no longer accepts; replace it")]
    Dsa,
    /// The encryption or the kind of key is not known here.
    #[error("the key uses {0}, which is not supported")]
    Unsupported(String),
    /// The contents make no sense.
    #[error("the key file is damaged")]
    Damaged,
}

/// How a key was stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// `BEGIN RSA PRIVATE KEY` or `BEGIN EC PRIVATE KEY`.
    Traditional,
    /// `BEGIN PRIVATE KEY` or `BEGIN ENCRYPTED PRIVATE KEY`.
    Pkcs8,
}

/// What can be told about a key file without its passphrase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Description {
    /// How the key is stored.
    pub format: Format,
    /// Whether a passphrase is needed.
    pub encrypted: bool,
    /// Whether the encryption makes it easy to guess the passphrase, or is broken.
    pub weak: bool,
}

/// A private key from an older format.
pub struct OldKey {
    /// The key in PKCS#8 form (DER), without protection.
    pub pkcs8: Zeroizing<Vec<u8>>,
    /// How it was stored.
    pub description: Description,
}

/// Recognizes a key without its passphrase. `None` means that the text holds no
/// key in one of these formats.
#[must_use]
pub fn describe(text: &str) -> Option<Description> {
    let block = pem::find_key(text)?;
    let format = match block.label {
        "PRIVATE KEY" | "ENCRYPTED PRIVATE KEY" => Format::Pkcs8,
        _ => Format::Traditional,
    };
    let encrypted = block.label == "ENCRYPTED PRIVATE KEY" || block.encryption.is_some();
    let weak = encrypted
        && match format {
            Format::Traditional => true,
            Format::Pkcs8 => block.contents().is_none_or(|der| decrypt::is_weak(&der)),
        };
    Some(Description {
        format,
        encrypted,
        weak,
    })
}

/// Reads the first private key in a text, which may also hold certificates.
///
/// # Errors
/// Fails when there is no such key, the passphrase is missing or wrong, or the
/// key is of a kind that is not supported.
pub fn read_private_key(
    text: &str,
    passphrase: Option<&SecretString>,
) -> Result<OldKey, LegacyError> {
    let block = pem::find_key(text).ok_or(LegacyError::NotFound)?;
    let description = describe(text).ok_or(LegacyError::NotFound)?;
    if block.label == "DSA PRIVATE KEY" {
        return Err(LegacyError::Dsa);
    }
    let contents = block.contents().ok_or(LegacyError::Damaged)?;
    let needed = || passphrase.ok_or(LegacyError::PassphraseNeeded);
    let contents = match (&block.encryption, block.label) {
        (Some(encryption), _) => decrypt::traditional(encryption, &contents, needed()?)?,
        (None, "ENCRYPTED PRIVATE KEY") => decrypt::pkcs8(&contents, needed()?)?,
        _ => contents,
    };
    let pkcs8 = match block.label {
        "RSA PRIVATE KEY" => wrap_rsa(&contents),
        "EC PRIVATE KEY" => wrap_ec(&contents),
        _ => check_pkcs8(contents),
    };
    // About one wrong passphrase in 256 still leaves correct padding.
    let pkcs8 = pkcs8.map_err(|error| match error {
        LegacyError::Damaged if description.encrypted => LegacyError::WrongPassphrase,
        error => error,
    })?;
    Ok(OldKey { pkcs8, description })
}

/// Accepts a key that is already in the current form, and names its curve.
fn check_pkcs8(der: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>, LegacyError> {
    let info = PrivateKeyInfoRef::try_from(der.as_slice()).map_err(|_| LegacyError::Damaged)?;
    match (info.algorithm.oid, info.algorithm.parameters) {
        (DSA, _) => Err(LegacyError::Dsa),
        (EC, Some(parameters)) if parameters.tag() != Tag::ObjectIdentifier => {
            name_curve(info.private_key.as_bytes(), Some(parameters))
        }
        _ => Ok(der),
    }
}

fn wrap(
    algorithm: AlgorithmIdentifierRef<'_>,
    key: &[u8],
) -> Result<Zeroizing<Vec<u8>>, der::Error> {
    PrivateKeyInfoRef::new(algorithm, OctetStringRef::new(key)?)
        .to_der()
        .map(Zeroizing::new)
}

fn wrap_rsa(key: &[u8]) -> Result<Zeroizing<Vec<u8>>, LegacyError> {
    let damaged = |_| LegacyError::Damaged;
    // Version, modulus and so on; the user of the key checks the numbers.
    let is_sequence = <&der::asn1::SequenceRef>::from_der(key).is_ok();
    if !is_sequence {
        return Err(LegacyError::Damaged);
    }
    let algorithm = AlgorithmIdentifierRef {
        oid: RSA,
        parameters: Some(AnyRef::NULL),
    };
    wrap(algorithm, key).map_err(damaged)
}

/// A private key on a curve (RFC 5915). Other than in the library, the curve can
/// be described in any way.
#[derive(Sequence)]
struct EcKey<'a> {
    version: u8,
    private: &'a OctetStringRef,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    curve: Option<AnyRef<'a>>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    public: Option<BitStringRef<'a>>,
}

fn wrap_ec(key: &[u8]) -> Result<Zeroizing<Vec<u8>>, LegacyError> {
    let curve = EcKey::from_der(key)
        .map_err(|_| LegacyError::Damaged)?
        .curve;
    name_curve(key, curve)
}

/// Writes a key on a curve so that the curve is named, which other code relies on.
fn name_curve(key: &[u8], curve: Option<AnyRef<'_>>) -> Result<Zeroizing<Vec<u8>>, LegacyError> {
    let damaged = |_| LegacyError::Damaged;
    let mut key = EcKey::from_der(key).map_err(damaged)?;
    let name = curve
        .and_then(curve::name)
        .ok_or_else(|| LegacyError::Unsupported("a curve that is not known here".to_owned()))?;
    key.curve = Some(AnyRef::from(&name));
    let algorithm = AlgorithmIdentifierRef {
        oid: EC,
        parameters: Some(AnyRef::from(&name)),
    };
    let key = Zeroizing::new(key.to_der().map_err(damaged)?);
    wrap(algorithm, &key).map_err(damaged)
}

/// Reads encrypted PKCS#8 by means of the library, which knows the current ways.
fn library_decrypt(der: &[u8], passphrase: &[u8]) -> Result<Zeroizing<Vec<u8>>, LegacyError> {
    let info = EncryptedPrivateKeyInfoRef::try_from(der)
        .map_err(|_| LegacyError::Unsupported("an unknown kind of encryption".to_owned()))?;
    if !decrypt::is_affordable(&info.encryption_algorithm) {
        return Err(LegacyError::ExcessiveWork);
    }
    let key = info
        .decrypt(passphrase)
        .map_err(|_| LegacyError::WrongPassphrase)?;
    Ok(Zeroizing::new(key.as_bytes().to_vec()))
}
