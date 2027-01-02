//! Signed and encrypted messages in the Cryptographic Message Syntax, which
//! S/MIME, `openssl cms` and `gpgsm` use.
//!
//! Everything about the crate `cms` stays in this module and its parts.

mod ber;
mod envelope;
mod key;
pub mod mail;
#[cfg(test)]
mod properties;
pub(crate) mod short_rsa;
mod signed;
mod triple_des;

pub(crate) use envelope::ml_kem_public;
pub use envelope::{Cipher, Envelope, Recipient, encrypt};
pub(crate) use key::Hash;
pub use key::{Signer, check_strength};
pub(crate) use signed::{Judge, attribute, verify_for};
pub use signed::{Placement, Signature, Signed, Verdict, sign, verify};

use crate::chain::ChainError;
use base64ct::{Base64, Encoding};
use cms::content_info::ContentInfo;
use der::asn1::ObjectIdentifier;
use der::{Any, Decode, Encode};

const ID_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
const ID_SIGNED: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const ID_ENVELOPED: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.3");
const ID_AUTH_ENVELOPED: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.23");

/// Longest line of encoded data, as OpenSSL writes it.
const LINE: usize = 64;

/// A message cannot be made or read.
#[derive(Debug, thiserror::Error)]
pub enum CmsError {
    /// The data is something else, or damaged.
    #[error("this is not a readable S/MIME or CMS message")]
    Unreadable,
    /// The message is signed where an encrypted one is expected, or the other
    /// way round.
    #[error("this message is not {0}")]
    WrongKind(&'static str),
    /// The signature does not contain what was signed.
    #[error("the signed file is needed to check this signature")]
    ContentNeeded,
    /// Checking so many signatures would take too long.
    #[error("the message has {0} signatures, but only {MOST_SIGNERS} can be checked")]
    TooManySigners(usize),
    /// A certificate cannot be used.
    #[error(transparent)]
    Certificate(#[from] ChainError),
    /// The private key is of a kind that is not supported here.
    #[error("the private key cannot be used: {0}")]
    Key(String),
    /// The key belongs to another certificate.
    #[error("the private key does not belong to the certificate of {0}")]
    WrongKey(String),
    /// The RSA key in a certificate is enough only for old messages.
    #[error(
        "the RSA key of {name} has only {bits} bits and can be broken. It is too short to sign \
         or encrypt anything new, so use a new certificate with a new key"
    )]
    ShortKey {
        /// Name in the certificate.
        name: String,
        /// Length of its key.
        bits: usize,
    },
    /// Nobody could read the message.
    #[error("choose at least one recipient")]
    NoRecipient,
    /// The certificate has no key for encryption.
    #[error(
        "nothing can be encrypted for {name}: {algorithm} is only for signatures. A certificate \
         with an ML-KEM, ECDSA or RSA key is needed"
    )]
    CannotEncrypt {
        /// Name in the certificate.
        name: String,
        /// Its key.
        algorithm: String,
    },
    /// The message is for others.
    #[error("the message is not encrypted for the certificate of {0}")]
    NotForYou(String),
    /// Decryption failed or the authentication did not match.
    #[error("the message was changed, or the key is wrong. Nothing was decrypted")]
    CannotOpen,
    /// The message needs an algorithm that is not supported.
    #[error("the message uses {0}, which this program does not support")]
    Unsupported(String),
    /// A cryptographic operation failed for no fault of the input.
    #[error("the cryptographic library failed to {0}")]
    Failed(&'static str),
    /// A structure could not be written.
    #[error("the message cannot be encoded: {0}")]
    Encoding(#[from] der::Error),
}

/// More than any message needs, and few enough to be checked quickly.
const MOST_SIGNERS: usize = 32;

/// Encodes data as text in PEM format.
pub(crate) fn encode_pem(label: &str, data: &[u8]) -> String {
    format!(
        "-----BEGIN {label}-----\n{}-----END {label}-----\n",
        encode_lines(data, "\n")
    )
}

/// Encodes data in lines, each with this ending.
fn encode_lines(data: &[u8], ending: &str) -> String {
    let text = Base64::encode_string(data);
    let mut lines = String::with_capacity(text.len() + text.len() / LINE * 2 + 2);
    for line in text.as_bytes().chunks(LINE) {
        lines.extend(line.iter().map(|&byte| char::from(byte)));
        lines.push_str(ending);
    }
    lines
}

/// Decodes text in lines of any length.
fn decode_lines(text: &[u8]) -> Option<Vec<u8>> {
    let mut text: Vec<u8> = text.to_vec();
    text.retain(|byte| !byte.is_ascii_whitespace());
    Base64::decode_vec(std::str::from_utf8(&text).ok()?).ok()
}

/// Finds a block in PEM format with one of these labels, and decodes it.
pub(crate) fn decode_pem(text: &[u8], labels: &[&str]) -> Option<Vec<u8>> {
    let text = String::from_utf8_lossy(text);
    labels.iter().find_map(|label| {
        let (_, rest) = text.split_once(&format!("-----BEGIN {label}-----"))?;
        let (body, _) = rest.split_once(&format!("-----END {label}-----"))?;
        decode_lines(body.as_bytes())
    })
}

/// Encodes a message as text in PEM format.
#[must_use]
pub fn to_pem(message: &[u8]) -> String {
    encode_pem("CMS", message)
}

/// Encodes a signature as text, the way `gpgsm` and git expect it.
#[must_use]
pub fn to_armor(signature: &[u8]) -> String {
    encode_pem("SIGNED MESSAGE", signature)
}

/// Kind of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Signed, with or without the contents.
    Signed,
    /// Encrypted.
    Encrypted,
}

/// Finds out what a message in DER format is. `None` if it is no message.
#[must_use]
pub fn kind(message: &[u8]) -> Option<Kind> {
    match read_info(message).ok()?.content_type {
        ID_SIGNED => Some(Kind::Signed),
        ID_ENVELOPED | ID_AUTH_ENVELOPED => Some(Kind::Encrypted),
        _ => None,
    }
}

fn read_info(message: &[u8]) -> Result<ContentInfo, CmsError> {
    let message = ber::to_der(message).ok_or(CmsError::Unreadable)?;
    ContentInfo::from_der(&message).map_err(|_| CmsError::Unreadable)
}

fn write_info(content_type: ObjectIdentifier, content: &impl Encode) -> Result<Vec<u8>, CmsError> {
    let info = ContentInfo {
        content_type,
        content: Any::from_der(&content.to_der()?)?,
    };
    Ok(info.to_der()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_encoding_is_reversible() {
        for length in [0, 1, 47, 48, 49, 500] {
            let data = vec![7; length];
            let text = to_pem(&data);
            assert!(text.lines().all(|line| line.len() <= LINE));
            assert_eq!(decode_pem(text.as_bytes(), &["PKCS7", "CMS"]), Some(data));
        }
        assert_eq!(decode_pem(b"-----BEGIN CMS-----\nAA", &["CMS"]), None);
    }
}
