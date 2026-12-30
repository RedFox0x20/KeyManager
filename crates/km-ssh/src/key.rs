//! Creating SSH key pairs, and reading private keys.

use crate::store::{algorithm_name, strength};
use km_core::algorithm::{SshAlgorithm, Strength};
use km_legacy::LegacyError;
use pkcs8::{DecodePrivateKey, ObjectIdentifier, PrivateKeyInfoRef};
use secrecy::{ExposeSecret, SecretString};
use ssh_key::private::{EcdsaKeypair, Ed25519Keypair, KeypairData, RsaKeypair};
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, PrivateKey, PublicKey};

const RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const EC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const P521: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");

/// An SSH key operation failed.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// An empty passphrase would leave the key unprotected by accident.
    #[error("the passphrase is empty")]
    EmptyPassphrase,
    /// The key is encrypted and no passphrase was given.
    #[error("the key needs a passphrase")]
    PassphraseNeeded,
    /// The passphrase does not match.
    #[error("the passphrase is wrong")]
    WrongPassphrase,
    /// The key is malformed, or the operation is not possible with it.
    #[error("SSH key error: {0}")]
    Key(#[from] ssh_key::Error),
    /// The key is in an older format, and SSH cannot use it.
    #[error("SSH key error: {0}")]
    Old(LegacyError),
}

impl From<LegacyError> for KeyError {
    fn from(error: LegacyError) -> Self {
        match error {
            LegacyError::PassphraseNeeded => Self::PassphraseNeeded,
            LegacyError::WrongPassphrase => Self::WrongPassphrase,
            error => Self::Old(error),
        }
    }
}

const fn wire_algorithm(algorithm: SshAlgorithm) -> Algorithm {
    match algorithm {
        SshAlgorithm::MlDsa44Ed25519 => Algorithm::MlDsa44Ed25519,
        SshAlgorithm::Ed25519 => Algorithm::Ed25519,
        SshAlgorithm::EcdsaP256 => Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
        SshAlgorithm::EcdsaP384 => Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        },
        // The library generates 4096 bits, which a test checks.
        SshAlgorithm::Rsa4096 => Algorithm::Rsa { hash: None },
    }
}

/// Creates a key pair, encrypted when a passphrase is given.
///
/// # Errors
/// Fails when the passphrase is empty or key generation fails.
pub fn generate(
    algorithm: SshAlgorithm,
    comment: &str,
    passphrase: Option<&SecretString>,
) -> Result<PrivateKey, KeyError> {
    let mut key = PrivateKey::random(&mut rand::rng(), wire_algorithm(algorithm))?;
    key.set_comment(comment);
    protect(key, passphrase)
}

/// Encrypts a key when a passphrase is given.
///
/// # Errors
/// Fails when the passphrase is empty or encryption fails.
pub fn protect(key: PrivateKey, passphrase: Option<&SecretString>) -> Result<PrivateKey, KeyError> {
    match passphrase.map(ExposeSecret::expose_secret) {
        None => Ok(key),
        Some("") => Err(KeyError::EmptyPassphrase),
        Some(passphrase) => Ok(key.encrypt(&mut rand::rng(), passphrase)?),
    }
}

/// Reads a private key and decrypts it if necessary. It may also have one of the
/// formats that OpenSSH wrote before its own, and that OpenSSL writes.
///
/// # Errors
/// Fails when the text is not a private key for SSH, or the passphrase is
/// missing or wrong.
pub fn unlock(text: &[u8], passphrase: Option<&SecretString>) -> Result<PrivateKey, KeyError> {
    let key = match PrivateKey::from_openssh(text) {
        Ok(key) => key,
        Err(_) if is_old(text) => return read_old(text, passphrase),
        Err(error) => return Err(error.into()),
    };
    if !key.is_encrypted() {
        return Ok(key);
    }
    let passphrase = passphrase.ok_or(KeyError::PassphraseNeeded)?;
    // The format has no separate checksum: a wrong passphrase shows up as
    // damaged contents.
    key.decrypt(passphrase.expose_secret())
        .map_err(|_| KeyError::WrongPassphrase)
}

/// Reads a private key as it is to be stored: one in an older format gets the
/// current one, protected by the same passphrase.
///
/// # Errors
/// Fails when the text is not a private key for SSH. For older formats also when a
/// passphrase that is needed is missing or wrong.
pub fn current(text: &[u8], passphrase: Option<&SecretString>) -> Result<PrivateKey, KeyError> {
    match PrivateKey::from_openssh(text) {
        Ok(key) => Ok(key),
        Err(_) if needs_passphrase(text) => protect(unlock(text, passphrase)?, passphrase),
        Err(_) => unlock(text, None),
    }
}

/// Whether nothing can be told about a private key before it is unlocked, since it
/// is encrypted in an older format.
#[must_use]
pub fn needs_passphrase(text: &[u8]) -> bool {
    std::str::from_utf8(text)
        .ok()
        .and_then(km_legacy::describe)
        .is_some_and(|key| key.encrypted)
}

/// Whether the text is a private key in an older format than that of OpenSSH.
#[must_use]
pub fn is_old(text: &[u8]) -> bool {
    std::str::from_utf8(text).is_ok_and(|text| km_legacy::describe(text).is_some())
}

/// Reads a private key in an older format.
fn read_old(text: &[u8], passphrase: Option<&SecretString>) -> Result<PrivateKey, KeyError> {
    let text = std::str::from_utf8(text).map_err(|_| LegacyError::NotFound)?;
    let old = km_legacy::read_private_key(text, passphrase)?;
    let damaged = |_: pkcs8::Error| KeyError::Old(LegacyError::Damaged);
    let der = old.pkcs8.as_slice();
    let algorithm = PrivateKeyInfoRef::try_from(der)
        .map_err(|_| LegacyError::Damaged)?
        .algorithm;
    let curve = || algorithm.parameters_oid().map_err(|_| LegacyError::Damaged);
    let data = match algorithm.oid {
        RSA => {
            let key = rsa::PrivateKey::from_pkcs8_der(der).map_err(damaged)?;
            KeypairData::Rsa(RsaKeypair::try_from(&key)?)
        }
        ED25519 => {
            let key = ed25519_dalek::SigningKey::from_pkcs8_der(der).map_err(damaged)?;
            KeypairData::Ed25519(Ed25519Keypair::from(&key))
        }
        EC => KeypairData::Ecdsa(match curve()? {
            P256 => {
                let key = p256::SecretKey::from_pkcs8_der(der).map_err(damaged)?;
                EcdsaKeypair::NistP256 {
                    public: key.public_key().into(),
                    private: key.into(),
                }
            }
            P384 => {
                let key = p384::SecretKey::from_pkcs8_der(der).map_err(damaged)?;
                EcdsaKeypair::NistP384 {
                    public: key.public_key().into(),
                    private: key.into(),
                }
            }
            P521 => {
                let key = p521::SecretKey::from_pkcs8_der(der).map_err(damaged)?;
                EcdsaKeypair::NistP521 {
                    public: key.public_key().into(),
                    private: key.into(),
                }
            }
            _ => return Err(unsupported("a curve that SSH does not know")),
        }),
        _ => return Err(unsupported("an algorithm that SSH does not know")),
    };
    Ok(PrivateKey::new(data, "")?)
}

fn unsupported(what: &str) -> KeyError {
    KeyError::Old(LegacyError::Unsupported(what.to_owned()))
}

/// Fingerprint of a private key, as the list of keys shows it. The passphrase is
/// needed only for older formats, which say nothing without it.
///
/// # Errors
/// Fails when the text is not a private key for SSH, or when a passphrase that is
/// needed is missing or wrong.
pub fn fingerprint(text: &[u8], passphrase: Option<&SecretString>) -> Result<String, KeyError> {
    let key = match PrivateKey::from_openssh(text) {
        Ok(key) => key,
        Err(_) => unlock(text, passphrase)?,
    };
    Ok(key.fingerprint(HashAlg::Sha256).to_string())
}

/// Description of a public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicInfo {
    /// The key as one line, without its comment.
    pub public_key: String,
    /// Comment behind the key.
    pub comment: String,
    /// SHA-256 fingerprint.
    pub fingerprint: String,
    /// Algorithm name.
    pub algorithm: String,
    /// Resistance to quantum computers, or `None` for an unknown algorithm.
    pub strength: Option<Strength>,
}

/// Reads a public key from one line, as in a `.pub` file.
///
/// # Errors
/// Fails when the line is something else.
pub fn describe_public(line: &str) -> Result<PublicInfo, KeyError> {
    let mut key = PublicKey::from_openssh(line.trim())?;
    let comment = key.comment().to_string();
    key.set_comment("");
    let algorithm = key.algorithm();
    Ok(PublicInfo {
        public_key: key.to_openssh()?.trim().to_owned(),
        comment,
        fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
        algorithm: algorithm_name(&algorithm),
        strength: strength(&algorithm),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_encrypts_the_key_when_given_a_passphrase() {
        let passphrase = SecretString::from("correct horse");
        let key = generate(SshAlgorithm::Ed25519, "me", Some(&passphrase)).unwrap();
        assert!(key.is_encrypted());
    }

    #[test]
    fn generate_rejects_an_empty_passphrase() {
        let error = generate(SshAlgorithm::Ed25519, "", Some(&SecretString::from(""))).unwrap_err();
        assert!(matches!(error, KeyError::EmptyPassphrase), "{error}");
    }

    #[test]
    fn wrong_passphrase_does_not_decrypt_the_key() {
        let passphrase = SecretString::from("correct horse");
        let key = generate(SshAlgorithm::default(), "", Some(&passphrase)).unwrap();
        assert!(key.decrypt("wrong").is_err());
    }
}
