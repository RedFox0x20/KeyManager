//! Creating SSH key pairs.

use crate::store::{algorithm_name, strength};
use km_core::algorithm::{SshAlgorithm, Strength};
use secrecy::{ExposeSecret, SecretString};
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, PrivateKey, PublicKey};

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

/// Reads a private key and decrypts it if necessary.
///
/// # Errors
/// Fails when the text is not an OpenSSH private key, or the passphrase is
/// missing or wrong.
pub fn unlock(text: &[u8], passphrase: Option<&SecretString>) -> Result<PrivateKey, KeyError> {
    let key = PrivateKey::from_openssh(text)?;
    if !key.is_encrypted() {
        return Ok(key);
    }
    let passphrase = passphrase.ok_or(KeyError::PassphraseNeeded)?;
    // The format has no separate checksum: a wrong passphrase shows up as
    // damaged contents.
    key.decrypt(passphrase.expose_secret())
        .map_err(|_| KeyError::WrongPassphrase)
}

/// Fingerprint of a private key, as the list of keys shows it. The passphrase
/// is not needed.
///
/// # Errors
/// Fails when the text is not an OpenSSH private key.
pub fn fingerprint(text: &[u8]) -> Result<String, KeyError> {
    let key = PrivateKey::from_openssh(text)?;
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
