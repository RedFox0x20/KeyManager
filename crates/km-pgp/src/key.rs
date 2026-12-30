//! Creating OpenPGP keys.

use km_core::algorithm::PgpProfile;
use pgp::composed::{
    EncryptionCaps, KeyType, SecretKeyParamsBuilder, SignedSecretKey, SubkeyParamsBuilder,
};
use pgp::crypto::aead::AeadAlgorithm;
use pgp::crypto::ecc_curve::ECCCurve;
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::{KeyVersion, Password};
use secrecy::{ExposeSecret, SecretString};

/// An OpenPGP key operation failed.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// An empty passphrase would leave the key unprotected by accident.
    #[error("the passphrase is empty")]
    EmptyPassphrase,
    /// The key is protected and no passphrase was given.
    #[error("the key needs a passphrase")]
    PassphraseNeeded,
    /// The passphrase does not open the key.
    #[error("the passphrase is wrong")]
    WrongPassphrase,
    /// The name on the key cannot be used.
    #[error("invalid user ID: {0}")]
    InvalidUserId(&'static str),
    /// The key does not have this user ID.
    #[error("the key has no valid user ID `{0}`")]
    NoSuchUserId(String),
    /// Without a user ID other people cannot tell whose key it is.
    #[error("the last user ID cannot be revoked; add another one first")]
    LastUserId,
    /// The expiry time is not after the creation of the key.
    #[error("the expiry date must be in the future and before the year 2106")]
    InvalidExpiry,
    /// A revoked key cannot be changed any more.
    #[error("the key is revoked")]
    Revoked,
    /// The file mentions this part of the secret key, but does not contain it.
    #[error(
        "this needs a part of the secret key that is kept elsewhere, such as on a smart card or \
         another computer"
    )]
    Elsewhere,
    /// Two copies of a key could end up with different passphrases in one file.
    #[error(
        "the file adds secret subkeys that may have another passphrase; import the complete \
         secret key instead, protected by a passphrase"
    )]
    MixedProtection,
    /// Some secret parts of a key are encrypted and others are not.
    #[error(
        "only some parts of the secret key have a passphrase, so the others would be stored \
         without protection; set one passphrase for the whole key in the program that it comes \
         from, then export it again"
    )]
    PartlyProtected,
    /// The key parameters do not fit together.
    #[error("invalid key parameters: {0}")]
    Parameters(String),
    /// The OpenPGP library reported an error.
    #[error("OpenPGP error: {0}")]
    Pgp(#[from] pgp::errors::Error),
}

struct Algorithms {
    version: KeyVersion,
    signing: KeyType,
    encryption: KeyType,
}

const fn algorithms(profile: PgpProfile) -> Algorithms {
    match profile {
        PgpProfile::MlDsa65MlKem768 => Algorithms {
            version: KeyVersion::V6,
            signing: KeyType::MlDsa65Ed25519,
            encryption: KeyType::MlKem768X25519,
        },
        PgpProfile::MlDsa87MlKem1024 => Algorithms {
            version: KeyVersion::V6,
            signing: KeyType::MlDsa87Ed448,
            encryption: KeyType::MlKem1024X448,
        },
        PgpProfile::SlhDsa128MlKem768 => Algorithms {
            version: KeyVersion::V6,
            signing: KeyType::SlhDsaShake128s,
            encryption: KeyType::MlKem768X25519,
        },
        // GnuPG 2.4 knows these curves only in their older encoding.
        PgpProfile::GnupgCompatible => Algorithms {
            version: KeyVersion::V4,
            signing: KeyType::Ed25519Legacy,
            encryption: KeyType::ECDH(ECCCurve::Curve25519Legacy),
        },
    }
}

/// Checks the name for a key, which is usually `Name <address>`.
///
/// # Errors
/// Explains what is wrong with it.
pub fn check_user_id(user_id: &str) -> Result<(), KeyError> {
    if user_id.trim().is_empty() {
        Err(KeyError::InvalidUserId("it is empty"))
    } else if user_id.chars().any(char::is_control) {
        Err(KeyError::InvalidUserId("it contains control characters"))
    } else if user_id.len() > 1000 {
        Err(KeyError::InvalidUserId("it is too long"))
    } else {
        Ok(())
    }
}

/// Creates a key that signs and certifies, with a subkey for encryption.
///
/// # Errors
/// Fails when the passphrase is empty or key generation fails.
pub fn generate(
    profile: PgpProfile,
    user_id: &str,
    passphrase: Option<&SecretString>,
) -> Result<SignedSecretKey, KeyError> {
    let passphrase = passphrase.map(ExposeSecret::expose_secret);
    if passphrase == Some("") {
        return Err(KeyError::EmptyPassphrase);
    }
    check_user_id(user_id)?;
    let mut rng = rand::rng();
    let Algorithms {
        version,
        signing,
        encryption,
    } = algorithms(profile);
    let modern = version == KeyVersion::V6;

    let subkey = SubkeyParamsBuilder::default()
        .version(version)
        .key_type(encryption)
        .can_encrypt(EncryptionCaps::All)
        .build()
        .map_err(|e| KeyError::Parameters(e.to_string()))?;
    let mut params = SecretKeyParamsBuilder::default();
    params
        .version(version)
        .key_type(signing)
        .can_certify(true)
        .can_sign(true)
        .feature_seipd_v2(modern)
        .preferred_symmetric_algorithms([SymmetricKeyAlgorithm::AES256].into_iter().collect())
        .preferred_hash_algorithms(
            [HashAlgorithm::Sha512, HashAlgorithm::Sha256]
                .into_iter()
                .collect(),
        )
        .primary_user_id(user_id.to_owned())
        .subkey(subkey);
    if modern {
        params.preferred_aead_algorithms(
            [(SymmetricKeyAlgorithm::AES256, AeadAlgorithm::Ocb)]
                .into_iter()
                .collect(),
        );
    }
    let mut key = params
        .build()
        .map_err(|e| KeyError::Parameters(e.to_string()))?
        .generate(&mut rng)?;

    if let Some(passphrase) = passphrase {
        let password = Password::from(passphrase);
        key.primary_key.set_password(&mut rng, &password)?;
        for subkey in &mut key.secret_subkeys {
            subkey.key.set_password(&mut rng, &password)?;
        }
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_rejects_an_empty_passphrase() {
        let error =
            generate(PgpProfile::default(), "Me", Some(&SecretString::from(""))).unwrap_err();
        assert!(matches!(error, KeyError::EmptyPassphrase), "{error}");
    }

    #[test]
    fn generated_keys_have_valid_self_signatures() {
        // The test with Sequoia checks a key with SLH-DSA, which takes seconds.
        let is_quick = |profile: &&PgpProfile| **profile != PgpProfile::SlhDsa128MlKem768;
        for &profile in PgpProfile::ALL.iter().filter(is_quick) {
            let key = generate(profile, "Me <me@example.org>", None).unwrap();
            assert!(key.verify_bindings().is_ok(), "{profile}");
        }
    }
}
