//! RSA keys of 1024 to 2047 bits, only to open old messages. Nothing here signs
//! or encrypts.
//!
//! The library that does everything else refuses such keys.

use super::CmsError;
use super::key::{Hash, RSA};
use crate::inspect::{SAFE_RSA, modulus_bits};
use der::Decode;
use pkcs8::{DecodePrivateKey, PrivateKeyInfoRef};
use rsa::PrivateKey;
use rsa::pkcs1::{EncodeRsaPublicKey, RsaPrivateKeyRef};
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};
use zeroize::Zeroizing;

/// How a key was packed before it was encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Padding {
    /// PKCS#1 v1.5, which older software uses.
    Pkcs1,
    /// OAEP with this hash function.
    Oaep(Hash),
}

fn read(key: &[u8]) -> Result<PrivateKey, CmsError> {
    PrivateKey::from_pkcs8_der(key).map_err(|error| CmsError::Key(error.to_string()))
}

/// Decrypts with a private key in PKCS#8 form. Random numbers hide from others
/// how long that takes.
///
/// With PKCS#1 v1.5, a wrong padding is no error here. The result is a wrong key
/// of any length then, so that nobody learns what the padding was like.
pub fn decrypt(key: &[u8], padding: Padding, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, CmsError> {
    let key = read(key)?;
    let mut random = rand::rng();
    let opened = match padding {
        Padding::Pkcs1 => key.pkcs1v15_decrypt_with_rng(&mut random, data),
        Padding::Oaep(Hash::Sha1) => key.oaep_decrypt_with_rng::<Sha1, _>(&mut random, data),
        Padding::Oaep(Hash::Sha256) => key.oaep_decrypt_with_rng::<Sha256, _>(&mut random, data),
        Padding::Oaep(Hash::Sha384) => key.oaep_decrypt_with_rng::<Sha384, _>(&mut random, data),
        Padding::Oaep(Hash::Sha512) => key.oaep_decrypt_with_rng::<Sha512, _>(&mut random, data),
    };
    opened.map(Zeroizing::new).map_err(|_| CmsError::CannotOpen)
}

/// Length of a private key in PKCS#8 form, if it is an RSA key that is too short
/// to protect anything new.
pub fn length(key: &[u8]) -> Option<usize> {
    let info = PrivateKeyInfoRef::try_from(key).ok()?;
    if info.algorithm.oid != RSA {
        return None;
    }
    let key = RsaPrivateKeyRef::from_der(info.private_key.as_bytes()).ok()?;
    Some(modulus_bits(key.modulus.as_bytes())).filter(|bits| *bits < SAFE_RSA)
}

/// The public key that belongs to a private key, in the form that certificates
/// have.
pub fn public(key: &[u8]) -> Result<Vec<u8>, CmsError> {
    let public = read(key)?.to_public_key().to_pkcs1_der();
    let public = public.map_err(|error| CmsError::Key(error.to_string()))?;
    Ok(public.as_bytes().to_vec())
}
