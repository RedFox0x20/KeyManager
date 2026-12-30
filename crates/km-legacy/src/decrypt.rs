//! The old ways to encrypt a key with a passphrase.

use crate::pem::Encryption;
use crate::{LegacyError, library_decrypt};
use aes::{Aes128, Aes192, Aes256};
use cbc::Decryptor;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, KeyIvInit};
use der::asn1::{ObjectIdentifier, OctetStringRef};
use der::{Decode, Sequence};
use des::{Des, TdesEde3};
use md5::Md5;
use pkcs8::spki::AlgorithmIdentifierRef;
use secrecy::{ExposeSecret, SecretString};
use sha1::Sha1;
use sha1::digest::Digest;
use zeroize::Zeroizing;

/// The schemes of PKCS#5 v1.5 and PKCS#12, which the library does not decrypt.
const MD5_DES: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.3");
const SHA1_DES: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.10");
const SHA1_3DES: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.1.3");
const PBES2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.13");

/// Object identifiers inside of PBES2 that make it weak: 3DES and DES.
const WEAK_CIPHERS: [ObjectIdentifier; 2] = [
    ObjectIdentifier::new_unwrap("1.2.840.113549.3.7"),
    ObjectIdentifier::new_unwrap("1.3.14.3.2.7"),
];

/// A file that asks for more rounds only wants to keep the program busy.
const MOST_ROUNDS: u32 = 10_000_000;

#[derive(Sequence)]
struct EncryptedKey<'a> {
    algorithm: AlgorithmIdentifierRef<'a>,
    data: &'a OctetStringRef,
}

#[derive(Sequence)]
struct Rounds<'a> {
    salt: &'a OctetStringRef,
    count: u32,
}

#[derive(Sequence)]
struct Pbes2<'a> {
    derivation: AlgorithmIdentifierRef<'a>,
    cipher: AlgorithmIdentifierRef<'a>,
}

fn decrypt<D: BlockModeDecrypt + KeyIvInit>(
    key: &[u8],
    iv: &[u8],
    data: &[u8],
) -> Result<Zeroizing<Vec<u8>>, LegacyError> {
    // The lengths come from us, except for a start value in a damaged file.
    let decryptor = D::new_from_slices(key, iv).map_err(|_| LegacyError::Damaged)?;
    decryptor
        .decrypt_padded_vec::<Pkcs7>(data)
        .map(Zeroizing::new)
        .map_err(|_| LegacyError::WrongPassphrase)
}

/// Derives `length` bytes as `EVP_BytesToKey` of OpenSSL does with MD5 and one
/// round, which hardly slows down guessing.
fn traditional_key(passphrase: &[u8], salt: &[u8], length: usize) -> Zeroizing<Vec<u8>> {
    let mut key = Zeroizing::new(Vec::with_capacity(length + 16));
    let mut last = Zeroizing::new(Vec::new());
    while key.len() < length {
        let mut hash = Md5::new();
        hash.update(&*last);
        hash.update(passphrase);
        hash.update(salt);
        *last = hash.finalize().to_vec();
        key.extend_from_slice(&last);
    }
    key.truncate(length);
    key
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    let digit = |byte: u8| char::from(byte).to_digit(16);
    let pairs = pairs.iter().map(|[high, low]| {
        let byte = digit(*high)? << 4 | digit(*low)?;
        u8::try_from(byte).ok()
    });
    rest.is_empty().then(|| pairs.collect()).flatten()
}

/// Decrypts data with a key and an initialization vector.
type Open = fn(&[u8], &[u8], &[u8]) -> Result<Zeroizing<Vec<u8>>, LegacyError>;

/// Opens a key with the headers of the traditional format.
pub fn traditional(
    encryption: &Encryption<'_>,
    data: &[u8],
    passphrase: &SecretString,
) -> Result<Zeroizing<Vec<u8>>, LegacyError> {
    let (length, open): (usize, Open) = match encryption.cipher {
        "AES-128-CBC" => (16, decrypt::<Decryptor<Aes128>>),
        "AES-192-CBC" => (24, decrypt::<Decryptor<Aes192>>),
        "AES-256-CBC" => (32, decrypt::<Decryptor<Aes256>>),
        "DES-EDE3-CBC" => (24, decrypt::<Decryptor<TdesEde3>>),
        "DES-CBC" => (8, decrypt::<Decryptor<Des>>),
        other => return Err(LegacyError::Unsupported(format!("the cipher {other}"))),
    };
    let iv = unhex(encryption.iv).ok_or(LegacyError::Damaged)?;
    let salt = iv.get(..8).ok_or(LegacyError::Damaged)?;
    let key = traditional_key(passphrase.expose_secret().as_bytes(), salt, length);
    open(&key, &iv, data)
}

/// PBKDF1 of PKCS#5 v1.5. Returns the key and the start value for DES.
fn pbkdf1<H: Digest>(passphrase: &[u8], salt: &[u8], count: u32) -> Zeroizing<Vec<u8>> {
    let first = H::new().chain_update(passphrase).chain_update(salt);
    let mut value = Zeroizing::new(first.finalize().to_vec());
    for _ in 1..count {
        *value = H::digest(&*value).to_vec();
    }
    value.truncate(16);
    value
}

/// The key derivation of PKCS#12 with SHA-1 (RFC 7292, appendix B). `id` is 1 for
/// a key and 2 for a start value.
fn pkcs12_key(
    passphrase: &str,
    salt: &[u8],
    count: u32,
    id: u8,
    length: usize,
) -> Zeroizing<Vec<u8>> {
    const BLOCK: usize = 64;
    let fill = |data: &[u8]| -> Vec<u8> {
        let length = data.len().div_ceil(BLOCK) * BLOCK;
        data.iter().copied().cycle().take(length).collect()
    };
    // With a zero at the end, as this format wants.
    let letters = passphrase.encode_utf16().chain([0]);
    let letters: Zeroizing<Vec<u8>> = Zeroizing::new(letters.flat_map(u16::to_be_bytes).collect());
    let mut input = Zeroizing::new([fill(salt), fill(&letters)].concat());
    let mut key = Zeroizing::new(Vec::with_capacity(length + 20));
    loop {
        let first = Sha1::new().chain_update([id; BLOCK]).chain_update(&*input);
        let mut value = Zeroizing::new(first.finalize().to_vec());
        for _ in 1..count {
            *value = Sha1::digest(&*value).to_vec();
        }
        key.extend_from_slice(&value);
        if key.len() >= length {
            key.truncate(length);
            return key;
        }
        // Every block of the input grows by this one and by one.
        let step = Zeroizing::new(fill(&value));
        for block in input.chunks_mut(BLOCK) {
            let mut carry = 1;
            for (byte, add) in block.iter_mut().zip(step.iter()).rev() {
                let sum = u16::from(*byte) + u16::from(*add) + carry;
                let [high, low] = sum.to_be_bytes();
                *byte = low;
                carry = u16::from(high);
            }
        }
    }
}

/// Opens encrypted PKCS#8 (DER).
pub fn pkcs8(der: &[u8], passphrase: &SecretString) -> Result<Zeroizing<Vec<u8>>, LegacyError> {
    let passphrase = passphrase.expose_secret();
    let key = EncryptedKey::from_der(der).map_err(|_| LegacyError::Damaged)?;
    let scheme = key.algorithm.oid;
    if ![MD5_DES, SHA1_DES, SHA1_3DES].contains(&scheme) {
        return library_decrypt(der, passphrase.as_bytes());
    }
    let parameters = key.algorithm.parameters.ok_or(LegacyError::Damaged)?;
    let rounds: Rounds<'_> = parameters.decode_as().map_err(|_| LegacyError::Damaged)?;
    let (salt, count) = (rounds.salt.as_bytes(), rounds.count);
    if salt.is_empty() || count == 0 || count > MOST_ROUNDS {
        return Err(LegacyError::Damaged);
    }
    let data = key.data.as_bytes();
    if scheme == SHA1_3DES {
        let secret = pkcs12_key(passphrase, salt, count, 1, 24);
        let iv = pkcs12_key(passphrase, salt, count, 2, 8);
        return decrypt::<Decryptor<TdesEde3>>(&secret, &iv, data);
    }
    let derived = if scheme == MD5_DES {
        pbkdf1::<Md5>(passphrase.as_bytes(), salt, count)
    } else {
        pbkdf1::<Sha1>(passphrase.as_bytes(), salt, count)
    };
    let (secret, iv) = derived.split_at(8);
    decrypt::<Decryptor<Des>>(secret, iv, data)
}

/// Whether encrypted PKCS#8 (DER) uses a broken cipher or an old scheme. What
/// cannot be read counts as weak.
pub fn is_weak(der: &[u8]) -> bool {
    let Ok(key) = EncryptedKey::from_der(der) else {
        return true;
    };
    if key.algorithm.oid != PBES2 {
        return true;
    }
    let parameters: Option<Pbes2<'_>> = key.algorithm.parameters.and_then(|p| p.decode_as().ok());
    parameters.is_none_or(|parameters| WEAK_CIPHERS.contains(&parameters.cipher.oid))
}
