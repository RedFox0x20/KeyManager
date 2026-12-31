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
use pkcs8::pkcs5::EncryptionScheme;
use pkcs8::pkcs5::pbes2::{Kdf, Pbkdf2Prf};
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

/// A file that asks for more rounds only wants to keep the program busy. This and
/// the limits below are those of `p12-keystore` for PKCS#12 files.
const MOST_ROUNDS: u32 = 10_000_000;
/// Work of one unit of scrypt, in rounds of PBKDF2.
const SCRYPT_ROUNDS: u64 = 3;
/// The most memory that scrypt may take, in bytes.
const MOST_MEMORY: u64 = 1 << 30;
const MOST_PARALLEL: u16 = 16;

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
    if salt.is_empty() || count == 0 {
        return Err(LegacyError::Damaged);
    }
    if count > MOST_ROUNDS {
        return Err(LegacyError::ExcessiveWork);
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

/// Whether the key can be derived with reasonable time and memory. The file chooses
/// both, so this has to be known before the first try.
pub fn is_affordable(scheme: &EncryptionScheme) -> bool {
    let EncryptionScheme::Pbes2(parameters) = scheme else {
        // The library has only fixed schemes besides, and does not decrypt them.
        return true;
    };
    let rounds = match &parameters.kdf {
        Kdf::Pbkdf2(pbkdf2) => {
            let output = match pbkdf2.prf {
                Pbkdf2Prf::HmacWithSha224 => 28,
                Pbkdf2Prf::HmacWithSha256 => 32,
                Pbkdf2Prf::HmacWithSha384 => 48,
                Pbkdf2Prf::HmacWithSha512 => 64,
                // The shortest one, also for those that the library adds later.
                _ => 20,
            };
            // All rounds are repeated for each part of the key.
            let parts = parameters.encryption.key_size().div_ceil(output);
            u64::try_from(parts)
                .unwrap_or(u64::MAX)
                .saturating_mul(pbkdf2.iteration_count.into())
        }
        Kdf::Scrypt(scrypt) => {
            let blocks = scrypt
                .cost_parameter
                .saturating_mul(scrypt.block_size.into());
            if blocks.saturating_mul(128) > MOST_MEMORY || scrypt.parallelization > MOST_PARALLEL {
                return false;
            }
            blocks
                .saturating_mul(scrypt.parallelization.into())
                .saturating_mul(SCRYPT_ROUNDS)
        }
        // Nobody can tell what an unknown one costs.
        _ => return false,
    };
    rounds <= MOST_ROUNDS.into()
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::read_private_key;
    use der::Encode as _;
    use pkcs8::pkcs5::pbes2::{Parameters, Pbkdf2Params, ScryptParams};
    use std::time::{Duration, Instant};

    const SALT: [u8; 16] = [1; 16];

    /// A key whose file demands this derivation. Nothing opens it.
    fn demanding(kdf: Kdf) -> String {
        let mut parameters =
            Parameters::generate_pbkdf2_sha256_aes256cbc(1, &SALT, [2; 16]).unwrap();
        parameters.kdf = kdf;
        let info = pkcs8::EncryptedPrivateKeyInfoRef {
            encryption_algorithm: parameters.into(),
            encrypted_data: OctetStringRef::new(&[3; 32]).unwrap(),
        };
        text(&info.to_der().unwrap())
    }

    fn text(der: &[u8]) -> String {
        use base64ct::Encoding as _;
        let body = base64ct::Base64::encode_string(der);
        format!(
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\n{body}\n-----END ENCRYPTED PRIVATE KEY-----\n"
        )
    }

    fn pbkdf2(prf: Pbkdf2Prf, rounds: u32) -> Kdf {
        let mut parameters = Pbkdf2Params::hmac_sha256(1, &SALT).unwrap();
        parameters.iteration_count = rounds;
        parameters.prf = prf;
        parameters.into()
    }

    fn scrypt(cost_parameter: u64, block_size: u16, parallelization: u16) -> Kdf {
        let mut parameters = ScryptParams::from_params_and_salt(
            pkcs8::pkcs5::scrypt::Params::new(4, 8, 1).unwrap(),
            &SALT,
        )
        .unwrap();
        parameters.cost_parameter = cost_parameter;
        parameters.block_size = block_size;
        parameters.parallelization = parallelization;
        parameters.into()
    }

    #[test]
    fn excessive_work_is_refused_before_it_starts() {
        let start = Instant::now();
        let passphrase = SecretString::from("any");
        for (name, kdf) in [
            ("rounds", pbkdf2(Pbkdf2Prf::HmacWithSha512, u32::MAX)),
            (
                "just too many",
                pbkdf2(Pbkdf2Prf::HmacWithSha256, MOST_ROUNDS + 1),
            ),
            // The key needs two parts with this hash.
            (
                "parts",
                pbkdf2(Pbkdf2Prf::HmacWithSha1, MOST_ROUNDS / 2 + 1),
            ),
            ("memory", scrypt(1 << 40, 8, 1)),
            ("overflow", scrypt(1 << 63, u16::MAX, u16::MAX)),
            ("time", scrypt(1 << 18, 8, 16)),
            ("parallel", scrypt(2, 1, 17)),
        ] {
            let result = read_private_key(&demanding(kdf), Some(&passphrase)).err();
            assert_eq!(result, Some(LegacyError::ExcessiveWork), "{name}");
        }
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
    }

    #[test]
    fn excessive_work_of_an_old_scheme_is_named_as_well() {
        // The scheme with SHA-1 and DES, a salt of eight bytes and 2^31 - 1 rounds.
        let der = [
            &[0x30, 0x2d, 0x30, 0x1d][..],
            &[
                0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0a,
            ],
            &[0x30, 0x10, 0x04, 0x08, 1, 2, 3, 4, 5, 6, 7, 8],
            &[0x02, 0x04, 0x7f, 0xff, 0xff, 0xff],
            &[0x04, 0x0c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ]
        .concat();
        let result = read_private_key(&text(&der), Some(&"any".into())).err();
        assert_eq!(result, Some(LegacyError::ExcessiveWork));
    }

    #[test]
    fn usual_work_is_accepted() {
        for kdf in [
            pbkdf2(Pbkdf2Prf::HmacWithSha256, 600_000),
            pbkdf2(Pbkdf2Prf::HmacWithSha1, MOST_ROUNDS / 2),
            scrypt(1 << 14, 8, 1),
            scrypt(1 << 17, 8, 1),
        ] {
            let mut parameters =
                Parameters::generate_pbkdf2_sha256_aes256cbc(1, &SALT, [2; 16]).unwrap();
            parameters.kdf = kdf.clone();
            assert!(is_affordable(&parameters.into()), "{kdf:?}");
        }
    }
}
