//! Triple DES, only to open messages from the time before AES.
//!
//! This does not use the library that does everything else here, because its
//! support for DES needs another way to build it, which not every system has.

use super::CmsError;
use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use cbc::Decryptor;
use cbc::cipher::block_padding::{NoPadding, Pkcs7};
use cbc::cipher::{BlockModeDecrypt, KeyIvInit};
use des::TdesEde3;
use zeroize::Zeroizing;

/// Length of a key in bytes.
pub const KEY: usize = 24;
/// Length of a block in bytes.
pub const BLOCK: usize = 8;
/// Start value for the outer layer of a wrapped key, from RFC 3217.
const WRAP_START: [u8; BLOCK] = [0x4a, 0xdd, 0xa2, 0x2c, 0x79, 0xe8, 0x21, 0x05];

fn cipher(key: &[u8], start: &[u8]) -> Result<Decryptor<TdesEde3>, CmsError> {
    Decryptor::new_from_slices(key, start).map_err(|_| CmsError::CannotOpen)
}

/// Decrypts the contents of a message in place, and returns their length. Every
/// failure looks the same, so that nobody learns whether the padding was right.
pub fn open(key: &[u8], start: &[u8], data: &mut [u8]) -> Result<usize, CmsError> {
    let opened = cipher(key, start)?.decrypt_padded::<Pkcs7>(data);
    Ok(opened.map_err(|_| CmsError::CannotOpen)?.len())
}

/// Takes a key out of its wrapping with another one, as in RFC 3217.
pub fn unwrap(wrapping: &[u8], wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, CmsError> {
    let decrypt = |start: &[u8], data: &mut [u8]| {
        let opened = cipher(wrapping, start)?.decrypt_padded::<NoPadding>(data);
        opened.map(|_| ()).map_err(|_| CmsError::CannotOpen)
    };
    // A start value, the key and a checksum.
    if wrapped.len() != BLOCK + KEY + BLOCK {
        return Err(CmsError::CannotOpen);
    }
    let mut data = Zeroizing::new(wrapped.to_vec());
    decrypt(&WRAP_START, &mut data)?;
    data.reverse();
    let (start, inner) = data.split_at_mut(BLOCK);
    decrypt(start, inner)?;
    let (key, checksum) = inner.split_at(KEY);
    let expected = digest(&SHA1_FOR_LEGACY_USE_ONLY, key);
    verify_slices_are_equal(&expected.as_ref()[..BLOCK], checksum)
        .map_err(|_| CmsError::CannotOpen)?;
    Ok(Zeroizing::new(key.to_vec()))
}
