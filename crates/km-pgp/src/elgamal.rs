//! Opens session keys that are encrypted with `ElGamal`.
//!
//! The OpenPGP library only stores such keys. We never encrypt this way.

use crate::raw::read_mpi;
use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, Odd};
use pgp::composed::PlainSessionKey;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::ser::Serialize as _;
use pgp::types::{EskType, PkeskBytes, PlainSecretParams, PublicParams};
use zeroize::{Zeroize as _, Zeroizing};

/// Shorter primes were never usual, and longer ones only cost time.
const SIZES: std::ops::RangeInclusive<u32> = 1024..=8192;
/// Length of the random exponent that hides the number from the outside.
const BLINDING: u32 = 256;

/// The public numbers: prime, generator and key.
pub struct Public {
    pub p: Vec<u8>,
    pub g: Vec<u8>,
    pub y: Vec<u8>,
}

impl Public {
    pub fn of(params: &PublicParams) -> Option<Self> {
        let PublicParams::Elgamal(params) = params else {
            return None;
        };
        let bytes = params.to_bytes().ok()?;
        let mut data = &bytes[..];
        Some(Self {
            p: read_mpi(&mut data)?,
            g: read_mpi(&mut data)?,
            y: read_mpi(&mut data)?,
        })
    }
}

/// Undoes the encryption. The result is as long as the prime, and still has its
/// padding.
///
/// Takes the same time for each secret. Before the secret is used, the two
/// numbers are replaced by random others with the same contents, so that a sender
/// cannot choose what is calculated.
pub fn decrypt(
    public: &Public,
    secret: &[u8],
    first: &[u8],
    second: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let prime = BoxedUint::from_be_slice_vartime(&public.p);
    let bits = prime.bit_width_vartime();
    if !SIZES.contains(&bits) {
        return None;
    }
    let precision = prime.bits_precision();
    let one = BoxedUint::one_with_precision(precision);
    let last = prime.wrapping_sub(&one);
    let modulus: Odd<BoxedUint> = prime.into_odd().into_option()?;
    let params = BoxedMontyParams::new_vartime(modulus);
    // A number that leads to a small group would reveal a part of the secret.
    let number = |bytes: &[u8]| {
        let number = BoxedUint::from_be_slice(bytes, precision).ok()?;
        (number > one && number < last).then(|| BoxedMontyForm::new(number, &params))
    };
    let (generator, key) = (number(&public.g)?, number(&public.y)?);
    let first = number(first)?;
    let second = BoxedUint::from_be_slice(second, precision).ok()?;
    if second < one || second > last {
        return None;
    }
    let second = BoxedMontyForm::new(second, &params);

    let random = Zeroizing::new(rand::random::<[u8; BLINDING as usize / 8]>());
    let mut hiding = BoxedUint::from_be_slice(&random[..], BLINDING).ok()?;
    let first = first.mul(&generator.pow(&hiding));
    let second = second.mul(&key.pow(&hiding));
    hiding.zeroize();

    let mut secret = BoxedUint::from_be_slice(secret, precision).ok()?;
    // With this exponent, no inverse is needed: a^(p-1) is 1.
    let mut exponent = last.wrapping_sub(&secret);
    let fits = secret < last;
    secret.zeroize();
    let mut shared = first.pow(&exponent);
    exponent.zeroize();
    let mut opened = second.mul(&shared);
    shared.zeroize();
    let mut number = opened.retrieve();
    opened.zeroize();
    let bytes = Zeroizing::new(number.to_be_bytes().into_vec());
    number.zeroize();
    let start = bytes.len().checked_sub(public.p.len())?;
    fits.then(|| Zeroizing::new(bytes[start..].to_vec()))
}

/// Takes the session key out of its padding: `0 2 random 0 cipher key checksum`.
///
/// Looks at everything before it decides, and does not tell what is wrong.
/// Otherwise, somebody who can try many messages could decrypt others.
fn session_key(padded: &[u8]) -> Option<PlainSessionKey> {
    let (start, rest) = padded.split_first_chunk::<2>()?;
    let mut length = 0;
    let mut in_padding = true;
    for byte in rest {
        in_padding &= *byte != 0;
        length += usize::from(in_padding);
    }
    let contents = rest.get(length + 1..).unwrap_or_default();
    let (cipher, contents) = contents.split_first().unwrap_or((&0, &[]));
    let (key, stored) = contents.split_last_chunk::<2>().unwrap_or((&[], &[0; 2]));
    let sum = key
        .iter()
        .fold(0_u16, |sum, byte| sum.wrapping_add((*byte).into()));
    let cipher = SymmetricKeyAlgorithm::from(*cipher);
    let conditions = [
        *start == [0, 2],
        length >= 8,
        !key.is_empty(),
        key.len() == cipher.key_size(),
        sum == u16::from_be_bytes(*stored),
    ];
    let is_right = conditions.into_iter().fold(true, |all, one| all & one);
    is_right.then(|| PlainSessionKey::V3_4 {
        sym_alg: cipher,
        key: key.to_vec().into(),
    })
}

/// Opens an encrypted session key. `None` means that it is not for this key, or
/// damaged.
pub fn open(
    public: &PublicParams,
    secret: &PlainSecretParams,
    values: &PkeskBytes,
    kind: EskType,
) -> Option<PlainSessionKey> {
    let PlainSecretParams::Elgamal(secret) = secret else {
        return None;
    };
    // The newer kind of message forbids this algorithm.
    let (PkeskBytes::Elgamal { first, second }, EskType::V3_4) = (values, kind) else {
        return None;
    };
    let public = Public::of(public)?;
    let padded = decrypt(&public, secret.as_bytes(), first.as_ref(), second.as_ref())?;
    session_key(&padded)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The prime with 1536 bits of RFC 3526, whose generator is 2.
    const P: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74\
        020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245\
        E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE6\
        49286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD96\
        1C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF";

    fn hex(text: &str) -> Vec<u8> {
        let digits = text.as_bytes().chunks(2);
        let byte = |pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
        digits.map(byte).collect()
    }

    struct Pair {
        public: Public,
        x: Vec<u8>,
    }

    fn power(base: &[u8], exponent: &[u8], factor: &[u8]) -> Vec<u8> {
        let p = BoxedUint::from_be_slice_vartime(&hex(P));
        let precision = p.bits_precision();
        let params = BoxedMontyParams::new_vartime(p.into_odd().unwrap());
        let number = |bytes| BoxedUint::from_be_slice(bytes, precision).unwrap();
        let base = BoxedMontyForm::new(number(base), &params);
        let factor = BoxedMontyForm::new(number(factor), &params);
        let result = base.pow(&number(exponent)).mul(&factor).retrieve();
        result.to_be_bytes().into_vec()
    }

    fn pair() -> Pair {
        let x = vec![0x5a; 40];
        let y = power(&[2], &x, &[1]);
        let public = Public {
            p: hex(P),
            g: vec![2],
            y,
        };
        Pair { public, x }
    }

    fn padded(contents: &[u8]) -> Vec<u8> {
        let mut text = vec![7; hex(P).len()];
        let start = text.len() - contents.len();
        text[..2].copy_from_slice(&[0, 2]);
        text[start - 1] = 0;
        text[start..].copy_from_slice(contents);
        text
    }

    fn contents() -> Vec<u8> {
        // AES-128, a key, and its checksum.
        [&[7][..], &[3; 16], &[0, 48]].concat()
    }

    #[test]
    fn encrypted_number_comes_back() {
        let Pair { public, x } = pair();
        let k = [0x33; 40];
        let text = padded(&contents());
        let (a, b) = (power(&[2], &k, &[1]), power(&public.y, &k, &text));
        assert_eq!(*decrypt(&public, &x, &a, &b).unwrap(), text);
        let wrong = decrypt(&public, &[0x5b; 40], &a, &b).unwrap();
        assert_ne!(*wrong, text);
        assert!(session_key(&wrong).is_none());
    }

    #[test]
    fn dangerous_numbers_are_refused() {
        let Pair { mut public, x } = pair();
        let mut last = hex(P);
        *last.last_mut().unwrap() -= 1;
        for a in [vec![], vec![0], vec![1], last, hex(P), vec![0xff; 400]] {
            assert!(decrypt(&public, &x, &a, &[5]).is_none(), "{a:?}");
        }
        assert!(decrypt(&public, &x, &[5], &[0]).is_none());
        assert!(decrypt(&public, &x, &[5], &[5]).is_some());
        assert!(decrypt(&public, &hex(P), &[5], &[5]).is_none());
        // Montgomery form needs an odd number.
        *public.p.last_mut().unwrap() -= 1;
        assert!(decrypt(&public, &x, &[5], &[5]).is_none());
        public.p = vec![0xff; 32];
        assert!(decrypt(&public, &x, &[5], &[5]).is_none());
    }

    #[test]
    fn only_correct_padding_is_accepted() {
        let good = padded(&contents());
        let Some(PlainSessionKey::V3_4 { sym_alg, ref key }) = session_key(&good) else {
            panic!("the session key was refused");
        };
        assert_eq!(sym_alg, SymmetricKeyAlgorithm::AES128);
        assert_eq!(key.as_ref(), [3; 16]);
        // Start, a zero too early, separator, cipher, key and checksum.
        let end = good.len();
        for (at, value) in [
            (0, 1),
            (1, 1),
            (5, 0),
            (end - 20, 1),
            (end - 19, 9),
            (end - 5, 0),
            (end - 1, 0),
        ] {
            let mut bad = good.clone();
            bad[at] = value;
            assert!(session_key(&bad).is_none(), "{at}");
        }
        for nonsense in [&[][..], &[0, 2], &[0, 2, 1, 1, 1, 1, 1, 1, 1, 1], &[2; 300]] {
            assert!(session_key(nonsense).is_none(), "{nonsense:?}");
        }
    }
}
