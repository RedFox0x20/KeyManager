//! Secret numbers in the form that the OpenPGP library accepts.
//!
//! `GnuPG` keeps the zero bytes at the beginning of an Ed25519 secret. The
//! library removes them while it reads, and then compares the checksum of the
//! file with that of the shorter number. So it refuses one of 256 such keys, if
//! they have no passphrase.

use pgp::packet::PacketHeader;
use pgp::types::{PacketLength, Tag};
use zeroize::Zeroizing;

/// Version, creation time and algorithm.
const START: usize = 6;
const VERSION_4: u8 = 4;
/// Ed25519 as `GnuPG` stores it.
const EDDSA_LEGACY: u8 = 22;
const CHECKSUM: usize = 2;

/// Splits off a number, which begins with its length in bits.
fn number(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let (bits, _) = data.split_first_chunk()?;
    let length = usize::from(u16::from_be_bytes(*bits)).div_ceil(8);
    data.split_at_checked(bits.len() + length)
}

fn checksum(data: &[u8]) -> u16 {
    data.iter()
        .fold(0, |sum, &byte| sum.wrapping_add(u16::from(byte)))
}

/// The same key without the zero bytes, or `None` if there is nothing to do or
/// the key is damaged. The library then finds the damage again.
fn shorten(body: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (start, rest) = body.split_at_checked(START)?;
    if start.first() != Some(&VERSION_4) || start.last() != Some(&EDDSA_LEGACY) {
        return None;
    }
    let (&curve, _) = rest.split_first()?;
    let (_, rest) = rest.split_at_checked(1 + usize::from(curve))?;
    let (_, rest) = number(rest)?;
    // Zero means that no passphrase protects the secret.
    let secret = rest.strip_prefix(&[0])?;
    let public = &body[..body.len() - secret.len()];
    let (stored, sum) = number(secret)?;
    if sum != checksum(stored).to_be_bytes() {
        return None;
    }
    let digits = &stored[2..];
    let zeros = digits.iter().take_while(|&&digit| digit == 0).count();
    let digits = &digits[zeros..];
    let first = digits.first().filter(|_| zeros > 0)?;
    let bits = digits.len() * 8 - first.leading_zeros() as usize;
    let bits = u16::try_from(bits).ok()?.to_be_bytes();

    // Large enough from the start, so that no copy of the secret is left behind.
    let mut short = Zeroizing::new(Vec::with_capacity(body.len()));
    short.extend_from_slice(public);
    short.extend_from_slice(&bits);
    short.extend_from_slice(digits);
    let sum = checksum(&short[public.len()..]);
    short.extend_from_slice(&sum.to_be_bytes());
    debug_assert_eq!(short.len() + zeros, public.len() + stored.len() + CHECKSUM);
    Some(short)
}

/// Splits off the first packet, and returns its body too.
fn packet(data: &[u8]) -> Option<(PacketHeader, &[u8], &[u8])> {
    let mut rest = data;
    let header = PacketHeader::try_from_reader(&mut rest).ok()?;
    let PacketLength::Fixed(length) = header.packet_length() else {
        return None;
    };
    let (body, rest) = rest.split_at_checked(usize::try_from(length).ok()?)?;
    Some((header, body, rest))
}

/// Rewrites the keys that the library would refuse without reason. Everything
/// else stays as it is. Returns `None` if there are no such keys.
pub fn normalise(data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut result: Option<Zeroizing<Vec<u8>>> = None;
    let mut rest = data;
    while let Some((header, body, after)) = packet(rest) {
        let whole = &rest[..rest.len() - after.len()];
        let done = data.len() - rest.len();
        rest = after;
        let is_secret = matches!(header.tag(), Tag::SecretKey | Tag::SecretSubkey);
        let short = is_secret.then(|| shorten(body)).flatten();
        if let Some(short) = short
            && let Ok(length) = u32::try_from(short.len())
        {
            let result = result.get_or_insert_with(|| {
                let mut start = Zeroizing::new(Vec::with_capacity(data.len() * 2));
                start.extend_from_slice(&data[..done]);
                start
            });
            // The new header may be longer than the old one, but not by as much
            // as the space that was reserved above.
            result.push(header.tag().encode());
            result.push(0xff);
            result.extend_from_slice(&length.to_be_bytes());
            result.extend_from_slice(&short);
        } else if let Some(result) = &mut result {
            result.extend_from_slice(whole);
        }
    }
    if let Some(result) = &mut result {
        result.extend_from_slice(rest);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{Signer, Verdict, sign, verify};
    use crate::transfer::{read, to_public};
    use pgp::composed::PublicOrSecret;
    use pgp::packet::{Packet, PacketParser};

    /// Keys that `gpg` 2.4 made and exported for this test only. Both secrets
    /// begin with a zero byte.
    const KEYS: &str = "-----BEGIN PGP PRIVATE KEY BLOCK-----

lFgEazQeEhYJKwYBBAHaRw8BAQdAArOL5ySz0ANhSEG92My8H3kFfj13kCZdtFIu
dp7GyfYAAQAAldd7uZNpF184wOM5dNmNXh4GKI0v1FbkyEkF6Aub6Q8CtAtaZXJv
IDAxeDA5MYiQBBMWCgA4FiEEkRs8pSzlQHwwmM0h8/DifGyo3aAFAms0HhICGwMF
CwkIBwIGFQoJCAsCBBYCAwECHgECF4AACgkQ8/DifGyo3aDY5QEA5ebyHVk4ql77
JeA10ay5S8m7yLnVcKPw0020Q6Y0V5MBANJl+L/iEtroF5Wva7B/YFiPsLJ/boC8
XwqI0/zaj4sH
=LBq7
-----END PGP PRIVATE KEY BLOCK-----

-----BEGIN PGP PRIVATE KEY BLOCK-----

lFgEazQeOhYJKwYBBAHaRw8BAQdA9aynhBI5CH1Il9GRW7IaYexOcJqwvzxjtRjn
cSOPbo0AAQAAAU90BvuTbTDNvZg4jS+nlagTrB0l3FRlAvVPdWyfTA2YtAtaZXJv
IDExeDAwN4iQBBMWCgA4FiEE9YCxmBInQvWIQJ5aFCPUzupQAYIFAms0HjoCGwMF
CwkIBwIGFQoJCAsCBBYCAwECHgECF4AACgkQFCPUzupQAYLipAD/Yxpn32E7RSbU
iB7PAxjXijddBzMWdD7xwWUtpPt62LEBAPEHTKHeyY0VZ95Gk9QjmmLJy8o4EMSQ
6FN/WX4UMSoI
=ndRN
-----END PGP PRIVATE KEY BLOCK-----
";
    /// Size of the first packet of these keys.
    const PACKET: usize = 90;

    /// The first of the keys in binary form.
    fn binary() -> Vec<u8> {
        let mut data = Vec::new();
        let mut reader = pgp::armor::Dearmor::new(KEYS.as_bytes());
        std::io::Read::read_to_end(&mut reader, &mut data).unwrap();
        data
    }

    #[test]
    fn secret_that_begins_with_zero_is_read_and_works() {
        let contents = read(KEYS.as_bytes());
        assert!(contents.problems.is_empty(), "{:?}", contents.problems);
        assert_eq!(contents.keys.len(), 2);
        for key in contents.keys {
            let public = to_public(&key);
            let PublicOrSecret::Secret(key) = key else {
                panic!("no secret key")
            };
            let signer = Signer::new(key, None).unwrap();
            let signature = sign(&signer, &b"hello"[..]).unwrap();
            let checked = verify(signature.as_bytes(), || Ok(&b"hello"[..]), &[public]).unwrap();
            assert_eq!(checked[0].verdict, Verdict::Valid);
        }
    }

    #[test]
    fn damaged_secret_is_still_refused() {
        let data = binary();
        // The checksum, and the secret that it is for.
        for position in [PACKET - 1, PACKET - 2, PACKET - 10] {
            let mut damaged = data.clone();
            damaged[position] ^= 1;
            assert!(normalise(&damaged).is_none(), "{position}");
            assert!(read(&damaged).keys.is_empty(), "{position}");
        }
    }

    #[test]
    fn everything_else_stays_as_it_is() {
        let data = binary();
        let normal = normalise(&data).unwrap();
        let packets = |data: &[u8]| -> Vec<_> {
            let packets = PacketParser::new(data).skip(1);
            packets.collect::<Result<Vec<Packet>, _>>().unwrap()
        };
        assert_eq!(packets(&data), packets(&normal));
        assert!(normalise(&normal).is_none());
        // Unfinished files and other data do no harm.
        for end in 0..PACKET {
            assert!(normalise(&data[..end]).is_none(), "{end}");
        }
        assert!(normalise(&data[PACKET..]).is_none());
        assert!(normalise(KEYS.as_bytes()).is_none());
    }
}
