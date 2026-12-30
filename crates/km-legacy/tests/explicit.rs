//! Keys whose curve has no name, which need no other program. OpenSSL made the files
//! with `openssl ec -param_enc explicit`; the key is only for these tests.
// Only tests call these helpers, and a panic there names the line that failed.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use base64ct::{Base64, Encoding};
use km_legacy::{LegacyError, read_private_key};

const NAMED: &str = include_str!("explicit/named.pem");
const PLAIN: &str = include_str!("explicit/plain.pem");
const ENCRYPTED: &str = include_str!("explicit/encrypted.pem");

#[test]
fn key_on_a_described_curve_equals_the_one_on_a_named_curve() {
    let expected = read_private_key(NAMED, None).unwrap().pkcs8;
    assert_eq!(read_private_key(PLAIN, None).unwrap().pkcs8, expected);
    let passphrase = "correct horse".into();
    let opened = read_private_key(ENCRYPTED, Some(&passphrase)).unwrap();
    assert_eq!(opened.pkcs8, expected);
    let wrong = read_private_key(ENCRYPTED, Some(&"wrong".into())).err();
    assert_eq!(wrong, Some(LegacyError::WrongPassphrase));
}

/// Otherwise somebody could choose a generator for which they know the private key.
#[test]
fn curve_with_any_other_number_is_refused() {
    let body: String = PLAIN
        .lines()
        .filter(|line| !line.starts_with('-'))
        .collect();
    let der = Base64::decode_vec(&body).unwrap();
    // The prime of the curve, which comes first, and its order, which comes last.
    let start = position(&der, &[0xff, 0xff, 0xff, 0xff, 0, 0, 0, 1]);
    let order = position(&der, &[0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0xff]);
    let cofactor = order + 32 + 2;
    assert_eq!(der[cofactor - 2..=cofactor], [2, 1, 1]);
    // The seed has no effect: a bit string of 20 bytes, after the number of unused bits.
    let seed = position(&der, &[3, 21, 0]) + 2;
    let mut refused = 0;
    for index in (start..=cofactor).filter(|index| !(seed..seed + 21).contains(index)) {
        let mut changed = der.clone();
        changed[index] ^= 1;
        let body = Base64::encode_string(&changed);
        let text =
            format!("-----BEGIN EC PRIVATE KEY-----\n{body}\n-----END EC PRIVATE KEY-----\n");
        assert!(read_private_key(&text, None).is_err(), "byte {index}");
        refused += 1;
    }
    assert!(refused > 150, "{refused}");
}

fn position(der: &[u8], bytes: &[u8]) -> usize {
    der.windows(bytes.len())
        .position(|part| part == bytes)
        .unwrap()
}
