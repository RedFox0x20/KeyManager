//! Random passphrases that are easy to write down and to type.

use rand::Rng;
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

/// 32 characters. Those that look alike (0 and O, 1 and I) are left out.
const ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
/// Characters between two dashes.
const GROUP: usize = 4;
/// Random bytes in a passphrase: 120 bits.
pub(crate) const RANDOM_BYTES: usize = 15;

/// Writes bytes with the characters above, without dashes.
fn encode(data: &[u8]) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(data.len() * 2));
    let (mut buffer, mut bits) = (0_u16, 0);
    for &byte in data {
        buffer = (buffer << 8) | u16::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            text.push(ALPHABET[usize::from((buffer >> bits) & 31)].into());
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        text.push(ALPHABET[usize::from((buffer << (5 - bits)) & 31)].into());
    }
    text
}

/// Writes bytes in groups with dashes between them.
pub(crate) fn encode_groups(data: &[u8]) -> Zeroizing<String> {
    let plain = encode(data);
    let mut text = Zeroizing::new(String::with_capacity(plain.len() * 2));
    for (index, character) in plain.chars().enumerate() {
        if index > 0 && index % GROUP == 0 {
            text.push('-');
        }
        text.push(character);
    }
    text
}

/// Reads such text. Spaces, dashes and case do not matter. Fails with the first
/// character that is never used.
pub(crate) fn decode(text: &str) -> Result<Zeroizing<Vec<u8>>, char> {
    let mut data = Zeroizing::new(Vec::with_capacity(text.len()));
    let (mut buffer, mut bits) = (0_u16, 0);
    let characters = text.chars().filter(|c| !c.is_whitespace() && *c != '-');
    for character in characters {
        let upper = character.to_ascii_uppercase();
        let value = ALPHABET.iter().position(|&c| char::from(c) == upper);
        let value = value.and_then(|v| u16::try_from(v).ok()).ok_or(character)?;
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            data.push(u8::try_from(buffer >> bits).unwrap_or_default());
            buffer &= (1 << bits) - 1;
        }
    }
    Ok(data)
}

/// Whether the text has no leftover bits, which [`decode`] ignores.
pub(crate) fn is_exact(text: &str, data: &[u8]) -> bool {
    let typed = text.chars().filter(|c| !c.is_whitespace() && *c != '-');
    typed
        .map(|c| c.to_ascii_uppercase())
        .eq(encode(data).chars())
}

/// Creates a passphrase of six groups, such as `7KQW-…`, that nobody can guess.
#[must_use]
pub fn generate() -> SecretString {
    let mut random = Zeroizing::new([0; RANDOM_BYTES]);
    rand::rng().fill_bytes(&mut *random);
    SecretString::from(encode_groups(&*random).as_str())
}

/// The random bytes of a generated passphrase, or `None` if the text is not
/// one.
pub(crate) fn random_bytes(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let data = decode(text).ok()?;
    let characters = text.chars().filter(|c| !c.is_whitespace() && *c != '-');
    (characters.count() == RANDOM_BYTES * 8 / 5).then_some(data)
}

/// Corrects the case and the dashes of a generated passphrase that was typed.
/// Returns `None` when the text is a passphrase of another kind.
#[must_use]
pub fn normalize(typed: &SecretString) -> Option<SecretString> {
    let random = random_bytes(typed.expose_secret())?;
    Some(SecretString::from(encode_groups(&random).as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_and_bytes_are_converted_both_ways() {
        for length in 0..40_u8 {
            let data: Vec<u8> = (0..length).map(|i| i.wrapping_mul(97) ^ 0xa5).collect();
            assert_eq!(*decode(&encode_groups(&data)).unwrap(), data);
        }
        assert_eq!(decode("ABC0"), Err('0'));
    }

    #[test]
    fn passphrases_are_different_and_survive_careless_typing() {
        let (a, b) = (generate(), generate());
        assert_ne!(a.expose_secret(), b.expose_secret());
        let text = a.expose_secret();
        assert_eq!(text.len(), 29, "{text}");
        let typed = format!(" {} ", text.to_lowercase().replace('-', " "));
        let normal = normalize(&SecretString::from(typed)).unwrap();
        assert_eq!(normal.expose_secret(), text);
        assert!(normalize(&SecretString::from("correct horse")).is_none());
        assert!(normalize(&SecretString::from(&text[..28])).is_none());
    }
}
