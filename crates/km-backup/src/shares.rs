//! Splits a passphrase into shares, of which a chosen number is enough to get
//! it back. Fewer shares reveal nothing about it, except how long it is.
//!
//! # Format of a share
//!
//! `KMS-` and then, written with 32 letters and digits in groups of four:
//! version (1 byte), set (4), threshold (1), number of the share (1), the value
//! from Shamir's scheme over GF(256), and the first 4 bytes of the SHA-256 hash
//! of all these bytes. The shared secret is one byte for its kind (0 for text,
//! 1 for the random bytes of a generated passphrase), followed by its bytes.

use crate::passphrase::{decode, encode_groups, is_exact, random_bytes};
use blahaj::{Share as Point, Sharks};
use rand::Rng;
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use zeroize::Zeroizing;

const PREFIX: &str = "KMS";
const VERSION: u8 = 1;
const CHECKSUM: usize = 4;
/// Version, set, threshold and number.
const HEADER: usize = 7;
const TEXT: u8 = 0;
const GENERATED: u8 = 1;
/// More shares than anyone can give away.
pub const MAX_SHARES: u8 = 100;

/// Splitting or combining failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ShareError {
    /// One share alone must not reveal the secret.
    #[error("at least 2 shares must be needed, and at most {MAX_SHARES} can exist")]
    Numbers,
    /// There is nothing to split.
    #[error("the passphrase is empty")]
    Empty,
    /// The text has a character that shares never contain.
    #[error("`{0}` never occurs in a share; the characters 0, 1, I and O are not used")]
    Character(char),
    /// A character was left out or is wrong.
    #[error("this share is incomplete or mistyped: its checksum does not fit")]
    Damaged,
    /// The share was made by a newer program.
    #[error("this share comes from a newer version of this program")]
    TooNew,
    /// There is no share at all.
    #[error("there is no share in this text; shares start with KMS-")]
    None,
    /// More shares are needed.
    #[error(
        "{have} of {need} shares are here (number {}); {} more needed from set {set}",
        list(.numbers), need - have
    )]
    Missing {
        /// Different shares that are here.
        have: u8,
        /// Shares that are needed.
        need: u8,
        /// Numbers of the shares that are here.
        numbers: Vec<u8>,
        /// The set.
        set: SetId,
    },
    /// The shares come from different sets.
    #[error("share {number} belongs to set {set}, but the others belong to set {expected}")]
    Foreign {
        /// The share that does not fit.
        number: u8,
        /// Its set.
        set: SetId,
        /// The set of the first share.
        expected: SetId,
    },
    /// Shares contradict each other although their checksums fit.
    #[error("the shares contradict each other; at least one of them was forged")]
    Contradiction,
}

fn list(numbers: &[u8]) -> String {
    let numbers: Vec<_> = numbers.iter().map(ToString::to_string).collect();
    numbers.join(", ")
}

/// Tells shares of different secrets apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetId([u8; 4]);

impl fmt::Display for SetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [first, second, third, fourth] = self.0;
        write!(f, "{first:02X}{second:02X}-{third:02X}{fourth:02X}")
    }
}

/// One share.
#[derive(Clone, PartialEq, Eq)]
pub struct Share {
    set: SetId,
    threshold: u8,
    /// The number of the share, followed by its value.
    point: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for Share {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Share {} of set {}", self.number(), self.set)
    }
}

impl Share {
    /// The set that the share belongs to.
    #[must_use]
    pub const fn set(&self) -> SetId {
        self.set
    }

    /// Number of the share within its set, starting at 1.
    #[must_use]
    pub fn number(&self) -> u8 {
        self.point.first().copied().unwrap_or_default()
    }

    /// How many shares are needed.
    #[must_use]
    pub const fn threshold(&self) -> u8 {
        self.threshold
    }

    /// The share as text that can be typed.
    #[must_use]
    pub fn to_text(&self) -> SecretString {
        let mut data = Zeroizing::new(Vec::with_capacity(HEADER + self.point.len() + CHECKSUM));
        data.push(VERSION);
        data.extend(self.set.0);
        data.push(self.threshold);
        data.extend_from_slice(&self.point);
        let checksum = Sha256::digest(&*data);
        data.extend_from_slice(&checksum[..CHECKSUM]);
        // Only a text that never grows or shrinks leaves no copy in memory.
        let text = [PREFIX, "-", encode_groups(&data).as_str()].concat();
        SecretString::from(Zeroizing::new(text).as_str())
    }
}

impl FromStr for Share {
    type Err = ShareError;

    /// Reads one share. Spaces, dashes and case do not matter.
    fn from_str(text: &str) -> Result<Self, ShareError> {
        let text = text.trim_start();
        let start = text.get(..PREFIX.len());
        let has_prefix = start.is_some_and(|start| start.eq_ignore_ascii_case(PREFIX));
        let code = if has_prefix {
            &text[PREFIX.len()..]
        } else {
            text
        };
        let data = decode(code).map_err(ShareError::Character)?;
        if data.is_empty() {
            return Err(ShareError::None);
        }
        // A point needs its number and at least two bytes of the secret.
        if data.len() < HEADER + 2 + CHECKSUM || !is_exact(code, &data) {
            return Err(ShareError::Damaged);
        }
        let (contents, checksum) = data.split_at(data.len() - CHECKSUM);
        if Sha256::digest(contents)[..CHECKSUM] != *checksum {
            return Err(ShareError::Damaged);
        }
        let [version, a, b, c, d, threshold, ref point @ ..] = *contents else {
            return Err(ShareError::Damaged);
        };
        if version != VERSION {
            return Err(ShareError::TooNew);
        }
        if threshold < 2 || point.first() == Some(&0) {
            return Err(ShareError::Damaged);
        }
        Ok(Self {
            set: SetId([a, b, c, d]),
            threshold,
            point: Zeroizing::new(point.to_vec()),
        })
    }
}

/// Splits a passphrase into `count` shares, of which any `threshold` are
/// enough.
///
/// # Errors
/// Fails when the numbers make no sense or the passphrase is empty.
pub fn split(
    passphrase: &SecretString,
    threshold: u8,
    count: u8,
) -> Result<Vec<Share>, ShareError> {
    if threshold < 2 || threshold > count || count > MAX_SHARES {
        return Err(ShareError::Numbers);
    }
    let text = passphrase.expose_secret();
    if text.is_empty() {
        return Err(ShareError::Empty);
    }
    let mut secret = Zeroizing::new(Vec::with_capacity(text.len() + 1));
    // Generated passphrases become shorter shares.
    if let Some(random) = random_bytes(text).filter(|random| *encode_groups(random) == text) {
        secret.push(GENERATED);
        secret.extend_from_slice(&random);
    } else {
        secret.push(TEXT);
        secret.extend_from_slice(text.as_bytes());
    }
    let mut rng = rand::rng();
    let mut set = [0; 4];
    rng.fill_bytes(&mut set);
    let points = Sharks(threshold).dealer_rng(&secret, &mut rng);
    Ok(points
        .take(count.into())
        .map(|point| Share {
            set: SetId(set),
            threshold,
            point: Zeroizing::new(Vec::from(&point)),
        })
        .collect())
}

/// Finds the shares in a text, which can contain other lines around them. A
/// share ends at an empty line or where the next one starts.
pub fn read_all(text: &str) -> Vec<Result<Share, ShareError>> {
    let starts = |line: &str| {
        let start = line.trim_start().get(..PREFIX.len() + 1);
        start.is_some_and(|start| start.eq_ignore_ascii_case("KMS-"))
    };
    if !text.lines().any(starts) {
        // Someone may have left out the prefix.
        let lines = text.lines().filter(|line| !line.trim().is_empty());
        return lines.map(str::parse).collect();
    }
    let mut blocks: Vec<Vec<&str>> = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        if starts(line) {
            blocks.push(vec![line]);
            inside = true;
        } else if line.trim().is_empty() {
            inside = false;
        } else if let Some(block) = blocks.last_mut().filter(|_| inside) {
            block.push(line);
        }
    }
    let blocks = blocks.iter().map(|lines| Zeroizing::new(lines.concat()));
    blocks.map(|block| block.parse()).collect()
}

/// Gets the passphrase back. Shares that are given twice count once.
///
/// # Errors
/// Explains which shares are missing or do not belong together.
pub fn combine(shares: &[Share]) -> Result<SecretString, ShareError> {
    let first = shares.first().ok_or(ShareError::None)?;
    let mut points = BTreeMap::new();
    for share in shares {
        if share.set != first.set {
            return Err(ShareError::Foreign {
                number: share.number(),
                set: share.set,
                expected: first.set,
            });
        }
        let old = points.insert(share.number(), &share.point);
        if old.is_some_and(|old| *old != share.point)
            || share.threshold != first.threshold
            || share.point.len() != first.point.len()
        {
            return Err(ShareError::Contradiction);
        }
    }
    let need = first.threshold;
    let have = u8::try_from(points.len()).unwrap_or(u8::MAX);
    if have < need {
        return Err(ShareError::Missing {
            have,
            need,
            numbers: points.into_keys().collect(),
            set: first.set,
        });
    }
    let points: Vec<_> = points
        .values()
        .map(|point| Point::try_from(point.as_slice()))
        .collect::<Result<_, _>>()
        .map_err(|_| ShareError::Damaged)?;
    let need = usize::from(need);
    let scheme = Sharks(first.threshold);
    let recover = |points: &[Point]| {
        scheme
            .recover(points)
            .map(Zeroizing::new)
            .map_err(|_| ShareError::Contradiction)
    };
    let secret = recover(&points[..need])?;
    // Additional shares must lead to the same secret.
    for end in need + 1..=points.len() {
        if recover(&points[end - need..end])? != secret {
            return Err(ShareError::Contradiction);
        }
    }
    let text = match secret.split_first() {
        Some((&GENERATED, random)) => encode_groups(random),
        Some((&TEXT, text)) => {
            let text = std::str::from_utf8(text).map_err(|_| ShareError::Contradiction)?;
            Zeroizing::new(text.to_owned())
        }
        _ => return Err(ShareError::Contradiction),
    };
    Ok(SecretString::from(text.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::passphrase::generate;
    use std::fmt::Write as _;

    /// All ways to choose some of the shares.
    fn subsets(shares: &[Share]) -> impl Iterator<Item = Vec<Share>> + '_ {
        (0..1_u32 << shares.len()).map(|mask| {
            let chosen = shares.iter().enumerate();
            let chosen = chosen.filter(|(index, _)| mask & (1 << index) != 0);
            chosen.map(|(_, share)| share.clone()).collect()
        })
    }

    #[test]
    fn every_combination_of_enough_shares_and_no_other_recovers_the_secret() {
        for count in 2..=6 {
            for threshold in 2..=count {
                for secret in [generate(), SecretString::from("pässwörd")] {
                    let shares = split(&secret, threshold, count).unwrap();
                    assert_eq!(shares.len(), usize::from(count));
                    for chosen in subsets(&shares) {
                        let result = combine(&chosen);
                        if chosen.len() >= usize::from(threshold) {
                            let text = result.unwrap();
                            assert_eq!(text.expose_secret(), secret.expose_secret());
                        } else if chosen.is_empty() {
                            assert_eq!(result.unwrap_err(), ShareError::None);
                        } else {
                            let error = result.unwrap_err();
                            assert!(matches!(error, ShareError::Missing { .. }), "{error}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn largest_set_works() {
        let secret = generate();
        let shares = split(&secret, MAX_SHARES, MAX_SHARES).unwrap();
        let text = combine(&shares).unwrap();
        assert_eq!(text.expose_secret(), secret.expose_secret());
        assert!(combine(&shares[1..]).is_err());
    }

    #[test]
    fn senseless_numbers_are_refused() {
        for (threshold, count) in [(0, 3), (1, 3), (4, 3), (2, MAX_SHARES + 1)] {
            let error = split(&generate(), threshold, count).unwrap_err();
            assert_eq!(error, ShareError::Numbers);
        }
        assert!(split(&SecretString::from(""), 2, 3).is_err());
    }

    #[test]
    fn missing_shares_are_explained() {
        let shares = split(&generate(), 3, 5).unwrap();
        let some = [shares[3].clone(), shares[0].clone(), shares[3].clone()];
        let error = combine(&some).unwrap_err().to_string();
        assert!(
            error.starts_with("2 of 3 shares are here (number 1, 4); 1 more needed"),
            "{error}"
        );
    }

    #[test]
    fn foreign_and_contradicting_shares_are_recognised() {
        let (a, b) = (
            split(&generate(), 2, 3).unwrap(),
            split(&generate(), 2, 3).unwrap(),
        );
        let error = combine(&[a[0].clone(), b[1].clone()]).unwrap_err();
        assert!(matches!(error, ShareError::Foreign { number: 2, .. }));
        let mut forged = b[1].clone();
        forged.set = a[0].set;
        let all = [a[0].clone(), forged, a[2].clone()];
        assert_eq!(combine(&all).unwrap_err(), ShareError::Contradiction);
    }

    #[test]
    fn every_wrong_character_is_noticed() {
        let share = &split(&generate(), 2, 2).unwrap()[0];
        let text = share.to_text();
        let text = text.expose_secret();
        assert_eq!(text.parse::<Share>().unwrap(), *share);
        for index in PREFIX.len() + 1..text.len() {
            let old = &text[index..=index];
            if old == "-" {
                continue;
            }
            for new in ["7", "K"] {
                if old == new {
                    continue;
                }
                let mut changed = text.to_owned();
                changed.replace_range(index..=index, new);
                assert!(changed.parse::<Share>().is_err(), "{index}");
            }
            let mut shorter = text.to_owned();
            shorter.remove(index);
            assert!(shorter.parse::<Share>().is_err(), "{index}");
        }
        let error = text.replace(&text[4..5], "0").parse::<Share>().unwrap_err();
        assert_eq!(error, ShareError::Character('0'));
    }

    #[test]
    fn shares_are_found_in_a_longer_text() {
        let shares = split(&generate(), 2, 3).unwrap();
        let mut text = String::from("My shares\n\n");
        for share in &shares {
            let code = share.to_text().expose_secret().to_lowercase();
            let (start, end) = code.split_at(20);
            writeln!(
                text,
                "Share {}\n{start}\n  {end}\n\nKeep it safe.",
                share.number()
            )
            .unwrap();
        }
        let found: Result<Vec<_>, _> = read_all(&text).into_iter().collect();
        assert_eq!(found.unwrap(), shares);
        let bare = shares[0].to_text().expose_secret()[4..].to_owned();
        assert_eq!(read_all(&bare), [Ok(shares[0].clone())]);
    }
}
