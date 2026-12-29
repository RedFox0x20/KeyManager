//! The test vectors for age of the C2SP project, <https://c2sp.org/CCTV/age>.
//!
//! Those with more than 40 kB are left out, and compressed ones are unpacked.
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed step should fail the test")]

use km_files::Error;
use km_files::age::{Identity, Opener, Sealed};
use secrecy::SecretString;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::path::Path;

/// The library accepts these on purpose, because old versions of rage wrote such
/// files. They are still protected against changes.
const TOLERATED: [&str; 2] = ["stanza_missing_body", "stanza_missing_final_line"];

/// Opens a file with the first key that fits.
fn open(file: &[u8], openers: &[Opener]) -> Result<Vec<u8>, Error> {
    let mut result = Err(Error::NoMatchingKey);
    for opener in openers {
        let mut output = Vec::new();
        result = Sealed::read(file)?
            .open(opener, &mut output)
            .map(|()| output);
        if !matches!(result, Err(Error::NoMatchingKey)) {
            break;
        }
    }
    result
}

fn check(name: &str, vector: &[u8]) {
    let end = vector.windows(2).position(|w| w == b"\n\n").unwrap();
    let (head, file) = (&vector[..end], &vector[end + 2..]);
    let (mut expected, mut payload, mut openers) = ("", "", Vec::new());
    for line in std::str::from_utf8(head).unwrap().lines() {
        let (key, value) = line.split_once(": ").unwrap();
        match key {
            "expect" => expected = value,
            "payload" => payload = value,
            "identity" => openers.push(Opener::Identity(Identity::parse(value).unwrap())),
            "passphrase" => openers.push(Opener::Password(SecretString::from(value))),
            _ => {}
        }
    }
    let result = open(file, &openers);
    match expected {
        "success" => {
            let output = result.unwrap_or_else(|error| panic!("{name}: {error}"));
            let hash = Sha256::digest(&output);
            let hash = hash.iter().fold(String::new(), |mut text, byte| {
                write!(text, "{byte:02x}").unwrap();
                text
            });
            assert_eq!(hash, payload, "{name}");
        }
        "no match" => assert!(
            matches!(result, Err(Error::NoMatchingKey | Error::WrongPassphrase)),
            "{name}: {result:?}"
        ),
        _ if TOLERATED.contains(&name) => assert!(result.is_ok(), "{name}: now refused"),
        _ => assert!(result.is_err(), "{name}: {expected}"),
    }
}

#[test]
fn all_vectors_have_the_expected_result() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/age-vectors");
    let mut count = 0;
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        check(&name, &std::fs::read(&path).unwrap());
        count += 1;
    }
    assert!(count > 120, "{count}");
}
