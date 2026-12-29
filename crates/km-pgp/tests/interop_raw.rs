//! Compares the bare operations for `gpg` with those of `GnuPG` itself.
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_pgp::raw::{Encrypted, Numbers, Part, RawKey, parts};
use km_testkit::{Sandbox, have_tools};
use pgp::composed::{Deserializable, SignedSecretKey};

const CURVES: [&str; 6] = [
    "ed25519/cv25519",
    "nistp256",
    "nistp384",
    "nistp521",
    "brainpoolP256r1",
    "brainpoolP384r1",
];

fn gpg(sandbox: &Sandbox, arguments: &str, input: &[u8]) -> Vec<u8> {
    let common = "--batch --quiet --yes --trust-model always --pinentry-mode loopback";
    let arguments: Vec<_> = common
        .split(' ')
        .chain(arguments.split(' '))
        .map(|argument| if argument == "EMPTY" { "" } else { argument })
        .collect();
    sandbox.run_ok("gpg", &arguments, input)
}

/// Lets `GnuPG` create a key that signs and decrypts.
fn generate(sandbox: &Sandbox, algorithm: &str) -> SignedSecretKey {
    let (sign, encrypt) = algorithm.split_once('/').unwrap_or((algorithm, algorithm));
    let create = format!("--passphrase EMPTY --quick-gen-key {sign} {sign} sign never");
    gpg(sandbox, &create, b"");
    let listed = gpg(sandbox, &format!("--with-colons -k {sign}"), b"");
    let listed = String::from_utf8(listed).unwrap();
    let id = listed.lines().find(|line| line.starts_with("fpr")).unwrap();
    let id = id.split(':').nth(9).unwrap();
    let add = format!("--passphrase EMPTY --quick-add-key {id} {encrypt} encr never");
    gpg(sandbox, &add, b"");
    let secret = gpg(sandbox, &format!("--export-secret-keys {id}"), b"");
    match SignedSecretKey::from_bytes(&secret[..]) {
        Ok(key) => key,
        // The library cannot read a key of `GnuPG` without a passphrase if the
        // secret number begins with a zero. That is one in 256 keys on a curve.
        Err(error) if error.to_string().contains("Invalid checksum") => {
            let delete = format!("--delete-secret-and-public-key {id}");
            gpg(sandbox, &delete, b"");
            generate(sandbox, algorithm)
        }
        Err(error) => panic!("{algorithm}: {error}"),
    }
}

/// The keygrips that `GnuPG` shows.
fn keygrips(sandbox: &Sandbox, key: &SignedSecretKey) -> Vec<String> {
    use pgp::types::KeyDetails as _;
    let arguments = format!("--with-colons --with-keygrip -k {:X}", key.fingerprint());
    let listed = String::from_utf8(gpg(sandbox, &arguments, b"")).unwrap();
    let lines = listed.lines().filter(|line| line.starts_with("grp"));
    lines
        .map(|line| line.split(':').nth(9).unwrap().to_owned())
        .collect()
}

fn check(sandbox: &Sandbox, algorithm: &str) {
    let key = generate(sandbox, algorithm);
    let found = parts(&key.to_public_key());
    let ours: Vec<_> = found.iter().map(|part| part.keygrip.clone()).collect();
    assert_eq!(ours, keygrips(sandbox, &key), "{algorithm}");
    let [sign, decrypt] = &found[..] else {
        panic!("{algorithm}: {found:?}");
    };
    assert!(sign.signs && decrypt.decrypts, "{algorithm}");
    let raw = RawKey::new(key, None).unwrap();
    raw.sign(&sign.fingerprint, 10, &[7; 64]).unwrap();
    for (hash, digest) in [(8, &[7; 31][..]), (2, &[7; 20])] {
        assert!(raw.sign(&sign.fingerprint, hash, digest).is_err());
    }
    refuses_nonsense(&raw, decrypt);
}

/// Points outside of the curve would reveal the secret bit by bit.
fn refuses_nonsense(raw: &RawKey, part: &Part) {
    let bad = [
        Encrypted::Ecdh(Vec::new()),
        Encrypted::Ecdh([&[0x40][..], &[0; 32]].concat()),
        Encrypted::Ecdh([&[4][..], &[1; 64]].concat()),
        Encrypted::Ecdh([&[4][..], &[1; 96]].concat()),
    ];
    // An RSA key answers damaged numbers with random data, so that nobody learns
    // from the errors.
    let of_other_kind = Encrypted::Rsa(vec![1; 256]);
    let is_rsa = matches!(part.numbers, Numbers::Rsa { .. });
    for encrypted in bad.into_iter().chain((!is_rsa).then_some(of_other_kind)) {
        let opened = raw.decrypt(&part.fingerprint, &encrypted);
        assert!(opened.is_err(), "{encrypted:?}");
    }
}

#[test]
fn keygrips_are_those_of_gnupg() {
    if !have_tools(&["gpg"]) {
        return;
    }
    let sandbox = Sandbox::new();
    for algorithm in CURVES {
        check(&sandbox, algorithm);
    }
    check(&sandbox, "rsa2048");
}
