//! Checks our OpenPGP output against GnuPG and Sequoia, in both directions.
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_core::algorithm::PgpProfile;
use km_pgp::key::generate;
use km_pgp::message::{self, MessageError, Opener, Options, Recipient, Sealed, Signer};
use km_testkit::{Sandbox, have_tools};
use pgp::composed::{ArmorOptions, Deserializable, SignedSecretKey};
use secrecy::SecretString;

const USER: &str = "Test <test@example.org>";
/// Without SLH-DSA, which takes seconds to sign and has a test of its own.
const MODERN: [PgpProfile; 2] = [PgpProfile::MlDsa65MlKem768, PgpProfile::MlDsa87MlKem1024];
/// Our messages consist of encrypted chunks of this size.
const CHUNK: usize = 64 * 1024;
/// Empty, tiny, around the end of a chunk, and many chunks.
const SIZES: [usize; 6] = [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3_000_000];

fn data(size: usize) -> Vec<u8> {
    (0..size)
        .map(|i| u8::try_from(i * 31 % 251).unwrap())
        .collect()
}

fn write_keys(sandbox: &Sandbox, key: &SignedSecretKey) {
    let options = ArmorOptions::default;
    sandbox.write("key.pgp", key.to_armored_string(options()).unwrap());
    let public = key.to_public_key().to_armored_string(options()).unwrap();
    sandbox.write("cert.pgp", public);
}

fn sign(key: &SignedSecretKey, message: &[u8]) -> String {
    message::sign(&Signer::new(key.clone(), None).unwrap(), message).unwrap()
}

fn encrypt(key: &SignedSecretKey, message: &[u8]) -> Vec<u8> {
    let options = Options {
        recipients: vec![Recipient::new(&key.to_public_key()).unwrap()],
        ..Options::default()
    };
    let mut output = Vec::new();
    message::encrypt(&options, message, &mut output).unwrap();
    output
}

fn decrypt(key: &SignedSecretKey, message: &[u8]) -> Result<Vec<u8>, MessageError> {
    let opener = Opener::new(key.clone(), None)?;
    let mut output = Vec::new();
    Sealed::read(message)?.open(&[opener], &[], &[], &mut output)?;
    Ok(output)
}

fn sq_verifies(sandbox: &Sandbox, signature: &str, message: &[u8]) -> bool {
    sandbox.write("message.sig", signature);
    sandbox.write("message", message);
    let args = [
        "verify",
        "--signer-file",
        "cert.pgp",
        "--signature-file",
        "message.sig",
        "message",
    ];
    sandbox.run("sq", &args, b"").status.success()
}

#[test]
fn sequoia_verifies_our_post_quantum_signatures() {
    if !have_tools(&["sq"]) {
        return;
    }
    for profile in MODERN {
        let sandbox = Sandbox::new();
        let key = generate(profile, USER, None).unwrap();
        write_keys(&sandbox, &key);
        for size in SIZES {
            let message = data(size);
            let signature = sign(&key, &message);
            assert!(
                sq_verifies(&sandbox, &signature, &message),
                "{profile}, {size} bytes"
            );
        }
    }
}

#[test]
fn sequoia_rejects_our_signature_for_a_changed_message() {
    if !have_tools(&["sq"]) {
        return;
    }
    for profile in MODERN {
        let sandbox = Sandbox::new();
        let key = generate(profile, USER, None).unwrap();
        write_keys(&sandbox, &key);
        let mut message = data(5000);
        let signature = sign(&key, &message);
        message[2500] ^= 1;
        assert!(!sq_verifies(&sandbox, &signature, &message), "{profile}");
    }
}

#[test]
fn sequoia_decrypts_our_post_quantum_messages() {
    if !have_tools(&["sq"]) {
        return;
    }
    for profile in MODERN {
        let sandbox = Sandbox::new();
        let key = generate(profile, USER, None).unwrap();
        write_keys(&sandbox, &key);
        for size in SIZES {
            let message = data(size);
            let args = ["decrypt", "--recipient-file", "key.pgp"];
            let decrypted = sandbox.run_ok("sq", &args, &encrypt(&key, &message));
            assert!(decrypted == message, "{profile}, {size} bytes");
        }
    }
}

#[test]
fn we_read_post_quantum_messages_from_sequoia() {
    if !have_tools(&["sq"]) {
        return;
    }
    for profile in MODERN {
        let sandbox = Sandbox::new();
        let key = generate(profile, USER, None).unwrap();
        write_keys(&sandbox, &key);
        for size in SIZES {
            let message = data(size);
            let args = ["encrypt", "--without-signature", "--for-file", "cert.pgp"];
            let encrypted = sandbox.run_ok("sq", &args, &message);
            assert!(
                decrypt(&key, &encrypted).unwrap() == message,
                "{profile}, {size} bytes"
            );
        }
    }
}

/// Everything that depends on the kind of key, and only once, because this kind
/// signs so slowly.
#[test]
fn sequoia_and_we_use_the_same_key_with_slh_dsa() {
    if !have_tools(&["sq"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let passphrase = SecretString::from("sesame");
    let key = generate(PgpProfile::SlhDsa128MlKem768, USER, Some(&passphrase)).unwrap();
    key.verify_bindings().unwrap();
    write_keys(&sandbox, &key);

    let signer = Signer::new(key.clone(), Some(&passphrase)).unwrap();
    let signature = message::sign(&signer, &b"hello"[..]).unwrap();
    assert!(sq_verifies(&sandbox, &signature, b"hello"));
    assert!(!sq_verifies(&sandbox, &signature, b"changed"));

    let args = ["encrypt", "--without-signature", "--for-file", "cert.pgp"];
    let encrypted = sandbox.run_ok("sq", &args, b"hello");
    let opener = Opener::new(key.clone(), Some(&passphrase)).unwrap();
    let mut output = Vec::new();
    let sealed = Sealed::read(&encrypted[..]).unwrap();
    sealed.open(&[opener], &[], &[], &mut output).unwrap();
    assert_eq!(output, b"hello");

    // Sequoia can use the secret parts, but only with the passphrase.
    let encrypted = encrypt(&key, b"hello");
    for (password, expected) in [("sesame", true), ("wrong", false)] {
        sandbox.write("password", password);
        let common = ["--batch", "--password-file", "password"];
        let decrypt = ["decrypt", "--recipient-file", "key.pgp"];
        let output = sandbox.run("sq", &[common, decrypt].concat(), &encrypted);
        assert_eq!(output.status.success(), expected, "{password}: {output:?}");
        assert_eq!(output.stdout == b"hello", expected, "{password}");
    }
}

#[test]
fn both_reject_a_message_corrupted_at_any_position() {
    if !have_tools(&["sq"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let key = generate(PgpProfile::default(), USER, None).unwrap();
    write_keys(&sandbox, &key);
    let encrypted = encrypt(&key, &data(3 * CHUNK));
    // Skip the first bytes: they hold packet framing rather than ciphertext.
    for position in [200, encrypted.len() / 2, encrypted.len() - 1] {
        let mut corrupted = encrypted.clone();
        corrupted[position] ^= 1;
        assert!(
            decrypt(&key, &corrupted).is_err(),
            "we accepted byte {position}"
        );
        let args = ["decrypt", "--recipient-file", "key.pgp"];
        let sq = sandbox.run("sq", &args, &corrupted);
        assert!(!sq.status.success(), "sq accepted byte {position}");
    }
}

#[test]
fn we_use_a_post_quantum_key_made_by_sequoia() {
    if !have_tools(&["sq"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let args = "key generate --own-key --without-password --userid Test --profile rfc9580 \
                --cipher-suite mldsa65-ed25519 --output key.pgp --rev-cert key.rev";
    let args: Vec<_> = args.split_whitespace().collect();
    sandbox.run_ok("sq", &args, b"");
    let armored = std::fs::read_to_string(sandbox.path().join("key.pgp")).unwrap();
    let (key, _) = SignedSecretKey::from_string(&armored).unwrap();
    let public = key.to_public_key();
    let public = public.to_armored_string(ArmorOptions::default()).unwrap();
    sandbox.write("cert.pgp", public);

    let signature = sign(&key, b"hello");
    assert!(sq_verifies(&sandbox, &signature, b"hello"));
    assert!(!sq_verifies(&sandbox, &signature, b"changed"));

    for size in [0, 1, CHUNK + 1] {
        let args = ["encrypt", "--without-signature", "--for-file", "cert.pgp"];
        let encrypted = sandbox.run_ok("sq", &args, &data(size));
        assert!(decrypt(&key, &encrypted).unwrap() == data(size), "{size}");
        let args = ["decrypt", "--recipient-file", "key.pgp"];
        let opened = sandbox.run_ok("sq", &args, &encrypt(&key, &data(size)));
        assert!(opened == data(size), "{size}");
    }
}

#[test]
fn gnupg_verifies_our_compatible_signature() {
    if !have_tools(&["gpg"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let key = generate(PgpProfile::GnupgCompatible, USER, None).unwrap();
    write_keys(&sandbox, &key);
    sandbox.run_ok("gpg", &["--batch", "--import", "cert.pgp"], b"");
    sandbox.write("message.sig", sign(&key, b"hello"));
    let args = ["--batch", "--verify", "message.sig", "-"];
    assert!(sandbox.run("gpg", &args, b"hello").status.success());
    assert!(!sandbox.run("gpg", &args, b"changed").status.success());
}

#[test]
fn we_decrypt_a_message_that_gnupg_encrypts_to_our_compatible_key() {
    if !have_tools(&["gpg"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let key = generate(PgpProfile::GnupgCompatible, USER, None).unwrap();
    write_keys(&sandbox, &key);
    sandbox.run_ok("gpg", &["--batch", "--import", "cert.pgp"], b"");
    let args = [
        "--batch",
        "--trust-model",
        "always",
        "-r",
        "test@example.org",
        "-e",
    ];
    let encrypted = sandbox.run_ok("gpg", &args, b"hello");
    assert_eq!(decrypt(&key, &encrypted).unwrap(), b"hello");
}
