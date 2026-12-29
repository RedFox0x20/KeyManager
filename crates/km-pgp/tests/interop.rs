//! Checks our OpenPGP output against GnuPG and Sequoia, in both directions.
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_core::algorithm::PgpProfile;
use km_pgp::key::generate;
use km_testkit::{Sandbox, have_tools};
use pgp::composed::{
    ArmorOptions, Deserializable, DetachedSignature, Message, MessageBuilder, SignedSecretKey,
};
use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::Password;

const USER: &str = "Test <test@example.org>";
const MODERN: [PgpProfile; 3] = [
    PgpProfile::MlDsa65MlKem768,
    PgpProfile::MlDsa87MlKem1024,
    PgpProfile::SlhDsa128MlKem768,
];
/// Empty, tiny, around the 4 KiB chunk boundary, and several chunks.
const SIZES: [usize; 6] = [0, 1, 4095, 4096, 4097, 3_000_000];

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

fn sign(key: &SignedSecretKey, message: &[u8]) -> Vec<u8> {
    let hash = HashAlgorithm::Sha512;
    let password = Password::empty();
    DetachedSignature::sign_binary_data(
        &mut rand::rng(),
        &key.primary_key,
        &password,
        hash,
        message,
    )
    .unwrap()
    .to_armored_bytes(ArmorOptions::default())
    .unwrap()
}

fn encrypt(key: &SignedSecretKey, message: &[u8]) -> Vec<u8> {
    let mut rng = rand::rng();
    let mut builder = MessageBuilder::from_bytes("", message.to_vec()).seipd_v2(
        &mut rng,
        SymmetricKeyAlgorithm::AES256,
        AeadAlgorithm::Ocb,
        ChunkSize::C4KiB,
    );
    let public = key.to_public_key();
    builder
        .encrypt_to_key(&mut rng, &public.public_subkeys[0].key)
        .unwrap();
    builder.to_vec(&mut rng).unwrap()
}

fn decrypt(key: &SignedSecretKey, message: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let (message, _) = Message::from_reader(message)?;
    let mut message = message.decrypt(&Password::empty(), key)?;
    if message.is_compressed() {
        message = message.decompress()?;
    }
    Ok(message.as_data_vec()?)
}

fn sq_verifies(sandbox: &Sandbox, signature: &[u8], message: &[u8]) -> bool {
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
                decrypt_armored(&key, &encrypted).unwrap() == message,
                "{profile}, {size} bytes"
            );
        }
    }
}

fn decrypt_armored(
    key: &SignedSecretKey,
    message: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let (message, _) = Message::from_armor(message)?;
    let mut message = message.decrypt(&Password::empty(), key)?;
    if message.is_compressed() {
        message = message.decompress()?;
    }
    Ok(message.as_data_vec()?)
}

#[test]
fn both_reject_a_message_corrupted_at_any_position() {
    if !have_tools(&["sq"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let key = generate(PgpProfile::default(), USER, None).unwrap();
    write_keys(&sandbox, &key);
    let encrypted = encrypt(&key, &data(10_000));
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
    key.verify_bindings().unwrap();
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
