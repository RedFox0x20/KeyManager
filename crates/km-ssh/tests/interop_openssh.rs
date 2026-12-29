//! Checks our SSH keys and signatures against OpenSSH, in both directions.
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_core::algorithm::SshAlgorithm;
use km_ssh::config::Document;
use km_ssh::key::generate;
use km_ssh::signature::{FILE_NAMESPACE, sign, verify};
use km_testkit::{Sandbox, have_tools};
use secrecy::SecretString;
use ssh_key::{LineEnding, PrivateKey, PublicKey};

const MESSAGE: &[u8] = b"signed by one implementation, checked by the other\n";

/// Name after `ssh-keygen -t`, and the size after `-b` if there is one.
fn keygen_type(algorithm: SshAlgorithm) -> (&'static str, Option<&'static str>) {
    match algorithm {
        SshAlgorithm::MlDsa44Ed25519 => ("mldsa44-ed25519", None),
        SshAlgorithm::Ed25519 => ("ed25519", None),
        SshAlgorithm::EcdsaP256 => ("ecdsa", Some("256")),
        SshAlgorithm::EcdsaP384 => ("ecdsa", Some("384")),
        SshAlgorithm::Rsa4096 => ("rsa", Some("4096")),
    }
}

fn openssh_verifies(sandbox: &Sandbox, key: &PrivateKey, signature: &str, message: &[u8]) -> bool {
    let public = key.public_key().to_openssh().unwrap();
    sandbox.write("allowed", format!("me {public}\n"));
    sandbox.write("message.sig", signature);
    let args = "-Y verify -n file -f allowed -I me -s message.sig";
    let args: Vec<_> = args.split(' ').collect();
    sandbox.run("ssh-keygen", &args, message).status.success()
}

#[test]
fn openssh_derives_the_same_public_key() {
    if !have_tools(&["ssh-keygen"]) {
        return;
    }
    for &algorithm in SshAlgorithm::ALL {
        let sandbox = Sandbox::new();
        let key = generate(algorithm, "", None).unwrap();
        sandbox.write("id", key.to_openssh(LineEnding::LF).unwrap().as_bytes());
        let derived = sandbox.run_ok("ssh-keygen", &["-y", "-f", "id"], b"");
        let derived = PublicKey::from_openssh(&String::from_utf8(derived).unwrap()).unwrap();
        assert_eq!(
            derived.key_data(),
            key.public_key().key_data(),
            "{algorithm}"
        );
    }
}

#[test]
fn openssh_reads_an_encrypted_key() {
    if !have_tools(&["ssh-keygen"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let passphrase = SecretString::from("correct horse");
    let key = generate(SshAlgorithm::default(), "", Some(&passphrase)).unwrap();
    sandbox.write("id", key.to_openssh(LineEnding::LF).unwrap().as_bytes());
    sandbox.run_ok(
        "ssh-keygen",
        &["-y", "-f", "id", "-P", "correct horse"],
        b"",
    );
}

#[test]
fn openssh_reports_4096_bits_for_rsa() {
    if !have_tools(&["ssh-keygen"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let key = generate(SshAlgorithm::Rsa4096, "", None).unwrap();
    sandbox.write("id.pub", key.public_key().to_openssh().unwrap());
    let listing = sandbox.run_ok("ssh-keygen", &["-l", "-f", "id.pub"], b"");
    assert!(
        listing.starts_with(b"4096 "),
        "{}",
        String::from_utf8_lossy(&listing)
    );
}

#[test]
fn openssh_accepts_our_signatures() {
    if !have_tools(&["ssh-keygen"]) {
        return;
    }
    for &algorithm in SshAlgorithm::ALL {
        let key = generate(algorithm, "", None).unwrap();
        let signature = sign(&key, FILE_NAMESPACE, MESSAGE).unwrap();
        assert!(
            openssh_verifies(&Sandbox::new(), &key, &signature, MESSAGE),
            "{algorithm}"
        );
    }
}

#[test]
fn openssh_rejects_our_signature_for_a_changed_message() {
    if !have_tools(&["ssh-keygen"]) {
        return;
    }
    let key = generate(SshAlgorithm::default(), "", None).unwrap();
    let signature = sign(&key, FILE_NAMESPACE, MESSAGE).unwrap();
    assert!(!openssh_verifies(
        &Sandbox::new(),
        &key,
        &signature,
        b"changed"
    ));
}

#[test]
fn we_read_openssh_keys_and_verify_their_signatures() {
    if !have_tools(&["ssh-keygen"]) {
        return;
    }
    for &algorithm in SshAlgorithm::ALL {
        let sandbox = Sandbox::new();
        let (name, bits) = keygen_type(algorithm);
        let mut args = vec!["-q", "-N", "", "-f", "id", "-t", name];
        args.extend(bits.iter().flat_map(|bits| ["-b", bits]));
        sandbox.run_ok("ssh-keygen", &args, b"");
        sandbox.write("message", MESSAGE);
        sandbox.run_ok(
            "ssh-keygen",
            &["-Y", "sign", "-n", "file", "-f", "id", "message"],
            b"",
        );

        let key = PrivateKey::read_openssh_file(sandbox.path().join("id")).unwrap();
        let signature = std::fs::read(sandbox.path().join("message.sig")).unwrap();
        let check = |data| verify(&signature, FILE_NAMESPACE, data).unwrap();
        let checked = check(MESSAGE);
        assert!(checked.valid, "{algorithm}");
        let public = PublicKey::from_openssh(&checked.public_key).unwrap();
        assert_eq!(public.key_data(), key.public_key().key_data());
        assert!(!check(b"changed").valid, "{algorithm}");
    }
}

#[test]
fn openssh_reads_the_values_that_we_write() {
    if !have_tools(&["ssh"]) {
        return;
    }
    let sandbox = Sandbox::new();
    for (option, value) in [
        ("User", "#me"),
        ("User", "me #1"),
        ("IdentityFile", "/a b/it's #1"),
        ("ProxyCommand", "#a 'b c' #d"),
        ("RemoteCommand", "echo 'a  b' #c"),
    ] {
        let mut document = Document::parse("Host a\n");
        document.set("a", option, value).unwrap();
        sandbox.write("config", document.to_string());
        let shown = sandbox.run_ok("ssh", &["-G", "-F", "config", "a"], b"");
        let shown = String::from_utf8(shown).unwrap();
        let line = format!("{} {value}", option.to_lowercase());
        assert!(shown.lines().any(|found| found == line), "{shown}");
    }
}
