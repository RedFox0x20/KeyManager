//! Checks our SSH keys and signatures against OpenSSH, in both directions.
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_core::algorithm::SshAlgorithm;
use km_ssh::config::Document;
use km_ssh::key::{KeyError, generate};
use km_ssh::signature::{FILE_NAMESPACE, SignatureError, sign, verify};
use km_ssh::store::{KeyStore, PrivatePart, StoreError};
use km_testkit::{Sandbox, have_recent_tools, have_tools};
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
    if !have_recent_tools(&["ssh-keygen"]) {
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
    if !have_recent_tools(&["ssh-keygen"]) {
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
    if !have_recent_tools(&["ssh-keygen"]) {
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
    if !have_recent_tools(&["ssh-keygen"]) {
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
fn signature_by_a_certificate_is_not_called_wrong() {
    if !have_recent_tools(&["ssh-keygen"]) {
        return;
    }
    for &algorithm in SshAlgorithm::ALL {
        let sandbox = Sandbox::new();
        let (name, bits) = keygen_type(algorithm);
        let bits = bits.map_or_else(String::new, |bits| format!(" -b {bits}"));
        sandbox.write("message", MESSAGE);
        for args in [
            "-q -t ed25519 -f ca",
            &format!("-q -t {name}{bits} -f id"),
            "-q -s ca -I me -n me id.pub",
            "-Y sign -n file -f id-cert.pub message",
        ] {
            let args: Vec<_> = args.split(' ').collect();
            let args = match args[..] {
                ["-q", "-t", ..] => [&args[..], &["-N", ""]].concat(),
                _ => args,
            };
            sandbox.run_ok("ssh-keygen", &args, b"");
        }
        let signature = std::fs::read(sandbox.path().join("message.sig")).unwrap();
        let error = verify(&signature, FILE_NAMESPACE, MESSAGE).unwrap_err();
        let is_certificate = matches!(error, SignatureError::Certificate);
        assert!(is_certificate, "{algorithm}: {error}");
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
        ("User", "="),
        ("User", "=me"),
        ("User", "'0"),
        ("User", "it's #1"),
        ("IdentityFile", "=/a"),
        ("IdentityFile", "/a b/it's #1"),
        ("ProxyCommand", "#a 'b c' #d"),
        ("ProxyCommand", "sh -c \"nc '%h' \\\"a  b\\\"\" #d"),
        ("RemoteCommand", "echo 'a  b' #c"),
    ] {
        // Also where only a comment is so far, which is a part of a command.
        for before in ["", "OPTION #", "OPTION=#", "OPTION=x #c"] {
            let before = before.replace("OPTION", option);
            let mut document = Document::parse(&format!("Host a\n{before}\n"));
            document.set("a", option, value).unwrap();
            sandbox.write("config", document.to_string());
            let shown = sandbox.run_ok("ssh", &["-G", "-F", "config", "a"], b"");
            let shown = String::from_utf8(shown).unwrap();
            let line = format!("{} {value}", option.to_lowercase());
            assert!(shown.lines().any(|found| found == line), "{shown}");
        }
    }
}

/// A key that another program wrote in an older format.
struct OldKey {
    what: String,
    text: String,
    encrypted: bool,
    /// The public key, if `openssl` made the key.
    public: Option<PublicKey>,
}

/// The public half of an Ed25519 key, as `openssl` reads it. The `ssh-keygen` of macOS
/// uses `LibreSSL`, and cannot read what `openssl` writes for such a key.
fn ed25519_public(sandbox: &Sandbox, file: &str, pass: &str) -> PublicKey {
    let args = [
        "pkey", "-in", file, "-passin", pass, "-pubout", "-outform", "DER",
    ];
    let der = sandbox.run_ok("openssl", &args, b"");
    // The key itself is at the end.
    let key = ssh_key::public::Ed25519PublicKey(*der.last_chunk().unwrap());
    PublicKey::from(key)
}

/// Keys of all kinds in the formats that `ssh-keygen` and `openssl` can still write.
fn old_keys(sandbox: &Sandbox, passphrase: &str) -> Vec<OldKey> {
    let mut found = Vec::new();
    let mut add = |what: String, secret: &str, public| {
        let text = std::fs::read_to_string(sandbox.path().join("made")).unwrap();
        for name in ["made", "made.pub"] {
            let _ = std::fs::remove_file(sandbox.path().join(name));
        }
        found.push(OldKey {
            what,
            text,
            encrypted: !secret.is_empty(),
            public,
        });
    };
    for secret in ["", passphrase] {
        for format in ["PEM", "PKCS8"] {
            for kind in [
                "rsa 1024",
                "rsa 2048",
                "ecdsa 256",
                "ecdsa 384",
                "ecdsa 521",
            ] {
                let (algorithm, bits) = kind.split_once(' ').unwrap();
                let args = ["-q", "-t", algorithm, "-b", bits, "-m", format];
                let args = [&args[..], &["-N", secret, "-f", "made"]].concat();
                sandbox.run_ok("ssh-keygen", &args, b"");
                add(format!("{kind} {format} `{secret}`"), secret, None);
            }
        }
        let pass = format!("pass:{secret}");
        let mut args = vec!["genpkey", "-algorithm", "ed25519", "-out", "made"];
        if !secret.is_empty() {
            args.extend(["-aes-256-cbc", "-pass", &pass]);
        }
        sandbox.run_ok("openssl", &args, b"");
        let public = ed25519_public(sandbox, "made", &pass);
        add(format!("ed25519 `{secret}`"), secret, Some(public));
    }
    found
}

/// The public key as OpenSSH reads it from a private one.
fn derive(sandbox: &Sandbox, name: &str, passphrase: &str) -> PublicKey {
    let args = ["-y", "-P", passphrase, "-f", name];
    let line = sandbox.run_ok("ssh-keygen", &args, b"");
    PublicKey::from_openssh(&String::from_utf8(line).unwrap()).unwrap()
}

#[test]
fn old_formats_are_converted_without_changing_the_key() {
    if !have_recent_tools(&["ssh-keygen", "openssl"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let store = KeyStore::new(sandbox.path());
    let secret = SecretString::from("correct horse");
    for (number, old) in old_keys(&sandbox, "correct horse").into_iter().enumerate() {
        let what = &old.what;
        let name = format!("old key {number}");
        sandbox.write(&name, &old.text);
        let plain = if old.encrypted { "correct horse" } else { "" };
        let expected = match old.public {
            Some(public) => public,
            None => derive(&sandbox, &name, plain),
        };
        let encrypted = old.encrypted;
        let format = PrivatePart::OldFormat { encrypted };
        assert_eq!(store.private_part(&name).unwrap(), format, "{what}");
        // Without the public file, only an open key can be listed.
        assert_eq!(store.get(&name).is_err(), encrypted, "{what}");

        // Tried before, so that a refusal is known to change nothing.
        if encrypted {
            let wrong = SecretString::from("wrong");
            let error = store.convert(&name, Some(&wrong)).unwrap_err();
            let is_wrong = matches!(error, StoreError::Key(KeyError::WrongPassphrase));
            assert!(is_wrong, "{what}: {error}");
            assert!(store.convert(&name, None).is_err(), "{what}");
            assert_eq!(store.private_part(&name).unwrap(), format, "{what}");
        }
        assert_eq!(store.originals(&name).len(), 0, "{what}");
        let loaded = store.load(&name, Some(&secret)).unwrap();
        let data = expected.key_data();
        assert_eq!(loaded.public_key().key_data(), data, "{what}");

        let kept = store.convert(&name, Some(&secret)).unwrap().unwrap();
        assert_eq!(std::fs::read_to_string(&kept).unwrap(), old.text, "{what}");
        assert_eq!(store.originals(&name), [kept], "{what}");
        let key = store.get(&name).unwrap();
        assert_eq!(key.private.is_encrypted(), encrypted, "{what}");
        assert!(!key.private.is_old(), "{what}");
        let text = std::fs::read_to_string(&key.path).unwrap();
        assert!(text.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert_eq!(derive(&sandbox, &name, plain).key_data(), data, "{what}");
        let public = std::fs::read_to_string(sandbox.path().join(format!("{name}.pub")));
        let public = PublicKey::from_openssh(public.unwrap().trim()).unwrap();
        assert_eq!(public.key_data(), data, "{what}");
        assert_eq!(store.convert(&name, None).unwrap(), None, "{what}");
        #[cfg(unix)]
        assert!(!km_platform::fs::is_exposed(&key.path).unwrap(), "{what}");
    }
}

#[test]
fn old_keys_are_imported_in_the_current_format() {
    if !have_tools(&["ssh-keygen"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let store = KeyStore::new(sandbox.path().join("ssh"));
    let args = "-q -t rsa -b 2048 -m PEM -N secret -C me@work -f sent";
    let args: Vec<_> = args.split(' ').collect();
    sandbox.run_ok("ssh-keygen", &args, b"");
    let sent = sandbox.path().join("sent");
    let error = store.import(&sent, "id", None).unwrap_err();
    let is_missing = matches!(error, StoreError::Key(KeyError::PassphraseNeeded));
    assert!(is_missing, "{error}");
    let secret = SecretString::from("secret");
    let key = store.import(&sent, "id", Some(&secret)).unwrap();
    assert_eq!(key.private, PrivatePart::Encrypted);
    assert_eq!(key.comment, "me@work");
    // With its public file, an encrypted key is listed, and a new passphrase
    // converts it.
    let here = KeyStore::new(sandbox.path());
    let listed = here.get("sent").unwrap();
    assert_eq!(listed.private, PrivatePart::OldFormat { encrypted: true });
    assert_eq!(listed.fingerprint, key.fingerprint);
    let new = SecretString::from("new");
    let kept = here.change_passphrase("sent", Some(&secret), Some(&new));
    assert!(kept.unwrap().is_some());
    let key = here.load("sent", Some(&new)).unwrap();
    assert_eq!(key.comment().to_string(), "me@work");
}

/// OpenSSL writes the parameters of a curve in front of the key.
#[test]
fn keys_with_curve_parameters_are_found() {
    if !have_tools(&["ssh-keygen", "openssl"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let args = ["ecparam", "-name", "prime256v1", "-genkey", "-out", "ec"];
    sandbox.run_ok("openssl", &args, b"");
    let text = std::fs::read(sandbox.path().join("ec")).unwrap();
    sandbox.write("ec", text);
    let store = KeyStore::new(sandbox.path());
    let key = store.get("ec").unwrap();
    let ours = PublicKey::from_openssh(&key.public_key).unwrap();
    assert_eq!(ours.key_data(), derive(&sandbox, "ec", "").key_data());
}

#[test]
fn key_stays_as_it_is_when_its_original_cannot_be_kept() {
    if !have_tools(&["ssh-keygen"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let args = "-q -t rsa -b 2048 -m PEM -N secret -f id".split(' ');
    sandbox.run_ok("ssh-keygen", &args.collect::<Vec<_>>(), b"");
    let before = std::fs::read(sandbox.path().join("id")).unwrap();
    // In the way of the folder.
    sandbox.write("backups", "");
    let store = KeyStore::new(sandbox.path());
    let secret = SecretString::from("secret");
    assert!(store.convert("id", Some(&secret)).is_err());
    assert_eq!(std::fs::read(sandbox.path().join("id")).unwrap(), before);
}
