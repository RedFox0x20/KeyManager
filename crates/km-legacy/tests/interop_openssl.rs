//! Reads keys that OpenSSL and OpenSSH wrote, and compares the results.
// Only tests call these helpers, and a panic there names the line that failed.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_legacy::{Format, LegacyError, describe, read_private_key};
use km_testkit::{Sandbox, have_tools};
use secrecy::SecretString;

const PASSPHRASE: &str = "pässphrase 1";

struct Keys(Sandbox);

impl Keys {
    fn new() -> Option<Self> {
        have_tools(&["openssl"]).then(|| Self(Sandbox::default()))
    }

    fn openssl(&self, arguments: &[&str]) {
        let output = self.0.command("openssl").args(arguments).output().unwrap();
        assert!(output.status.success(), "{arguments:?}: {output:?}");
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.0.path().join(name)).unwrap()
    }

    /// The key in the current format without protection.
    fn plain(&self, name: &str) -> Vec<u8> {
        self.openssl(&[
            "pkcs8",
            "-topk8",
            "-nocrypt",
            "-in",
            name,
            "-outform",
            "DER",
            "-out",
            "plain.der",
        ]);
        std::fs::read(self.0.path().join("plain.der")).unwrap()
    }

    fn generate(&self) {
        self.openssl(&["genrsa", "-out", "rsa", "2048"]);
        self.openssl(&["ecparam", "-name", "prime256v1", "-genkey", "-out", "ec"]);
    }

    /// Checks that the file holds the same key as `original`.
    fn check(&self, name: &str, original: &str, format: Format, weak: bool) {
        let text = self.read(name);
        let described = describe(&text).unwrap();
        assert_eq!((described.format, described.weak), (format, weak), "{name}");
        assert!(described.encrypted, "{name}");
        let missing = read_private_key(&text, None).err();
        assert_eq!(missing, Some(LegacyError::PassphraseNeeded), "{name}");
        let wrong = read_private_key(&text, Some(&"wrong".into())).err();
        assert_eq!(wrong, Some(LegacyError::WrongPassphrase), "{name}");
        let key = read_private_key(&text, Some(&SecretString::from(PASSPHRASE))).unwrap();
        self.same(&key.pkcs8, original);
    }

    /// Compares through OpenSSL, since an EC key can be written in several ways.
    fn same(&self, pkcs8: &[u8], original: &str) {
        std::fs::write(self.0.path().join("ours.der"), pkcs8).unwrap();
        self.openssl(&[
            "pkcs8", "-topk8", "-nocrypt", "-inform", "DER", "-in", "ours.der", "-out", "ours.pem",
        ]);
        assert_eq!(self.plain("ours.pem"), self.plain(original));
    }
}

#[test]
fn traditional_keys_are_read() {
    let Some(keys) = Keys::new() else { return };
    keys.generate();
    let pass = format!("pass:{PASSPHRASE}");
    for (kind, name) in [("rsa", "rsa"), ("ec", "ec")] {
        let mut plain = vec![kind, "-in", name, "-out", "open"];
        if kind == "rsa" {
            plain.push("-traditional");
        }
        keys.openssl(&plain);
        let text = keys.read("open");
        assert!(!describe(&text).unwrap().encrypted);
        keys.same(&read_private_key(&text, None).unwrap().pkcs8, name);
        for cipher in ["-aes128", "-aes192", "-aes256", "-des3"] {
            let mut locked = plain.clone();
            locked[4] = "locked";
            locked.extend([cipher, "-passout", &pass]);
            keys.openssl(&locked);
            keys.check("locked", name, Format::Traditional, true);
        }
    }
}

#[test]
fn encrypted_pkcs8_is_read_in_old_and_new_forms() {
    let Some(keys) = Keys::new() else { return };
    keys.generate();
    let pass = format!("pass:{PASSPHRASE}");
    for (options, weak) in [
        (&["-v1", "PBE-SHA1-3DES"][..], true),
        (&["-v2", "des3"], true),
        (&["-v2", "aes-256-cbc", "-v2prf", "hmacWithSHA1"], false),
        (&["-v2", "aes-256-cbc"], false),
    ] {
        let mut arguments = vec!["pkcs8", "-topk8", "-in", "rsa", "-out", "locked"];
        arguments.extend(["-passout", &pass]);
        arguments.extend(options);
        keys.openssl(&arguments);
        keys.check("locked", "rsa", Format::Pkcs8, weak);
    }
}

#[test]
fn single_des_is_read() {
    let Some(keys) = Keys::new() else { return };
    keys.generate();
    let pass = format!("pass:{PASSPHRASE}");
    for scheme in ["PBE-MD5-DES", "PBE-SHA1-DES"] {
        keys.openssl(&[
            "pkcs8",
            "-topk8",
            "-in",
            "rsa",
            "-out",
            "locked",
            "-passout",
            &pass,
            "-v1",
            scheme,
            "-provider",
            "legacy",
            "-provider",
            "default",
        ]);
        keys.check("locked", "rsa", Format::Pkcs8, true);
    }
}

#[test]
fn dsa_and_other_texts_are_refused() {
    let dsa = "-----BEGIN DSA PRIVATE KEY-----\nAAAA\n-----END DSA PRIVATE KEY-----\n";
    assert_eq!(read_private_key(dsa, None).err(), Some(LegacyError::Dsa));
    let new = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n";
    assert_eq!(
        read_private_key(new, None).err(),
        Some(LegacyError::NotFound)
    );
    let cut = "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n";
    assert_eq!(
        read_private_key(cut, None).err(),
        Some(LegacyError::NotFound)
    );
    let damaged = "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n";
    assert_eq!(
        read_private_key(damaged, None).err(),
        Some(LegacyError::Damaged)
    );
}
