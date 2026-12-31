//! Lets `GnuPG` do the work with keys that only it can use.
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_pgp::gnupg::{Belief, Form, Gnupg, GnupgKey};
use km_pgp::key::KeyError;
use km_pgp::message::{MessageError, Verdict};
use km_pgp::store::{KeyStore, StoreError};
use km_testkit::{Sandbox, gnupg_encrypts_with, have_tools};
use secrecy::SecretString;
use std::path::PathBuf;

const CURVES: [&str; 2] = ["secp256k1", "brainpoolP512r1"];

struct Home(Sandbox);

impl Home {
    fn new(curve: &str, passphrase: &str) -> Self {
        let home = Self(Sandbox::new());
        let create = ["--quick-gen-key", "Ann <ann@example.org>", curve, "sign"];
        home.gpg(passphrase, &create);
        let key = home.key();
        home.gpg(
            passphrase,
            &["--quick-add-key", &key.fingerprint, curve, "encr"],
        );
        home
    }

    fn folder(&self) -> PathBuf {
        self.0.path().to_owned()
    }

    fn gnupg(&self) -> Gnupg {
        Gnupg::new(Some(self.folder()))
    }

    fn gpg(&self, passphrase: &str, arguments: &[&str]) -> Vec<u8> {
        let common = "--batch --yes --quiet --pinentry-mode loopback --trust-model always";
        let mut all: Vec<_> = common.split(' ').collect();
        all.extend(["--passphrase", passphrase]);
        all.extend(arguments);
        self.0.run_ok("gpg", &all, b"")
    }

    fn key(&self) -> GnupgKey {
        let mut keys = self.gnupg().own_keys().unwrap();
        assert_eq!(keys.len(), 1);
        keys.pop().unwrap()
    }

    /// Forgets the passphrases.
    fn forget(&self) {
        self.0.run_ok("gpgconf", &["--kill", "gpg-agent"], b"");
    }
}

fn is_missing_passphrase<T>(result: &Result<T, MessageError>) -> bool {
    matches!(result, Err(MessageError::Key(KeyError::PassphraseNeeded)))
}

fn is_wrong_passphrase<T>(result: &Result<T, MessageError>) -> bool {
    matches!(result, Err(MessageError::Key(KeyError::WrongPassphrase)))
}

#[test]
fn keys_that_only_gnupg_can_use_sign_and_decrypt() {
    if !have_tools(&["gpg", "gpgconf"]) {
        return;
    }
    let (right, wrong) = (SecretString::from("pw"), SecretString::from("other"));
    for curve in CURVES {
        let home = Home::new(curve, "pw");
        let (gnupg, key) = (home.gnupg(), home.key());
        assert!(key.can_sign() && key.matches("ann@"), "{key:?}");
        assert_eq!(key.outdated().len(), 1, "{key:?}");
        home.forget();

        let sign =
            |passphrase| gnupg.sign(&key.fingerprint, Form::Separate, passphrase, &b"hi"[..]);
        assert!(is_missing_passphrase(&sign(None)), "{curve}");
        assert!(is_wrong_passphrase(&sign(Some(&wrong))), "{curve}");
        let signature = sign(Some(&right)).unwrap();
        let checked = gnupg.verify(signature.as_bytes(), &b"hi"[..]).unwrap();
        assert_eq!(checked[0].verdict, Verdict::Valid);
        assert_eq!(checked[0].belief, Belief::Confirmed);
        assert_eq!(checked[0].key, key.fingerprint);
        assert_eq!(checked[0].name, "Ann <ann@example.org>");
        let checked = gnupg.verify(signature.as_bytes(), &b"ho"[..]).unwrap();
        assert_eq!(checked[0].verdict, Verdict::Invalid);

        // GnuPG remembers the passphrase now.
        let text = gnupg.sign(&key.fingerprint, Form::ClearText, None, &b"one\ntwo\n"[..]);
        let (checked, seen) = gnupg.open_signed(text.unwrap().as_bytes()).unwrap();
        assert_eq!(checked[0].verdict, Verdict::Valid);
        assert_eq!(seen.trim_ascii(), b"one\ntwo");
        home.forget();

        if !gnupg_encrypts_with(curve) {
            continue;
        }
        let large = b"0123456789".repeat(100_000);
        home.0.write("large", &large);
        let file = home.folder().join("large");
        let file = file.to_str().unwrap();
        let sealed = home.gpg("pw", &["-r", &key.fingerprint, "-o", "-", "-e", file]);
        let open = |passphrase, sealed: &[u8]| {
            let mut output = Vec::new();
            let checked = gnupg.decrypt(passphrase, sealed, &mut output)?;
            Ok((checked, output))
        };
        home.forget();
        assert!(is_missing_passphrase(&open(None, &sealed)), "{curve}");
        assert!(is_wrong_passphrase(&open(Some(&wrong), &sealed)), "{curve}");
        let (checked, output) = open(Some(&right), &sealed).unwrap();
        assert!(checked.is_empty() && output == large, "{curve}");
        let mut damaged = sealed.clone();
        let last = damaged.len() - 5;
        damaged[last] ^= 1;
        assert!(open(Some(&right), &damaged).is_err(), "{curve}");
        assert!(open(Some(&right), &sealed[..sealed.len() / 2]).is_err());
    }
}

/// Everybody can add names to their own key. If the user confirmed only one of
/// them, the others prove nothing.
#[test]
fn gnupg_vouches_only_for_the_name_that_it_confirmed() {
    if !have_tools(&["gpg", "gpgconf"]) {
        return;
    }
    let (me, them) = (Home::new(CURVES[0], ""), Home::new(CURVES[0], ""));
    let (my_id, id) = (me.key().fingerprint, them.key().fingerprint);
    let (real, bank) = ("Ann <ann@example.org>", "Your:Bank");
    them.gpg("", &["--quick-add-uid", &id, bank]);
    them.gpg("", &["--quick-set-primary-uid", &id, bank]);
    let signature = them.gnupg().sign(&id, Form::Separate, None, &b"hi"[..]);
    let signature = signature.unwrap();
    me.0.write("theirs", them.gpg("", &["--export"]));
    me.gpg("", &["--import", "theirs"]);
    let judge = || {
        let checked = me.gnupg().verify(signature.as_bytes(), &b"hi"[..]).unwrap();
        assert_eq!(checked[0].verdict, Verdict::Valid);
        (checked[0].belief, checked[0].name.clone())
    };
    assert_eq!(judge(), (Belief::Unconfirmed, bank.to_owned()));
    for name in [real, bank] {
        me.gpg("", &["-u", &my_id, "--quick-sign-key", &id, name]);
        assert_eq!(judge(), (Belief::Confirmed, name.to_owned()));
    }
    me.forget();
    them.forget();
}

#[test]
fn import_explains_that_gnupg_is_needed() {
    if !have_tools(&["gpg"]) {
        return;
    }
    for curve in CURVES {
        let home = Home::new(curve, "");
        let store = KeyStore::new(home.folder().join("store"));
        for export in ["--export", "--export-secret-keys"] {
            let error = store.import(&home.gpg("", &[export])).unwrap_err();
            let StoreError::OnlyGnupg { curve: found, .. } = &error else {
                panic!("{error}")
            };
            assert_eq!(*found, curve);
            assert!(error.to_string().contains("gpg --import"), "{error}");
        }
        assert_eq!(store.list().unwrap().keys, []);
    }
}

#[test]
fn nothing_is_created_for_users_without_gnupg() {
    if !have_tools(&["gpg"]) {
        return;
    }
    let home = Sandbox::new();
    let folder = home.path().join("gnupg");
    let gnupg = Gnupg::new(Some(folder.clone()));
    assert!(!gnupg.is_in_use());
    assert_eq!(gnupg.own_keys().unwrap(), []);
    assert!(!folder.exists());
}
