//! Checks that GnuPG and Sequoia see our changes to keys the way we do, and
//! that we read keys made by GnuPG.
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_core::algorithm::PgpProfile;
use km_pgp::edit::{self, Reason};
use km_pgp::gnupg::Gnupg;
use km_pgp::info::now;
use km_pgp::key::KeyError;
use km_pgp::message::{Opener, Sealed, Signer, sign};
use km_pgp::store::{KeyStore, SecretPart, StoreError};
use km_testkit::{Sandbox, have_tools};
use pgp::types::KeyDetails as _;
use secrecy::{ExposeSecret, SecretString};

const ME: &str = "Me <me@example.org>";
const DAY: u64 = 24 * 60 * 60;

/// SLH-DSA takes seconds for each signature, and changes to a key do not depend
/// on its kind. `interop.rs` compares a key of that kind.
fn quick_profiles() -> impl Iterator<Item = PgpProfile> {
    let all = PgpProfile::ALL.iter().copied();
    all.filter(|&profile| profile != PgpProfile::SlhDsa128MlKem768)
}

fn store(sandbox: &Sandbox) -> KeyStore {
    KeyStore::new(sandbox.path().join("store"))
}

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap()
}

/// A key after every kind of change, and its expiry time.
fn changed_key(store: &KeyStore, profile: PgpProfile) -> (String, u64) {
    let key = store
        .generate(profile, ME, Some(now() + DAY), None)
        .unwrap();
    let expires = now() + 100 * DAY;
    let key = store
        .edit(&key.info.fingerprint, None, |key, password| {
            edit::set_expiry(key, password, Some(expires))?;
            edit::add_user_id(key, password, "Second")?;
            edit::add_user_id(key, password, "Third")?;
            edit::revoke_user_id(key, password, "Second")?;
            edit::add_encryption_subkey(key, password, None)
        })
        .unwrap();
    (key.info.fingerprint, expires)
}

fn gnupg_listing(sandbox: &Sandbox) -> Vec<Vec<String>> {
    let args = [
        "--batch",
        "--with-colons",
        "--list-options",
        "show-unusable-uids",
        "-k",
    ];
    let listing = text(sandbox.run_ok("gpg", &args, b""));
    listing
        .lines()
        .map(|line| line.split(':').map(str::to_owned).collect())
        .collect()
}

#[test]
fn gnupg_agrees_with_us_about_a_changed_key() {
    if !have_tools(&["gpg"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let (id, expires) = changed_key(&store, PgpProfile::GnupgCompatible);
    let public = store.export_public(&id).unwrap();
    sandbox.run_ok("gpg", &["--batch", "--import"], public.as_bytes());

    let listing = gnupg_listing(&sandbox);
    let rows = |kind: &str| -> Vec<_> { listing.iter().filter(|row| row[0] == kind).collect() };
    assert_eq!(rows("pub")[0][6], expires.to_string());
    let users: Vec<_> = rows("uid")
        .iter()
        .map(|r| (r[9].clone(), r[1] == "r"))
        .collect();
    for expected in [(ME, false), ("Second", true), ("Third", false)] {
        let expected = (expected.0.to_owned(), expected.1);
        assert!(users.contains(&expected), "{expected:?} in {users:?}");
    }
    let encrypting = rows("sub").iter().filter(|row| row[11] == "e").count();
    assert_eq!(encrypting, 2);
}

#[test]
fn sequoia_agrees_with_us_about_a_changed_key() {
    if !have_tools(&["sq"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let keys: Vec<_> = quick_profiles()
        .map(|profile| (profile, changed_key(&store, profile).0))
        .collect();
    // Changes within the same second get consecutive times, so the last ones are
    // slightly ahead of the clock, and Sequoia ignores them until then.
    std::thread::sleep(std::time::Duration::from_secs(3));
    for (profile, id) in keys {
        sandbox.write("cert.pgp", store.export_public(&id).unwrap());
        let report = text(sandbox.run_ok("sq", &["inspect", "cert.pgp"], b""));
        assert!(report.contains(&id), "{profile}: {report}");
        let second = report.split("UserID: Second").nth(1).unwrap();
        let second = second.split("UserID:").next().unwrap();
        assert!(second.contains("Revoked"), "{profile}: {report}");
        assert!(report.contains("Expiration time"), "{profile}: {report}");
        assert!(report.contains("UserID: Third"), "{profile}: {report}");
        assert_eq!(report.matches("Subkey: ").count(), 2, "{profile}: {report}");
        for bad in ["Invalid", "invalid", "Bad signature"] {
            assert!(!report.contains(bad), "{profile}: {report}");
        }

        // It also encrypts to the new subkey, which we must be able to use.
        let args = ["encrypt", "--without-signature", "--for-file", "cert.pgp"];
        let message = sandbox.run_ok("sq", &args, b"hello");
        let key = store.secret_key(&id).unwrap();
        let newest = key.secret_subkeys.last().unwrap().key.legacy_key_id();
        let sealed = Sealed::read(&message[..]).unwrap();
        let ids: Vec<_> = sealed.addressees().into_iter().map(|(id, _)| id).collect();
        let mut opened = Vec::new();
        let openers = [Opener::new(key, None).unwrap()];
        sealed.open(&openers, &[], &[], &mut opened).unwrap();
        assert_eq!(opened, b"hello", "{profile}");
        let newest = newest.to_string().to_uppercase();
        let is_new = |id: &String| id.to_uppercase() == newest;
        assert!(ids.iter().any(is_new), "{profile}: {ids:?}");
    }
}

#[test]
fn both_accept_our_emergency_revocation() {
    if !have_tools(&["gpg", "sq"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let key = store
        .generate(PgpProfile::GnupgCompatible, ME, None, None)
        .unwrap();
    let id = key.info.fingerprint;
    let public = store.export_public(&id).unwrap();
    let revocation = std::fs::read(store.revocation_path(&id)).unwrap();
    sandbox.run_ok("gpg", &["--batch", "--import"], public.as_bytes());
    sandbox.run_ok("gpg", &["--batch", "--import"], &revocation);
    let listing = gnupg_listing(&sandbox);
    let key = listing.iter().find(|row| row[0] == "pub").unwrap();
    assert_eq!(key[1], "r");

    for profile in quick_profiles() {
        let key = store.generate(profile, ME, None, None).unwrap();
        let id = key.info.fingerprint;
        store
            .revoke(&id, None, Reason::Compromised, "stolen")
            .unwrap();
        sandbox.write("revoked.pgp", store.export_public(&id).unwrap());
        let report = text(sandbox.run_ok("sq", &["inspect", "revoked.pgp"], b""));
        assert!(report.contains("Revoked"), "{profile}: {report}");
        assert!(report.contains("stolen"), "{profile}: {report}");
    }
}

#[test]
fn sequoia_opens_our_protected_key_only_with_its_passphrase() {
    if !have_tools(&["sq"]) {
        return;
    }
    for profile in quick_profiles() {
        let sandbox = Sandbox::new();
        let store = store(&sandbox);
        let passphrase = SecretString::from("correct horse");
        let key = store
            .generate(profile, ME, None, Some(&passphrase))
            .unwrap();
        let secret = store.export_secret(&key.info.fingerprint).unwrap();
        sandbox.write("key.pgp", secret.expose_secret());
        sandbox.write("right", "correct horse");
        sandbox.write("wrong", "battery staple");
        for (file, expected) in [("right", true), ("wrong", false)] {
            let args = [
                "--batch",
                "--password-file",
                file,
                "sign",
                "--signer-file",
                "key.pgp",
                "--message",
            ];
            let output = sandbox.run("sq", &args, b"hello");
            assert_eq!(
                output.status.success(),
                expected,
                "{profile}, {file}: {output:?}"
            );
        }
    }
}

#[test]
fn keys_travel_from_gnupg_to_us_and_back() {
    if !have_tools(&["gpg"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let passphrase = SecretString::from("correct horse");
    let gnupg = Gnupg::new(Some(sandbox.path().to_owned()));
    for (kind, name) in [("rsa2048", "Old"), ("future-default", "New")] {
        let args = "--batch --pinentry-mode loopback --passphrase-fd 0 --quick-generate-key";
        let mut args: Vec<_> = args.split_whitespace().collect();
        args.extend([name, kind, "default", "1y"]);
        sandbox.run_ok("gpg", &args, b"correct horse\n");
    }
    // A signature by someone else must not get in the way.
    let args = "--batch --pinentry-mode loopback --passphrase-fd 0 --quick-sign-key";
    let mut args: Vec<_> = args.split_whitespace().collect();
    let keys = gnupg.list().unwrap();
    let old = keys.iter().find(|key| key.user_ids == ["Old"]).unwrap();
    args.push(&old.fingerprint);
    args.splice(0..0, ["--local-user", "New"]);
    sandbox.run_ok("gpg", &args, b"correct horse\n");

    assert_eq!(keys.len(), 2);
    for key in &keys {
        assert!(key.secret && !key.unusable, "{key:?}");
        let public = gnupg.export_public(&key.fingerprint).unwrap();
        let imported = &store.import(&public).unwrap().keys[0].key;
        assert_eq!(imported.info.fingerprint, key.fingerprint);
        assert_eq!(imported.info.name(), key.user_ids[0]);
        assert!(imported.info.expires.is_some());

        let secret = gnupg
            .export_secret(&key.fingerprint, Some(&passphrase))
            .unwrap();
        let imported = store.import(secret.expose_secret().as_bytes()).unwrap();
        let imported = &imported.keys[0];
        assert_eq!(imported.key.secret, SecretPart::Encrypted);
        let change = |key: &mut _, password: &_| edit::add_user_id(key, password, "Added here");
        store
            .edit(&key.fingerprint, Some(&passphrase), change)
            .unwrap();
        gnupg
            .import(store.export_public(&key.fingerprint).unwrap().as_bytes())
            .unwrap();
    }
    for key in gnupg.list().unwrap() {
        assert!(key.user_ids.contains(&"Added here".to_owned()), "{key:?}");
    }
}

#[test]
fn key_with_an_offline_primary_key_from_gnupg_is_usable() {
    if !have_tools(&["gpg"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let gpg = |args: &[&str]| {
        let usual = [
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase-fd",
            "0",
        ];
        sandbox.run_ok("gpg", &[&usual[..], args].concat(), b"pw\n")
    };
    gpg(&["--quick-generate-key", ME, "ed25519", "cert", "1y"]);
    let gnupg = Gnupg::new(Some(sandbox.path().to_owned()));
    let id = gnupg.list().unwrap().remove(0).fingerprint;
    for (algorithm, usage) in [("ed25519", "sign"), ("cv25519", "encr")] {
        gpg(&["--quick-add-key", &id, algorithm, usage, "1y"]);
    }
    let subkeys = gpg(&["--export-secret-subkeys", &id]);
    let complete = gpg(&["--export-secret-keys", &id]);

    let store = store(&sandbox);
    let key = store.import(&subkeys).unwrap().keys.remove(0).key;
    assert_eq!(key.secret, SecretPart::Encrypted);
    assert!(key.offline_primary);
    let (passphrase, new) = (SecretString::from("pw"), SecretString::from("new"));
    store
        .change_passphrase(&id, Some(&passphrase), Some(&new))
        .unwrap();
    let signer = |passphrase| Signer::new(store.secret_key(&id).unwrap(), Some(passphrase));
    assert!(signer(&passphrase).is_err());
    sandbox.write("sig", sign(&signer(&new).unwrap(), &b"hello"[..]).unwrap());
    sandbox.run_ok("gpg", &["--batch", "--verify", "sig", "-"], b"hello");
    let args = ["--trust-model", "always", "-r", &id, "--encrypt"];
    let message = sandbox.run_ok("gpg", &[&["--batch"], &args[..]].concat(), b"hello");
    let opener = Opener::new(store.secret_key(&id).unwrap(), Some(&new)).unwrap();
    let sealed = Sealed::read(&message[..]).unwrap();
    assert!(sealed.names(&store.secret_key(&id).unwrap()));
    let mut output = Vec::new();
    sealed.open(&[opener], &[], &[], &mut output).unwrap();
    assert_eq!(output, b"hello");

    // What needs the primary key says so, until it is here.
    let add = |key: &mut _, password: &_| edit::add_user_id(key, password, "Second");
    let error = store.edit(&id, Some(&new), add).unwrap_err();
    assert!(
        matches!(error, StoreError::Key(KeyError::Elsewhere)),
        "{error}"
    );
    let key = store.import(&complete).unwrap().keys.remove(0);
    assert!(key.replaced.is_some() && !key.key.offline_primary);
    store.edit(&id, Some(&passphrase), add).unwrap();
    // The copy without the primary key must not take it away again.
    assert!(!store.import(&subkeys).unwrap().keys[0].key.offline_primary);
}

#[test]
fn gnupg_uses_our_protected_secret_key() {
    if !have_tools(&["gpg"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let gnupg = Gnupg::new(Some(sandbox.path().to_owned()));
    let passphrase = SecretString::from("correct horse");
    let key = store
        .generate(PgpProfile::GnupgCompatible, ME, None, Some(&passphrase))
        .unwrap();
    let secret = store.export_secret(&key.info.fingerprint).unwrap();
    gnupg.import(secret.expose_secret().as_bytes()).unwrap();
    sandbox.write("message", "hello");
    let args = "--batch --pinentry-mode loopback --passphrase-fd 0 --detach-sign message";
    let args: Vec<_> = args.split_whitespace().collect();
    sandbox.run_ok("gpg", &args, b"correct horse\n");
    let args = ["--batch", "--verify", "message.sig", "message"];
    sandbox.run_ok("gpg", &args, b"");
}

#[test]
fn gnupg_reports_a_post_quantum_key_as_an_error() {
    if !have_tools(&["gpg"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let key = store
        .generate(PgpProfile::default(), ME, None, None)
        .unwrap();
    let public = store.export_public(&key.info.fingerprint).unwrap();
    let gnupg = Gnupg::new(Some(sandbox.path().to_owned()));
    let result = gnupg.import(public.as_bytes());
    assert!(result.is_err() || gnupg.list().unwrap().is_empty());
}

/// A new directory of GnuPG has this setting. Then `gpg` needs another service
/// than its agent, which must not be started.
#[test]
fn gnupg_with_a_key_service_works_without_its_agent() {
    if !have_tools(&["gpg", "gpgconf", "gpg-agent"]) {
        return;
    }
    let sandbox = Sandbox::new();
    sandbox.write("common.conf", "use-keyboxd\n");
    let store = KeyStore::new(sandbox.path().join("openpgp"));
    let key = store
        .generate(PgpProfile::GnupgCompatible, "Me", None, None)
        .unwrap();
    let id = key.info.fingerprint;
    let gnupg = Gnupg::new(Some(sandbox.path().to_owned())).without_agent();
    let listed = gnupg.list();
    let imported = gnupg.import(store.export_public(&id).unwrap().as_ref());
    let trusted = gnupg.trust_as_own(&id);
    let after = gnupg.list();
    let has_agent = gnupg.agent().unwrap().socket.exists();
    let home = sandbox.path().display().to_string();
    let stop = ["--homedir", &home, "--kill", "all"];
    sandbox.run("gpgconf", &stop, b"");
    assert_eq!(listed.unwrap(), []);
    imported.unwrap();
    trusted.unwrap();
    assert_eq!(after.unwrap()[0].fingerprint, id);
    assert!(!has_agent, "the agent was started");
}
