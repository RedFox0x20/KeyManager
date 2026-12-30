//! SSH keys on the software security key of OpenSSH, whose PIN is 1234.
//!
//! Every call names that provider, so that a real security key is never used.
#![cfg(unix)]
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_hardware::fido::{FidoAlgorithm, FidoError, NewFidoKey, Prompts, SecurityKeys};
use km_ssh::signature::{FILE_NAMESPACE, verify};
use km_ssh::store::{KeyStore, PrivatePart};
use km_testkit::{Sandbox, have_tools, skip};
use secrecy::SecretString;
use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt;

/// The software security key, or `None` outside the development shell.
fn provider() -> Option<OsString> {
    if !have_tools(&["ssh-keygen"]) {
        return None;
    }
    let provider = std::env::var_os("KM_SK_DUMMY");
    let required = std::env::var("KM_REQUIRE_INTEROP").is_ok_and(|v| v == "1");
    assert!(provider.is_some() || !required, "KM_SK_DUMMY is not set");
    if provider.is_none() {
        skip("KM_SK_DUMMY is not set");
    }
    provider
}

/// Answers every question with the given PIN.
fn security_keys(sandbox: &Sandbox, provider: &OsString, pin: &str) -> SecurityKeys {
    let script = format!("#!/bin/sh\necho \"$1\" >> asked\necho {pin}\n");
    let script = script.replace("asked", sandbox.path().join("asked").to_str().unwrap());
    let program = sandbox.write("askpass", script);
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
    SecurityKeys::new(Prompts::Window(program))
        .unwrap()
        .env("SSH_SK_PROVIDER", provider)
        .env("HOME", sandbox.path())
}

fn new_key(name: &str) -> NewFidoKey {
    NewFidoKey {
        name: name.to_owned(),
        comment: "me@work".to_owned(),
        algorithm: FidoAlgorithm::Ed25519,
        application: None,
        user: None,
        resident: false,
        verify_required: false,
        touch_required: true,
    }
}

fn store(sandbox: &Sandbox) -> KeyStore {
    KeyStore::new(sandbox.path().join("ssh"))
}

#[test]
fn new_keys_sign_and_other_programs_accept_it() {
    let Some(provider) = provider() else { return };
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let keys = security_keys(&sandbox, &provider, "1234");
    for (name, algorithm) in [("ed", FidoAlgorithm::Ed25519), ("ec", FidoAlgorithm::Ecdsa)] {
        let new = NewFidoKey {
            algorithm,
            ..new_key(name)
        };
        let key = keys.create(&store, &new, None).unwrap();
        assert!(
            key.algorithm.ends_with("on a security key"),
            "{}",
            key.algorithm
        );
        assert_eq!(key.comment, "me@work");
        let properties = key.security_key.unwrap();
        assert_eq!(properties.application, "ssh:");
        assert_eq!(
            (properties.touch, properties.pin),
            (Some(true), Some(false))
        );

        let private = store.load(name, None).unwrap();
        let signature = keys.sign(&private, FILE_NAMESPACE, &b"text"[..]).unwrap();
        assert!(
            verify(signature.as_bytes(), FILE_NAMESPACE, &b"text"[..])
                .unwrap()
                .valid
        );
        assert!(
            !verify(signature.as_bytes(), FILE_NAMESPACE, &b"test"[..])
                .unwrap()
                .valid
        );
        let signature = sandbox.write("sig", signature);
        let arguments = ["-Y", "check-novalidate", "-n", "file", "-s"].map(OsString::from);
        let arguments: Vec<_> = arguments.into_iter().chain([signature.into()]).collect();
        sandbox.run_ok("ssh-keygen", &arguments, b"text");
    }
}

#[test]
fn passphrase_protects_the_new_file() {
    let Some(provider) = provider() else { return };
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let keys = security_keys(&sandbox, &provider, "1234");
    let passphrase = SecretString::from("correct horse");
    let key = keys
        .create(&store, &new_key("work"), Some(&passphrase))
        .unwrap();
    assert_eq!(key.private, PrivatePart::Encrypted);
    assert_eq!(key.security_key.unwrap().touch, None);
    let private = store.load("work", Some(&passphrase)).unwrap();
    keys.sign(&private, FILE_NAMESPACE, &b"text"[..]).unwrap();
}

#[test]
fn options_reach_the_security_key() {
    let Some(provider) = provider() else { return };
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let keys = security_keys(&sandbox, &provider, "1234");
    let new = NewFidoKey {
        application: Some("ssh:work".to_owned()),
        user: Some("me".to_owned()),
        verify_required: true,
        touch_required: false,
        ..new_key("work")
    };
    let key = keys
        .create(&store, &new, None)
        .unwrap()
        .security_key
        .unwrap();
    assert_eq!(key.application, "ssh:work");
    assert_eq!((key.touch, key.pin), (Some(false), Some(true)));
    let private = store.load("work", None).unwrap();
    keys.sign(&private, FILE_NAMESPACE, &b"text"[..]).unwrap();
    let asked = std::fs::read_to_string(sandbox.path().join("asked")).unwrap();
    assert!(asked.contains("Enter PIN for authenticator"), "{asked}");
    assert!(asked.contains("key: "), "{asked}");
}

#[test]
fn wrong_pin_is_reported_and_leaves_no_file() {
    let Some(provider) = provider() else { return };
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let keys = security_keys(&sandbox, &provider, "9999");
    let new = NewFidoKey {
        verify_required: true,
        ..new_key("work")
    };
    let error = keys.create(&store, &new, None).unwrap_err();
    assert!(matches!(error, FidoError::WrongPin), "{error}");
    assert_eq!(store.list().unwrap(), [] as [km_ssh::store::KeyEntry; 0]);
}

#[test]
fn stored_keys_are_loaded_once() {
    let Some(provider) = provider() else { return };
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let keys = security_keys(&sandbox, &provider, "1234");
    let loaded = keys.load(&store, None).unwrap();
    assert!(loaded.error.is_none());
    let loaded = loaded.keys;
    assert!(loaded[0].new);
    let key = &loaded[0].key;
    assert_eq!(key.name, "id_ed25519_sk_rk_test_me");
    assert_eq!(key.security_key.as_ref().unwrap().application, "ssh:test");
    let private = store.load(&key.name, None).unwrap();
    keys.sign(&private, FILE_NAMESPACE, &b"text"[..]).unwrap();
    let again = keys.load(&store, None).unwrap().keys;
    assert!(!again[0].new);
    assert_eq!(store.list().unwrap().len(), 1);
    let error = security_keys(&sandbox, &provider, "9999")
        .load(&store, None)
        .unwrap_err();
    assert!(matches!(error, FidoError::WrongPin), "{error}");
}

#[test]
fn taken_name_is_refused_before_the_security_key_is_used() {
    let Some(provider) = provider() else { return };
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let keys = security_keys(&sandbox, &provider, "1234");
    let first = keys.create(&store, &new_key("work"), None).unwrap();
    assert!(matches!(
        keys.create(&store, &new_key("work"), None),
        Err(FidoError::Store(_))
    ));
    assert_eq!(store.get("work").unwrap(), first);
}
