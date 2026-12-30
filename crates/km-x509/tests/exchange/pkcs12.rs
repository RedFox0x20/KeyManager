use crate::authority::{Authority, SIGNING};
use km_testkit::have_recent_tools;
use km_x509::manage;
use km_x509::pkcs12::{Pkcs12Error, export, read};
use km_x509::store::{PrivatePart, Store, StoreError};
use secrecy::SecretString;

fn secret(text: &str) -> SecretString {
    SecretString::from(text)
}

#[test]
fn files_are_exchanged_with_openssl() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    let store = Store::new(authority.sandbox.path().join("store"));
    for name in ["ML-DSA-65", "ML-KEM-768", "P-256", "RSA"] {
        authority.issue(name, name, SIGNING);
        let file = authority.openssl(&format!(
            "pkcs12 -export -in {name}.pem -inkey {name}.key -certfile root.pem -name Alice \
             -passout pass:exchange"
        ));
        let contents = read(&file, &secret("exchange")).unwrap();
        assert_eq!(contents.name.as_deref(), Some("Alice"));
        let expected = [authority.certificate(name), authority.certificate("root")];
        assert_eq!(contents.chain, expected, "{name}");
        contents
            .store(&store, name, Some(&secret("stored")))
            .unwrap();

        let wrong = export(&store, name, Some(&secret("wrong")), &secret("new"));
        assert!(matches!(wrong, Err(Pkcs12Error::Store(_))));
        let file = export(&store, name, Some(&secret("stored")), &secret("new")).unwrap();
        authority.sandbox.write("ours.p12", file);
        authority.openssl("pkcs12 -in ours.p12 -passin pass:new -nodes -nocerts -out ours.key");
        let key = |file: &str| authority.openssl(&format!("pkey -in {file} -pubout"));
        assert_eq!(key("ours.key"), key(&format!("{name}.key")), "{name}");
        let certificates = authority.openssl("pkcs12 -in ours.p12 -passin pass:new -nokeys");
        let certificates = String::from_utf8(certificates).unwrap();
        assert_eq!(certificates.matches("BEGIN CERTIFICATE").count(), 2);
        assert!(!authority.accepts("pkcs12 -in ours.p12 -passin pass:other -nokeys"));
        let description = authority.sandbox.run(
            "openssl",
            &[
                "pkcs12", "-in", "ours.p12", "-passin", "pass:new", "-info", "-noout",
            ],
            b"",
        );
        let description = String::from_utf8(description.stderr).unwrap();
        assert!(description.contains("MAC: sha256"), "{description}");
        assert!(description.contains("AES-256-CBC"), "{description}");
    }
}

#[test]
fn unusable_files_are_refused_with_the_reason() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    authority.issue("alice", "P-256", SIGNING);
    let make = "pkcs12 -export -in alice.pem -passout pass:exchange";
    let file = authority.openssl(&format!("{make} -inkey alice.key"));
    let failure = |data: &[u8], password: &str| read(data, &secret(password)).err().unwrap();
    assert!(matches!(
        failure(&file, "wrong"),
        Pkcs12Error::WrongPassword
    ));
    let mut damaged = file;
    damaged[200] ^= 1;
    failure(&damaged, "exchange");
    let certificate_only = authority.openssl(&format!("{make} -nokeys"));
    assert!(matches!(
        failure(&certificate_only, "exchange"),
        Pkcs12Error::NoKey
    ));
    failure(b"something else", "exchange");
}

#[test]
fn files_of_older_programs_can_be_read() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    authority.issue("alice", "RSA", SIGNING);
    let file = authority.openssl(
        "pkcs12 -export -in alice.pem -inkey alice.key -passout pass:exchange \
         -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1",
    );
    let contents = read(&file, &secret("exchange")).unwrap();
    assert_eq!(contents.chain, [authority.certificate("alice")]);
}

#[test]
fn a_key_file_replaces_nothing_that_is_stored() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    let store = Store::new(authority.sandbox.path().join("store"));
    // Has no private key, so that only the certificate itself is in the way.
    let old = String::from_utf8(authority.read("root.pem")).unwrap();
    store.save_chain("taken", &old).unwrap();
    authority.issue("alice", "P-256", SIGNING);
    let file = authority.openssl("pkcs12 -export -in alice.pem -inkey alice.key -passout pass:pw");
    let contents = read(&file, &secret("pw")).unwrap();
    let result = contents.store(&store, "taken", None);
    assert!(matches!(
        result,
        Err(Pkcs12Error::Store(StoreError::NameTaken(_)))
    ));
    let entry = store.get("taken").unwrap();
    assert_eq!((entry.chain, entry.private), (old, PrivatePart::Missing));
}

#[test]
fn a_key_that_can_only_encrypt_is_compared_with_the_certificate() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    for name in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] {
        authority.issue("alice", name, SIGNING);
        authority.issue("bob", name, SIGNING);
        let store = Store::new(authority.sandbox.path().join(name));
        // Puts the key of one beside the certificate of the other.
        let chain = String::from_utf8(authority.read("alice.pem")).unwrap();
        for (entry, key) in [("good", "alice"), ("bad", "bob")] {
            store
                .add(entry, &chain, Some(&authority.key(key)), None)
                .unwrap();
        }
        let file = |entry| export(&store, entry, None, &secret("pw")).unwrap();
        assert!(read(&file("good"), &secret("pw")).is_ok(), "{name}");
        assert!(
            matches!(read(&file("bad"), &secret("pw")), Err(Pkcs12Error::NoKey)),
            "{name}"
        );
    }
}

#[test]
fn short_rsa_keys_are_stored_and_tiny_ones_refused() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    let store = Store::new(authority.sandbox.path().join("store"));
    for (bits, is_good) in [(1024, true), (768, false)] {
        let algorithm = format!("RSA -pkeyopt rsa_keygen_bits:{bits}");
        authority.issue("old", &algorithm, SIGNING);
        let file = authority.openssl(
            "pkcs12 -export -in old.pem -inkey old.key -certfile root.pem -passout pass:exchange",
        );
        let contents = read(&file, &secret("exchange"));
        if is_good {
            contents.unwrap().store(&store, "old", None).unwrap();
            assert_eq!(
                store.load_key("old", None).unwrap()[..],
                authority.key("old")
            );
        } else {
            assert!(matches!(contents.err(), Some(Pkcs12Error::UselessKey(768))));
        }
        let certificates = || vec![authority.certificate("old").der().to_vec()];
        let key = authority.key("old");
        let name = format!("imported-{bits}");
        let imported = manage::import(&store, &name, certificates(), Some(&key), None);
        assert_eq!(imported.is_ok(), is_good, "{imported:?}");
        authority.issue("other", &algorithm, SIGNING);
        let key = authority.key("other");
        assert!(manage::import(&store, "other", certificates(), Some(&key), None).is_err());
    }
}
