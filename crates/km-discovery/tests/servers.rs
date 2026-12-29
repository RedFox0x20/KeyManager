//! Searches against web servers on this computer, honest and hostile ones.
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed step should fail the test")]

use km_core::algorithm::{PgpProfile, SshAlgorithm};
use km_discovery::keyserver::{self, Query};
use km_discovery::server::Server;
use km_discovery::wkd::{self, Method};
use km_discovery::{DiscoveryError, forge};
use km_pgp::edit;
use km_pgp::store::KeyStore;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::mpsc::{Receiver, channel};

/// Answers one request, and passes on what was asked.
fn serve(status: &str, body: Vec<u8>) -> (Server, Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (sender, requests) = channel();
    let status = status.to_owned();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut request = String::new();
        let mut length = 0;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if let Some(value) = line.to_lowercase().strip_prefix("content-length:") {
                length = value.trim().parse().unwrap();
            }
            if line.trim().is_empty() {
                break;
            }
            request += &line;
        }
        let mut contents = vec![0; length];
        reader.read_exact(&mut contents).unwrap();
        request += &String::from_utf8(contents).unwrap();
        sender.send(request).unwrap();
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        // The client hangs up when the answer is too long.
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(&body);
    });
    (format!("http://{address}").parse().unwrap(), requests)
}

/// The public key of someone with these names.
fn key(names: &[&str]) -> (String, String) {
    let dir = tempfile::tempdir().unwrap();
    let store = KeyStore::new(dir.path());
    let profile = PgpProfile::default();
    let key = store.generate(profile, names[0], None, None).unwrap();
    let id = key.info.fingerprint;
    for name in &names[1..] {
        let add = |key: &mut _, password: &_| edit::add_user_id(key, password, name);
        store.edit(&id, None, add).unwrap();
    }
    let text = store.export_public(&id).unwrap();
    (id, text)
}

const ANNA: &str = "Anna <anna@example.org>";

#[test]
fn directory_returns_the_key_with_only_the_name_asked_for() {
    let (id, text) = key(&["Anna <private@example.org>", ANNA]);
    for (method, folder) in [
        (Method::Advanced, "/.well-known/openpgpkey/example.org/hu/"),
        (Method::Direct, "/.well-known/openpgpkey/hu/"),
    ] {
        let (server, requests) = serve("200 OK", text.clone().into_bytes());
        let found = wkd::find_on(&server, method, "Anna@example.org").unwrap();
        assert_eq!(found.len(), 1);
        let info = found[0].certificate.info().unwrap();
        assert_eq!(info.fingerprint, id);
        assert_eq!(info.user_ids.len(), 1);
        assert_eq!(info.name(), ANNA);
        let request = requests.recv().unwrap();
        assert!(request.starts_with(&format!("GET {folder}")), "{request}");
        assert!(request.contains("?l=Anna "), "{request}");
    }
}

#[test]
fn keyserver_is_asked_by_address_and_fingerprint() {
    let (id, text) = key(&[ANNA]);
    for (query, sent) in [
        ("anna@example.org", "search=anna%40example.org "),
        (&*id, &*format!("search=0x{id} ")),
    ] {
        let (server, requests) = serve("200 OK", text.clone().into_bytes());
        let query: Query = query.parse().unwrap();
        let found = keyserver::find(&server, &query).unwrap();
        assert_eq!(found[0].certificate.fingerprint(), id);
        assert_eq!(found[0].server, server.to_string());
        let request = requests.recv().unwrap();
        assert!(request.contains(sent), "{request}");
    }
    assert!(id[..16].parse::<Query>().is_err());
}

#[test]
fn key_of_someone_else_is_discarded() {
    let (_, text) = key(&["Mallory <mallory@example.org>"]);
    let wrong = |query: &str| {
        let (server, _requests) = serve("200 OK", text.clone().into_bytes());
        let error = keyserver::find(&server, &query.parse().unwrap()).unwrap_err();
        assert!(matches!(error, DiscoveryError::WrongKey { .. }), "{error}");
    };
    wrong("anna@example.org");
    wrong(&"A".repeat(64));
    let (server, _requests) = serve("200 OK", text.into_bytes());
    let error = wkd::find_on(&server, Method::Direct, "anna@example.org").unwrap_err();
    assert!(matches!(error, DiscoveryError::WrongKey { .. }), "{error}");
}

#[test]
fn only_the_matching_key_of_several_is_kept() {
    let (id, anna) = key(&[ANNA]);
    let (_, mallory) = key(&["Mallory <mallory@example.org>"]);
    let (server, _requests) = serve("200 OK", (mallory + &anna).into_bytes());
    let query = "anna@example.org".parse().unwrap();
    let found = keyserver::find(&server, &query).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].certificate.fingerprint(), id);
}

/// A key with a signing subkey, whose fingerprint comes second.
fn key_with_signing_subkey(name: &str) -> (pgp::composed::SignedSecretKey, String) {
    use pgp::composed::{KeyType, SecretKeyParamsBuilder, SubkeyParamsBuilder};
    use pgp::types::KeyDetails;
    let subkey = SubkeyParamsBuilder::default()
        .key_type(KeyType::Ed25519Legacy)
        .can_sign(true)
        .build()
        .unwrap();
    let key = SecretKeyParamsBuilder::default()
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id(name.to_owned())
        .subkey(subkey)
        .build()
        .unwrap();
    let key = key.generate(&mut rand::rng()).unwrap();
    let id = format!("{:X}", key.secret_subkeys[0].key.fingerprint());
    (key, id)
}

/// Mallory can put Anna's subkey on her own key, but not make it agree.
#[test]
fn subkey_is_accepted_only_with_its_own_consent() {
    use pgp::composed::ArmorOptions;
    use pgp::packet::{KeyFlags, SignatureConfig, SignatureType, Subpacket, SubpacketData};
    use pgp::types::{KeyDetails, Password, Timestamp};
    let (anna, id) = key_with_signing_subkey(ANNA);
    let query: Query = id.parse().unwrap();
    let text = |key: &pgp::composed::SignedPublicKey| {
        let text = key.to_armored_string(ArmorOptions::default()).unwrap();
        text.into_bytes()
    };
    let honest = anna.to_public_key();
    let (server, _requests) = serve("200 OK", text(&honest));
    let found = keyserver::find(&server, &query).unwrap();
    assert_eq!(found[0].subkey.as_deref(), Some(&*id));
    assert_ne!(found[0].certificate.fingerprint(), id);

    let (mallory, _) = key_with_signing_subkey("Mallory <m@example.org>");
    let mut stolen = honest.public_subkeys[0].clone();
    let signer = &mallory.primary_key;
    let mut config =
        SignatureConfig::from_key(&mut rand::rng(), signer, SignatureType::SubkeyBinding).unwrap();
    let mut flags = KeyFlags::default();
    flags.set_sign(true);
    config.hashed_subpackets = [
        SubpacketData::SignatureCreationTime(Timestamp::now()),
        SubpacketData::IssuerFingerprint(signer.fingerprint()),
        SubpacketData::KeyFlags(flags),
    ]
    .into_iter()
    .map(|data| Subpacket::regular(data).unwrap())
    .collect();
    let binding = config
        .sign_subkey_binding(signer, signer.public_key(), &Password::empty(), &stolen.key)
        .unwrap();
    stolen.signatures = vec![binding];
    let mut hostile = mallory.to_public_key();
    hostile.public_subkeys = vec![stolen];
    let (server, _requests) = serve("200 OK", text(&hostile));
    let error = keyserver::find(&server, &query).unwrap_err();
    assert!(matches!(error, DiscoveryError::WrongKey { .. }), "{error}");
    // The right key is found behind the wrong one.
    let both = [text(&hostile), text(&honest)].concat();
    let (server, _requests) = serve("200 OK", both);
    let found = keyserver::find(&server, &query).unwrap();
    assert_eq!(found[0].certificate.info().unwrap().name(), ANNA);
}

/// Some servers leave out names that were not confirmed.
#[test]
fn key_without_a_name_is_explained() {
    use km_pgp::PublicKey;
    use pgp::composed::ArmorOptions;
    let (id, text) = key(&[ANNA]);
    let mut bare = <PublicKey as pgp::composed::Deserializable>::from_string(&text)
        .unwrap()
        .0;
    bare.details.users.clear();
    let text = bare.to_armored_string(ArmorOptions::default()).unwrap();
    for query in [&*id, "anna@example.org"] {
        let (server, _requests) = serve("200 OK", text.clone().into_bytes());
        let error = keyserver::find(&server, &query.parse().unwrap()).unwrap_err();
        assert!(matches!(error, DiscoveryError::NoName(_)), "{error}");
    }
}

#[test]
fn ssh_keys_of_an_account_are_read() {
    let line = |algorithm| {
        let key = km_ssh::key::generate(algorithm, "", None).unwrap();
        key.public_key().to_openssh().unwrap()
    };
    let (a, b) = (line(SshAlgorithm::default()), line(SshAlgorithm::Ed25519));
    let text = format!("{a}\nssh-unknown AAAA\n{b}\n");
    let (server, requests) = serve("200 OK", text.into_bytes());
    let found = forge::find(&server, "anna").unwrap();
    assert_eq!(found.keys.len(), 2);
    assert_eq!(found.keys[1].public_key, b.trim());
    assert_eq!(found.skipped, 1);
    assert!(requests.recv().unwrap().starts_with("GET /anna.keys "));

    let (server, _requests) = serve("200 OK", Vec::new());
    let error = forge::find(&server, "anna").unwrap_err();
    assert!(matches!(error, DiscoveryError::NotFound { .. }), "{error}");
    for user in ["", "../etc", "-x", "a/b", "a?b"] {
        let error = forge::find(&server, user).unwrap_err();
        assert!(matches!(error, DiscoveryError::InvalidUser(_)), "{error}");
    }
}

#[test]
fn hostile_answers_are_refused() {
    let html = b"<!DOCTYPE html><html><body>Sign in</body></html>".to_vec();
    let query: Query = "anna@example.org".parse().unwrap();

    let (server, _requests) = serve("200 OK", html.clone());
    let error = keyserver::find(&server, &query).unwrap_err();
    assert!(matches!(error, DiscoveryError::NotAKey(_)), "{error}");
    let (server, _requests) = serve("200 OK", html);
    let error = forge::find(&server, "anna").unwrap_err();
    assert!(matches!(error, DiscoveryError::NotAKey(_)), "{error}");

    let (_, mut large) = key(&[ANNA]);
    large += &" ".repeat(2 * 1024 * 1024);
    let (server, _requests) = serve("200 OK", large.into_bytes());
    let error = keyserver::find(&server, &query).unwrap_err();
    assert!(matches!(error, DiscoveryError::Http(_)), "{error}");

    let (server, _requests) = serve("404 Not Found", Vec::new());
    let error = keyserver::find(&server, &query).unwrap_err();
    assert!(matches!(error, DiscoveryError::NotFound { .. }), "{error}");
    let (server, _requests) = serve("500 Oops", Vec::new());
    let error = keyserver::find(&server, &query).unwrap_err();
    assert!(matches!(error, DiscoveryError::Http(_)), "{error}");
}

#[test]
fn key_is_published_as_a_form() {
    let (_, text) = key(&[ANNA]);
    let (server, requests) = serve("200 OK", Vec::new());
    keyserver::publish(&server, &text).unwrap();
    let request = requests.recv().unwrap();
    assert!(request.starts_with("POST /pks/add "), "{request}");
    let start = "keytext=-----BEGIN%20PGP%20PUBLIC%20KEY%20BLOCK-----%0A";
    assert!(request.contains(start), "{request}");
    let (server, _requests) = serve("422 Unprocessable", Vec::new());
    assert!(keyserver::publish(&server, &text).is_err());
}
