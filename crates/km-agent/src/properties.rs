//! What must hold for any input of other programs, tried with random data.

use crate::destination::Bindings;
use crate::policy::{Destination, HostKey, Purpose, Stop};
use crate::sexp::Sexp;
use proptest::collection::vec;
use proptest::prelude::*;
use signature::Signer as _;
use ssh_key::private::Ed25519Keypair;
use ssh_key::{PrivateKey, Signature};

fn encode(parts: &[&[u8]]) -> Vec<u8> {
    let part = |part: &&[u8]| {
        let length = u32::try_from(part.len()).unwrap().to_be_bytes();
        [&length, *part].concat()
    };
    parts.iter().flat_map(part).collect()
}

/// Data that `ssh` signs to log in. The key of the host is there in the newer form.
fn login(session: &[u8], user: &str, host_key: Option<&[u8]>) -> Vec<u8> {
    let method = match host_key {
        Some(_) => "publickey-hostbound-v00@openssh.com",
        None => "publickey",
    };
    [
        encode(&[session]),
        vec![50],
        encode(&[user.as_bytes(), b"ssh-connection", method.as_bytes()]),
        vec![1],
        encode(&[b"ssh-ed25519", b"key"]),
        host_key.map(|key| encode(&[key])).unwrap_or_default(),
    ]
    .concat()
}

/// Data that `ssh-keygen -Y sign` signs.
fn file_signature(namespace: &str, hash: &[u8]) -> Vec<u8> {
    let parts = encode(&[namespace.as_bytes(), b"", b"sha512", hash]);
    [b"SSHSIG", &parts[..]].concat()
}

fn bytes() -> impl Strategy<Value = Vec<u8>> {
    vec(any::<u8>(), 0..80)
}

fn host(number: u8) -> PrivateKey {
    Ed25519Keypair::from_seed(&[number; 32]).into()
}

fn blob(number: u8) -> Vec<u8> {
    host(number).public_key().to_bytes().unwrap()
}

/// The message with which `ssh` names the host. Its session has the same number.
fn bind(number: u8, forwarding: bool) -> Vec<u8> {
    let session = [number; 32];
    let signature: Signature = host(number).try_sign(&session).unwrap();
    let signature = Vec::<u8>::try_from(signature).unwrap();
    let mut message = encode(&[&blob(number), &session, &signature]);
    message.push(forwarding.into());
    message
}

fn stop(number: u8, user: &str) -> Stop {
    let key = HostKey {
        blob: blob(number),
        authority: false,
    };
    Stop {
        user: user.to_owned(),
        host: format!("host{number}"),
        keys: vec![key],
    }
}

/// From here to the first host, and from there as `me` to the second.
fn limits() -> [Destination; 2] {
    [(None, stop(1, "")), (Some(stop(1, "")), stop(2, "me"))]
        .map(|(from, to)| Destination { from, to })
}

fn expression() -> impl Strategy<Value = Sexp> {
    let text = vec(any::<u8>(), 0..20).prop_map(|text| Sexp::Text(text.into()));
    text.prop_recursive(8, 64, 6, |inner| vec(inner, 0..6).prop_map(Sexp::List))
}

/// Text that looks like an expression, with lengths that may be wrong.
fn almost_expression() -> impl Strategy<Value = Vec<u8>> {
    let piece = prop_oneof![
        Just(b"(".to_vec()),
        Just(b")".to_vec()),
        Just(b"\0".to_vec()),
        any::<usize>().prop_map(|length| format!("{length}:").into_bytes()),
        (0_usize..6, vec(any::<u8>(), 0..6)).prop_map(|(length, text)| [
            format!("{length}:").as_bytes(),
            &text
        ]
        .concat()),
    ];
    vec(piece, 0..30).prop_map(|pieces| pieces.concat())
}

proptest! {
    #[test]
    fn any_data_has_a_purpose(data in bytes()) {
        // Random data does not happen to be a request, whatever comes before it.
        prop_assert_eq!(Purpose::of(&data), Purpose::Unknown);
        prop_assert_eq!(Purpose::of(&[b"SSHSIG", &data[..]].concat()), Purpose::Unknown);
    }

    #[test]
    fn login_is_never_taken_for_something_else(
        session in bytes(),
        user in ".{0,20}",
        key in proptest::option::of(bytes()),
        cut in any::<prop::sample::Index>(),
        more in vec(any::<u8>(), 1..9),
    ) {
        let data = login(&session, &user, key.as_deref());
        prop_assert_eq!(Purpose::of(&data), Purpose::Login(user));
        prop_assert_eq!(Purpose::of(&data[..cut.index(data.len())]), Purpose::Unknown);
        prop_assert_eq!(Purpose::of(&[data, more].concat()), Purpose::Unknown);
    }

    #[test]
    fn signature_is_never_taken_for_something_else(
        namespace in ".{0,20}",
        hash in bytes(),
        cut in any::<prop::sample::Index>(),
        more in vec(any::<u8>(), 1..9),
    ) {
        let data = file_signature(&namespace, &hash);
        prop_assert_eq!(Purpose::of(&data), Purpose::Signature(namespace));
        prop_assert_eq!(Purpose::of(&data[..cut.index(data.len())]), Purpose::Unknown);
        prop_assert_eq!(Purpose::of(&[data, more].concat()), Purpose::Unknown);
    }

    #[test]
    fn limited_key_logs_in_only_along_its_way(
        way in vec((1_u8..4, any::<bool>()), 0..5),
        number in 1_u8..4,
        user in "me|you",
        names_host in any::<bool>(),
    ) {
        let mut bindings = Bindings::default();
        let mut known = Vec::new();
        for &(number, forwarding) in &way {
            bindings.add(&bind(number, forwarding));
            if !known.contains(&(number, forwarding)) {
                known.push((number, forwarding));
            }
        }
        let key = blob(number);
        let data = login(&[number; 32], &user, names_host.then_some(&key));
        let expected = match known[..] {
            [(1, false)] => number == 1,
            // In the older form, the first host could pass the request on.
            [(1, true), (2, false)] => number == 2 && user == "me" && names_host,
            _ => false,
        };
        prop_assert_eq!(bindings.check(&limits(), &data).is_ok(), expected);
        prop_assert_eq!(bindings.is_forwarded(), way.iter().any(|(_, forwarding)| *forwarding));
    }

    #[test]
    fn changed_binding_makes_limited_keys_unusable(
        position in any::<prop::sample::Index>(),
        change in 1_u8..=255,
    ) {
        let mut message = bind(1, false);
        // The last byte says whether requests are forwarded. The signature does not
        // cover it.
        let position = position.index(message.len() - 1);
        message[position] ^= change;
        let mut bindings = Bindings::default();
        prop_assert!(!bindings.add(&message));
        prop_assert!(!bindings.may_see(&limits()));
        bindings.add(&bind(1, false));
        let data = login(&[1; 32], "me", Some(&blob(1)));
        prop_assert!(bindings.check(&limits(), &data).is_err());
    }

    #[test]
    fn unreadable_binding_makes_limited_keys_unusable(message in bytes()) {
        let mut bindings = Bindings::default();
        prop_assert!(!bindings.add(&message));
        prop_assert!(bindings.is_forwarded());
        prop_assert!(!bindings.may_see(&limits()));
    }

    #[test]
    fn expression_is_read_as_it_was_written(expression in expression()) {
        prop_assert_eq!(Sexp::parse(&expression.write()), Some(expression));
    }

    #[test]
    fn expression_that_can_be_read_stays_the_same(text in almost_expression()) {
        if let Some(expression) = Sexp::parse(&text) {
            prop_assert_eq!(Sexp::parse(&expression.write()), Some(expression));
        }
    }
}
