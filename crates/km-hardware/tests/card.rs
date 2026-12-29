//! Work with a simulated OpenPGP card. No test here talks to a real one.
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_core::algorithm::PgpProfile;
use km_hardware::card::{
    self, CardAlgorithm, CardError, NewCardKey, OpenCard, Pin, PinKind, Slot, Touch,
};
use km_hardware::card_key::{Place, opener, signer};
use km_hardware::simulation::SimulatedCards;
use km_pgp::info::now;
use km_pgp::message::{self, Opener, Options, Recipient, Sealed, Signer, Verdict};
use km_pgp::store::{KeyEntry, KeyStore, SecretPart};
use km_testkit::{Sandbox, have_tools};
use secrecy::SecretString;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

const ME: &str = "Me <me@example.org>";
const TEXT: &[u8] = b"meet me at noon";

fn pin(text: &str) -> Pin {
    Pin::new(SecretString::from(text))
}

fn user() -> Pin {
    pin("123456")
}

fn admin() -> Pin {
    pin("12345678")
}

fn open(cards: &SimulatedCards) -> OpenCard {
    OpenCard::open(cards, None).unwrap()
}

fn store(sandbox: &Sandbox) -> KeyStore {
    KeyStore::new(sandbox.path().join("openpgp"))
}

/// A card whose keys belong to a stored public key.
fn card_with_keys(store: &KeyStore) -> (SimulatedCards, KeyEntry) {
    let cards = SimulatedCards::new(&[1]);
    let mut card = open(&cards);
    let new = NewCardKey {
        user_id: ME.to_owned(),
        algorithm: CardAlgorithm::Curve25519,
        replace: false,
    };
    let key = card.generate(&admin(), &user(), &new, &|| {}).unwrap();
    let entry = card::store_generated(&card.info().unwrap(), &key, store).unwrap();
    (cards, entry)
}

fn card_signer(cards: &SimulatedCards, store: &KeyStore, key: &KeyEntry, pin: &Pin) -> Signer {
    let public = store.public_key(&key.info.fingerprint).unwrap();
    let part = &message::signing_parts(&public).unwrap()[0];
    let name = &key.on_card[0].card_name();
    signer(cards, name, &public, part, pin, Arc::new(|| {})).unwrap()
}

fn card_opener(cards: &SimulatedCards, store: &KeyStore, key: &KeyEntry) -> Opener {
    let public = store.public_key(&key.info.fingerprint).unwrap();
    let part = key.info.subkeys.iter().find(|subkey| subkey.encrypts);
    let part = &part.unwrap().fingerprint;
    let on_card = key.on_card.iter().find(|p| p.fingerprint == *part).unwrap();
    let name = &on_card.card_name();
    opener(cards, name, &public, part, &user(), Arc::new(|| {})).unwrap()
}

fn encrypt_to(store: &KeyStore, key: &KeyEntry) -> Vec<u8> {
    let public = store.public_key(&key.info.fingerprint).unwrap();
    let options = Options {
        recipients: vec![Recipient::new(&public).unwrap()],
        ..Options::default()
    };
    let mut sealed = Vec::new();
    message::encrypt(&options, TEXT, &mut sealed).unwrap();
    sealed
}

#[test]
fn new_card_is_described_without_a_pin() {
    let info = &card::list(&SimulatedCards::new(&[0x1234_5678]))
        .unwrap()
        .readable[0];
    assert_eq!(info.name(), "FFFE:12345678");
    assert_eq!(info.version, "3.4");
    assert_eq!((info.user_tries, info.admin_tries), (3, 3));
    assert!(info.slots.iter().all(|slot| slot.fingerprint.is_none()));
    assert_eq!(info.slot(Slot::Decryption).unwrap().algorithm, "X25519");
}

#[test]
fn card_is_chosen_by_name_when_there_are_several() {
    let cards = SimulatedCards::new(&[1, 2]);
    assert!(
        matches!(OpenCard::open(&cards, None), Err(CardError::Several(names)) if names.len() == 2)
    );
    assert_eq!(
        OpenCard::open(&cards, Some("fffe:00000002"))
            .unwrap()
            .name(),
        "FFFE:00000002"
    );
    assert_eq!(
        OpenCard::open(&cards, Some("00000001")).unwrap().name(),
        "FFFE:00000001"
    );
    assert!(matches!(
        OpenCard::open(&cards, Some("3")),
        Err(CardError::NotFound(_))
    ));
    let none = SimulatedCards::new(&[]);
    assert!(matches!(
        OpenCard::open(&none, None),
        Err(CardError::NoCard)
    ));
}

#[test]
fn wrong_pin_tells_how_many_tries_are_left() {
    let cards = SimulatedCards::new(&[1]);
    let error = open(&cards).set_holder(&pin("00000000"), "Me").unwrap_err();
    assert_eq!(
        error.to_string(),
        "the admin PIN is wrong; 2 tries are left"
    );
}

#[test]
fn last_try_is_not_used_without_agreement() {
    let cards = SimulatedCards::new(&[1]);
    let mut card = open(&cards);
    for _ in 0..2 {
        assert!(card.set_holder(&pin("00000000"), "Me").is_err());
    }
    // Not even with the right PIN, because nobody can know that before.
    assert!(matches!(
        card.set_holder(&admin(), "Me"),
        Err(CardError::LastTry(PinKind::Admin))
    ));
    assert_eq!(cards.tries(PinKind::Admin), 1);
    let agreed = Pin {
        last_try: true,
        ..admin()
    };
    card.set_holder(&agreed, "Me").unwrap();
    assert_eq!(cards.tries(PinKind::Admin), 3);
}

#[test]
fn blocked_pin_is_not_tried_and_can_be_set_again() {
    let cards = SimulatedCards::new(&[1]);
    let mut card = open(&cards);
    let new = SecretString::from("654321");
    for _ in 0..3 {
        let wrong = Pin {
            last_try: true,
            ..pin("000000")
        };
        assert!(card.change_pin(PinKind::User, &wrong, &new).is_err());
    }
    let agreed = Pin {
        last_try: true,
        ..user()
    };
    let error = card.change_pin(PinKind::User, &agreed, &new).unwrap_err();
    assert!(
        matches!(error, CardError::Blocked(PinKind::User)),
        "{error}"
    );
    card.unblock(&admin(), &new).unwrap();
    card.change_pin(PinKind::User, &pin("654321"), &SecretString::from("123456"))
        .unwrap();
}

#[test]
fn pin_that_cannot_be_right_costs_no_try() {
    let cards = SimulatedCards::new(&[1]);
    let mut card = open(&cards);
    assert!(matches!(
        card.set_holder(&pin("1234567"), "Me"),
        Err(CardError::PinLength { min: 8, .. })
    ));
    let short = SecretString::from("12345");
    assert!(card.change_pin(PinKind::User, &user(), &short).is_err());
    assert_eq!(
        (cards.tries(PinKind::User), cards.tries(PinKind::Admin)),
        (3, 3)
    );
}

#[test]
fn holder_and_touch_setting_are_stored_on_the_card() {
    let cards = SimulatedCards::new(&[1]);
    let mut card = open(&cards);
    card.set_holder(&admin(), "Ada Lovelace").unwrap();
    card.set_touch(&admin(), Slot::Signing, Touch::Fixed)
        .unwrap();
    let info = open(&cards).info().unwrap();
    assert_eq!(info.holder, "Ada Lovelace");
    assert_eq!(info.slot(Slot::Signing).unwrap().touch, Some(Touch::Fixed));
    assert_eq!(info.slot(Slot::Decryption).unwrap().touch, Some(Touch::Off));
    // The setting is final.
    assert!(card.set_touch(&admin(), Slot::Signing, Touch::Off).is_err());
    assert!(matches!(
        card.set_holder(&admin(), "Zoë"),
        Err(CardError::InvalidName)
    ));
}

#[test]
fn generated_key_signs_and_decrypts_on_the_card() {
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let (cards, key) = card_with_keys(&store);
    assert_eq!(key.secret, SecretPart::Missing);
    assert_eq!(key.on_card.len(), 3);
    assert!(key.info.expires.is_none() && key.info.created <= now());

    let signature = message::sign(&card_signer(&cards, &store, &key, &user()), TEXT).unwrap();
    let keys = [store.public_key(&key.info.fingerprint).unwrap()];
    let verdict = |data: &'static [u8]| {
        message::verify(signature.as_bytes(), || Ok(data), &keys).unwrap()[0]
            .verdict
            .clone()
    };
    assert_eq!(verdict(TEXT), Verdict::Valid);
    assert_eq!(verdict(b"meet me at nine"), Verdict::Invalid);

    let sealed = encrypt_to(&store, &key);
    let mut opened = Vec::new();
    let message = Sealed::read(&sealed[..]).unwrap();
    message
        .open(&[card_opener(&cards, &store, &key)], &[], &[], &mut opened)
        .unwrap();
    assert_eq!(opened, TEXT);
}

#[test]
fn changed_message_is_refused() {
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let (cards, key) = card_with_keys(&store);
    let mut sealed = encrypt_to(&store, &key);
    let last = sealed.len() - 5;
    sealed[last] ^= 1;
    let message = Sealed::read(&sealed[..]).unwrap();
    let opener = card_opener(&cards, &store, &key);
    assert!(message.open(&[opener], &[], &[], &mut Vec::new()).is_err());
}

#[test]
fn each_signature_needs_the_pin() {
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let (cards, key) = card_with_keys(&store);
    let signer = card_signer(&cards, &store, &key, &user());
    message::sign(&signer, TEXT).unwrap();
    assert!(message::sign(&signer, TEXT).is_err());
}

#[test]
fn touch_is_announced_when_the_card_wants_one() {
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let (cards, key) = card_with_keys(&store);
    let public = store.public_key(&key.info.fingerprint).unwrap();
    let part = &message::signing_parts(&public).unwrap()[0];
    let count = Arc::new(AtomicUsize::new(0));
    let sign = || {
        let count = count.clone();
        let touched = Arc::new(move || {
            count.fetch_add(1, Ordering::Relaxed);
        });
        let signer = signer(&cards, "00000001", &public, part, &user(), touched).unwrap();
        message::sign(&signer, TEXT).unwrap();
    };
    sign();
    assert_eq!(count.load(Ordering::Relaxed), 0);
    open(&cards)
        .set_touch(&admin(), Slot::Signing, Touch::On)
        .unwrap();
    sign();
    assert_eq!(count.load(Ordering::Relaxed), 1);
}

#[test]
fn moved_subkey_opens_messages_only_with_the_card() {
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let passphrase = SecretString::from("correct horse");
    let key = store
        .generate(PgpProfile::GnupgCompatible, ME, None, Some(&passphrase))
        .unwrap();
    let sealed = encrypt_to(&store, &key);
    let id = &key.info.fingerprint;
    let part = key.info.subkeys[0].fingerprint.clone();

    let cards = SimulatedCards::new(&[1]);
    let mut card = open(&cards);
    let secret = || store.secret_part(id, &part).unwrap();
    let wrong = SecretString::from("wrong");
    let slot = Slot::Decryption;
    assert!(
        card.upload(&admin(), slot, secret(), Some(&wrong), false)
            .is_err()
    );
    card.upload(&admin(), slot, secret(), Some(&passphrase), false)
        .unwrap();
    // A second key would delete the first one.
    let again = card.upload(&admin(), slot, secret(), Some(&passphrase), false);
    assert!(matches!(again, Err(CardError::SlotTaken(Slot::Decryption))));
    let info = card.info().unwrap();
    let key = store
        .move_to_card(id, &info.id, std::slice::from_ref(&part))
        .unwrap();
    assert_eq!(key.secret, SecretPart::Encrypted);

    let mut opened = Vec::new();
    let message = Sealed::read(&sealed[..]).unwrap();
    assert_eq!(message.named_parts(&store.public_key(id).unwrap()), [part]);
    message
        .open(&[card_opener(&cards, &store, &key)], &[], &[], &mut opened)
        .unwrap();
    assert_eq!(opened, TEXT);
}

#[test]
fn current_key_format_is_refused() {
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let key = store
        .generate(PgpProfile::MlDsa65MlKem768, ME, None, None)
        .unwrap();
    let id = &key.info.fingerprint;
    let secret = store.secret_part(id, id).unwrap();
    let mut card = open(&SimulatedCards::new(&[1]));
    let result = card.upload(&admin(), Slot::Signing, secret, None, false);
    assert!(matches!(result, Err(CardError::TooModern)));
}

#[test]
fn stored_public_key_is_linked_to_its_card() {
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let (cards, key) = card_with_keys(&store);
    // As on another computer that has only the public key.
    let public = store.export_public(&key.info.fingerprint).unwrap();
    let other = KeyStore::new(sandbox.path().join("other"));
    let info = open(&cards).info().unwrap();
    assert_eq!(
        card::link(&info, &other).unwrap(),
        [] as [km_pgp::store::KeyEntry; 0]
    );
    other.import(public.as_bytes()).unwrap();
    other
        .generate(PgpProfile::GnupgCompatible, "Someone else", None, None)
        .unwrap();
    assert_eq!(
        card::link(&info, &other).unwrap(),
        std::slice::from_ref(&key)
    );
    message::sign(&card_signer(&cards, &other, &key, &user()), TEXT).unwrap();
}

#[test]
fn card_with_other_keys_is_refused_before_the_pin_is_used() {
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let (_, key) = card_with_keys(&store);
    let public = store.public_key(&key.info.fingerprint).unwrap();
    let part = &message::signing_parts(&public).unwrap()[0];
    let other = SimulatedCards::new(&[1]);
    let result = signer(
        &other,
        "00000001",
        &public,
        part,
        &pin("000000"),
        Arc::new(|| {}),
    );
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("does not hold this key")
    );
    assert_eq!(other.tries(PinKind::User), 3);
}

#[test]
fn reset_needs_the_right_serial_number_and_deletes_the_keys() {
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let (cards, _) = card_with_keys(&store);
    let error = open(&cards).factory_reset("FFFE:00000002").unwrap_err();
    assert!(matches!(error, CardError::WrongSerial(_)));
    assert!(open(&cards).fingerprint(Slot::Signing).unwrap().is_some());
    open(&cards).factory_reset("FFFE:00000001").unwrap();
    let info = open(&cards).info().unwrap();
    assert!(info.slots.iter().all(|slot| slot.fingerprint.is_none()));
    assert_eq!((info.user_tries, info.admin_tries), (3, 3));
}

#[test]
fn existing_keys_are_not_replaced_without_asking() {
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let (cards, key) = card_with_keys(&store);
    let mut new = NewCardKey {
        user_id: ME.to_owned(),
        algorithm: CardAlgorithm::Curve25519,
        replace: false,
    };
    let mut card = open(&cards);
    assert!(matches!(
        card.generate(&admin(), &user(), &new, &|| {}),
        Err(CardError::SlotTaken(_))
    ));
    new.replace = true;
    // A wrong PIN is noticed before anything is deleted.
    assert!(
        card.generate(&admin(), &pin("000000"), &new, &|| {})
            .is_err()
    );
    let old = card.fingerprint(Slot::Signing).unwrap();
    assert_eq!(old.as_ref(), Some(&key.info.fingerprint));
    card.generate(&admin(), &user(), &new, &|| {}).unwrap();
    assert_ne!(card.fingerprint(Slot::Signing).unwrap(), old);
}

#[test]
fn gnupg_accepts_a_key_from_a_card_and_talks_to_it() {
    if !have_tools(&["gpg"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let (cards, key) = card_with_keys(&store);
    let id = &key.info.fingerprint;
    let public = store.export_public(id).unwrap();
    sandbox.run_ok("gpg", &["--batch", "--import"], public.as_bytes());
    let signature = message::sign(&card_signer(&cards, &store, &key, &user()), TEXT).unwrap();
    let signature = sandbox.write("text.asc", signature);
    let signature = signature.to_str().unwrap();
    sandbox.run_ok("gpg", &["--batch", "--verify", signature, "-"], TEXT);
    let changed = sandbox.run("gpg", &["--batch", "--verify", signature, "-"], b"other");
    assert!(!changed.status.success());

    let encrypt = ["--batch", "--trust-model", "always", "-r", id, "--encrypt"];
    let sealed = sandbox.run_ok("gpg", &encrypt, TEXT);
    let mut opened = Vec::new();
    let message = Sealed::read(&sealed[..]).unwrap();
    message
        .open(&[card_opener(&cards, &store, &key)], &[], &[], &mut opened)
        .unwrap();
    assert_eq!(opened, TEXT);
}

/// The part on the card in this place.
fn part_in(cards: &SimulatedCards, slot: Slot) -> String {
    open(cards).fingerprint(slot).unwrap().unwrap()
}

#[test]
fn authentication_key_logs_in_over_ssh() {
    use signature::Verifier as _;
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let (cards, key) = card_with_keys(&store);
    let public = store.public_key(&key.info.fingerprint).unwrap();
    let part = part_in(&cards, Slot::Authentication);
    let place = Place {
        source: &cards,
        card: &key.on_card[0].card_name(),
        key: &public,
        part: &part,
    };
    let login = km_pgp::login::login_keys(&public).remove(0);
    // Often enough that some numbers begin with a zero.
    for round in 0..600_u32 {
        let data = round.to_be_bytes();
        let signature = place.log_in(&user(), Arc::new(|| {}), &data, false);
        login
            .key
            .key_data()
            .verify(&data, &signature.unwrap())
            .unwrap();
    }
    let wrong = place.log_in(&pin("654321"), Arc::new(|| {}), b"data", false);
    assert!(matches!(wrong, Err(CardError::WrongPin { left: 2, .. })));
}

#[test]
fn bare_numbers_are_like_those_of_a_key_that_is_here() {
    use km_pgp::raw::{Encrypted, Numbers, parts};
    use x25519_dalek::{PublicKey, StaticSecret};
    let sandbox = Sandbox::new();
    let store = store(&sandbox);
    let (cards, key) = card_with_keys(&store);
    let public = store.public_key(&key.info.fingerprint).unwrap();
    let card = key.on_card[0].card_name();
    let place = |part| Place {
        source: &cards,
        card: &card,
        key: &public,
        part,
    };
    let part = part_in(&cards, Slot::Decryption);
    let known = parts(&public).into_iter().find(|p| p.fingerprint == part);
    let Numbers::Ecc { q, .. } = known.unwrap().numbers else {
        panic!("not a curve");
    };
    let ours: [u8; 32] = q[1..].try_into().unwrap();
    let sender = StaticSecret::from([7; 32]);
    let point = [&[0x40], &PublicKey::from(&sender).as_bytes()[..]].concat();
    let encrypted = Encrypted::Ecdh(point);
    let shared = place(&part).decrypt(&user(), Arc::new(|| {}), &encrypted);
    let expected = sender.diffie_hellman(&ours.into());
    assert_eq!(shared.unwrap()[1..], expected.as_bytes()[..]);

    let part = part_in(&cards, Slot::Signing);
    let signed = place(&part).sign(&user(), Arc::new(|| {}), 10, &[1; 64]);
    assert_eq!(signed.unwrap().parts.len(), 2);
    // Not a digest, so it could be anything.
    assert!(
        place(&part)
            .sign(&user(), Arc::new(|| {}), 10, b"login")
            .is_err()
    );
}
