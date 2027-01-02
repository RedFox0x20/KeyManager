//! Signatures with conditions, and what the parts of a key say about the whole.
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_core::algorithm::PgpProfile;
use km_pgp::info::inspect;
use km_pgp::key::generate;
use km_pgp::message::{Opener, Sealed, Verdict, verify, verify_text};
use km_pgp::{Password, SecretKey};
use km_testkit::{Sandbox, have_tools};
use pgp::composed::{ArmorOptions, Deserializable, SignedPublicKey, SignedSecretKey};
use pgp::packet::{
    KeyFlags, Notation, PacketTrait as _, RevocationCode, Signature, SignatureConfig,
    SignatureType, Subpacket, SubpacketData,
};
use pgp::types::{KeyDetails as _, Tag, Timestamp};

const PROFILES: [PgpProfile; 2] = [PgpProfile::GnupgCompatible, PgpProfile::MlDsa65MlKem768];
const EMAIL_ENCODING: &str = "preferred-email-encoding@pgp.com";

fn remark(name: &str) -> SubpacketData {
    SubpacketData::Notation(Notation {
        readable: true,
        name: name.to_owned().into(),
        value: "value".into(),
    })
}

fn critical(data: SubpacketData) -> Subpacket {
    Subpacket::critical(data).unwrap()
}

fn regular(data: SubpacketData) -> Subpacket {
    Subpacket::regular(data).unwrap()
}

/// Prepares a signature that also says all of `extra`, some seconds from now.
fn config(
    key: &SecretKey,
    kind: SignatureType,
    seconds: u32,
    extra: impl IntoIterator<Item = Subpacket>,
) -> SignatureConfig {
    let mut config = SignatureConfig::from_key(&mut rand::rng(), &key.primary_key, kind).unwrap();
    let time = Timestamp::from_secs(Timestamp::now().as_secs() + seconds);
    config.hashed_subpackets = vec![
        regular(SubpacketData::SignatureCreationTime(time)),
        regular(SubpacketData::IssuerFingerprint(
            key.primary_key.fingerprint(),
        )),
    ];
    config.hashed_subpackets.extend(extra);
    config
}

fn sign(key: &SecretKey, extra: impl IntoIterator<Item = Subpacket>) -> Signature {
    let config = config(key, SignatureType::Binary, 0, extra);
    let data = &b"hello"[..];
    config
        .sign(&key.primary_key, &Password::empty(), data)
        .unwrap()
}

/// A signature by the key about its only name.
fn about_name(key: &SecretKey, config: SignatureConfig) -> Signature {
    let (signer, name) = (&key.primary_key, &key.details.users[0].id);
    let empty = Password::empty();
    let public = signer.public_key();
    let result = config.sign_certification(signer, public, &empty, Tag::UserId, name);
    result.unwrap()
}

fn about_key(key: &SecretKey, config: SignatureConfig) -> Signature {
    let signer = &key.primary_key;
    let result = config.sign_key(signer, &Password::empty(), signer.public_key());
    result.unwrap()
}

fn bytes(signature: &Signature) -> Vec<u8> {
    let mut bytes = Vec::new();
    signature.to_writer_with_header(&mut bytes).unwrap();
    bytes
}

fn check(signature: &[u8], data: &[u8], known: &[SignedPublicKey]) -> Verdict {
    let checked = verify(signature, || Ok(data), known).unwrap();
    checked[0].verdict.clone()
}

#[test]
fn signature_with_an_unknown_condition_cannot_be_checked() {
    for profile in PROFILES {
        let key = generate(profile, "Me", None).unwrap();
        let known = [key.to_public_key()];
        let unknown = [
            remark("only-until-monday@example.org"),
            // Names are compared exactly.
            remark("Preferred-Email-Encoding@pgp.com"),
            remark(""),
            SubpacketData::Experimental(101, "x".into()),
        ];
        for data in unknown {
            let signature = bytes(&sign(&key, [critical(data.clone())]));
            let verdict = check(&signature, b"hello", &known);
            assert_eq!(verdict, Verdict::UnknownCondition, "{data:?}");
            let verdict = check(&signature, b"hello", &[]);
            assert_eq!(verdict, Verdict::UnknownCondition, "{data:?}");
            assert_eq!(check(&signature, b"other", &known), Verdict::Invalid);

            let signature = bytes(&sign(&key, [regular(data.clone())]));
            let verdict = check(&signature, b"hello", &known);
            assert_eq!(verdict, Verdict::Valid, "{data:?}");
        }
        // One known condition does not cover up for another.
        let both = [remark(EMAIL_ENCODING), remark("x@example.org")];
        let signature = bytes(&sign(&key, both.map(critical)));
        let verdict = check(&signature, b"hello", &known);
        assert_eq!(verdict, Verdict::UnknownCondition);
        let signature = bytes(&sign(&key, [critical(remark(EMAIL_ENCODING))]));
        assert_eq!(check(&signature, b"hello", &known), Verdict::Valid);
    }
}

/// Anyone can add this, so it must not make a genuine signature useless.
#[test]
fn condition_outside_of_the_signed_part_is_ignored() {
    let key = generate(PROFILES[0], "Me", None).unwrap();
    let mut config = config(&key, SignatureType::Binary, 0, []);
    config.unhashed_subpackets = vec![critical(remark("x@example.org"))];
    let data = &b"hello"[..];
    let signature = config.sign(&key.primary_key, &Password::empty(), data);
    let verdict = check(&bytes(&signature.unwrap()), data, &[key.to_public_key()]);
    assert_eq!(verdict, Verdict::Valid);
}

/// The library refuses to look at these, which does not make them forgeries.
#[test]
fn unknown_part_does_not_make_a_signature_wrong() {
    let key = generate(PROFILES[0], "Me", None).unwrap();
    let part = SubpacketData::Other(99, "abc".into());
    let mut signature = bytes(&sign(&key, [regular(part)]));
    let known = [key.to_public_key()];
    assert_eq!(check(&signature, b"hello", &known), Verdict::Valid);
    let start = signature.windows(4).position(|part| part == b"\x63abc");
    signature[start.unwrap()] |= 0x80;
    let verdict = check(&signature, b"hello", &known);
    assert_eq!(verdict, Verdict::UnknownCondition);
}

#[test]
fn key_does_not_vouch_for_itself_with_an_unknown_condition() {
    let mut key = generate(PROFILES[0], "Me", None).unwrap();
    let good = key.details.users[0].signatures.clone();
    let kind = SignatureType::CertPositive;
    let odd = config(&key, kind, 0, [critical(remark("x@example.org"))]);
    let odd = about_name(&key, odd);
    key.details.direct_signatures.clear();
    key.details.users[0].signatures = vec![odd.clone()];
    assert_eq!(inspect(&key.to_public_key()), None);
    // It does not take the place of a signature that we understand.
    key.details.users[0].signatures = [good, vec![odd]].concat();
    let info = inspect(&key.to_public_key()).unwrap();
    assert_eq!(info.name(), "Me");
    assert!(info.signs);
}

/// Here, caution means the opposite.
#[test]
fn revocation_with_an_unknown_condition_counts() {
    for profile in PROFILES {
        let key = generate(profile, "Me", None).unwrap();
        let extra = || {
            let reason = SubpacketData::RevocationReason(RevocationCode::NoReason, "".into());
            [regular(reason), critical(remark("x@example.org"))]
        };
        let mut revoked = key.clone();
        let revocation = config(&key, SignatureType::KeyRevocation, 5, extra());
        let revocation = about_key(&key, revocation);
        revoked.details.revocation_signatures.push(revocation);
        let info = inspect(&revoked.to_public_key()).unwrap();
        assert!(info.revoked.is_some());
        assert_eq!(info.revoked_by, None);

        let mut withdrawn = key.clone();
        let revocation = config(&key, SignatureType::CertRevocation, 5, extra());
        let revocation = about_name(&key, revocation);
        withdrawn.details.users[0].signatures.push(revocation);
        if let Some(info) = inspect(&withdrawn.to_public_key()) {
            assert!(info.user_ids[0].revoked);
        }
    }
}

#[test]
fn use_of_the_primary_key_is_taken_from_wherever_it_is_said() {
    let new = || generate(PROFILES[0], "Me", None).unwrap();
    let flags = |sign: bool| {
        let mut flags = KeyFlags::default();
        flags.set_certify(true);
        flags.set_sign(sign);
        regular(SubpacketData::KeyFlags(flags))
    };
    let nothing = regular(SubpacketData::KeyFlags(KeyFlags::default()));
    // What the name says, what the key says directly, and the result.
    let cases = [
        (vec![flags(false)], Some(vec![]), false),
        (vec![flags(true)], Some(vec![]), true),
        (vec![], Some(vec![flags(false)]), false),
        (vec![flags(false)], None, false),
        (vec![nothing], None, false),
        (vec![], Some(vec![]), true),
        (vec![], None, true),
    ];
    for (named, direct, expected) in cases {
        let mut key = new();
        let text = format!("{named:?}, {direct:?}");
        let name = config(&key, SignatureType::CertPositive, 0, named);
        key.details.users[0].signatures = vec![about_name(&key, name)];
        let direct = direct.map(|direct| config(&key, SignatureType::Key, 0, direct));
        let direct = direct.map(|direct| about_key(&key, direct));
        key.details.direct_signatures = direct.into_iter().collect();
        let public = key.to_public_key();
        assert_eq!(inspect(&public).unwrap().signs, expected, "{text}");
        let signature = bytes(&sign(&key, []));
        let verdict = check(&signature, b"hello", &[public]);
        assert_eq!(verdict == Verdict::Valid, expected, "{text}: {verdict:?}");
    }
}

const GPG: &str = "--batch --yes --quiet --trust-model always --pinentry-mode loopback";

fn gpg(sandbox: &Sandbox, arguments: &str, input: &[u8]) -> Vec<u8> {
    let common = GPG.split(' ').chain(["--passphrase", ""]);
    let all: Vec<_> = common.chain(arguments.split(' ')).collect();
    sandbox.run_ok("gpg", &all, input)
}

fn public_key(sandbox: &Sandbox, name: &str) -> SignedPublicKey {
    let exported = gpg(sandbox, &format!("--export {name}"), b"");
    SignedPublicKey::from_bytes(&exported[..]).unwrap()
}

#[test]
fn conditions_from_gnupg_are_noticed_in_every_kind_of_message() {
    if !have_tools(&["gpg"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let key = generate(PROFILES[0], "Me", None).unwrap();
    let secret = key.to_armored_string(ArmorOptions::default()).unwrap();
    gpg(&sandbox, "--import", secret.as_bytes());
    let known = [key.to_public_key()];
    let cases = [
        ("!x@example.org=1".to_owned(), Verdict::UnknownCondition),
        ("x@example.org=1".to_owned(), Verdict::Valid),
        (format!("!{EMAIL_ENCODING}=utf-8"), Verdict::Valid),
    ];
    for (condition, expected) in cases {
        let run = |how: &str| {
            let arguments = format!("--sig-notation {condition} {how}");
            gpg(&sandbox, &arguments, b"hello\n")
        };
        let verdict = check(&run("--detach-sign"), b"hello\n", &known);
        assert_eq!(verdict, expected, "{condition}");

        let text = String::from_utf8(run("--clear-sign")).unwrap();
        let (checked, _) = verify_text(&text, &known).unwrap();
        assert_eq!(checked[0].verdict, expected, "{condition}");

        for how in ["--sign", "--sign --encrypt -r Me"] {
            let message = run(how);
            let mut output = Vec::new();
            let opener = Opener::new(key.clone(), None).unwrap();
            let sealed = Sealed::read(&message[..]).unwrap();
            let checked = sealed.open(&[opener], &[], &known, &mut output);
            assert_eq!(checked.unwrap()[0].verdict, expected, "{condition}, {how}");
            assert_eq!(output, b"hello\n");
        }
    }
}

/// `GnuPG` writes the allowed revoker into a signature that says nothing else.
#[test]
fn revocation_by_somebody_else_gets_a_note() {
    if !have_tools(&["gpg"]) {
        return;
    }
    let sandbox = Sandbox::new();
    gpg(&sandbox, "--quick-gen-key Friend ed25519 sign never", b"");
    gpg(&sandbox, "--quick-gen-key Stranger ed25519 sign never", b"");
    let friend = inspect(&public_key(&sandbox, "Friend"))
        .unwrap()
        .fingerprint;
    let wanted = format!(
        "%no-protection\nKey-Type: eddsa\nKey-Curve: ed25519\nKey-Usage: cert\n\
         Name-Real: Owner\nRevoker: 22:{friend}\nExpire-Date: 0\n%commit\n"
    );
    gpg(&sandbox, "--full-gen-key", wanted.as_bytes());
    let owner = inspect(&public_key(&sandbox, "Owner")).unwrap();
    assert!(!owner.signs, "the name says that it only certifies");
    assert_eq!((&owner.revoked, &owner.revoked_by), (&None, &None));

    // GnuPG asks whether to do it, for the reason, for a text, and again.
    let arguments = "--command-fd 0 --armor --desig-revoke Owner".split(' ');
    let common = GPG.split(' ').filter(|argument| *argument != "--batch");
    let all: Vec<_> = common.chain(["--no-tty"]).chain(arguments).collect();
    let revocation = sandbox.run_ok("gpg", &all, b"y\n0\n\ny\n");
    // It comes with the key. GnuPG 2.4 adds it to its own keys only with an error.
    let (revoked, _) = SignedPublicKey::from_armor_single(&revocation[..]).unwrap();
    let info = inspect(&revoked).unwrap();
    assert_eq!(info.revoked, None);
    assert_eq!(info.revoked_by, Some(friend));

    // Somebody whom the owner did not name is not worth a word.
    let stranger = gpg(&sandbox, "--armor --export-secret-keys Stranger", b"");
    let (stranger, _) = SignedSecretKey::from_armor_single(&stranger[..]).unwrap();
    let mut accused = revoked;
    let revocation = config(&stranger, SignatureType::KeyRevocation, 0, []);
    let revocation = revocation.sign_key(
        &stranger.primary_key,
        &Password::empty(),
        &accused.primary_key,
    );
    accused.details.revocation_signatures = vec![revocation.unwrap()];
    assert_eq!(inspect(&accused).unwrap().revoked_by, None);
}
