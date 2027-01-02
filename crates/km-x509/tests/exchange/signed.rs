use crate::authority::{Authority, ENCRYPTION, SIGNING, TIMESTAMP, now};
use km_testkit::have_recent_tools;
use km_x509::cms::{Placement, Verdict, mail, sign, verify};
use km_x509::trust::Trusted;
use km_x509::weak::Weak;

const MESSAGE: &[u8] = b"Pay 10 euros\nto Bob\n";
const ALGORITHMS: &[&str] = &[
    "ML-DSA-65",
    "ML-DSA-44",
    "ML-DSA-87",
    "P-256",
    "P-384",
    "RSA",
];

fn verdict(authority: &Authority, message: &[u8], content: Option<&[u8]>) -> Verdict {
    let trusted = authority.trusted();
    let mut signed = verify(message, content, &trusted, now(), Weak::NONE).unwrap();
    assert_eq!(signed.signatures.len(), 1);
    signed.signatures.remove(0).verdict
}

#[test]
fn openssl_accepts_our_signatures() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    authority.sandbox.write("message", MESSAGE);
    authority
        .sandbox
        .write("changed", b"Pay 99 euros\nto Bob\n");
    for name in ALGORITHMS {
        authority.issue(name, name, SIGNING);
        let signer = authority.signer(name);
        let detached = sign(&signer, MESSAGE, Placement::Detached, now()).unwrap();
        authority.sandbox.write("detached", &detached);
        let check = "cms -verify -binary -CAfile root.pem -inform DER -in";
        assert!(
            authority.accepts(&format!("{check} detached -content message")),
            "{name}"
        );
        assert!(
            !authority.accepts(&format!("{check} detached -content changed")),
            "{name}"
        );
        assert_eq!(
            verdict(&authority, &detached, Some(MESSAGE)),
            Verdict::Trusted,
            "{name}"
        );

        let attached = sign(&signer, MESSAGE, Placement::Attached, now()).unwrap();
        authority.sandbox.write("attached", &attached);
        assert_eq!(
            authority.openssl(&format!("{check} attached")),
            MESSAGE,
            "{name}"
        );
    }
}

#[test]
fn signatures_of_openssl_are_accepted_and_changes_noticed() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    authority.sandbox.write("message", MESSAGE);
    for (name, options) in [
        ("ML-DSA-65", "-md sha512"),
        ("P-256", "-md sha256"),
        ("P-384", "-md sha384"),
        ("RSA", "-md sha256"),
        ("RSA", "-md sha512 -keyopt rsa_padding_mode:pss"),
        ("P-256", "-md sha256 -noattr"),
        ("P-256", "-md sha256 -keyid"),
        // In pieces and without lengths.
        ("P-256", "-md sha256 -nodetach -stream"),
        ("ML-DSA-65", "-md sha512 -nodetach"),
    ] {
        authority.issue(name, name, SIGNING);
        let message = authority.openssl(&format!(
            "cms -sign -binary -in message -signer {name}.pem -inkey {name}.key {options} \
             -outform DER"
        ));
        let is_attached = options.contains("nodetach");
        let content = (!is_attached).then_some(MESSAGE);
        let label = format!("{name} {options}");
        assert_eq!(
            verdict(&authority, &message, content),
            Verdict::Trusted,
            "{label}"
        );
        if is_attached {
            let signed = verify(&message, None, &Trusted::default(), now(), Weak::NONE).unwrap();
            assert_eq!(signed.content.as_deref(), Some(MESSAGE), "{label}");
            assert_eq!(signed.signatures[0].verdict, Verdict::UnknownSigner);
        }
        let changed = verdict(&authority, &message, Some(b"Pay 99 euros\nto Bob\n"));
        assert!(
            matches!(changed, Verdict::Invalid(_)),
            "{label}: {changed:?}"
        );
    }
}

#[test]
fn no_single_changed_byte_is_accepted() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    authority.issue("P-256", "P-256", SIGNING);
    let trusted = authority.trusted();
    let good = sign(
        &authority.signer("P-256"),
        MESSAGE,
        Placement::Attached,
        now(),
    )
    .unwrap();
    for position in 0..good.len() {
        let mut bad = good.clone();
        bad[position] ^= 1;
        let Ok(signed) = verify(&bad, None, &trusted, now(), Weak::NONE) else {
            continue;
        };
        let is_accepted = signed
            .signatures
            .iter()
            .any(|signature| signature.verdict == Verdict::Trusted);
        // Some bytes say nothing about the message, such as a version number.
        assert!(
            !is_accepted || signed.content.as_deref() == Some(MESSAGE),
            "byte {position}"
        );
    }
}

#[test]
fn certificates_must_be_trusted_current_and_meant_for_signing() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    let make = |name: &str| {
        let signer = authority.signer(name);
        sign(&signer, MESSAGE, Placement::Attached, now()).unwrap()
    };
    authority.make_root("stranger");
    authority.issue("signer", "P-256", SIGNING);
    authority.certify("signer", "stranger", SIGNING, "-days 30");
    let result = verdict(&authority, &make("signer"), None);
    assert_eq!(result, Verdict::UnknownSigner);

    let past = "-not_before 20200101000000Z -not_after 20210101000000Z";
    authority.certify("signer", "root", SIGNING, past);
    let expected = Verdict::Expired { when_signed: false };
    assert_eq!(verdict(&authority, &make("signer"), None), expected);
    let old = sign(
        &authority.signer("signer"),
        MESSAGE,
        Placement::Attached,
        1_600_000_000,
    );
    let expected = Verdict::Expired { when_signed: true };
    assert_eq!(verdict(&authority, &old.unwrap(), None), expected);

    for extensions in [ENCRYPTION, TIMESTAMP] {
        authority.certify("signer", "root", extensions, "-days 30");
        let result = verdict(&authority, &make("signer"), None);
        assert!(matches!(result, Verdict::Invalid(_)), "{result:?}");
    }
}

#[test]
fn an_ordinary_certificate_cannot_vouch_for_others() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    authority.issue("mallory", "P-256", SIGNING);
    authority.issue("alice", "P-256", SIGNING);
    authority.certify("alice", "mallory", SIGNING, "-days 30");
    let chain = [authority.read("alice.pem"), authority.read("mallory.pem")].concat();
    let signer = km_x509::cms::Signer::new(
        std::str::from_utf8(&chain).unwrap(),
        &authority.key("alice"),
    );
    let message = sign(&signer.unwrap(), MESSAGE, Placement::Attached, now()).unwrap();
    assert_ne!(verdict(&authority, &message, None), Verdict::Trusted);
}

#[test]
fn signed_mail_is_exchanged_with_openssl() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    let trusted = authority.trusted();
    for (name, hash) in [("ML-DSA-65", "sha512"), ("P-256", "sha256")] {
        authority.issue(name, name, SIGNING);
        let signer = authority.signer(name);
        let part = mail::part(MESSAGE);
        let signature = sign(&signer, &part, Placement::Detached, now()).unwrap();
        let mail = mail::write_signed(&part, &signature, signer.mail_hash());
        authority.sandbox.write("mail", &mail);
        for program in ["cms", "smime"] {
            if program == "smime" && name == "ML-DSA-65" {
                // The older command knows nothing about ML-DSA.
                continue;
            }
            let output = authority.openssl(&format!("{program} -verify -CAfile root.pem -in mail"));
            assert_eq!(output, part, "{program} {name}");
        }

        authority.sandbox.write("message", MESSAGE);
        for options in ["", "-nodetach"] {
            let mail = authority.openssl(&format!(
                "cms -sign -text -in message -signer {name}.pem -inkey {name}.key -md {hash} \
                 {options}"
            ));
            let found = mail::read(&mail).unwrap();
            let verified = verify(
                &found.message,
                found.content.as_deref(),
                &trusted,
                now(),
                Weak::NONE,
            )
            .unwrap();
            assert_eq!(
                verified.signatures[0].verdict,
                Verdict::Trusted,
                "{name} {options}"
            );
            let text = mail::contents(&verified.content.or(found.content).unwrap()).unwrap();
            assert_eq!(
                String::from_utf8(text)
                    .unwrap()
                    .replace("\r\n", "\n")
                    .as_bytes(),
                MESSAGE
            );
        }
    }
}

const VOUCHING: &str = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n";

/// Signs as `alice`, whose certificate `middle` issued. OpenSSL must agree with
/// the verdict.
fn verdict_below(authority: &Authority, root: &str, middle: &str) -> Verdict {
    authority.certify("root", "root", root, "-days 90");
    authority.certify("middle", "root", middle, "-days 60");
    authority.certify("alice", "middle", SIGNING, "-days 30");
    let chain = [authority.read("alice.pem"), authority.read("middle.pem")].concat();
    let chain = std::str::from_utf8(&chain).unwrap();
    let signer = km_x509::cms::Signer::new(chain, &authority.key("alice")).unwrap();
    let message = sign(&signer, MESSAGE, Placement::Attached, now()).unwrap();
    authority.sandbox.write("message.p7m", &message);
    let accepted = authority
        .accepts("cms -verify -inform DER -in message.p7m -binary -CAfile root.pem -out read");
    let verdict = verdict(authority, &message, None);
    assert_eq!(accepted, verdict == Verdict::Trusted, "{root}{middle}");
    verdict
}

#[test]
fn authorities_vouch_only_for_what_their_certificates_allow() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    authority.issue("middle", "P-256", VOUCHING);
    authority.issue("alice", "P-256", SIGNING);
    let limited = |length| format!("basicConstraints=critical,CA:TRUE,pathlen:{length}\n");
    assert_eq!(
        verdict_below(&authority, VOUCHING, VOUCHING),
        Verdict::Trusted
    );
    let root = limited(1);
    assert_eq!(
        verdict_below(&authority, &root, &limited(0)),
        Verdict::Trusted
    );
    let no_signing = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature\n";
    let for_servers = format!("{VOUCHING}extendedKeyUsage=serverAuth\n");
    for (root, middle) in [
        (VOUCHING, no_signing),
        (no_signing, VOUCHING),
        (&limited(0), VOUCHING),
        (VOUCHING, &for_servers),
        (&for_servers, VOUCHING),
    ] {
        let verdict = verdict_below(&authority, root, middle);
        assert!(matches!(verdict, Verdict::Invalid(_)), "{verdict:?}");
    }
}

#[test]
fn trusting_a_certificate_does_not_extend_its_purpose() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    authority.issue("server", "P-256", "extendedKeyUsage=serverAuth\n");
    let signer = authority.signer("server");
    let message = sign(&signer, MESSAGE, Placement::Attached, now()).unwrap();
    let trusted = Trusted {
        authorities: vec![authority.certificate("server")],
        ..Trusted::default()
    };
    let verified = verify(&message, None, &trusted, now(), Weak::NONE).unwrap();
    let Verdict::Invalid(reason) = &verified.signatures[0].verdict else {
        panic!("{verified:?}");
    };
    assert!(reason.contains("meant for another purpose"), "{reason}");
}

#[test]
fn every_kind_of_key_is_named_like_in_other_places() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    for (kind, name, is_quantum_safe) in [
        ("P-256", "ECDSA P-256", false),
        ("EC -pkeyopt ec_paramgen_curve:P-521", "ECDSA P-521", false),
        ("RSA", "RSA 2048", false),
        ("ED448", "Ed448", false),
        ("X25519", "X25519", false),
        ("ML-DSA-65", "ML-DSA-65", true),
        ("SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s", true),
    ] {
        authority.issue("key", kind, "subjectKeyIdentifier=hash\n");
        let certificate = authority.certificate("key");
        assert_eq!(certificate.algorithm, name);
        assert_eq!(certificate.strength.is_quantum_safe(), is_quantum_safe);
        let info = km_x509::inspect::certificate(certificate.der()).unwrap();
        assert_eq!(info.key.name, name);
        assert_eq!(
            info.fingerprint.replace(':', ""),
            certificate.fingerprint(),
            "{name}"
        );
    }
}

#[test]
fn an_address_in_the_subject_is_bound_by_the_limits_of_the_authority() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    let limited = format!("{VOUCHING}nameConstraints=critical,permitted;email:example.org\n");
    authority.issue("middle", "P-256", &limited);
    authority.issue("alice", "P-256", SIGNING);
    for (address, expected) in [("alice@example.org", true), ("boss@bank.example", false)] {
        authority
            .sandbox
            .write("extensions", "keyUsage=critical,digitalSignature\n");
        authority.openssl(&format!(
            "x509 -new -force_pubkey alice.pub -subj /CN=alice/emailAddress={address} \
             -CA middle.pem -CAkey middle.key -days 30 -extfile extensions -out alice.pem"
        ));
        assert_eq!(authority.certificate("alice").emails, [address]);
        let chain = [authority.read("alice.pem"), authority.read("middle.pem")].concat();
        let chain = std::str::from_utf8(&chain).unwrap();
        let signer = km_x509::cms::Signer::new(chain, &authority.key("alice")).unwrap();
        let message = sign(&signer, MESSAGE, Placement::Attached, now()).unwrap();
        authority.sandbox.write("message.p7m", &message);
        let theirs = "cms -verify -inform DER -in message.p7m -binary -CAfile root.pem -out read";
        assert_eq!(authority.accepts(theirs), expected, "{address}");
        let verdict = verdict(&authority, &message, None);
        assert_eq!(verdict == Verdict::Trusted, expected, "{verdict:?}");
    }
}

#[test]
fn a_limit_that_cannot_be_checked_is_not_called_a_violation() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    authority.issue("middle", "P-256", VOUCHING);
    authority.issue("alice", "P-256", SIGNING);
    let mail = "email:example.org";
    let page = "URI:example.org";
    for (limit, name, is_allowed, words) in [
        (mail, "email:alice@example.org", true, ""),
        (
            mail,
            "email:boss@bank.example",
            false,
            "may not vouch for this name",
        ),
        (page, "email:alice@example.org", true, ""),
        (
            page,
            "URI:https://example.org/",
            true,
            "cannot be checked here",
        ),
    ] {
        let limited = format!("{VOUCHING}nameConstraints=critical,permitted;{limit}\n");
        authority.certify("middle", "root", &limited, "-days 30");
        let extensions = SIGNING.replace("email:alice@example.org", name);
        authority.certify("alice", "middle", &extensions, "-days 30");
        let chain = [authority.read("alice.pem"), authority.read("middle.pem")].concat();
        let chain = std::str::from_utf8(&chain).unwrap();
        let signer = km_x509::cms::Signer::new(chain, &authority.key("alice")).unwrap();
        let message = sign(&signer, MESSAGE, Placement::Attached, now()).unwrap();
        authority.sandbox.write("message.p7m", &message);
        let theirs = "cms -verify -inform DER -in message.p7m -binary -CAfile root.pem -out read";
        assert_eq!(authority.accepts(theirs), is_allowed, "{limit} {name}");
        let verdict = verdict(&authority, &message, None);
        let is_expected = match &verdict {
            Verdict::Trusted => words.is_empty(),
            Verdict::Invalid(why) => !words.is_empty() && why.contains(words),
            _ => false,
        };
        assert!(is_expected, "{limit} {name}: {verdict:?}");
    }
}

const SHORT: &str = "RSA -pkeyopt rsa_keygen_bits:1024";

/// Checks that a message is refused until the user accepts exactly what is weak
/// about it, and that all of that is named at once.
fn needs(authority: &Authority, message: &[u8], expected: Weak, words: &[&str]) {
    let trusted = authority.trusted();
    let check = |content: &[u8], accepted| {
        let mut signed = verify(message, Some(content), &trusted, now(), accepted).unwrap();
        signed.signatures.remove(0)
    };
    for accepted in [Weak::NONE, Weak::SHA1, Weak::SHORT_RSA, Weak::BOTH] {
        let signature = check(MESSAGE, accepted);
        let is_enough = expected.without(accepted).is_none();
        if is_enough {
            assert_eq!(signature.verdict, Verdict::Trusted, "{accepted:?}");
            assert_eq!(signature.needs, Weak::NONE);
            assert!(!signature.outdated.is_empty(), "{accepted:?}");
        } else {
            let Verdict::Invalid(reason) = &signature.verdict else {
                panic!("{accepted:?}: {signature:?}");
            };
            assert_eq!(signature.needs, expected, "{accepted:?}: {reason}");
            if accepted == Weak::NONE {
                assert!(words.iter().all(|word| reason.contains(word)), "{reason}");
            }
        }
        // Nobody is asked to accept a signature that does not fit.
        let changed = check(b"Pay 99 euros\nto Bob\n", accepted);
        assert!(matches!(changed.verdict, Verdict::Invalid(_)));
        assert_eq!(changed.needs, Weak::NONE);
    }
}

#[test]
fn weak_signatures_count_only_if_the_user_accepts_all_reasons() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    authority.sandbox.write("message", MESSAGE);
    let short = "only 1024 bits";
    for (algorithm, hash, expected, words) in [
        ("P-384", "sha1", Weak::SHA1, &["SHA-1"][..]),
        ("RSA", "sha1", Weak::SHA1, &["SHA-1"]),
        (SHORT, "sha256", Weak::SHORT_RSA, &[short]),
        (SHORT, "sha384", Weak::SHORT_RSA, &[short]),
        (SHORT, "sha512", Weak::SHORT_RSA, &[short]),
        (SHORT, "sha1", Weak::BOTH, &[short, "SHA-1"]),
    ] {
        authority.issue("old", algorithm, SIGNING);
        for options in ["", "-noattr"] {
            let message = authority.openssl(&format!(
                "cms -sign -binary -in message -signer old.pem -inkey old.key -md {hash} \
                 {options} -outform DER"
            ));
            needs(&authority, &message, expected, words);
        }
    }
}

#[test]
fn weak_issuers_count_only_if_the_user_accepts_all_reasons() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    authority.sandbox.write("message", MESSAGE);
    let short = "only 1024 bits";
    for (middle, own, hash, md, expected, words) in [
        (
            "P-384",
            "P-256",
            "-sha1",
            "sha256",
            Weak::SHA1,
            &["SHA-1"][..],
        ),
        (SHORT, "P-256", "", "sha256", Weak::SHORT_RSA, &[short]),
        (
            SHORT,
            "P-256",
            "-sha1",
            "sha256",
            Weak::BOTH,
            &[short, "SHA-1"],
        ),
        // One reason is in the message, and the other one above it.
        (SHORT, "P-384", "", "sha1", Weak::BOTH, &["SHA-1"]),
    ] {
        authority.issue("middle", middle, VOUCHING);
        authority.issue("alice", own, SIGNING);
        authority.certify("alice", "middle", SIGNING, &format!("-days 30 {hash}"));
        let message = authority.openssl(&format!(
            "cms -sign -binary -in message -signer alice.pem -inkey alice.key -md {md} \
             -certfile middle.pem -outform DER"
        ));
        needs(&authority, &message, expected, words);
    }
}

#[test]
fn nobody_can_accept_md5_or_rsa_keys_below_1024_bits() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    authority.sandbox.write("message", MESSAGE);
    for (bits, hash, word) in [(1024, "md5", "MD5"), (768, "sha256", "only 768 bits")] {
        let algorithm = format!("RSA -pkeyopt rsa_keygen_bits:{bits}");
        authority.issue("old", &algorithm, SIGNING);
        let message = authority.openssl(&format!(
            "cms -sign -binary -in message -signer old.pem -inkey old.key -md {hash} -outform DER"
        ));
        let trusted = authority.trusted();
        let signed = verify(&message, Some(MESSAGE), &trusted, now(), Weak::BOTH).unwrap();
        let signature = &signed.signatures[0];
        assert!(
            matches!(&signature.verdict, Verdict::Invalid(reason) if reason.contains(word)),
            "{signature:?}"
        );
        assert_eq!(signature.needs, Weak::NONE);
    }
}
