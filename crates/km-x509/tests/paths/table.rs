//! One chain for every case in which the checks could disagree.

use crate::make::{
    Party, Question, ca, dns, extension, forge, mail, named, named_with_mail, outcome, permit,
    person, version_1, word,
};
use km_testkit::{Sandbox, have_recent_tools};
use km_x509::trust::Revocation;
use km_x509::weak::Weak;
use rcgen::{
    CertificateParams, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, KeyIdMethod, KeyPair,
    PKCS_ED25519, SanType, date_time_ymd,
};

/// What is asked, and the answers: for signatures and servers, of `cert verify`,
/// of `webpki` alone and of OpenSSL.
struct Row(&'static str, Question, &'static str);

/// Compares all rows at once, so that a change shows everything that it does.
fn compare(rows: &[Row]) {
    let sandbox = Sandbox::new();
    let mut wrong = Vec::new();
    for Row(name, question, expected) in rows {
        let judgement = question.judge(Weak::NONE);
        let report = question.report(Weak::NONE);
        let say = |is_accepted| if is_accepted { "yes" } else { "no" };
        let answers = format!(
            "{} {} {} {}",
            word(&judgement),
            outcome(&report),
            say(question.webpki()),
            say(question.openssl(&sandbox)),
        );
        if answers != *expected {
            wrong.push(format!(
                "{name}:\n  expected {expected:?}\n  found    {answers:?}\n  {:?}\n  {:?}",
                judgement.trust, report.links
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A root, an authority below it and somebody with a certificate.
struct Cast {
    root: Party,
    middle: Party,
    alice: Party,
}

impl Cast {
    fn new() -> Self {
        Self {
            root: Party::new("Root"),
            middle: Party::new("Middle"),
            alice: Party::new("Alice"),
        }
    }
}

const POLICIES: &[u64] = &[2, 5, 29, 32];
/// A sequence with the policy `2.5.29.32.0`, which means any.
const ANY_POLICY: &[u8] = &[0x30, 8, 0x30, 6, 6, 4, 0x55, 0x1d, 0x20, 0];
const AUTHORITY_INFORMATION: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 1, 1];
const NAME_CONSTRAINTS: &[u64] = &[2, 5, 29, 30];
const UNKNOWN: &[u64] = &[1, 3, 6, 1, 4, 1, 55555, 1];
/// Permits only addresses below `example.org`.
const URI_LIMIT: &[u8] = b"\x30\x11\xa0\x0f\x30\x0d\x86\x0bexample.org";

/// Alice with one name, below an authority with these limits.
struct Limits {
    cast: Cast,
    top: Vec<u8>,
}

impl Limits {
    fn new() -> Self {
        let cast = Cast::new();
        let top = cast.root.root();
        Self { cast, top }
    }

    fn middle(&self, change: impl FnOnce(&mut CertificateParams)) -> Vec<u8> {
        self.cast.root.issue(&self.cast.middle, |params| {
            ca(params);
            change(params);
        })
    }

    fn limited(&self, rule: GeneralSubtree) -> Vec<u8> {
        self.middle(|params| permit(params, rule))
    }

    fn alice(&self, name: SanType) -> Vec<u8> {
        let change = |params: &mut CertificateParams| params.subject_alt_names = vec![name];
        self.cast.middle.issue(&self.cast.alice, change)
    }

    fn ask(&self, first: &Vec<u8>, middle: &Vec<u8>) -> Question {
        Question::new(&[first, middle], &[&self.top])
    }
}

#[test]
fn limits_on_mail_addresses() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let limits = Limits::new();
    let named_mail = |address| {
        let key = KeyPair::generate().unwrap();
        let alice = Party::with(named_with_mail("Alice", address), key);
        limits.cast.middle.issue(&alice, person)
    };
    let middle = limits.limited(GeneralSubtree::Rfc822Name("example.org".to_owned()));
    let ask = |first| limits.ask(&first, &middle);
    compare(&[
        Row(
            "mail inside",
            ask(limits.alice(mail("alice@example.org"))),
            "trusted trusted no yes",
        ),
        Row(
            "mail outside",
            ask(limits.alice(mail("alice@bank.example"))),
            "refused invalid no no",
        ),
        Row(
            "mail in the subject, inside",
            ask(named_mail("alice@example.org")),
            "trusted trusted yes yes",
        ),
        Row(
            "mail in the subject, outside",
            ask(named_mail("boss@bank.example")),
            "refused invalid yes no",
        ),
    ]);
}

#[test]
fn limits_on_other_names() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let limits = Limits::new();
    let hosts = GeneralSubtree::DnsName("example.org".to_owned());
    let for_hosts = limits.limited(hosts.clone());
    let host = limits.alice(dns("www.example.org"));
    let other_host = limits.alice(dns("www.example.com"));
    let person = limits.alice(mail("alice@example.org"));

    let for_uris = limits.middle(|params| {
        params.custom_extensions = vec![extension(NAME_CONSTRAINTS, URI_LIMIT, true)];
    });
    let page = SanType::URI("https://example.org/".try_into().unwrap());
    let with_uri = limits.alice(page);
    let for_names = limits.limited(GeneralSubtree::DirectoryName(named("Alice")));

    // The authority in the middle has a name that its own issuer may not give.
    let root = &limits.cast.root;
    let hosts_only = root.issue(root, |params| {
        ca(params);
        permit(params, hosts);
    });
    let stray = limits.middle(|params| params.subject_alt_names = vec![dns("www.example.com")]);
    let below_stray = Question::new(&[&host, &stray], &[&hosts_only]);
    compare(&[
        Row(
            "host inside",
            limits.ask(&host, &for_hosts).server(),
            "trusted trusted yes yes",
        ),
        Row(
            "host outside",
            limits.ask(&other_host, &for_hosts).server(),
            "refused invalid no no",
        ),
        Row(
            "name of the authority in the middle",
            below_stray.server(),
            "refused invalid no no",
        ),
        Row(
            "limit on addresses of pages, and none occurs",
            limits.ask(&person, &for_uris),
            "trusted trusted yes yes",
        ),
        Row(
            "limit on addresses of pages, and one occurs",
            limits.ask(&with_uri, &for_uris),
            "refused invalid no yes",
        ),
        Row(
            "limit on directory names",
            limits.ask(&person, &for_names),
            "refused invalid no yes",
        ),
    ]);
}

#[test]
fn several_certificates_of_one_authority() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let Cast {
        root,
        middle,
        alice,
    } = Cast::new();
    let other = Party::new("Other");
    let (top, other_top) = (root.root(), other.root());
    let first = middle.issue(&alice, person);
    let good = root.issue(&middle, ca);
    let elsewhere = other.issue(&middle, ca);
    let alone = middle.root();
    // Same name, another key.
    let namesake = Party::new("Root");
    let ended = root.issue(&middle, |params| {
        ca(params);
        params.not_after = date_time_ymd(2021, 1, 1);
    });
    let distrusted = |question: Question| Question {
        distrusted: vec![top.clone()],
        ..question
    };
    compare(&[
        Row(
            "ordinary",
            Question::new(&[&first, &good], &[&top]),
            "trusted trusted yes yes",
        ),
        Row(
            "the first one leads nowhere",
            Question::new(&[&first, &elsewhere, &good], &[&top]),
            "trusted trusted yes no",
        ),
        Row(
            "one signed itself",
            Question::new(&[&first, &alone, &good], &[&top]),
            "trusted trusted yes no",
        ),
        Row(
            "one has expired",
            Question::new(&[&first, &ended, &good], &[&top]),
            "trusted trusted yes yes",
        ),
        Row(
            "only the expired one",
            Question::new(&[&first, &ended], &[&top]),
            "expired invalid no no",
        ),
        Row(
            "nobody is trusted",
            Question::new(&[&first, &good, &top], &[]),
            "unknown unknown no no",
        ),
        Row(
            "the issuer is missing",
            Question::new(&[&first], &[&top]),
            "unknown unknown no no",
        ),
        Row(
            "the root is not trusted by choice",
            distrusted(Question::new(&[&first, &good], &[&top])),
            "unknown unknown yes yes",
        ),
        Row(
            "another way around whom the user does not trust",
            distrusted(Question::new(
                &[&first, &good, &elsewhere],
                &[&top, &other_top],
            )),
            "trusted trusted yes yes",
        ),
        Row(
            "a trusted authority shares only the name",
            Question::new(&[&first, &good, &top], &[&namesake.root()]),
            "unknown unknown no no",
        ),
        Row(
            "only one with the same name is known",
            Question::new(&[&first, &good], &[&namesake.root()]),
            "refused invalid no no",
        ),
    ]);
}

#[test]
fn more_certificates_of_one_authority() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let Cast {
        root,
        middle,
        alice,
    } = Cast::new();
    let other = Party::new("Other");
    let (top, other_top) = (root.root(), other.root());
    let first = middle.issue(&alice, person);
    let good = root.issue(&middle, ca);
    let elsewhere = other.issue(&middle, ca);
    let revoked = Question {
        lists: vec![root.revoke(&[&good])],
        ..Question::new(&[&first, &elsewhere, &good], &[&top, &other_top])
    };
    let on_the_way = Question {
        chain: vec![first, good],
        ..revoked.clone()
    };
    // Its key is of another type, so nobody can tell whether it signed something.
    let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let namesake = Party::with(named("Root"), key);
    let below_root = root.issue(&alice, person);
    let direct = Question::new(&[&below_root], &[&top]);
    let old_list = root.list(&[], 2022);
    let only_namesake = Question {
        lists: vec![namesake.list(&[], 2040)],
        chain: vec![below_root.clone(), namesake.root()],
        ..direct.clone()
    };
    let judgement = only_namesake.judge(Weak::NONE);
    assert_eq!(judgement.revocation, Revocation::Unknown);
    let renamed = root.issue(&middle, |params| {
        ca(params);
        params.key_identifier_method = KeyIdMethod::PreSpecified(vec![1, 2, 3]);
    });
    let naming = middle.issue(&alice, |params| {
        person(params);
        params.use_authority_key_identifier_extension = true;
    });
    compare(&[
        Row("one was revoked", revoked, "revoked invalid yes yes"),
        Row(
            "only the revoked one",
            on_the_way,
            "revoked invalid yes yes",
        ),
        Row(
            "the revocation list is too old",
            Question {
                lists: vec![old_list.clone()],
                ..direct.clone()
            },
            "refused invalid yes yes",
        ),
        Row(
            "the revocation list is too old, and a namesake has a new one",
            Question {
                lists: vec![old_list, namesake.list(&[], 2040)],
                chain: vec![below_root, namesake.root()],
                ..direct
            },
            "refused invalid yes yes",
        ),
        Row(
            "only a namesake has a list",
            only_namesake,
            "trusted trusted yes yes",
        ),
        Row(
            "the issuer has another key identifier",
            Question::new(&[&naming, &renamed], &[&top]),
            "trusted trusted yes no",
        ),
    ]);
}

#[test]
fn unusual_contents() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let Cast {
        root,
        middle,
        alice,
    } = Cast::new();
    let top = root.root();
    let good = root.issue(&middle, ca);
    let ask = |first: &Vec<u8>| Question::new(&[first, &good], &[&top]);
    let with = |oid, content, critical| {
        middle.issue(&alice, |params| {
            person(params);
            params.custom_extensions = vec![extension(oid, content, critical)];
        })
    };
    let for_any = middle.issue(&alice, |params| {
        person(params);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::Any];
    });
    let ordinary = middle.issue(&alice, person);
    let old = version_1(&ordinary, &middle.key);
    let old_middle = version_1(&good, &root.key);
    let strange_top = root.issue(&root, |params| {
        ca(params);
        params.custom_extensions = vec![extension(UNKNOWN, &[5, 0], true)];
    });
    let strange = root.issue(&middle, |params| {
        ca(params);
        params.custom_extensions = vec![extension(UNKNOWN, &[5, 0], true)];
    });
    let no_authority = root.issue(&middle, person);
    let explicit = root.issue(&middle, |params| {
        person(params);
        params.is_ca = IsCa::ExplicitNoCa;
    });
    let changed = forge(&ordinary, &alice.key, |_| {});
    compare(&[
        Row(
            "critical policies",
            ask(&with(POLICIES, ANY_POLICY, true)),
            "refused invalid no yes",
        ),
        Row(
            "policies",
            ask(&with(POLICIES, ANY_POLICY, false)),
            "trusted trusted yes yes",
        ),
        Row("version 1", ask(&old), "refused invalid no yes"),
        Row(
            "version 1 above",
            Question::new(&[&ordinary, &old_middle], &[&top]),
            "refused invalid no no",
        ),
        Row(
            "unreadable, but not critical",
            ask(&with(AUTHORITY_INFORMATION, &[1, 2, 3], false)),
            "trusted trusted yes yes",
        ),
        Row(
            "unknown and critical",
            ask(&with(UNKNOWN, &[5, 0], true)),
            "refused invalid no no",
        ),
        Row(
            "unknown and critical in the middle",
            Question::new(&[&ordinary, &strange], &[&top]),
            "refused invalid no no",
        ),
        Row(
            "unknown and critical in the trusted root",
            Question::new(&[&ordinary, &good], &[&strange_top]),
            "trusted trusted yes no",
        ),
        Row(
            "any purpose, for a server",
            ask(&for_any).server(),
            "refused invalid no no",
        ),
        Row(
            "any purpose, for signatures",
            ask(&for_any),
            "trusted trusted no no",
        ),
        Row(
            "issued by somebody who is no authority",
            Question::new(&[&ordinary, &no_authority], &[&top]),
            "refused invalid no no",
        ),
        Row(
            "issued by somebody who says so",
            Question::new(&[&ordinary, &explicit], &[&top]),
            "refused invalid no no",
        ),
        Row("wrong signature", ask(&changed), "refused invalid no no"),
    ]);
}

/// Lets OpenSSL sign, because the usual library has no such algorithms.
fn sign_with(sandbox: &Sandbox, issuer: &str, options: &str) -> Vec<u8> {
    let run = |arguments: &str| {
        let arguments: Vec<_> = arguments.split_whitespace().collect();
        sandbox.run_ok("openssl", &arguments, b"")
    };
    run(&format!(
        "x509 -new -force_pubkey alice.pub -subj /CN=Alice -CA {issuer}.pem -CAkey {issuer}.key \
         -days 30 -extfile extensions -outform DER {options}"
    ))
}

#[test]
fn unusual_signatures() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let run = |arguments: &str| {
        let arguments: Vec<_> = arguments.split_whitespace().collect();
        sandbox.run_ok("openssl", &arguments, b"")
    };
    sandbox.write("extensions", "keyUsage=critical,digitalSignature\n");
    run("genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out alice.key");
    run("pkey -in alice.key -pubout -out alice.pub");
    let read = |name: &str| {
        let text = std::fs::read(sandbox.path().join(name)).unwrap();
        km_x509::inspect::read_certificates(&text)
            .unwrap()
            .swap_remove(0)
    };
    let authority = |name: &str, kind: &str, options: &str| {
        run(&format!("genpkey -algorithm {kind} -out {name}.key"));
        run(&format!(
            "req -x509 -new -key {name}.key -subj /CN={name} -days 30 -out {name}.pem \
             -addext keyUsage=critical,keyCertSign,cRLSign {options}"
        ));
        read(&format!("{name}.pem"))
    };
    let curve = "EC -pkeyopt ec_paramgen_curve:P-256";
    let rsa = authority("rsa", "RSA", "");
    let modern = authority("modern", curve, "");
    let old = authority("old", curve, "-sha1");
    // Its certificate gives no right to issue others.
    run("genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out nobody.key");
    run(
        "req -x509 -new -key nobody.key -subj /CN=nobody -days 30 -out nobody.pem \
         -addext basicConstraints=critical,CA:FALSE",
    );
    run("x509 -in nobody.pem -out nobody.pem");
    let nobody = read("nobody.pem");
    let padded = |length: &str| {
        let options =
            format!("-sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:{length}");
        sign_with(&sandbox, "rsa", &options)
    };
    let weak = sign_with(&sandbox, "modern", "-sha1");
    let weak_by_nobody = sign_with(&sandbox, "nobody", "-sha1");
    let by_old = sign_with(&sandbox, "old", "-sha256");
    let key = std::fs::read_to_string(sandbox.path().join("modern.key")).unwrap();
    let issuer = Party::with(named("modern"), KeyPair::from_pem(&key).unwrap());
    let outdated = Question {
        lists: vec![issuer.list(&[], 2022)],
        ..Question::new(&[&weak], &[&modern])
    };
    compare(&[
        Row(
            "usual parameters for RSA-PSS",
            Question::new(&[&padded("32")], &[&rsa]),
            "trusted trusted yes yes",
        ),
        Row(
            "own parameters for RSA-PSS",
            Question::new(&[&padded("20")], &[&rsa]),
            "refused invalid no yes",
        ),
        Row(
            "SHA-1",
            Question::new(&[&weak], &[&modern]),
            "refused? invalid? no yes",
        ),
        Row(
            "SHA-1, and the revocation list is too old",
            outdated,
            "refused invalid no yes",
        ),
        Row(
            "SHA-1 by somebody who is no authority",
            Question::new(&[&weak_by_nobody, &nobody], &[&modern]),
            "refused invalid no no",
        ),
        Row(
            "SHA-1 only on the trusted root",
            Question::new(&[&by_old], &[&old]),
            "trusted trusted yes yes",
        ),
        Row(
            "SHA-1 only on a root that nobody trusts",
            Question::new(&[&by_old, &old], &[&modern]),
            "unknown unknown no no",
        ),
    ]);
}

#[test]
fn of_two_weak_ways_the_accepted_one_counts() {
    let long = Party::old("Long", 2048);
    let short = Party::old("Short", 1024);
    let [middle, alice] = ["Middle", "Alice"].map(Party::new);
    let first = middle.issue(&alice, person);
    let with_sha1 = long.issue_with(true, &middle, ca);
    let by_short = short.issue(&middle, ca);
    let question = Question::new(
        &[&first, &with_sha1, &by_short],
        &[&long.root(), &short.root()],
    );
    for accepted in [Weak::SHA1, Weak::SHORT_RSA] {
        let judgement = question.judge(accepted);
        assert_eq!(word(&judgement), "trusted", "{accepted:?}");
        assert_eq!(judgement.accepted, accepted);
        assert_eq!(outcome(&question.report(accepted)), "trusted");
    }
}
