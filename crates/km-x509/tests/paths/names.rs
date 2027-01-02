//! Limits on names in unusual forms. `webpki` stops at the first mail address below
//! a limit, so it must not be needed to find what is wrong with the other names.

use crate::make::{Party, Question, ca, dns, extension, mail, outcome, word};
use crate::random::Dice;
use km_x509::verify::Problem;
use km_x509::weak::Weak;
use rcgen::{CidrSubnet, GeneralSubtree, NameConstraints, SanType};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const CASES: u64 = 1500;

/// A host name, or something that only looks like one.
fn host(dice: &mut Dice) -> String {
    let labels = [
        "a", "a", "b", "b", "B", "www", "*", "", "-", "a-", "-a", "1", "_a", "a b", "a@b",
    ];
    let mut parts = Vec::new();
    for _ in 0..dice.roll(4) {
        parts.push(labels[dice.roll(labels.len())]);
    }
    parts.push(["org", "org", "org", "ORG", "com", "", "7"][dice.roll(7)]);
    parts.join(".")
}

fn name(dice: &mut Dice) -> SanType {
    match dice.roll(6) {
        0 => SanType::IpAddress(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        1 => SanType::IpAddress(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        2 => SanType::URI("https://a.org/".try_into().unwrap()),
        _ => dns(&host(dice)),
    }
}

fn rules(dice: &mut Dice) -> Vec<GeneralSubtree> {
    let mut rules = Vec::new();
    for _ in 0..dice.roll(3) {
        rules.push(match dice.roll(8) {
            0 => {
                let last = [0, 0, 255, 170][dice.roll(4)];
                let mask = [255, [0, 255, 15][dice.roll(3)], 0, last];
                GeneralSubtree::IpAddress(CidrSubnet::V4([10, 0, 0, 0], mask))
            }
            1 => GeneralSubtree::IpAddress(CidrSubnet::V6([0; 16], [0; 16])),
            2 => GeneralSubtree::DnsName(String::new()),
            3 => GeneralSubtree::DnsName(format!(".{}", host(dice))),
            _ => GeneralSubtree::DnsName(host(dice)),
        });
    }
    rules
}

/// Asks both checks, which have to agree, and `webpki` must not know better.
fn ask(question: &Question) -> bool {
    let judgement = question.judge(Weak::NONE);
    let report = question.report(Weak::NONE);
    let answers = [word(&judgement), outcome(&report)];
    let mut problems = report.links.iter().flat_map(|link| &link.problems);
    let second = problems.find(|problem| matches!(problem, Problem::SecondCheck(_)));
    assert_eq!(second, None);
    match answers {
        ["trusted", "trusted"] => true,
        ["refused", "invalid"] => false,
        _ => panic!("{answers:?}"),
    }
}

#[test]
fn a_mail_address_hides_nothing_about_other_names() {
    let [root, middle, alice] = ["Root", "Middle", "Alice"].map(Party::new);
    let top = root.root();
    let mut counts = [0; 2];
    for seed in 0..CASES {
        let mut dice = Dice(seed);
        let (permitted, excluded) = (rules(&mut dice), rules(&mut dice));
        let names: Vec<_> = (0..=dice.roll(2)).map(|_| name(&mut dice)).collect();
        let ask = |has_mail: bool| {
            let mut permitted = permitted.clone();
            let mut names = names.clone();
            if has_mail {
                permitted.insert(0, GeneralSubtree::Rfc822Name("example.org".to_owned()));
                names.insert(0, mail("alice@example.org"));
            }
            let limits = NameConstraints {
                permitted_subtrees: permitted,
                excluded_subtrees: excluded.clone(),
            };
            let limited = root.issue(&middle, |params| {
                ca(params);
                params.name_constraints = Some(limits);
            });
            let first = middle.issue(&alice, |params| params.subject_alt_names = names);
            ask(&Question::new(&[&first, &limited], &[&top]).server())
        };
        let answers = [false, true].map(ask);
        let place = format!("{seed}: {names:?} permitted {permitted:?} excluded {excluded:?}");
        assert_eq!(answers[0], answers[1], "{place}");
        counts[usize::from(answers[0])] += 1;
    }
    assert!(counts.iter().all(|count| *count > 100), "{counts:?}");
}

/// Asks about somebody with this name and an allowed mail address.
fn is_accepted(name: SanType, limits: &[u8]) -> bool {
    let [root, middle, alice] = ["Root", "Middle", "Alice"].map(Party::new);
    let limited = root.issue(&middle, |params| {
        ca(params);
        params.custom_extensions = vec![extension(&[2, 5, 29, 30], limits, true)];
    });
    let first = middle.issue(&alice, |params| params.subject_alt_names = vec![name]);
    ask(&Question::new(&[&first, &limited], &[&root.root()]).server())
}

#[test]
fn a_final_dot_is_no_way_around_an_exception() {
    // Permits addresses at `a.org`, except at `b.a.org` and hosts below it.
    let limits = b"\x30\x23\xa0\x09\x30\x07\x81\x05a.org\xa1\x16\x30\x09\x81\x07b.a.org\x30\x09\x82\x07b.a.org";
    assert!(is_accepted(mail("me@a.org"), limits));
    assert!(is_accepted(dns("a.org"), limits));
    for name in [
        "b.a.org",
        "w.b.a.org",
        "w.b.a.org.",
        "b.a.org.",
        "w..b.a.org",
    ] {
        assert!(!is_accepted(dns(name), limits), "{name}");
    }
    let excluded = b"\x30\x0d\xa1\x0b\x30\x09\x81\x07b.a.org";
    assert!(is_accepted(mail("me@a.org"), excluded));
    for name in ["me@b.a.org", "me@b.a.org.", "me@x@b.a.org", "me@[1.2.3.4]"] {
        assert!(!is_accepted(mail(name), excluded), "{name}");
    }
}

#[test]
fn limits_with_more_than_names_in_them_are_refused() {
    let me = || mail("me@a.org");
    assert!(is_accepted(me(), b"\x30\x0b\xa0\x09\x30\x07\x81\x05a.org"));
    for (what, limits) in [
        (
            "a minimum",
            &b"\x30\x0e\xa0\x0c\x30\x0a\x81\x05a.org\x80\x01\x01"[..],
        ),
        (
            "a maximum",
            b"\x30\x0e\xa0\x0c\x30\x0a\x81\x05a.org\x81\x01\x01",
        ),
        (
            "a second list",
            b"\x30\x16\xa0\x09\x30\x07\x81\x05a.org\xa0\x09\x30\x07\x81\x05b.org",
        ),
        (
            "the lists in the wrong order",
            b"\x30\x16\xa1\x09\x30\x07\x81\x05b.org\xa0\x09\x30\x07\x81\x05c.org",
        ),
        (
            "a rule that ends with a dot",
            b"\x30\x0c\xa1\x0a\x30\x08\x81\x06b.org.",
        ),
    ] {
        assert!(!is_accepted(me(), limits), "{what}");
    }
}

#[test]
fn an_authority_with_a_new_key_can_be_below_a_limit_on_mail() {
    let [root, old, new, alice] = ["Root", "Middle", "Middle", "Alice"].map(Party::new);
    let limit = GeneralSubtree::Rfc822Name("example.org".to_owned());
    let top = root.issue(&root, |params| {
        ca(params);
        params.name_constraints = Some(NameConstraints {
            permitted_subtrees: vec![limit],
            excluded_subtrees: Vec::new(),
        });
    });
    let first = root.issue(&old, ca);
    let second = old.issue(&new, ca);
    for (address, is_allowed) in [("me@example.org", true), ("me@example.com", false)] {
        let person = new.issue(&alice, |params| {
            params.subject_alt_names = vec![mail(address)];
        });
        let question = Question::new(&[&person, &second, &first], &[&top]).server();
        assert_eq!(ask(&question), is_allowed, "{address}");
    }
}
