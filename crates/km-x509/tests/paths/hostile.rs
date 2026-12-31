//! Sets of certificates that are made to keep the search busy.

use crate::make::{Der, Party, Question, ca, dns, extension, outcome, permit, person, word};
use km_x509::weak::Weak;
use rcgen::GeneralSubtree;
use std::time::{Duration, Instant};

/// Far more than needed, even on a busy computer in a debug build.
const LONGEST: Duration = Duration::from_secs(20);

/// Alice, and above her `levels` authorities with `count` certificates each. All
/// certificates of an authority have the same name and key, so everyone could have
/// been issued by everyone above.
fn ladder(levels: usize, count: usize, top: &Party) -> Vec<Der> {
    let name = |level| format!("Level {level}");
    let people: Vec<_> = (0..levels).map(|level| Party::new(&name(level))).collect();
    let above = |level: usize| people.get(level).unwrap_or(top);
    let mut all = vec![above(0).issue(&Party::new("Alice"), |params| {
        person(params);
        params.subject_alt_names = vec![dns("www.example.com")];
    })];
    for (level, party) in people.iter().enumerate() {
        all.extend((0..count).map(|_| above(level + 1).issue(party, ca)));
    }
    all
}

/// Asks both checks, which may take only so long. Returns their answers.
fn ask(chain: &[Der], own: &[&Der]) -> String {
    let chain: Vec<_> = chain.iter().collect();
    let question = Question::new(&chain, own);
    let start = Instant::now();
    let judgement = question.judge(Weak::NONE);
    let report = question.report(Weak::NONE);
    let time = start.elapsed();
    assert!(time < LONGEST, "{time:?}");
    format!("{} {}", word(&judgement), outcome(&report))
}

#[test]
fn many_ways_to_nowhere_are_given_up() {
    let top = Party::new("Top");
    let namesake = Party::new("Top").root();
    // An authority that does not allow the name at the bottom.
    let strict = top.issue(&top, |params| {
        ca(params);
        permit(params, GeneralSubtree::DnsName("example.org".to_owned()));
    });
    // The first two can be searched completely, the others have too many ways.
    for (levels, count, stranger) in [
        (6, 3, "unknown unknown"),
        (6, 4, "unknown unknown"),
        (6, 5, "refused invalid"),
        (2, 60, "refused invalid"),
        (1, 101, "refused invalid"),
    ] {
        let chain = ladder(levels, count, &top);
        let place = format!("{levels} levels with {count} certificates");
        assert_eq!(ask(&chain, &[]), stranger, "{place}");
        assert_eq!(ask(&chain, &[&namesake]), "refused invalid", "{place}");
        assert_eq!(ask(&chain, &[&strict]), "refused invalid", "{place}");
    }
}

/// Reading a long certificate again for every way would take minutes.
#[test]
fn long_certificates_at_the_end_of_many_ways_are_read_once() {
    let top = Party::new("Top");
    let mut chain = ladder(5, 4, &top);
    let unknown = |number| extension(&[1, 3, 6, 1, 4, 1, 55555, number], &[5, 0], true);
    for _ in 0..10 {
        chain.push(top.issue(&top, |params| {
            person(params);
            params.custom_extensions = (0..3000).map(unknown).collect();
        }));
    }
    let start = Instant::now();
    assert_eq!(ask(&chain, &[]), "refused invalid");
    let time = start.elapsed();
    assert!(time < Duration::from_secs(10), "{time:?}");
}

/// Many issuers must not mean that a long list is read many times.
#[test]
fn a_long_revocation_list_is_read_once() {
    let [root, middle] = ["Root", "Middle"].map(Party::new);
    let first = middle.issue(&Party::new("Alice"), person);
    let copies: Vec<_> = (0..45).map(|_| root.issue(&middle, ca)).collect();
    let list = middle.list(&vec![&copies[0]; 20_000], 2040);
    let top = root.root();
    let time = |count: usize| {
        let mut chain = vec![&first];
        chain.extend(&copies[..count]);
        let mut question = Question::new(&chain, &[&top]);
        question.lists = vec![list.clone()];
        let start = Instant::now();
        assert_eq!(word(&question.judge(Weak::NONE)), "trusted");
        start.elapsed()
    };
    // The best of several, because the computer may be busy.
    let best = |count| (0..5).map(|_| time(count)).min().unwrap();
    let (few, many) = (best(1), best(45));
    assert!(many < few * 8, "{few:?} {many:?}");
}

#[test]
fn authorities_that_certify_each_other_are_given_up() {
    let [one, other, root] = ["One", "Other", "Root"].map(Party::new);
    let mut chain = vec![one.issue(&Party::new("Alice"), person)];
    for _ in 0..40 {
        chain.push(one.issue(&other, ca));
        chain.push(other.issue(&one, ca));
        chain.push(one.issue(&one, ca));
    }
    assert_eq!(ask(&chain, &[&root.root()]), "refused invalid");
}

#[test]
fn unrelated_certificates_do_no_harm() {
    let [root, middle] = ["Root", "Middle"].map(Party::new);
    let mut chain = vec![middle.issue(&Party::new("Alice"), person)];
    for number in 0..200 {
        let stranger = Party::new(&format!("Stranger {number}"));
        chain.push(stranger.root());
    }
    chain.push(root.issue(&middle, ca));
    assert_eq!(ask(&chain, &[&root.root()]), "trusted trusted");
}

#[test]
fn only_so_many_authorities_can_be_in_the_middle() {
    let top = Party::new("Top");
    let root = top.root();
    assert_eq!(ask(&ladder(6, 1, &top), &[&root]), "trusted trusted");
    assert_eq!(ask(&ladder(7, 1, &top), &[&root]), "refused invalid");
}
