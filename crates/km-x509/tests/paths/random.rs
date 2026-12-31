//! Many random sets of certificates, always the same ones. Both checks have to
//! agree about them, and with `webpki` and OpenSSL as far as those can judge.

use crate::make::{Der, Party, Question, ca, dns, mail, outcome, permit, person, word};
use km_testkit::{Sandbox, have_recent_tools};
use km_x509::chain::Certificate;
use km_x509::inspect::fingerprint;
use km_x509::verify::{Outcome, Problem, Report};
use km_x509::weak::Weak;
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa,
    KeyIdMethod, KeyUsagePurpose, date_time_ymd,
};
use std::collections::BTreeMap;

const CASES: u64 = 3000;
/// OpenSSL is a program of its own, so it judges only some of them.
const SAMPLE: u64 = 25;
const THREADS: usize = 4;

/// The generator `SplitMix64`.
pub struct Dice(pub u64);

impl Dice {
    pub fn roll(&mut self, sides: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^= mixed >> 31;
        usize::try_from(mixed % u64::try_from(sides).unwrap()).unwrap()
    }

    fn one_in(&mut self, sides: usize) -> bool {
        self.roll(sides) == 0
    }
}

const FOR_ANYTHING: &str = "for anything";
const LIMITED_MAIL: &str = "limited mail";
const FOR_LISTS: &str = "key only for lists";
const NO_AUTHORITY: &str = "no authority";
const OTHER_IDENTIFIER: &str = "wrong key identifier";
/// `webpki` reads nothing in a trusted authority but its limits on names.
const IGNORED_IN_ROOTS: [&str; 7] = [
    "expired",
    "not valid yet",
    "limited depth",
    NO_AUTHORITY,
    "for mail",
    "for servers",
    FOR_LISTS,
];

struct Made {
    der: Der,
    /// What is unusual about it, for whoever reads a failure.
    notes: Vec<&'static str>,
}

impl Made {
    fn has(&self, notes: &[&str]) -> bool {
        self.notes.iter().any(|note| notes.contains(note))
    }
}

/// Gives a certificate a fault or a harmless oddity.
fn vary(dice: &mut Dice, params: &mut CertificateParams, made: &mut Made) {
    let is_ca = matches!(params.is_ca, IsCa::Ca(_));
    let note = match dice.roll(12) {
        0 => {
            params.not_after = date_time_ymd(2021, 1, 1);
            "expired"
        }
        1 => {
            params.not_before = date_time_ymd(2039, 1, 1);
            "not valid yet"
        }
        2 if is_ca => {
            let below = u8::try_from(dice.roll(4)).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Constrained(below));
            "limited depth"
        }
        3 if is_ca => {
            params.is_ca = IsCa::NoCa;
            NO_AUTHORITY
        }
        4 if is_ca => {
            params.key_usages = vec![KeyUsagePurpose::CrlSign];
            FOR_LISTS
        }
        5 => {
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::EmailProtection];
            "for mail"
        }
        6 => {
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            "for servers"
        }
        7 => {
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::Any];
            FOR_ANYTHING
        }
        8 | 9 if is_ca => {
            let host = ["example.org", "example.com"][dice.roll(2)];
            permit(params, GeneralSubtree::DnsName(host.to_owned()));
            "limited hosts"
        }
        10 if is_ca => {
            permit(params, GeneralSubtree::Rfc822Name("example.org".to_owned()));
            LIMITED_MAIL
        }
        11 if is_ca => {
            params.key_identifier_method = KeyIdMethod::PreSpecified(vec![1, 2, 3]);
            OTHER_IDENTIFIER
        }
        _ => {
            params.use_authority_key_identifier_extension = true;
            "names the key of its issuer"
        }
    };
    made.notes.push(note);
}

fn issue(dice: &mut Dice, issuer: &Party, to: &Party, is_ca: bool) -> Made {
    let mut made = Made {
        der: Vec::new(),
        notes: Vec::new(),
    };
    made.der = issuer.issue(to, |params| {
        if is_ca {
            ca(params);
        } else {
            person(params);
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.subject_alt_names = match dice.roll(4) {
                0 => vec![mail("alice@example.org")],
                1 => vec![mail("alice@example.com")],
                2 => vec![dns("www.example.org")],
                _ => Vec::new(),
            };
        }
        while dice.one_in(9) {
            vary(dice, params, &mut made);
        }
    });
    made
}

struct Case {
    question: Question,
    all: Vec<Made>,
}

/// Several ways of random length from one certificate, some to somebody trusted.
fn make(dice: &mut Dice, people: &[Party], roots: &[Party], alice: &Party) -> Case {
    let mut all = Vec::new();
    let mut lists = Vec::new();
    let start = dice.roll(people.len());
    // The next one after the first is another certificate for the same chain.
    let mut length = dice.roll(4);
    if dice.one_in(6) {
        length += 4;
    }
    let person = |step: usize| &people[(start + step) % people.len()];
    let root = |number: usize| &roots[number % roots.len()];
    let first_root = dice.roll(roots.len());
    let top = root(first_root);
    let issuer = if length == 0 { top } else { person(0) };
    all.push(issue(dice, issuer, alice, false));
    for step in 0..length {
        let is_last = step + 1 == length;
        let above = if is_last { top } else { person(step + 1) };
        all.push(issue(dice, above, person(step), true));
        while dice.one_in(3) {
            let other = root(first_root + dice.roll(roots.len()));
            let anyone = dice.roll(length);
            all.push(match dice.roll(4) {
                0 => issue(dice, above, person(step), true),
                1 => issue(dice, other, person(step), true),
                2 => issue(dice, person(step), person(step), true),
                _ => issue(dice, person(anyone), person(step), true),
            });
        }
        if dice.one_in(12) {
            let mut revoked = Vec::new();
            for made in &all {
                if dice.one_in(3) {
                    revoked.push(&made.der);
                }
            }
            lists.push(above.revoke(&revoked));
        }
    }
    let mut others: Vec<usize> = (1..all.len()).collect();
    for index in (1..others.len()).rev() {
        others.swap(index, dice.roll(index + 1));
    }
    others.retain(|_| !dice.one_in(20));
    let mut question = Question::new(&[&all[0].der], &[]);
    if dice.one_in(3) {
        question = question.server();
    }
    question
        .chain
        .extend(others.iter().map(|&index| all[index].der.clone()));
    question.lists = lists;
    for number in 0..roots.len() {
        let made = issue(dice, root(number), root(number), true);
        let der = made.der.clone();
        match dice.roll(if number == first_root { 9 } else { 5 }) {
            0 => question.chain.push(der),
            1 => question.distrusted.push(der),
            2 => {}
            3 | 5 => question.system.push(der),
            _ => question.own.push(der),
        }
        all.push(made);
    }
    // One in the middle can be trusted, too.
    if all.len() > 4 && dice.one_in(12) {
        question
            .own
            .push(all[1 + dice.roll(all.len() - 4)].der.clone());
    }
    Case { question, all }
}

fn is_only(report: &Report, is_expected: fn(&Problem) -> bool) -> bool {
    let mut problems = report.links.iter().flat_map(|link| &link.problems);
    problems.all(is_expected)
}

/// Whether the two checks agree, which use different words.
fn agree(word: &str, report: &Report) -> bool {
    let is_revoked =
        |problem: &Problem| matches!(problem, Problem::Revoked(_) | Problem::RevokedAuthority(_));
    let is_expired = |problem: &Problem| *problem == Problem::Expired;
    let mut problems = report.links.iter().flat_map(|link| &link.problems);
    match report.outcome() {
        Outcome::Trusted => word == "trusted",
        Outcome::UnknownAuthority => word == "unknown",
        Outcome::Invalid if problems.any(is_revoked) => word == "revoked",
        // The report names the date, whoever is at the end.
        Outcome::Invalid if is_only(report, is_expired) => {
            matches!(word, "expired" | "unknown")
        }
        Outcome::Invalid => word == "refused",
    }
}

impl Case {
    fn describe(&self) -> String {
        let place = |der: &Der| {
            let has = |list: &[Der]| list.contains(der);
            [
                ("given", has(&self.question.chain)),
                ("own", has(&self.question.own)),
                ("system", has(&self.question.system)),
                ("distrusted", has(&self.question.distrusted)),
            ]
            .into_iter()
            .filter_map(|(name, is_there)| is_there.then_some(name))
            .collect::<Vec<_>>()
        };
        let lines = self.all.iter().map(|made| {
            let read = Certificate::from_der(&made.der).unwrap();
            format!(
                "{} by {}: {:?} {:?} {}\n",
                read.subject,
                read.issuer,
                made.notes,
                place(&made.der),
                &fingerprint(&made.der)[..11],
            )
        });
        lines.collect()
    }

    /// The question without anybody whom the user does not trust.
    fn without_distrusted(&self) -> Question {
        let read = |der: &Der| Certificate::from_der(der).unwrap();
        let distrusted: Vec<_> = self.question.distrusted.iter().map(read).collect();
        let is_kept = |der: &Der| {
            let owner = read(der);
            !distrusted.iter().any(|other| owner.is_same_owner(other))
        };
        let mut question = self.question.clone();
        question.chain.retain(is_kept);
        question.own.retain(is_kept);
        question.system.retain(is_kept);
        question
    }

    /// Whether `webpki` agrees, if it can judge.
    fn webpki_agrees(&self, is_trusted: bool) -> bool {
        // It asks for exactly one purpose, and cannot compare mail addresses.
        if self
            .all
            .iter()
            .any(|made| made.has(&[FOR_ANYTHING, LIMITED_MAIL]))
        {
            return true;
        }
        let mut question = self.without_distrusted();
        if !is_trusted {
            // What it does not notice must not be there.
            let is_kept = |der: &Der, ignored: &[&str]| {
                let mut same = self.all.iter().filter(|made| made.der == *der);
                !same.any(|made| made.has(ignored))
            };
            question.chain.retain(|der| is_kept(der, &[FOR_LISTS]));
            question.own.retain(|der| is_kept(der, &IGNORED_IN_ROOTS));
            question
                .system
                .retain(|der| is_kept(der, &IGNORED_IN_ROOTS));
        }
        question.webpki() == is_trusted
    }

    /// Whether OpenSSL agrees. It does not go back if a way leads nowhere, so it gets
    /// only the one that was found.
    fn openssl_agrees(&self, report: &Report, sandbox: &Sandbox) -> bool {
        // It also trusts an old root that does not say what it is, and allows any
        // number of levels.
        let notes = [FOR_ANYTHING, OTHER_IDENTIFIER, NO_AUTHORITY];
        let is_deep = !is_only(report, |problem| *problem != Problem::TooManyLevels);
        if is_deep || self.all.iter().any(|made| made.has(&notes)) {
            return true;
        }
        if report.outcome() != Outcome::Trusted {
            return !self.without_distrusted().openssl(sandbox);
        }
        let find = |link: &km_x509::verify::Link| {
            let mut all = self.all.iter();
            let made = all.find(|made| fingerprint(&made.der) == link.fingerprint);
            &made.unwrap().der
        };
        let way: Vec<_> = report.links.iter().map(find).collect();
        let (top, below) = way.split_last().unwrap();
        // It takes one with a new key for a root if both keys have the same name.
        let is_self_issued = |der: &&Der| Certificate::from_der(der).unwrap().is_self_issued;
        if below.iter().any(is_self_issued) {
            return true;
        }
        let mut question = Question::new(below, &[top]);
        question.purpose = self.question.purpose;
        question.openssl(sandbox)
    }
}

/// Judges every fourth case. Returns how often each word was the answer, and
/// everything that somebody disagrees with.
fn judge(first: u64, has_openssl: bool) -> (BTreeMap<&'static str, u32>, Vec<String>) {
    let sandbox = Sandbox::new();
    let mut people: Vec<_> = ["A", "B", "C", "D", "E", "F", "G"].map(Party::new).into();
    // Two have the same name, but not the same key.
    people.push(Party::new("A"));
    let roots = ["Root", "Other", "Root"].map(Party::new);
    let alice = Party::new("Alice");
    let mut words = BTreeMap::new();
    let mut wrong = Vec::new();
    for seed in (first..CASES).step_by(THREADS) {
        let case = make(&mut Dice(seed), &people, &roots, &alice);
        let judgement = case.question.judge(Weak::NONE);
        let report = case.question.report(Weak::NONE);
        let word = word(&judgement);
        *words.entry(word).or_insert(0) += 1;
        let is_trusted = report.outcome() == Outcome::Trusted;
        // The others do not know what was revoked.
        let is_comparable = word != "revoked";
        let is_sample = has_openssl && seed % SAMPLE == 0;
        let who = if !agree(word, &report) {
            "each other"
        } else if !is_only(&report, |one| !matches!(one, Problem::SecondCheck(_))) {
            "webpki about something that we did not notice"
        } else if is_comparable && !case.webpki_agrees(is_trusted) {
            "webpki"
        } else if is_comparable && is_sample && !case.openssl_agrees(&report, &sandbox) {
            "OpenSSL"
        } else {
            continue;
        };
        wrong.push(format!(
            "number {seed} disagrees with {who}: {:?}, {} {:?}\n{}",
            judgement.trust,
            outcome(&report),
            report.links,
            case.describe()
        ));
    }
    (words, wrong)
}

#[test]
fn all_checks_agree_about_random_chains() {
    let has_openssl = have_recent_tools(&["openssl"]);
    let parts: Vec<_> = std::thread::scope(|scope| {
        let mut threads = Vec::new();
        for first in (0..CASES).take(THREADS) {
            threads.push(scope.spawn(move || judge(first, has_openssl)));
        }
        let results = threads.into_iter().map(|thread| thread.join().unwrap());
        results.collect()
    });
    let mut words = BTreeMap::new();
    let mut wrong = Vec::new();
    for (some_words, some_wrong) in parts {
        for (word, count) in some_words {
            *words.entry(word).or_insert(0) += count;
        }
        wrong.extend(some_wrong);
    }
    assert!(
        wrong.is_empty(),
        "{} of {CASES}, such as\n{}",
        wrong.len(),
        wrong[..wrong.len().min(3)].join("\n")
    );
    // Otherwise the test would say little.
    for word in ["trusted", "unknown", "expired", "revoked", "refused"] {
        assert!(
            words.get(word).is_some_and(|count| *count > 30),
            "{words:?}"
        );
    }
}
