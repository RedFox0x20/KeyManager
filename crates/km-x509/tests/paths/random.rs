//! Many random sets of certificates, always the same ones. Both checks have to agree about
//! them with [`crate::judge`], which knows how they were made, and with `webpki` and
//! OpenSSL as far as those can judge.

use crate::judge::{Expected, Fact, Judge, List};
use crate::make::{Der, Party, Question, ca, dns, mail, named_with_mail, outcome, person, word};
use km_testkit::{Sandbox, have_recent_tools};
use km_x509::chain::Certificate;
use km_x509::chain::{Judgement, Trust};
use km_x509::inspect::fingerprint;
use km_x509::trust::{Revocation, TrustedBy};
use km_x509::verify::{Check, Outcome, Problem, Report, SignatureError};
use km_x509::weak::Weak;
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa,
    KeyIdMethod, KeyPair, KeyUsagePurpose, NameConstraints, SerialNumber, date_time_ymd,
};
use std::collections::BTreeMap;

const CASES: u64 = 4000;
/// OpenSSL is a program of its own, so it judges only some of them: the first few of
/// this many.
const SAMPLE: u64 = 40;
const SAMPLE_PART: u64 = 4;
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
const LISTED: &str = "listed";
const FOR_LISTS: &str = "key only for lists";
const NO_AUTHORITY: &str = "no authority";
const OTHER_IDENTIFIER: &str = "wrong key identifier";
/// `webpki` reads nothing in a trusted authority but its limits on names.
const IGNORED_IN_ROOTS: [&str; 8] = [
    FOR_ANYTHING,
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
    fact: Fact,
    /// What is unusual about it, for whoever reads a failure.
    notes: Vec<&'static str>,
}

impl Made {
    fn has(&self, notes: &[&str]) -> bool {
        self.notes.iter().any(|note| notes.contains(note))
    }
}

/// Limits names to those of a host, or to others.
fn limit(dice: &mut Dice, params: &mut CertificateParams, rule: GeneralSubtree) {
    let is_exception = dice.one_in(3);
    let (permitted_subtrees, excluded_subtrees) = if is_exception {
        (Vec::new(), vec![rule])
    } else {
        (vec![rule], Vec::new())
    };
    params.name_constraints = Some(NameConstraints {
        permitted_subtrees,
        excluded_subtrees,
    });
}

/// Gives a certificate a fault or a harmless oddity.
fn vary(dice: &mut Dice, params: &mut CertificateParams) -> &'static str {
    let is_ca = matches!(params.is_ca, IsCa::Ca(_));
    let domain = ["example.org", "example.com"][dice.roll(2)].to_owned();
    match dice.roll(14) {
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
            limit(dice, params, GeneralSubtree::DnsName(domain));
            "limited hosts"
        }
        10 if is_ca => {
            limit(dice, params, GeneralSubtree::Rfc822Name(domain));
            LIMITED_MAIL
        }
        11 if is_ca => {
            params.key_identifier_method = KeyIdMethod::PreSpecified(vec![1, 2, 3]);
            OTHER_IDENTIFIER
        }
        12 if is_ca => {
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
            "key not for lists"
        }
        13 if is_ca => {
            params.is_ca = IsCa::ExplicitNoCa;
            NO_AUTHORITY
        }
        _ => {
            params.use_authority_key_identifier_extension = true;
            "names the key of its issuer"
        }
    }
}

/// The mail address in the name of the owner, whose certificates have that name.
const MAIL_IN_NAME: [Option<&str>; 3] = [None, Some("alice@example.org"), Some("a@example.com")];
const PEOPLE: usize = 8;
const ROOTS: usize = 4;
/// The number of the first one who only has a certificate. The roots are before that, and
/// first come the authorities in the middle.
const ALICE: usize = PEOPLE + ROOTS;
/// Those whose keys are too short.
const SHORT: [usize; 3] = [4, 5, 11];

/// Everybody who can have a certificate. Making the keys takes most of the time.
struct Cast(Vec<Party>);

impl Cast {
    fn new() -> Self {
        let mut all: Vec<_> = ["A", "B", "C", "D"].map(Party::new).into();
        all.push(Party::old("E", 1024));
        all.push(Party::old("F", 1024));
        all.push(Party::old("G", 2048));
        // Two have the same name, but not the same key.
        all.push(Party::new("A"));
        all.extend(["Root", "Other", "Root"].map(Party::new));
        all.push(Party::old("Old", 1024));
        assert_eq!(all.len(), ALICE);
        all.extend(MAIL_IN_NAME.map(|mail| match mail {
            None => Party::new("Alice"),
            Some(mail) => Party::with(named_with_mail("Alice", mail), KeyPair::generate().unwrap()),
        }));
        Self(all)
    }

    fn issue(&self, dice: &mut Dice, issuer: usize, owner: usize) -> Made {
        let has_sha1 = self.0[issuer].is_old() && dice.one_in(2);
        let mut notes = Vec::new();
        let mut made = None;
        let der = self.0[issuer].issue_with(has_sha1, &self.0[owner], |params| {
            if owner < ALICE {
                ca(params);
            } else {
                person(params);
                params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
                params.subject_alt_names = match dice.roll(5) {
                    0 => vec![mail("alice@example.org")],
                    1 => vec![mail("alice@example.com")],
                    2 => vec![dns("www.example.org")],
                    3 => vec![dns("www.example.com"), mail("alice@example.org")],
                    _ => Vec::new(),
                };
            }
            // Otherwise all certificates for a key would have the same one.
            let number = u64::try_from(dice.roll(usize::MAX)).unwrap();
            params.serial_number = Some(SerialNumber::from(number | 1));
            while dice.one_in(7) {
                notes.push(vary(dice, params));
            }
            made = Some(params.clone());
        });
        Made {
            der,
            fact: Fact {
                issuer,
                owner,
                params: made.unwrap(),
                mail: owner
                    .checked_sub(ALICE)
                    .and_then(|number| MAIL_IN_NAME[number]),
                weak: Weak::new(has_sha1, SHORT.contains(&owner)),
                trusted_by: None,
                is_given: false,
                is_distrusted: false,
            },
            notes,
        }
    }
}

struct Case {
    question: Question,
    all: Vec<Made>,
    lists: Vec<List>,
    accepted: Weak,
}

/// Lets an authority withdraw some certificates, whoever issued them.
fn revoke(dice: &mut Dice, cast: &Cast, issuer: usize, all: &mut [Made]) -> (Der, List) {
    let mut revoked = Vec::new();
    for (place, made) in all.iter_mut().enumerate() {
        if dice.one_in(5) {
            made.notes.push(LISTED);
            revoked.push(place);
        }
    }
    let is_current = !dice.one_in(3);
    let ders: Vec<_> = revoked.iter().map(|place| &all[*place].der).collect();
    let end = if is_current { 2040 } else { 2022 };
    let der = cast.0[issuer].list(&ders, end);
    let list = List {
        issuer,
        revoked,
        is_current,
    };
    (der, list)
}

/// Several ways of random length from one certificate, some to somebody trusted.
fn make(dice: &mut Dice, cast: &Cast) -> Case {
    let mut all = Vec::new();
    let mut lists = Vec::new();
    let start = dice.roll(PEOPLE);
    // The next one after the first is another certificate for the same chain.
    let mut length = dice.roll(4);
    if dice.one_in(6) {
        length += 4;
    }
    let person = |step: usize| (start + step) % PEOPLE;
    let root = |number: usize| PEOPLE + number % ROOTS;
    let first_root = dice.roll(ROOTS);
    let top = root(first_root);
    let issuer = if length == 0 { top } else { person(0) };
    let alice = ALICE + dice.roll(MAIL_IN_NAME.len());
    all.push(cast.issue(dice, issuer, alice));
    for step in 0..length {
        let is_last = step + 1 == length;
        let above = if is_last { top } else { person(step + 1) };
        all.push(cast.issue(dice, above, person(step)));
        while dice.one_in(3) {
            let other = root(first_root + dice.roll(ROOTS));
            let anyone = dice.roll(length);
            all.push(match dice.roll(4) {
                0 => cast.issue(dice, above, person(step)),
                1 => cast.issue(dice, other, person(step)),
                2 => cast.issue(dice, person(step), person(step)),
                _ => cast.issue(dice, person(anyone), person(step)),
            });
        }
        if dice.one_in(12) {
            lists.push(revoke(dice, cast, above, &mut all));
        }
    }
    let mut others: Vec<usize> = (1..all.len()).collect();
    for index in (1..others.len()).rev() {
        others.swap(index, dice.roll(index + 1));
    }
    others.retain(|_| !dice.one_in(20));
    for number in 0..ROOTS {
        let mut made = cast.issue(dice, root(number), root(number));
        match dice.roll(if number == first_root { 9 } else { 5 }) {
            0 => others.push(all.len()),
            1 => made.fact.is_distrusted = true,
            2 => {}
            3 | 5 => made.fact.trusted_by = Some(TrustedBy::System),
            _ => made.fact.trusted_by = Some(TrustedBy::You),
        }
        all.push(made);
    }
    // One in the middle can be trusted or not wanted, too, and Alice herself trusted.
    let middle = all.len() - ROOTS;
    if middle > 1 && dice.one_in(8) {
        let place = 1 + dice.roll(middle - 1);
        let by = [TrustedBy::You, TrustedBy::System][dice.roll(2)];
        all[place].fact.trusted_by = Some(by);
        if dice.one_in(2) {
            others.retain(|other| *other != place);
        }
    }
    if middle > 1 && dice.one_in(20) {
        all[1 + dice.roll(middle - 1)].fact.is_distrusted = true;
    }
    if dice.one_in(40) {
        all[0].fact.trusted_by = Some(TrustedBy::You);
    }
    let choices = [
        Weak::NONE,
        Weak::NONE,
        Weak::SHA1,
        Weak::SHORT_RSA,
        Weak::BOTH,
    ];
    let accepted = choices[dice.roll(choices.len())];
    Case::new(dice, all, &others, lists, accepted)
}

impl Case {
    fn new(
        dice: &mut Dice,
        mut all: Vec<Made>,
        others: &[usize],
        lists: Vec<(Der, List)>,
        accepted: Weak,
    ) -> Self {
        let mut question = Question::new(&[&all[0].der], &[]);
        if dice.one_in(3) {
            question = question.server();
        }
        for &place in others {
            all[place].fact.is_given = true;
            question.chain.push(all[place].der.clone());
        }
        for made in &all {
            let der = made.der.clone();
            if made.fact.is_distrusted {
                question.distrusted.push(der.clone());
            }
            match made.fact.trusted_by {
                Some(TrustedBy::You) => question.own.push(der),
                Some(TrustedBy::System) => question.system.push(der),
                None => {}
            }
        }
        // All certificates of the same owner share that nobody wants them.
        let owners: Vec<_> = all.iter().filter(|made| made.fact.is_distrusted).collect();
        let owners: Vec<_> = owners.iter().map(|made| made.fact.owner).collect();
        for made in &mut all {
            made.fact.is_distrusted = owners.contains(&made.fact.owner);
        }
        let (ders, mut lists): (Vec<_>, Vec<_>) = lists.into_iter().unzip();
        question.lists = ders;
        // A short key proves nothing about a list.
        lists.retain(|list| !SHORT.contains(&list.issuer));
        Self {
            question,
            all,
            lists,
            accepted,
        }
    }

    /// The answer that is right about a certificate. Without purposes, all count.
    fn expected(&self, first: usize, purposes: &[ExtendedKeyUsagePurpose]) -> Expected {
        let facts: Vec<_> = self.all.iter().map(|made| &made.fact).collect();
        Judge {
            facts: &facts,
            lists: &self.lists,
            purposes,
        }
        .judge(first, self.accepted)
    }

    const fn purposes(&self) -> &'static [ExtendedKeyUsagePurpose] {
        match self.question.purpose {
            km_x509::chain::Purpose::Server => &[ExtendedKeyUsagePurpose::ServerAuth],
            _ => &[
                ExtendedKeyUsagePurpose::EmailProtection,
                ExtendedKeyUsagePurpose::Any,
            ],
        }
    }
}

fn is_only(report: &Report, is_expected: fn(&Problem) -> bool) -> bool {
    let mut problems = report.links.iter().flat_map(|link| &link.problems);
    problems.all(is_expected)
}

fn has(report: &Report, is_wanted: fn(&Problem) -> bool) -> bool {
    let mut problems = report.links.iter().flat_map(|link| &link.problems);
    problems.any(is_wanted)
}

/// Whether the answer about a signature or a server is right.
fn is_right_judgement(expected: Expected, judgement: &Judgement) -> bool {
    let by = judgement.voucher.as_ref().map(|voucher| voucher.by);
    let is_outdated = judgement.revocation == Revocation::Outdated;
    let needs = judgement.needs;
    match (expected, &judgement.trust) {
        (
            Expected::Trusted {
                by: wanted,
                relies_on,
            },
            Trust::Trusted,
        ) => by == Some(wanted) && judgement.accepted == relies_on && needs.is_none(),
        (Expected::Needs { weak, .. }, Trust::Refused(_)) => needs == weak && !is_outdated,
        (Expected::Outdated, Trust::Refused(_)) => needs.is_none() && is_outdated,
        (Expected::Nobody, Trust::Refused(_)) => needs.is_none() && !is_outdated,
        (Expected::Nobody, Trust::Unknown)
        | (Expected::Expired, Trust::Expired)
        | (Expected::Revoked, Trust::Revoked(_)) => needs.is_none(),
        _ => false,
    }
}

/// Whether the answer of `cert verify` is right.
fn is_right_report(expected: Expected, report: &Report) -> bool {
    let is_expired = |problem: &Problem| *problem == Problem::Expired;
    let is_weak = |problem: &Problem| matches!(problem, Problem::Signature(_));
    let is_revoked =
        |problem: &Problem| matches!(problem, Problem::Revoked(_) | Problem::RevokedAuthority(_));
    let is_invalid = report.outcome() == Outcome::Invalid;
    // The other check can still tell that something on the way has expired.
    let needs = match expected {
        Expected::Needs {
            weak,
            is_expired: false,
        } => weak,
        _ => Weak::NONE,
    };
    let is_right = match expected {
        Expected::Trusted { by, .. } => {
            report.outcome() == Outcome::Trusted && report.trusted_by == Some(by)
        }
        Expected::Expired => {
            is_invalid && report.trusted_by.is_some() && is_only(report, is_expired)
        }
        Expected::Needs {
            is_expired: also, ..
        } => {
            is_invalid
                && report.trusted_by.is_some()
                && has(report, is_weak)
                && has(report, is_expired) == also
        }
        Expected::Revoked => is_invalid && has(report, is_revoked),
        Expected::Outdated => {
            is_invalid
                && !has(report, is_revoked)
                && has(report, |problem| *problem == Problem::OldRevocationList)
        }
        Expected::Nobody => {
            report.outcome() != Outcome::Trusted
                && !has(report, is_revoked)
                && !has(report, |problem| *problem == Problem::OldRevocationList)
        }
    };
    is_right && report.needs == needs
}

/// Whether the two checks agree if nobody vouches, which use different words.
fn agree(judgement: &Judgement, report: &Report) -> bool {
    let is_harmless = |problem: &Problem| {
        matches!(
            problem,
            Problem::Expired
                | Problem::Signature(
                    SignatureError::Weak
                        | SignatureError::ShortKey(_)
                        | SignatureError::WeakShortKey(_)
                )
        )
    };
    // The report names dates and weak signatures, whoever is at the end.
    let is_unknown = is_only(report, is_harmless);
    is_unknown == (judgement.trust == Trust::Unknown)
}

impl Case {
    fn describe(&self) -> String {
        let lines = self.all.iter().enumerate().map(|(place, made)| {
            let fact = &made.fact;
            let trust = match fact.trusted_by {
                Some(by) => by.label(),
                None => "",
            };
            format!(
                "{place}: {} by {}: {:?}{}{}{} {trust} {}\n",
                fact.owner,
                fact.issuer,
                made.notes,
                if fact.weak.sha1 { " SHA-1" } else { "" },
                if fact.is_given { " given" } else { "" },
                if fact.is_distrusted {
                    " distrusted"
                } else {
                    ""
                },
                &fingerprint(&made.der)[..11],
            )
        });
        let lists = self.lists.iter().map(|list| {
            format!(
                "list by {}: {:?}, current: {}\n",
                list.issuer, list.revoked, list.is_current
            )
        });
        format!(
            "{:?}, accepted {:?}\n{}{}",
            self.question.purpose,
            self.accepted,
            lines.collect::<String>(),
            lists.collect::<String>()
        )
    }

    /// The question without anybody whom the user does not trust.
    fn without_distrusted(&self) -> Question {
        let is_kept = |der: &Der| {
            let mut all = self.all.iter();
            !all.any(|made| made.der == *der && made.fact.is_distrusted)
        };
        let mut question = self.question.clone();
        question.chain.retain(is_kept);
        question.own.retain(is_kept);
        question.system.retain(is_kept);
        question
    }

    /// What `webpki` alone should say, if it can judge.
    fn webpki_agrees(&self, is_trusted: bool) -> Option<bool> {
        let first = &self.all[0].fact;
        let is_mail = |name: &rcgen::SanType| matches!(name, rcgen::SanType::Rfc822Name(_));
        let has_mail = first.mail.is_some() || first.params.subject_alt_names.iter().any(is_mail);
        // It asks for exactly one purpose, knows nobody who is trusted without an issuer,
        // and cannot compare mail addresses.
        let has = |note| self.all.iter().any(|made| made.has(&[note]));
        let is_message = self.question.purpose != km_x509::chain::Purpose::Server;
        if first.trusted_by.is_some()
            || is_message && has(FOR_ANYTHING)
            || has_mail && has(LIMITED_MAIL)
        {
            return None;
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
        Some(question.webpki() == is_trusted)
    }

    /// Whether OpenSSL agrees, if it can judge. It does not go back if a way leads
    /// nowhere, so it gets only the one that was found.
    fn openssl_agrees(&self, report: &Report, sandbox: &Sandbox) -> Option<bool> {
        // It also trusts an old root that does not say what it is, allows any number of
        // levels, and does not ask about weak signatures.
        let notes = [FOR_ANYTHING, OTHER_IDENTIFIER, NO_AUTHORITY];
        let is_odd = |made: &Made| made.has(&notes) || !made.fact.weak.is_none();
        if report.outcome() != Outcome::Trusted {
            let is_deep = has(report, |problem| *problem == Problem::TooManyLevels);
            let is_known = |fact: &Fact| fact.is_given || fact.trusted_by.is_some();
            let mut known = self.all.iter().filter(|made| is_known(&made.fact));
            if is_deep || is_odd(&self.all[0]) || known.any(is_odd) {
                return None;
            }
            return Some(!self.without_distrusted().openssl(sandbox));
        }
        let find = |link: &km_x509::verify::Link| {
            let mut all = self.all.iter();
            all.find(|made| fingerprint(&made.der) == link.fingerprint)
                .unwrap()
        };
        let way: Vec<_> = report.links.iter().map(find).collect();
        if way.iter().any(|made| is_odd(made)) {
            return None;
        }
        let (top, below) = way.split_last().unwrap();
        // It takes one with a new key for a root if both keys have the same name.
        let is_self_issued =
            |made: &&Made| Certificate::from_der(&made.der).unwrap().is_self_issued;
        if below.is_empty() || below.iter().any(is_self_issued) {
            return None;
        }
        let below: Vec<_> = below.iter().map(|made| &made.der).collect();
        let mut question = Question::new(&below, &[&top.der]);
        question.purpose = self.question.purpose;
        Some(question.openssl(sandbox))
    }

    /// Asks `cert verify` about an authority, which the others cannot judge.
    fn report_about(&self, first: usize) -> Report {
        let question = &self.question;
        let others = question.chain[1..].iter();
        let read = |der: &Der| Certificate::from_der(der).unwrap();
        Check {
            chain: std::iter::once(&self.all[first].der)
                .chain(others)
                .cloned()
                .collect(),
            trusted: question.own.clone(),
            system: question.system.clone(),
            distrusted: question.distrusted.iter().map(read).collect(),
            lists: question.lists.clone(),
            time: question.time,
            accepted: self.accepted,
            ..Check::default()
        }
        .run()
        .unwrap()
    }
}

#[derive(Default)]
struct Results {
    /// How often something was the answer, or somebody could judge.
    counts: BTreeMap<&'static str, u32>,
    /// Everything that somebody disagrees with.
    wrong: Vec<String>,
}

impl Results {
    fn count(&mut self, what: &'static str) {
        *self.counts.entry(what).or_insert(0) += 1;
    }

    fn judge(&mut self, seed: u64, everyone: &Cast, sandbox: Option<&Sandbox>) {
        let case = make(&mut Dice(seed), everyone);
        let expected = case.expected(0, case.purposes());
        let judgement = case.question.judge(case.accepted);
        let report = case.question.report(case.accepted);
        self.count(word(&judgement));
        let mut wrong = Vec::new();
        if !is_right_judgement(expected, &judgement) {
            wrong.push("the check for signatures and servers");
        }
        if !is_right_report(expected, &report) {
            wrong.push("cert verify");
        }
        if expected == Expected::Nobody && !agree(&judgement, &report) {
            wrong.push("each other");
        }
        if has(&report, |one| matches!(one, Problem::SecondCheck(_))) {
            wrong.push("webpki about something that we did not notice");
        }
        // The others do not know what was revoked, and accept nothing weak.
        if !matches!(expected, Expected::Revoked | Expected::Outdated) {
            let is_trusted =
                matches!(expected, Expected::Trusted { relies_on, .. } if relies_on.is_none());
            match case.webpki_agrees(is_trusted) {
                Some(true) => self.count("webpki"),
                Some(false) => wrong.push("webpki"),
                None => {}
            }
            let sandbox = sandbox.filter(|_| seed % SAMPLE < SAMPLE_PART);
            match sandbox.and_then(|sandbox| case.openssl_agrees(&report, sandbox)) {
                Some(true) => self.count("OpenSSL"),
                Some(false) => wrong.push("OpenSSL"),
                None => {}
            }
        }
        if !wrong.is_empty() {
            self.wrong.push(format!(
                "number {seed} disagrees with {wrong:?}: expected {expected:?}, found {:?} {:?} {:?}, {} {:?} {:?}\n{}",
                judgement.trust,
                judgement.needs,
                judgement.voucher,
                outcome(&report),
                report.needs,
                report.links,
                case.describe()
            ));
        }
        for first in 1..case.all.len() {
            let expected = case.expected(first, &[]);
            let report = case.report_about(first);
            self.count("authorities");
            if !is_right_report(expected, &report) {
                self.wrong.push(format!(
                    "number {seed}, authority {first}: expected {expected:?}, found {} {:?} {:?}\n{}",
                    outcome(&report),
                    report.needs,
                    report.links,
                    case.describe()
                ));
            }
        }
    }
}

#[test]
fn all_checks_agree_about_random_chains() {
    let has_openssl = have_recent_tools(&["openssl"]);
    let cast = Cast::new();
    let judge = |first: u64| {
        let sandbox = has_openssl.then(Sandbox::new);
        let mut results = Results::default();
        for seed in (first..CASES).step_by(THREADS) {
            results.judge(seed, &cast, sandbox.as_ref());
        }
        results
    };
    let parts: Vec<_> = std::thread::scope(|scope| {
        let mut threads = Vec::new();
        for first in (0..CASES).take(THREADS) {
            threads.push(scope.spawn(move || judge(first)));
        }
        let results = threads.into_iter().map(|thread| thread.join().unwrap());
        results.collect()
    });
    let mut counts = BTreeMap::new();
    let mut wrong = Vec::new();
    for part in parts {
        for (word, count) in part.counts {
            *counts.entry(word).or_insert(0) += count;
        }
        wrong.extend(part.wrong);
    }
    println!("{counts:?}");
    assert!(
        wrong.is_empty(),
        "{} of {CASES}, such as\n{}",
        wrong.len(),
        wrong[..wrong.len().min(3)].join("\n")
    );
    // Otherwise the test would say little.
    let mut words = vec![
        "trusted", "unknown", "expired", "revoked", "refused", "refused?",
    ];
    words.push("webpki");
    words.extend(has_openssl.then_some("OpenSSL"));
    for word in words {
        assert!(
            counts.get(word).is_some_and(|count| *count > 30),
            "{word}: {counts:?}"
        );
    }
}
