//! Revocation lists that are not about every certificate of their issuer.

use crate::make::{Der, Party, Question, ca, outcome, person, scoped, word};
use km_x509::trust::Revocation;
use km_x509::weak::Weak;

const FOR_AUTHORITIES: &[u8] = b"\x82\x01\xff";
const FOR_OTHERS: &[u8] = b"\x81\x01\xff";
const FOR_SOME_REASONS: &[u8] = b"\x83\x02\x00\x40";
/// It has entries of other authorities, too.
const INDIRECT: &[u8] = b"\x84\x01\xff";
/// The place where the list is published, as an address and as a part of the name of its
/// issuer.
const ADDRESS: &[u8] = b"\xa0\x09\xa0\x07\x86\x05ldap:";
const PART_OF_NAME: &[u8] = b"\xa0\x0e\xa1\x0c\x30\x0a\x06\x03\x55\x04\x03\x0c\x03one";

/// Root signed Middle, who signed Alice.
struct Cast {
    root: Party,
    middle: Party,
    chain: [Der; 2],
    top: Der,
}

impl Cast {
    fn new() -> Self {
        let [root, middle, alice] = ["Root", "Middle", "Alice"].map(Party::new);
        let chain = [middle.issue(&alice, person), root.issue(&middle, ca)];
        let top = root.root();
        Self {
            root,
            middle,
            chain,
            top,
        }
    }

    /// What a list of Middle with these limits says about Alice, if it ends in this year.
    /// A list of Root says that Middle was not revoked.
    fn ask(&self, limits: &[&[u8]], revoked: &[&Der], end: i32) -> (String, Revocation) {
        let list = scoped(
            &self.middle.list(revoked, end),
            &self.middle.key,
            &limits.concat(),
        );
        let mut question = Question::new(&[&self.chain[0], &self.chain[1]], &[&self.top]);
        question.lists = vec![list, self.root.list(&[], 2040)];
        let judgement = question.judge(Weak::NONE);
        let report = question.report(Weak::NONE);
        let answers = format!("{} {}", word(&judgement), outcome(&report));
        (answers, judgement.revocation)
    }
}

#[test]
fn a_list_about_others_does_not_say_that_nothing_was_revoked() {
    let cast = Cast::new();
    let trusted = |revocation| ("trusted trusted".to_owned(), revocation);
    for (limits, expected) in [
        (&[][..], Revocation::NotRevoked),
        (&[FOR_OTHERS], Revocation::NotRevoked),
        (&[FOR_AUTHORITIES], Revocation::Unknown),
        (&[FOR_SOME_REASONS], Revocation::Unknown),
        (&[INDIRECT], Revocation::Unknown),
        (&[ADDRESS], Revocation::Unknown),
        (&[ADDRESS, FOR_AUTHORITIES], Revocation::Unknown),
        (&[PART_OF_NAME], Revocation::Unknown),
        (&[PART_OF_NAME, FOR_AUTHORITIES], Revocation::Unknown),
        (&[PART_OF_NAME, INDIRECT], Revocation::Unknown),
    ] {
        let answer = cast.ask(limits, &[], 2040);
        assert_eq!(answer, trusted(expected), "{limits:?}");
    }
    // What such a list names was revoked all the same.
    let (answers, _) = cast.ask(&[PART_OF_NAME], &[&cast.chain[0]], 2040);
    assert_eq!(answers, "revoked invalid");
}

#[test]
fn an_old_list_about_others_does_not_matter() {
    let cast = Cast::new();
    let refused = ("refused invalid".to_owned(), Revocation::Outdated);
    assert_eq!(cast.ask(&[], &[], 2022), refused);
    assert_eq!(cast.ask(&[FOR_OTHERS], &[], 2022), refused);
    assert_eq!(cast.ask(&[FOR_SOME_REASONS], &[], 2022), refused);
    let unknown = ("trusted trusted".to_owned(), Revocation::Unknown);
    assert_eq!(cast.ask(&[FOR_AUTHORITIES], &[], 2022), unknown);
    assert_eq!(cast.ask(&[ADDRESS], &[], 2022), unknown);
    // What it names was revoked, however old it is.
    let (answers, _) = cast.ask(&[ADDRESS], &[&cast.chain[0]], 2022);
    assert_eq!(answers, "revoked invalid");
}
