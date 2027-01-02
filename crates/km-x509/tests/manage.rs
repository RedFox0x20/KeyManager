//! Issues, revokes and checks certificates without other programs.
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_core::algorithm::CertAlgorithm;
use km_x509::ca::CertError;
use km_x509::chain::{Authorities, Certificate};
use km_x509::inspect::{self, Item};
use km_x509::issue::{Issuer, Subject, Template, Usage, now};
use km_x509::manage::{self, Kind, NewKey, find, list};
use km_x509::revocation::{MAX_LIST_DAYS, Reason};
use km_x509::store::{PrivatePart, Store};
use km_x509::verify::{Check, Outcome, Problem, Report, Revocation, SignatureError};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    GeneralSubtree, IsCa, KeyPair, KeyUsagePurpose, NameConstraints,
};
use secrecy::SecretString;

const DAY: u64 = 24 * 60 * 60;

struct Home {
    store: Store,
    dir: tempfile::TempDir,
}

fn subject(name: &str) -> Subject {
    Subject {
        common_name: name.to_owned(),
        ..Subject::default()
    }
}

fn template(names: &[&str], usage: Usage) -> Template {
    Template {
        names: names.iter().map(|name| name.parse().unwrap()).collect(),
        usages: vec![usage],
        not_after: now() + 90 * DAY,
        ..Template::default()
    }
}

/// A key without protection, since that is not what these tests are about.
fn key(name: &str) -> NewKey<'_> {
    NewKey {
        name,
        algorithm: CertAlgorithm::default(),
        passphrase: None,
    }
}

impl Home {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        Self {
            store: Store::new(dir.path()),
            dir,
        }
    }

    /// With a root and an intermediate authority.
    fn with_authorities() -> Self {
        let home = Self::new();
        home.authority("root", None, 3650, None).unwrap();
        home.authority("issuer", Some("root"), 365, None).unwrap();
        home
    }

    fn open(&self, name: &str) -> Issuer {
        manage::open_authority(&self.store, name, None).unwrap()
    }

    fn authority(
        &self,
        name: &str,
        issuer: Option<&str>,
        days: u64,
        path_length: Option<u8>,
    ) -> Result<bool, CertError> {
        let issuer = issuer.map(|issuer| self.open(issuer));
        manage::create_authority(
            &self.store,
            &key(name),
            issuer.as_ref(),
            &subject(&format!("Test {name}")),
            now() + days * DAY,
            path_length,
        )
        .map(|issued| issued.shortened)
    }

    fn server(&self, name: &str) {
        let template = template(&["www.example.org"], Usage::Server);
        let issuer = self.open("issuer");
        manage::create_certificate(&self.store, &key(name), Some(&issuer), &template).unwrap();
    }

    fn chain(&self, name: &str) -> Vec<Vec<u8>> {
        let chain = self.store.get(name).unwrap().chain;
        inspect::read_certificates(chain.as_bytes()).unwrap()
    }

    /// The list of authorities that the user chose to trust.
    fn trusted(&self) -> Authorities {
        Authorities::below(self.dir.path())
    }

    fn check(&self, name: &str) -> Report {
        manage::check(&self.store, &self.trusted(), self.chain(name))
            .unwrap()
            .run()
            .unwrap()
    }
}

fn problems(report: &Report) -> Vec<&Problem> {
    report
        .links
        .iter()
        .flat_map(|link| &link.problems)
        .collect()
}

#[test]
fn issued_certificate_is_trusted_through_its_authorities() {
    let home = Home::with_authorities();
    home.server("web");
    let report = home.check("web");
    assert_eq!(report.outcome(), Outcome::Trusted, "{report:?}");
    assert_eq!(report.links.len(), 3);
    assert_eq!(report.links[0].revocation, Revocation::NotListed);
    assert_eq!(
        home.chain("web").len(),
        2,
        "the root is not part of the chain"
    );
}

#[test]
fn new_certificate_uses_post_quantum_algorithms_and_a_random_serial() {
    let home = Home::with_authorities();
    home.server("a");
    home.server("b");
    let info = |name| find(&home.store, name).unwrap().certificate.unwrap();
    assert_eq!(info("a").key.name, "ML-DSA-65");
    assert!(info("a").signature.strength.unwrap().is_quantum_safe());
    assert_ne!(info("a").serial, info("b").serial);
    assert_eq!(info("a").serial.len(), 32);
}

#[test]
fn certificate_ends_with_its_issuer_and_says_so() {
    let home = Home::new();
    home.authority("root", None, 10, None).unwrap();
    assert!(home.authority("issuer", Some("root"), 20, None).unwrap());
    let end = |name| {
        find(&home.store, name)
            .unwrap()
            .certificate
            .unwrap()
            .not_after
    };
    assert_eq!(end("issuer"), end("root"));
}

#[test]
fn authorities_respect_the_number_of_levels() {
    let home = Home::new();
    home.authority("root", None, 100, Some(1)).unwrap();
    let too_deep = home.authority("a", Some("root"), 50, Some(1));
    assert!(matches!(too_deep, Err(CertError::PathLength(1))));
    home.authority("a", Some("root"), 50, None).unwrap();
    let below = home.authority("b", Some("a"), 50, None);
    assert!(matches!(below, Err(CertError::PathLength(0))));
}

#[test]
fn ordinary_certificate_cannot_issue() {
    let home = Home::with_authorities();
    home.server("web");
    let result = manage::open_authority(&home.store, "web", None);
    assert!(matches!(result, Err(CertError::NotAuthority(_))));
}

#[test]
fn authority_needs_its_passphrase() {
    let home = Home::new();
    let secret = SecretString::from("secret");
    let key = NewKey {
        passphrase: Some(&secret),
        ..key("root")
    };
    let end = now() + DAY;
    manage::create_authority(&home.store, &key, None, &subject("Root"), end, None).unwrap();
    assert!(manage::open_authority(&home.store, "root", None).is_err());
    let wrong = SecretString::from("wrong");
    assert!(manage::open_authority(&home.store, "root", Some(&wrong)).is_err());
    assert!(manage::open_authority(&home.store, "root", Some(&secret)).is_ok());
}

#[test]
fn names_that_are_missing_or_taken_are_refused() {
    let home = Home::with_authorities();
    let create = |name, template: &Template| {
        manage::create_certificate(&home.store, &key(name), None, template)
    };
    let server = template(&["example.org"], Usage::Server);
    assert!(create("root", &server).is_err());
    let nobody = template(&[], Usage::Client);
    assert!(matches!(create("a", &nobody), Err(CertError::NoSubject)));
    let no_host = template(&["me@example.org"], Usage::Server);
    assert!(matches!(
        create("a", &no_host),
        Err(CertError::MissingName(_))
    ));
    let no_address = template(&["example.org"], Usage::Email);
    assert!(matches!(
        create("a", &no_address),
        Err(CertError::MissingName(_))
    ));
    let mut expired = server;
    expired.not_after = now() - 1;
    assert!(matches!(create("a", &expired), Err(CertError::Expiry)));
    assert_eq!(list(&home.store).unwrap().len(), 2, "nothing was stored");
}

#[test]
fn revoked_certificate_is_refused_everywhere() {
    let home = Home::with_authorities();
    home.server("web");
    let der = home.chain("web").swap_remove(0);
    let revoke = |issuer: &str| {
        let issuer = home.open(issuer);
        manage::revoke(&home.store, &issuer, &der, Reason::KeyCompromise, 30)
    };
    assert!(matches!(revoke("root"), Err(CertError::NotIssuedHere)));
    let pem = revoke("issuer").unwrap();
    assert!(matches!(revoke("issuer"), Err(CertError::AlreadyRevoked)));
    let revoked = find(&home.store, "web").unwrap().revoked.unwrap();
    assert_eq!(revoked.reason, Reason::KeyCompromise);

    let own = home.check("web");
    assert!(
        matches!(problems(&own)[..], [Problem::Revoked(_)]),
        "{own:?}"
    );

    // Someone else has only the published list.
    let mut check = manage::check(&home.store, &home.trusted(), home.chain("web")).unwrap();
    check.records.clear();
    assert_eq!(check.run().unwrap().outcome(), Outcome::Trusted);
    check.lists = inspect::read_revocation_lists(pem.as_bytes()).unwrap();
    assert_eq!(check.run().unwrap().outcome(), Outcome::Invalid);
}

#[test]
fn simultaneous_changes_do_not_get_lost() {
    let home = Home::with_authorities();
    let names: Vec<_> = (0..12).map(|number| format!("web{number}")).collect();
    for name in &names {
        let template = template(&[name], Usage::Server);
        let issuer = home.open("issuer");
        manage::create_certificate(&home.store, &key(name), Some(&issuer), &template).unwrap();
    }
    std::thread::scope(|scope| {
        for name in &names {
            scope.spawn(|| {
                let der = home.chain(name).swap_remove(0);
                let issuer = home.open("issuer");
                manage::revoke(&home.store, &issuer, &der, Reason::KeyCompromise, 30).unwrap();
            });
        }
    });
    for name in &names {
        assert!(find(&home.store, name).unwrap().revoked.is_some(), "{name}");
    }
    let pem = km_x509::revocation::latest(&home.store, "issuer").unwrap();
    let list = inspect::read_revocation_lists(pem.unwrap().as_bytes()).unwrap();
    let list = inspect::revocation_list(&list[0]).unwrap();
    assert_eq!(list.revoked.len(), 12);

    let roots: Vec<_> = (0..12).map(|number| format!("other{number}")).collect();
    for name in &roots {
        home.authority(name, None, 90, None).unwrap();
    }
    let authorities = home.trusted();
    std::thread::scope(|scope| {
        for name in &roots {
            scope.spawn(|| {
                let mut chain = Certificate::read_all(&home.chain(name)[0]).unwrap();
                authorities.add(&chain.remove(0)).unwrap();
            });
        }
    });
    assert_eq!(authorities.list().unwrap().len(), roots.len());
}

#[test]
fn revoked_authority_issues_nothing_but_still_revokes() {
    let home = Home::with_authorities();
    home.authority("upper", Some("root"), 90, Some(1)).unwrap();
    home.authority("below", Some("upper"), 80, None).unwrap();
    let web = template(&["www.example.org"], Usage::Server);
    let upper = home.open("upper");
    manage::create_certificate(&home.store, &key("web"), Some(&upper), &web).unwrap();
    let der = home.chain("upper").swap_remove(0);
    let root = home.open("root");
    manage::revoke(&home.store, &root, &der, Reason::KeyCompromise, 30).unwrap();
    for name in ["upper", "below"] {
        let refused = manage::open_authority(&home.store, name, None);
        assert!(matches!(refused, Err(CertError::AuthorityRevoked(_))));
    }
    home.open("issuer");
    let issuer = manage::open_to_revoke(&home.store, "upper", None).unwrap();
    let der = home.chain("web").swap_remove(0);
    manage::revoke(&home.store, &issuer, &der, Reason::Superseded, 30).unwrap();
    manage::renew_list(&home.store, &issuer, 30).unwrap();
}

#[test]
fn time_until_the_next_list_is_limited() {
    let home = Home::with_authorities();
    home.server("web");
    let der = home.chain("web").swap_remove(0);
    let issuer = home.open("issuer");
    for days in [0, MAX_LIST_DAYS + 1, u32::MAX] {
        let refused = manage::revoke(&home.store, &issuer, &der, Reason::KeyCompromise, days);
        assert!(matches!(refused, Err(CertError::ListDays(_))), "{days}");
    }
    assert!(find(&home.store, "web").unwrap().revoked.is_none());
    manage::renew_list(&home.store, &issuer, MAX_LIST_DAYS).unwrap();
}

#[test]
fn name_in_a_request_counts_only_together_with_its_other_names() {
    let home = Home::new();
    let mut asked = template(&["mallory@example.org"], Usage::Email);
    asked.subject = subject("Alice Boss");
    let pem = manage::create_request(&home.store, &key("mallory"), &asked).unwrap();
    let request = inspect::read_request(pem.as_bytes()).unwrap();
    let filled = |names: &[&str], name: &str| {
        let mut template = template(names, Usage::Email);
        template.subject = subject(name);
        manage::fill_from_request(&mut template, &request).unwrap();
        (template.names[0].to_string(), template.subject.common_name)
    };
    let expect = |names: &str, name: &str| (names.to_owned(), name.to_owned());
    assert_eq!(filled(&[], ""), expect("mallory@example.org", "Alice Boss"));
    assert_eq!(filled(&[], "M"), expect("mallory@example.org", "M"));
    assert_eq!(filled(&["m@example.org"], ""), expect("m@example.org", ""));
}

#[test]
fn revocation_lists_have_increasing_numbers_and_an_end() {
    let home = Home::with_authorities();
    home.server("web");
    let renew = || {
        let pem = manage::renew_list(&home.store, &home.open("issuer"), 7).unwrap();
        inspect::read_revocation_lists(pem.as_bytes()).unwrap()
    };
    let number = |list: &[Vec<u8>]| -> u64 {
        let list = inspect::revocation_list(&list[0]).unwrap();
        list.number.unwrap().parse().unwrap()
    };
    // The record of a new authority, or one from the first days in an old backup.
    let start = home.store.read("issuer", "revoked.json").unwrap();
    let first = renew();
    let old = home.store.read("issuer", "revoked.json").unwrap();
    let second = renew();
    assert!(number(&second) > number(&first));
    assert_eq!(start, None);
    let old = old.unwrap().replace(&number(&first).to_string(), "1");
    home.store.write("issuer", "revoked.json", &old).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let third = renew();
    assert!(number(&third) > number(&first), "{}", number(&third));

    let mut check = manage::check(&home.store, &home.trusted(), home.chain("web")).unwrap();
    check.records.clear();
    check.lists = second;
    assert_eq!(
        check.run().unwrap().links[0].revocation,
        Revocation::NotListed
    );
    check.time += 8 * DAY;
    let report = check.run().unwrap();
    assert_eq!(problems(&report), [&Problem::OldRevocationList]);
}

#[test]
fn list_of_another_authority_is_ignored() {
    let home = Home::with_authorities();
    home.server("web");
    let pem = manage::renew_list(&home.store, &home.open("root"), 7).unwrap();
    let mut check = manage::check(&home.store, &home.trusted(), home.chain("web")).unwrap();
    check.records.clear();
    check.lists = inspect::read_revocation_lists(pem.as_bytes()).unwrap();
    assert_eq!(
        check.run().unwrap().links[0].revocation,
        Revocation::Unknown
    );
}

#[test]
fn unknown_authority_is_not_the_same_as_an_invalid_certificate() {
    let home = Home::with_authorities();
    home.server("web");
    let mut check = manage::check(&home.store, &home.trusted(), home.chain("web")).unwrap();
    check.trusted.clear();
    check.chain = home.chain("web");
    let report = check.run().unwrap();
    assert_eq!(report.outcome(), Outcome::UnknownAuthority);
    assert_eq!(report.missing_issuer.as_deref(), Some("CN=Test root"));
}

#[test]
fn imported_roots_are_trusted_only_if_the_user_wants_it() {
    let theirs = Home::with_authorities();
    theirs.server("web");
    let root = theirs.chain("root").swap_remove(0);
    let ours = Home::new();
    let import = |home: &Home, name, chain, key: Option<&[u8]>| {
        manage::import(&home.store, name, chain, key, None).unwrap();
    };
    import(&ours, "root", vec![root.clone()], None);
    import(&ours, "web", theirs.chain("web"), None);
    let result = |name| {
        let report = ours.check(name);
        (report.outcome(), report.root_to_trust() == Some(&root[..]))
    };
    for name in ["root", "web"] {
        assert_eq!(result(name), (Outcome::UnknownAuthority, true), "{name}");
    }
    let certificate = Certificate::from_der(&root).unwrap();
    ours.trusted().add(&certificate).unwrap();
    for name in ["root", "web"] {
        assert_eq!(result(name), (Outcome::Trusted, false), "{name}");
    }
    let fingerprint = certificate.fingerprint();
    ours.trusted().remove(&fingerprint).unwrap();
    assert_eq!(result("web"), (Outcome::UnknownAuthority, true));

    // Whoever has the key made it, or could have made it.
    let key = theirs.store.load_key("root", None).unwrap();
    import(&ours, "with-key", vec![root.clone()], Some(&key));
    assert_eq!(result("web"), (Outcome::Trusted, false));
}

#[test]
fn own_key_does_not_vouch_for_a_certificate_of_a_stranger() {
    let theirs = Home::with_authorities();
    theirs.server("web");
    let ours = Home::new();
    let key = theirs.store.load_key("web", None).unwrap();
    manage::import(&ours.store, "web", theirs.chain("web"), Some(&key), None).unwrap();
    let report = ours.check("web");
    assert_eq!(report.outcome(), Outcome::UnknownAuthority);
    assert_eq!(report.root_to_trust(), None, "the root is not known");
}

#[test]
fn changed_certificate_is_invalid() {
    let home = Home::with_authorities();
    home.server("web");
    let mut chain = home.chain("web");
    let at = chain[0]
        .windows(15)
        .position(|w| w == b"www.example.org")
        .unwrap();
    chain[0][at] = b'x';
    let report = manage::check(&home.store, &home.trusted(), chain)
        .unwrap()
        .run()
        .unwrap();
    let wrong = Problem::Signature(SignatureError::Wrong);
    assert_eq!(problems(&report), [&wrong]);
}

#[test]
fn dates_names_and_uses_are_checked() {
    let home = Home::with_authorities();
    home.server("web");
    let mut check = manage::check(&home.store, &home.trusted(), home.chain("web")).unwrap();
    check.name = Some("www.example.org".parse().unwrap());
    check.usage = Some(Usage::Server);
    assert_eq!(check.run().unwrap().outcome(), Outcome::Trusted);

    let mut other = check.clone();
    other.name = Some("example.org".parse().unwrap());
    assert!(matches!(
        problems(&other.run().unwrap())[..],
        [Problem::Name(_)]
    ));
    let mut other = check.clone();
    other.usage = Some(Usage::CodeSigning);
    assert_eq!(problems(&other.run().unwrap()), [&Problem::Usage]);
    let mut late = check.clone();
    late.time += 91 * DAY;
    assert_eq!(problems(&late.run().unwrap()), [&Problem::Expired]);
    check.time -= DAY;
    assert!(problems(&check.run().unwrap()).contains(&&Problem::NotYetValid));
}

#[test]
fn chain_through_an_ordinary_certificate_is_refused() {
    let home = Home::with_authorities();
    home.server("web");
    // The owner of a server certificate tries to issue another one.
    let web = home.store.get("web").unwrap();
    let forged_ca = rcgen::KeyPair::try_from(&home.store.load_key("web", None).unwrap()[..]);
    let der = home.chain("web").swap_remove(0);
    let issuer = rcgen::Issuer::from_ca_cert_der(&der.into(), forged_ca.unwrap()).unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["bank.example".to_owned()]).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "bank.example");
    let victim = rcgen::KeyPair::generate().unwrap();
    let forged = params.signed_by(&victim, &issuer).unwrap();
    let chain = inspect::read_certificates((forged.pem() + &web.chain).as_bytes()).unwrap();
    let report = manage::check(&home.store, &home.trusted(), chain)
        .unwrap()
        .run()
        .unwrap();
    assert_eq!(report.outcome(), Outcome::Invalid);
    assert_eq!(report.links[1].problems, [Problem::NotAuthority]);
}

#[test]
fn request_gets_a_certificate_only_for_what_the_issuer_allows() {
    let ours = Home::with_authorities();
    let theirs = Home::new();
    let wanted = template(&["www.example.org"], Usage::Server);
    let pem = manage::create_request(&theirs.store, &key("web"), &wanted).unwrap();
    assert_eq!(find(&theirs.store, "web").unwrap().kind, Kind::Request);

    let request = inspect::read_request(pem.as_bytes()).unwrap();
    assert!(inspect::request(&request).unwrap().signature_valid);
    let allowed = template(&["www.example.org"], Usage::Client);
    let issuer = ours.open("issuer");
    let certificate =
        manage::sign_request(&ours.store, "theirs", &issuer, &allowed, &request).unwrap();
    let info = find(&ours.store, "theirs").unwrap();
    assert_eq!(info.entry.private, PrivatePart::Missing);
    let usages = info.certificate.unwrap().usages;
    assert!(usages.contains(&"client".to_owned()) && !usages.contains(&"server".to_owned()));

    let certificates = inspect::read_certificates(certificate.chain.as_bytes()).unwrap();
    manage::complete_request(&theirs.store, "web", certificates.clone()).unwrap();
    assert_eq!(find(&theirs.store, "web").unwrap().kind, Kind::Certificate);
    let again = manage::complete_request(&theirs.store, "web", certificates);
    assert!(matches!(again, Err(CertError::NotWaiting(_))));
}

#[test]
fn changed_request_is_refused() {
    let home = Home::with_authorities();
    let wanted = template(&["www.example.org"], Usage::Server);
    let pem = manage::create_request(&home.store, &key("web"), &wanted).unwrap();
    let mut request = inspect::read_request(pem.as_bytes()).unwrap();
    let at = request
        .windows(15)
        .position(|w| w == b"www.example.org")
        .unwrap();
    request[at] = b'x';
    assert!(!inspect::request(&request).unwrap().signature_valid);
    let result = home.open("issuer").issue_for_request(&wanted, &request);
    assert!(matches!(result, Err(CertError::RequestSignature)));
}

#[test]
fn certificate_for_another_key_does_not_complete_a_request() {
    let home = Home::with_authorities();
    home.server("web");
    let wanted = template(&["www.example.org"], Usage::Server);
    manage::create_request(&home.store, &key("waiting"), &wanted).unwrap();
    let result = manage::complete_request(&home.store, "waiting", home.chain("web"));
    assert!(matches!(result, Err(CertError::KeyMismatch)));
}

#[test]
fn import_finds_the_certificate_of_the_key_and_drops_the_root() {
    let home = Home::with_authorities();
    home.server("web");
    let key = home.store.load_key("web", None).unwrap();
    let mut mixed = home.chain("root");
    mixed.extend(home.chain("web"));
    let other = Home::new();
    manage::import(&other.store, "web", mixed.clone(), Some(&key), None).unwrap();
    assert_eq!(other.chain("web"), home.chain("web"));
    let wrong = home.store.load_key("root", None).unwrap();
    let result = manage::import(&other.store, "x", home.chain("web"), Some(&wrong), None);
    assert!(matches!(result, Err(CertError::KeyMismatch)));
}

#[test]
fn damaged_record_is_never_taken_for_an_empty_one() {
    let home = Home::with_authorities();
    std::fs::write(home.dir.path().join("issuer/revoked.json"), "{").unwrap();
    let result = manage::renew_list(&home.store, &home.open_unlisted("issuer"), 7);
    assert!(matches!(result, Err(CertError::Record(..))));
}

impl Home {
    /// Opens an authority without reading the records.
    fn open_unlisted(&self, name: &str) -> Issuer {
        let chain = self.store.get(name).unwrap().chain;
        Issuer::new(name, &chain, &self.store.load_key(name, None).unwrap()).unwrap()
    }
}

#[test]
fn inspection_never_shows_a_private_key() {
    let home = Home::with_authorities();
    let key = home.store.read("root", "key.pem").unwrap().unwrap();
    let text = key + &home.store.get("root").unwrap().chain;
    let items = inspect::inspect(text.as_bytes()).unwrap();
    assert!(matches!(
        items[..],
        [Item::PrivateKey, Item::Certificate(_)]
    ));
}

#[test]
fn damaged_input_is_an_error() {
    let home = Home::with_authorities();
    let chain = home.chain("root");
    let half = &chain[0][..chain[0].len() / 2];
    for data in [
        b"".as_slice(),
        b"hello",
        b"-----BEGIN CERTIFICATE-----\nAAAA\n",
        half,
    ] {
        assert!(inspect::inspect(data).is_err());
        assert!(inspect::read_certificates(data).is_err());
    }
    let mut longer = chain[0].clone();
    longer.push(0);
    assert!(inspect::certificate(&longer).is_err());
}

#[test]
fn another_certificate_of_the_same_authority_leads_to_a_trusted_one() {
    let home = Home::new();
    home.authority("known", None, 100, None).unwrap();
    let own = km_x509::ca::generate_key(CertAlgorithm::EcdsaP256).unwrap();
    let end = now() + 90 * DAY;
    let parse = |pem: &str| {
        inspect::read_certificates(pem.as_bytes())
            .unwrap()
            .swap_remove(0)
    };
    let alone = km_x509::issue::root(&subject("Other"), &own, end, None).unwrap();
    let vouched = home
        .open("known")
        .issue_authority(&subject("Other"), &own, end, 0);
    let issuer = Issuer::new("other", &alone.chain, &own.serialize_der()).unwrap();
    let web = km_x509::ca::generate_key(CertAlgorithm::EcdsaP256).unwrap();
    let web = issuer.issue(&template(&["www.example.org"], Usage::Server), &web);
    let mut check = Check {
        chain: vec![
            parse(&web.unwrap().chain),
            parse(&alone.chain),
            parse(&vouched.unwrap().chain),
        ],
        trusted: home.chain("known"),
        time: now(),
        ..Check::default()
    };
    assert_eq!(check.run().unwrap().outcome(), Outcome::Trusted);
    check.trusted.clear();
    assert_eq!(check.run().unwrap().outcome(), Outcome::UnknownAuthority);
}

#[test]
fn a_second_copy_of_an_authority_does_not_prevent_revoking() {
    let home = Home::with_authorities();
    home.server("web");
    let key = home.store.load_key("issuer", None).unwrap();
    // Listed before the original.
    manage::import(&home.store, "copy", home.chain("issuer"), Some(&key), None).unwrap();
    let der = home.chain("web").swap_remove(0);
    let issuer = home.open("issuer");
    manage::revoke(&home.store, &issuer, &der, Reason::KeyCompromise, 30).unwrap();
    assert_eq!(home.check("web").outcome(), Outcome::Invalid);
}

#[test]
fn a_certificate_that_cannot_be_read_does_not_hide_what_was_revoked() {
    let home = Home::with_authorities();
    home.server("web");
    let der = home.chain("web").swap_remove(0);
    manage::revoke(
        &home.store,
        &home.open("issuer"),
        &der,
        Reason::KeyCompromise,
        30,
    )
    .unwrap();
    // Not even text.
    std::fs::write(home.dir.path().join("issuer/certificate.pem"), [0xff]).unwrap();
    let listed = list(&home.store).unwrap();
    let issuer = listed.iter().find(|stored| stored.entry.name == "issuer");
    assert_eq!(issuer.unwrap().kind, Kind::Unreadable);
    assert!(manage::records(&home.store).is_err());
    // Other files in the directory are nobody's certificate.
    std::fs::write(home.dir.path().join("notes.txt"), "").unwrap();
    assert_eq!(list(&home.store).unwrap().len(), listed.len());
}

#[test]
fn a_key_that_can_only_encrypt_is_imported_with_its_certificate() {
    let home = Home::with_authorities();
    let other = Home::new();
    for algorithm in [CertAlgorithm::MlKem768, CertAlgorithm::MlKem1024] {
        let create = |name| {
            let key = NewKey {
                algorithm,
                ..key(name)
            };
            let template = template(&["me@example.org"], Usage::Email);
            let issuer = home.open("issuer");
            manage::create_certificate(&home.store, &key, Some(&issuer), &template).unwrap();
        };
        let (name, stranger) = (format!("{algorithm}"), format!("other-{algorithm}"));
        create(&name);
        create(&stranger);
        let pem = home.store.read(&name, "key.pem").unwrap().unwrap();
        let key = manage::read_key(&pem, None).unwrap();
        let wrong = manage::import(&other.store, &name, home.chain(&stranger), Some(&key), None);
        assert!(matches!(wrong, Err(CertError::KeyMismatch)), "{wrong:?}");
        manage::import(&other.store, &name, home.chain(&name), Some(&key), None).unwrap();
        assert_eq!(other.chain(&name), home.chain(&name));
        assert_eq!(other.store.load_key(&name, None).unwrap(), key);
    }
}

/// Stores an authority from elsewhere with its key, limited in some way. Its issuer
/// is the root, which is stored too.
fn import_limited(home: &Home, limit: impl Fn(&mut CertificateParams, &str)) {
    let params = |name: &str| {
        let mut params = CertificateParams::default();
        let common_name = name.to_owned();
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        limit(&mut params, name);
        params
    };
    let (above, own) = (params("Their root"), params("Their authority"));
    let pair = || KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let (root_key, key) = (pair(), pair());
    let root = above.self_signed(&root_key).unwrap().der().to_vec();
    let above = rcgen::Issuer::from_params(&above, &root_key);
    let own = own.signed_by(&key, &above).unwrap().der().to_vec();
    manage::import(&home.store, "root", vec![root], None, None).unwrap();
    let key = key.serialize_der();
    manage::import(&home.store, "ca", vec![own], Some(&key), None).unwrap();
}

fn hosts_only(allowed: &str) -> NameConstraints {
    NameConstraints {
        permitted_subtrees: vec![GeneralSubtree::DnsName(allowed.to_owned())],
        excluded_subtrees: Vec::new(),
    }
}

#[test]
fn an_authority_does_not_issue_what_its_limits_forbid() {
    for limited in ["Their authority", "Their root"] {
        let home = Home::new();
        import_limited(&home, |params, name| {
            if name == limited {
                params.name_constraints = Some(hosts_only("example.org"));
            }
        });
        let issuer = manage::open_authority(&home.store, "ca", None).unwrap();
        let issue = |entry, algorithm, template: &Template| {
            let key = NewKey {
                algorithm,
                ..key(entry)
            };
            manage::create_certificate(&home.store, &key, Some(&issuer), template)
        };
        let host = template(&["www.example.org"], Usage::Server);
        issue("good", CertAlgorithm::default(), &host).unwrap();
        let host = template(&["www.example.org", "www.example.com"], Usage::Server);
        let error = issue("bad", CertAlgorithm::default(), &host).unwrap_err();
        let CertError::ForbiddenName { authority, name } = &error else {
            panic!("{limited}: {error}");
        };
        assert!(authority.contains(limited), "{authority}");
        assert_eq!(name, "www.example.com");
        assert!(home.store.check_free("bad").is_ok());
        // Mail addresses are not limited, whatever the kind of key.
        let mail = template(&["bob@example.com"], Usage::Email);
        issue("mail", CertAlgorithm::MlKem768, &mail).unwrap();
    }
}

#[test]
fn limits_that_nobody_can_check_forbid_everything() {
    let home = Home::new();
    import_limited(&home, |params, name| {
        if name == "Their authority" {
            let mut firm = DistinguishedName::new();
            firm.push(DnType::OrganizationName, "Firm");
            params.name_constraints = Some(NameConstraints {
                permitted_subtrees: vec![GeneralSubtree::DirectoryName(firm)],
                excluded_subtrees: Vec::new(),
            });
        }
    });
    let issuer = manage::open_authority(&home.store, "ca", None).unwrap();
    let host = template(&["www.example.org"], Usage::Server);
    let result = manage::create_certificate(&home.store, &key("web"), Some(&issuer), &host);
    assert!(
        matches!(result, Err(CertError::UnknownLimit(_))),
        "{result:?}"
    );
}

#[test]
fn an_authority_for_one_purpose_does_not_issue_for_others() {
    let home = Home::new();
    import_limited(&home, |params, name| {
        if name == "Their authority" {
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        }
    });
    let issuer = manage::open_authority(&home.store, "ca", None).unwrap();
    let issue = |name, template: &Template| {
        manage::create_certificate(&home.store, &key(name), Some(&issuer), template)
    };
    issue("web", &template(&["www.example.org"], Usage::Server)).unwrap();
    let result = issue("mail", &template(&["bob@example.org"], Usage::Email));
    assert!(
        matches!(result, Err(CertError::ForbiddenUsage(_))),
        "{result:?}"
    );
}
