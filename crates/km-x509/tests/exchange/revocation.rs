//! Revocation lists that OpenSSL made.

use crate::authority::{Authority, SIGNING, now};
use km_testkit::have_recent_tools;
use km_x509::cms::{Placement, Signature, Signer, Verdict, sign, verify};
use km_x509::inspect::read_revocation_lists;
use km_x509::revocation::{Reason, Record, Revoked};
use km_x509::trust::{Revocation, Trusted};
use km_x509::weak::Weak;

const MESSAGE: &[u8] = b"Pay 10 euros\n";
const AUTHORITY: &str = "basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
";
const CURRENT: &str = "-crldays 7";
const OLD: &str = "-crl_lastupdate 20200101000000Z -crl_nextupdate 20200201000000Z";

/// A list by `issuer` with the certificate `name`, or an empty one.
fn list(authority: &Authority, issuer: &str, name: Option<&str>, dates: &str) -> Vec<Vec<u8>> {
    let sandbox = &authority.sandbox;
    sandbox.write("index.txt", "");
    sandbox.write(
        "ca.cnf",
        "[ca]\ndefault_ca=own\n[own]\ndatabase=index.txt\ndefault_md=sha256\n",
    );
    let command = format!("ca -config ca.cnf -cert {issuer}.pem -keyfile {issuer}.key");
    if let Some(name) = name {
        authority.openssl(&format!(
            "{command} -revoke {name}.pem -crl_reason keyCompromise"
        ));
    }
    authority.openssl(&format!("{command} -gencrl {dates} -out list.pem"));
    read_revocation_lists(&authority.read("list.pem")).unwrap()
}

/// Checks a new signature of `alice` that contains the certificates named.
fn check(authority: &Authority, trusted: &Trusted, chain: &[&str]) -> Signature {
    let chain: Vec<_> = chain
        .iter()
        .flat_map(|name| authority.read(&format!("{name}.pem")))
        .collect();
    let chain = String::from_utf8(chain).unwrap();
    let signer = Signer::new(&chain, &authority.key("alice")).unwrap();
    let message = sign(&signer, MESSAGE, Placement::Attached, now()).unwrap();
    let mut verified = verify(&message, None, trusted, now(), Weak::NONE).unwrap();
    verified.signatures.remove(0)
}

#[test]
fn a_list_of_another_authority_decides_about_its_certificates() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    authority.issue("alice", "P-256", SIGNING);
    let with = |lists| {
        let trusted = Trusted {
            lists,
            ..authority.trusted()
        };
        let signature = check(&authority, &trusted, &["alice"]);
        assert!(signature.intact);
        (signature.verdict, signature.revocation)
    };
    assert_eq!(with(vec![]), (Verdict::Trusted, Revocation::Unknown));
    let lists = list(&authority, "root", None, CURRENT);
    assert_eq!(with(lists), (Verdict::Trusted, Revocation::NotRevoked));

    let (verdict, _) = with(list(&authority, "root", Some("alice"), CURRENT));
    let Verdict::Revoked(reason) = verdict else {
        panic!("{verdict:?}");
    };
    assert!(reason.contains("certificate of alice"), "{reason}");
    // It never becomes valid again, so the age of the list does not matter.
    let (verdict, _) = with(list(&authority, "root", Some("alice"), OLD));
    assert!(matches!(verdict, Verdict::Revoked(_)), "{verdict:?}");
    let (verdict, _) = with(list(&authority, "root", None, OLD));
    assert!(matches!(&verdict, Verdict::Invalid(why) if why.contains("out of date")));

    // Somebody else with the same name has no say.
    authority.make_root("other");
    authority.openssl(
        "req -x509 -new -key other.key -subj /CN=root -days 30 -out other.pem \
         -addext keyUsage=critical,keyCertSign,cRLSign",
    );
    let lists = list(&authority, "other", Some("alice"), CURRENT);
    assert_eq!(with(lists), (Verdict::Trusted, Revocation::Unknown));
}

#[test]
fn a_revoked_authority_cannot_hide_behind_another_certificate() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    authority.issue("middle", "P-256", AUTHORITY);
    authority.issue("alice", "P-256", SIGNING);
    authority.certify("alice", "middle", SIGNING, "-days 30");
    let lists = list(&authority, "root", Some("middle"), CURRENT);
    let chain = ["alice", "middle"];

    let known = Trusted {
        lists: lists.clone(),
        ..authority.trusted()
    };
    let verdict = check(&authority, &known, &chain).verdict;
    assert!(
        matches!(&verdict, Verdict::Revoked(why) if why.contains("authority middle")),
        "{verdict:?}"
    );
    // Trusting it directly does not help, and neither does leaving it out of
    // the message.
    let direct = Trusted {
        authorities: vec![
            authority.certificate("middle"),
            authority.certificate("root"),
        ],
        lists: lists.clone(),
        ..Trusted::default()
    };
    let verdict = check(&authority, &direct, &chain).verdict;
    assert!(matches!(verdict, Verdict::Revoked(_)), "{verdict:?}");
    let gap = Trusted {
        issuers: vec![authority.certificate("middle")],
        lists,
        ..authority.trusted()
    };
    let verdict = check(&authority, &gap, &["alice"]).verdict;
    assert!(matches!(verdict, Verdict::Revoked(_)), "{verdict:?}");

    // Without any list, the text names what is missing.
    let unknown = check(&authority, &authority.trusted(), &chain);
    assert_eq!(unknown.verdict, Verdict::Trusted);
    assert_eq!(unknown.revocation, Revocation::Unknown);
    let half = Trusted {
        lists: list(&authority, "middle", None, CURRENT),
        ..authority.trusted()
    };
    let half = check(&authority, &half, &chain).revocation;
    assert_eq!(half, Revocation::UnknownAuthority("middle".to_owned()));
}

#[test]
fn an_authority_with_a_renewed_certificate_remembers_what_it_revoked() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    authority.issue("alice", "P-256", SIGNING);
    let old = authority.certificate("root");
    authority.openssl(
        "req -x509 -new -key root.key -subj /CN=root -days 30 -out root.pem \
         -addext keyUsage=critical,keyCertSign,cRLSign",
    );
    assert_ne!(old, authority.certificate("root"));
    let info = km_x509::inspect::certificate(authority.certificate("alice").der()).unwrap();
    let revoked = Revoked {
        serial: info.serial,
        subject: info.subject,
        time: now(),
        reason: Reason::Superseded,
    };
    let record = Record {
        number: 1,
        revoked: vec![revoked],
    };
    let trusted = Trusted {
        records: vec![(old.der().to_vec(), record)],
        ..authority.trusted()
    };
    let verdict = check(&authority, &trusted, &["alice"]).verdict;
    assert!(matches!(verdict, Verdict::Revoked(_)), "{verdict:?}");
}

#[test]
fn many_issuers_of_the_same_name_do_not_keep_the_check_busy() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let authority = Authority::new();
    authority.issue("alice", "P-256", SIGNING);
    authority.make_root("other");
    authority.openssl("req -x509 -new -key other.key -subj /CN=root -days 30 -out other.pem");
    let mut others = vec![authority.certificate("root")];
    others.extend(vec![authority.certificate("other"); 200]);
    let alice = authority.certificate("alice");
    let result = authority.trusted().revocation(&alice, &others, now());
    assert_eq!(result, Revocation::TooManyIssuers);
}
