//! Checks our certificates against OpenSSL.
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_core::algorithm::CertAlgorithm;
use km_testkit::{Sandbox, have_recent_tools, have_tools};
use km_x509::ca::generate_key;
use km_x509::inspect;
use km_x509::issue::{self, Issuer, Subject, Template, Usage, now};
use km_x509::manage::{self, NewKey};
use km_x509::revocation::Reason;
use km_x509::store::Store;
use km_x509::verify::{Check, Outcome, Problem, Revocation};
use km_x509::weak::Weak;
use secrecy::SecretString;

const NAME: &str = "www.example.org";

/// Writes a root, an intermediate and a server certificate.
fn write_chain(sandbox: &Sandbox, algorithm: CertAlgorithm) {
    let store = Store::new(sandbox.path().join("store"));
    let key = |name| NewKey {
        name,
        algorithm,
        passphrase: None,
    };
    let root = authority(&store, algorithm);
    let subject = Subject {
        common_name: "Test issuer".to_owned(),
        ..Subject::default()
    };
    let end = now() + 60 * DAY;
    manage::create_authority(&store, &key("issuer"), Some(&root), &subject, end, None).unwrap();
    let issuer = manage::open_authority(&store, "issuer", None).unwrap();
    let template = template(&[NAME], Usage::Server);
    manage::create_certificate(&store, &key("server"), Some(&issuer), &template).unwrap();
    for (name, file) in [
        ("root", "root.pem"),
        ("issuer", "intermediate.pem"),
        ("server", "server.pem"),
    ] {
        sandbox.write(file, store.get(name).unwrap().chain);
    }
    sandbox.write(
        "server.key",
        store.read("server", "key.pem").unwrap().unwrap(),
    );
}

fn verify(sandbox: &Sandbox, name: &str) -> bool {
    let args = "verify -x509_strict -purpose sslserver -CAfile root.pem \
                -untrusted intermediate.pem -verify_hostname";
    let mut args: Vec<_> = args.split_whitespace().collect();
    args.extend([name, "server.pem"]);
    sandbox.run("openssl", &args, b"").status.success()
}

#[test]
fn openssl_accepts_our_certificate_chains() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    for &algorithm in CertAlgorithm::SIGNING {
        let sandbox = Sandbox::new();
        write_chain(&sandbox, algorithm);
        assert!(verify(&sandbox, NAME), "{algorithm}");
        assert!(!verify(&sandbox, "other.example.org"), "{algorithm}");
    }
}

#[test]
fn openssl_rejects_a_chain_from_another_root() {
    if !have_tools(&["openssl"]) {
        return;
    }
    let sandbox = Sandbox::new();
    write_chain(&sandbox, CertAlgorithm::default());
    let other = Store::new(sandbox.path().join("other"));
    authority(&other, CertAlgorithm::default());
    sandbox.write("root.pem", other.get("root").unwrap().chain);
    assert!(!verify(&sandbox, NAME));
}

#[test]
fn openssl_finds_the_private_key_that_belongs_to_the_certificate() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    for &algorithm in CertAlgorithm::SIGNING {
        let sandbox = Sandbox::new();
        write_chain(&sandbox, algorithm);
        let from_key = sandbox.run_ok("openssl", &["pkey", "-in", "server.key", "-pubout"], b"");
        let args = ["x509", "-in", "server.pem", "-noout", "-pubkey"];
        assert_eq!(
            from_key,
            sandbox.run_ok("openssl", &args, b""),
            "{algorithm}"
        );
    }
}

const DAY: u64 = 24 * 60 * 60;

fn template(names: &[&str], usage: Usage) -> Template {
    Template {
        subject: Subject {
            common_name: "Test".to_owned(),
            organization: "Example".to_owned(),
            country: "de".to_owned(),
        },
        names: names.iter().map(|name| name.parse().unwrap()).collect(),
        usages: vec![usage],
        not_after: now() + 30 * DAY,
        revocation_list: None,
    }
}

fn authority(store: &Store, algorithm: CertAlgorithm) -> Issuer {
    let key = NewKey {
        name: "root",
        algorithm,
        passphrase: None,
    };
    let subject = Subject {
        common_name: "Test root".to_owned(),
        ..Subject::default()
    };
    manage::create_authority(store, &key, None, &subject, now() + 90 * DAY, None).unwrap();
    manage::open_authority(store, "root", None).unwrap()
}

fn openssl(sandbox: &Sandbox, arguments: &str) -> Vec<u8> {
    let arguments: Vec<_> = arguments.split_whitespace().collect();
    sandbox.run_ok("openssl", &arguments, b"")
}

fn accepts(sandbox: &Sandbox, arguments: &str) -> bool {
    let arguments: Vec<_> = arguments.split_whitespace().collect();
    let output = sandbox.run("openssl", &arguments, b"");
    output.status.success()
}

#[test]
fn openssl_reads_all_kinds_of_names_and_uses() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let store = Store::new(sandbox.path().join("store"));
    let issuer = authority(&store, CertAlgorithm::default());
    sandbox.write("root.pem", store.get("root").unwrap().chain);
    let cases = [
        (Usage::Server, "::1", "sslserver", "-verify_ip ::1"),
        (
            Usage::Server,
            "*.example.org",
            "sslserver",
            "-verify_hostname a.example.org",
        ),
        (Usage::Client, "a.example.org", "sslclient", ""),
        (
            Usage::Email,
            "me@example.org",
            "smimesign",
            "-verify_email me@example.org",
        ),
        (Usage::CodeSigning, "a.example.org", "codesign", ""),
    ];
    for (usage, name, purpose, option) in cases {
        for &algorithm in CertAlgorithm::SIGNING {
            let key = generate_key(algorithm).unwrap();
            let certificate = issuer.issue(&template(&[name], usage), &key).unwrap();
            sandbox.write("cert.pem", certificate.chain);
            let command = |purpose| {
                format!("verify -x509_strict -purpose {purpose} -CAfile root.pem {option} cert.pem")
            };
            assert!(
                accepts(&sandbox, &command(purpose)),
                "{usage:?} {algorithm}"
            );
            assert!(!accepts(&sandbox, &command("timestampsign")), "{usage:?}");
        }
    }
}

#[test]
fn openssl_honours_our_revocation_list() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    for algorithm in [CertAlgorithm::MlDsa65, CertAlgorithm::EcdsaP256] {
        let sandbox = Sandbox::new();
        let store = Store::new(sandbox.path().join("store"));
        let issuer = authority(&store, algorithm);
        sandbox.write("root.pem", store.get("root").unwrap().chain);
        for name in ["good", "bad"] {
            let key = NewKey {
                name,
                algorithm,
                passphrase: None,
            };
            let template = template(&["a.example.org"], Usage::Server);
            let certificate = manage::create_certificate(&store, &key, Some(&issuer), &template);
            sandbox.write(&format!("{name}.pem"), certificate.unwrap().chain);
        }
        let bad = inspect::read_certificates(store.get("bad").unwrap().chain.as_bytes()).unwrap();
        let list = manage::revoke(&store, &issuer, &bad[0], Reason::KeyCompromise, 30).unwrap();
        sandbox.write("crl.pem", list);
        let verify = "verify -x509_strict -crl_check -CAfile root.pem -CRLfile crl.pem";
        assert!(
            accepts(&sandbox, &format!("{verify} good.pem")),
            "{algorithm}"
        );
        assert!(
            !accepts(&sandbox, &format!("{verify} bad.pem")),
            "{algorithm}"
        );
        let text = openssl(&sandbox, "crl -in crl.pem -noout -text");
        assert!(String::from_utf8(text).unwrap().contains("Key Compromise"));
    }
}

#[test]
fn openssl_accepts_our_requests_and_we_accept_theirs() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let store = Store::new(sandbox.path().join("store"));
    let issuer = authority(&store, CertAlgorithm::default());
    sandbox.write("root.pem", store.get("root").unwrap().chain);
    for &algorithm in CertAlgorithm::SIGNING {
        let key = generate_key(algorithm).unwrap();
        let wanted = template(&["a.example.org", "10.0.0.1"], Usage::Server);
        sandbox.write("ours.csr", issue::request(&wanted, &key).unwrap());
        assert!(
            accepts(&sandbox, "req -in ours.csr -verify -noout"),
            "{algorithm}"
        );
    }
    let kinds = [
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
        "RSA -pkeyopt rsa_keygen_bits:2048",
        "EC -pkeyopt ec_paramgen_curve:P-256",
        "EC -pkeyopt ec_paramgen_curve:P-384",
        "EC -pkeyopt ec_paramgen_curve:P-521",
        "ED25519",
    ];
    let digests = ["-sha256", "-sha384", "-sha512"];
    for (kind, digest) in kinds
        .iter()
        .flat_map(|kind| digests.map(|digest| (kind, digest)))
    {
        openssl(
            &sandbox,
            &format!("genpkey -algorithm {kind} -out their.key"),
        );
        openssl(
            &sandbox,
            &format!(
                "req -new -key their.key -subj /CN=Theirs {digest} \
                 -addext subjectAltName=DNS:b.example.org -out theirs.csr"
            ),
        );
        let text = std::fs::read(sandbox.path().join("theirs.csr")).unwrap();
        let request = inspect::read_request(&text).unwrap();
        let info = inspect::request(&request).unwrap();
        assert!(info.signature_valid, "{kind} {digest}");
        assert_eq!(info.names, ["b.example.org"]);
        let allowed = template(&["b.example.org"], Usage::Server);
        let certificate = issuer.issue_for_request(&allowed, &request);
        let certificate = certificate.unwrap_or_else(|error| panic!("{kind}: {error}"));
        sandbox.write("theirs.pem", certificate.chain);
        let verify = "verify -x509_strict -purpose sslserver -CAfile root.pem theirs.pem";
        assert!(accepts(&sandbox, verify), "{kind}");
        let from_key = openssl(&sandbox, "pkey -in their.key -pubout");
        assert_eq!(
            from_key,
            openssl(&sandbox, "x509 -in theirs.pem -noout -pubkey"),
            "{kind}"
        );
    }
}

/// Lets OpenSSL create a root, an intermediate and a server certificate.
fn openssl_chain(sandbox: &Sandbox, kind: &str) {
    sandbox.write(
        "ext",
        "[ca]\nbasicConstraints=critical,CA:true,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n\
         subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n\
         nameConstraints=critical,permitted;DNS:example.org\n\
         [leaf]\nbasicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\n\
         extendedKeyUsage=serverAuth\nsubjectAltName=DNS:www.example.org\n\
         [bad]\nbasicConstraints=critical,CA:false\nsubjectAltName=DNS:www.example.com\n",
    );
    for name in ["root", "mid", "leaf", "bad"] {
        openssl(
            sandbox,
            &format!("genpkey -algorithm {kind} -out {name}.key"),
        );
    }
    openssl(
        sandbox,
        "req -x509 -new -key root.key -subj /C=DE/O=Example/CN=Root -days 9 -out root.pem",
    );
    for (name, issuer) in [("mid", "root"), ("leaf", "mid"), ("bad", "mid")] {
        openssl(
            sandbox,
            &format!("req -new -key {name}.key -subj /CN={name} -out {name}.csr"),
        );
        let section = if name == "mid" { "ca" } else { name };
        openssl(
            sandbox,
            &format!(
                "x509 -req -in {name}.csr -CA {issuer}.pem -CAkey {issuer}.key -days 9 \
                 -extfile ext -extensions {section} -out {name}.pem"
            ),
        );
    }
}

#[test]
fn we_judge_chains_from_openssl_as_openssl_does() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    for kind in [
        "ML-DSA-65",
        "EC -pkeyopt ec_paramgen_curve:P-384",
        "RSA",
        "ED25519",
    ] {
        let sandbox = Sandbox::new();
        openssl_chain(&sandbox, kind);
        let read = |name: &str| {
            let text = std::fs::read(sandbox.path().join(name)).unwrap();
            inspect::read_certificates(&text).unwrap().swap_remove(0)
        };
        for (name, expected) in [
            ("leaf.pem", Outcome::Trusted),
            ("bad.pem", Outcome::Invalid),
        ] {
            let check = Check {
                chain: vec![read(name), read("mid.pem")],
                trusted: vec![read("root.pem")],
                time: now(),
                ..Check::default()
            };
            let report = check.run().unwrap();
            assert_eq!(report.outcome(), expected, "{kind} {report:?}");
            let theirs = format!("verify -CAfile root.pem -untrusted mid.pem {name}");
            assert_eq!(
                accepts(&sandbox, &theirs),
                expected == Outcome::Trusted,
                "{kind}"
            );
        }
    }
}

#[test]
fn we_import_keys_from_openssl_and_it_reads_ours() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let passphrase = SecretString::from("secret");
    for kind in ["ML-DSA-65", "EC -pkeyopt ec_paramgen_curve:P-256", "RSA"] {
        let sandbox = Sandbox::new();
        let store = Store::new(sandbox.path().join("store"));
        openssl(
            &sandbox,
            &format!("genpkey -algorithm {kind} -aes256 -pass pass:secret -out ca.key"),
        );
        openssl(
            &sandbox,
            "req -x509 -new -key ca.key -passin pass:secret -subj /C=DE/O=Example/CN=Root \
             -addext keyUsage=critical,keyCertSign,cRLSign -days 9 -out ca.pem",
        );
        let text = |name: &str| std::fs::read_to_string(sandbox.path().join(name)).unwrap();
        let key = manage::read_key(&text("ca.key"), Some(&passphrase)).unwrap();
        let certificates = inspect::read_certificates(text("ca.pem").as_bytes()).unwrap();
        manage::import(&store, "ca", certificates, Some(&key), Some(&passphrase)).unwrap();

        let issuer = manage::open_authority(&store, "ca", Some(&passphrase)).unwrap();
        let own = generate_key(CertAlgorithm::EcdsaP256).unwrap();
        let wanted = template(&["a.example.org"], Usage::Server);
        sandbox.write("cert.pem", issuer.issue(&wanted, &own).unwrap().chain);
        let verify = "verify -x509_strict -purpose sslserver -CAfile ca.pem cert.pem";
        assert!(accepts(&sandbox, verify), "{kind}");
        assert_eq!(
            openssl(
                &sandbox,
                "pkey -in store/ca/key.pem -passin pass:secret -pubout"
            ),
            openssl(&sandbox, "x509 -in ca.pem -noout -pubkey"),
            "{kind}"
        );
        assert!(!accepts(
            &sandbox,
            "pkey -in store/ca/key.pem -passin pass:wrong -noout"
        ));
    }
}

#[test]
fn we_read_revocation_lists_from_openssl() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let sandbox = Sandbox::new();
    openssl_chain(&sandbox, "ML-DSA-65");
    sandbox.write("index.txt", "");
    sandbox.write("crlnumber", "1F\n");
    sandbox.write(
        "ca.cnf",
        "[ca]\ndefault_ca=own\n[own]\ndatabase=index.txt\ncrlnumber=crlnumber\n\
         default_md=default\ndefault_crl_days=5\ncrl_extensions=crl\n\
         [crl]\nauthorityKeyIdentifier=keyid\n",
    );
    let own = "ca -config ca.cnf -cert mid.pem -keyfile mid.key";
    openssl(
        &sandbox,
        &format!("{own} -revoke leaf.pem -crl_reason superseded"),
    );
    openssl(&sandbox, &format!("{own} -gencrl -out crl.pem"));
    let text = std::fs::read(sandbox.path().join("crl.pem")).unwrap();
    let lists = inspect::read_revocation_lists(&text).unwrap();
    let info = inspect::revocation_list(&lists[0]).unwrap();
    assert_eq!(info.number.as_deref(), Some("31"));
    assert_eq!(info.revoked[0].reason, Reason::Superseded.label());
    let read = |name: &str| {
        let text = std::fs::read(sandbox.path().join(name)).unwrap();
        inspect::read_certificates(&text).unwrap().swap_remove(0)
    };
    let check = Check {
        chain: vec![read("leaf.pem"), read("mid.pem")],
        trusted: vec![read("root.pem")],
        lists,
        time: now(),
        ..Check::default()
    };
    let report = check.run().unwrap();
    assert!(
        matches!(report.links[0].problems[..], [Problem::Revoked(_)]),
        "{report:?}"
    );
}

#[test]
fn permission_for_sha1_does_not_cover_revocation_lists() {
    if !have_tools(&["openssl"]) {
        return;
    }
    let sandbox = Sandbox::new();
    openssl_chain(&sandbox, "EC -pkeyopt ec_paramgen_curve:P-256");
    sandbox.write("index.txt", "");
    sandbox.write(
        "ca.cnf",
        "[ca]\ndefault_ca=own\n[own]\ndatabase=index.txt\ndefault_crl_days=5\n",
    );
    let read = |name: &str| std::fs::read(sandbox.path().join(name)).unwrap();
    let certificate = |name| {
        inspect::read_certificates(&read(name))
            .unwrap()
            .swap_remove(0)
    };
    for (hash, expected) in [
        ("sha1", Revocation::Unknown),
        ("sha256", Revocation::NotListed),
    ] {
        openssl(
            &sandbox,
            &format!(
                "ca -config ca.cnf -cert mid.pem -keyfile mid.key -md {hash} -gencrl -out crl.pem"
            ),
        );
        let check = Check {
            chain: vec![certificate("leaf.pem"), certificate("mid.pem")],
            trusted: vec![certificate("root.pem")],
            lists: inspect::read_revocation_lists(&read("crl.pem")).unwrap(),
            time: now(),
            accepted: Weak::SHA1,
            ..Check::default()
        };
        assert_eq!(check.run().unwrap().links[0].revocation, expected, "{hash}");
    }
}

const SHORT: &str = "RSA -pkeyopt rsa_keygen_bits:1024";

#[test]
fn permission_for_short_rsa_keys_does_not_cover_revocation_lists() {
    if !have_tools(&["openssl"]) {
        return;
    }
    let sandbox = Sandbox::new();
    openssl_chain(&sandbox, SHORT);
    sandbox.write("index.txt", "");
    sandbox.write(
        "ca.cnf",
        "[ca]\ndefault_ca=own\n[own]\ndatabase=index.txt\ndefault_crl_days=5\n",
    );
    openssl(
        &sandbox,
        "ca -config ca.cnf -cert mid.pem -keyfile mid.key -md sha256 -gencrl -out crl.pem",
    );
    let read = |name: &str| std::fs::read(sandbox.path().join(name)).unwrap();
    let certificate = |name| {
        inspect::read_certificates(&read(name))
            .unwrap()
            .swap_remove(0)
    };
    let check = Check {
        chain: vec![certificate("leaf.pem"), certificate("mid.pem")],
        trusted: vec![certificate("root.pem")],
        lists: inspect::read_revocation_lists(&read("crl.pem")).unwrap(),
        time: now(),
        accepted: Weak::BOTH,
        ..Check::default()
    };
    let report = check.run().unwrap();
    assert_eq!(report.outcome(), Outcome::Trusted, "{report:?}");
    assert_eq!(report.links[0].revocation, Revocation::Unknown);
}

#[test]
fn weak_chains_count_only_if_the_user_accepts_all_reasons() {
    if !have_tools(&["openssl"]) {
        return;
    }
    // The hash functions are those of the leaf and of the authority above it.
    for (kind, hashes, expected) in [
        (
            "EC -pkeyopt ec_paramgen_curve:P-384",
            ["sha1", "sha256"],
            Some(Weak::SHA1),
        ),
        (
            "EC -pkeyopt ec_paramgen_curve:P-384",
            ["sha384", "sha1"],
            Some(Weak::SHA1),
        ),
        (SHORT, ["sha256", "sha512"], Some(Weak::SHORT_RSA)),
        (SHORT, ["sha1", "sha256"], Some(Weak::BOTH)),
        (SHORT, ["sha256", "sha1"], Some(Weak::BOTH)),
        (SHORT, ["md5", "sha256"], None),
        (
            "RSA -pkeyopt rsa_keygen_bits:768",
            ["sha256", "sha256"],
            None,
        ),
    ] {
        let sandbox = Sandbox::new();
        openssl_chain(&sandbox, kind);
        for (name, issuer, section, hash) in [
            ("mid", "root", "ca", hashes[1]),
            ("leaf", "mid", "leaf", hashes[0]),
        ] {
            openssl(
                &sandbox,
                &format!(
                    "x509 -req -in {name}.csr -CA {issuer}.pem -CAkey {issuer}.key -days 9 \
                     -{hash} -extfile ext -extensions {section} -out {name}.pem"
                ),
            );
        }
        let read = |name: &str| {
            let text = std::fs::read(sandbox.path().join(name)).unwrap();
            inspect::read_certificates(&text).unwrap().swap_remove(0)
        };
        let run = |leaf: Vec<u8>, accepted| {
            let check = Check {
                chain: vec![leaf, read("mid.pem")],
                trusted: vec![read("root.pem")],
                time: now(),
                accepted,
                ..Check::default()
            };
            check.run().unwrap()
        };
        for accepted in [Weak::NONE, Weak::SHA1, Weak::SHORT_RSA, Weak::BOTH] {
            let report = run(read("leaf.pem"), accepted);
            let label = format!("{kind} {hashes:?} {accepted:?}: {report:?}");
            if expected.is_some_and(|weak| weak.without(accepted).is_none()) {
                assert_eq!(report.outcome(), Outcome::Trusted, "{label}");
                assert!(!report.outdated.is_empty(), "{label}");
                assert_eq!(report.needs, Weak::NONE, "{label}");
            } else {
                assert_eq!(report.outcome(), Outcome::Invalid, "{label}");
                assert_eq!(report.needs, expected.unwrap_or_default(), "{label}");
            }
            // The last byte belongs to the signature.
            let mut changed = read("leaf.pem");
            *changed.last_mut().unwrap() ^= 1;
            let report = run(changed, accepted);
            assert_eq!(report.outcome(), Outcome::Invalid, "{label}");
            assert_eq!(report.needs, Weak::NONE, "{label}");
        }
    }
}

#[test]
fn authorities_with_short_rsa_keys_issue_nothing() {
    if !have_tools(&["openssl"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let store = Store::new(sandbox.path().join("store"));
    openssl(&sandbox, &format!("genpkey -algorithm {SHORT} -out ca.key"));
    openssl(
        &sandbox,
        "req -x509 -new -key ca.key -subj /CN=Root -addext keyUsage=critical,keyCertSign \
         -days 9 -out ca.pem",
    );
    let text = |name: &str| std::fs::read_to_string(sandbox.path().join(name)).unwrap();
    let key = manage::read_key(&text("ca.key"), None).unwrap();
    let certificates = inspect::read_certificates(text("ca.pem").as_bytes()).unwrap();
    manage::import(&store, "ca", certificates, Some(&key), None).unwrap();
    let error = manage::open_authority(&store, "ca", None).err().unwrap();
    assert!(error.to_string().contains("only 1024 bits"), "{error}");

    // Nobody gets a new certificate for such a key either.
    openssl(
        &sandbox,
        "req -new -key ca.key -subj /CN=Theirs -out theirs.csr",
    );
    let request = inspect::read_request(text("theirs.csr").as_bytes()).unwrap();
    let issuer = authority(&store, CertAlgorithm::default());
    let allowed = template(&["b.example.org"], Usage::Server);
    let error = issuer.issue_for_request(&allowed, &request).unwrap_err();
    assert!(error.to_string().contains("only 1024 bits"), "{error}");
}

#[test]
fn we_import_keys_in_the_older_formats_of_openssl() {
    if !have_tools(&["openssl"]) {
        return;
    }
    let passphrase = SecretString::from("secret");
    let wrong = SecretString::from("guess");
    for kind in [
        "RSA -pkeyopt rsa_keygen_bits:2048",
        "EC -pkeyopt ec_paramgen_curve:P-256",
        "EC -pkeyopt ec_paramgen_curve:P-384",
    ] {
        for form in [
            "pkey -traditional",
            "pkey -traditional -aes256 -passout pass:secret",
            "pkey -traditional -des3 -passout pass:secret",
            "pkcs8 -topk8 -v1 PBE-SHA1-3DES -passout pass:secret",
            "pkcs8 -topk8 -v2 des3 -passout pass:secret",
        ] {
            let sandbox = Sandbox::new();
            openssl(&sandbox, &format!("genpkey -algorithm {kind} -out new.key"));
            openssl(&sandbox, &format!("{form} -in new.key -out old.key"));
            openssl(
                &sandbox,
                "req -x509 -new -key old.key -passin pass:secret -subj /CN=Root \
                 -addext keyUsage=critical,keyCertSign -days 9 -out ca.pem",
            );
            let text = |name: &str| std::fs::read_to_string(sandbox.path().join(name)).unwrap();
            let old = text("old.key");
            if form.contains("secret") {
                assert!(manage::read_key(&old, None).is_err(), "{form}");
                assert!(manage::read_key(&old, Some(&wrong)).is_err(), "{form}");
            }
            let key = manage::read_key(&old, Some(&passphrase)).unwrap();
            let store = Store::new(sandbox.path().join("store"));
            let certificates = inspect::read_certificates(text("ca.pem").as_bytes()).unwrap();
            manage::import(&store, "ca", certificates, Some(&key), Some(&passphrase)).unwrap();
            let issuer = manage::open_authority(&store, "ca", Some(&passphrase)).unwrap();
            let own = generate_key(CertAlgorithm::EcdsaP256).unwrap();
            let wanted = template(&["a.example.org"], Usage::Server);
            sandbox.write("cert.pem", issuer.issue(&wanted, &own).unwrap().chain);
            assert!(
                accepts(&sandbox, "verify -CAfile ca.pem cert.pem"),
                "{kind} {form}"
            );
            // Nothing is ever stored in the old form.
            let is_weak = km_x509::store::describe_key(&text("store/ca/key.pem")).unwrap();
            assert!(is_weak.encrypted && !is_weak.weak, "{kind} {form}");
        }
    }
}

#[test]
fn a_key_that_another_program_stored_in_an_old_format_still_works() {
    if !have_tools(&["openssl"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let store = Store::new(sandbox.path().join("store"));
    authority(&store, CertAlgorithm::EcdsaP256);
    openssl(
        &sandbox,
        "pkey -in store/root/key.pem -traditional -des3 -passout pass:secret -out old.key",
    );
    std::fs::rename(
        sandbox.path().join("old.key"),
        sandbox.path().join("store/root/key.pem"),
    )
    .unwrap();
    assert_eq!(
        store.get("root").unwrap().private,
        km_x509::store::PrivatePart::Encrypted
    );
    let passphrase = SecretString::from("secret");
    manage::open_authority(&store, "root", Some(&passphrase)).unwrap();
}
