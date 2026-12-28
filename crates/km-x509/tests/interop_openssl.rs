//! Checks our certificates against OpenSSL.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_core::algorithm::CertAlgorithm;
use km_testkit::{Sandbox, have_tools};
use km_x509::ca::{create_intermediate, create_root, issue_server};

const NAME: &str = "www.example.org";

/// Writes a root, an intermediate and a server certificate.
fn write_chain(sandbox: &Sandbox, algorithm: CertAlgorithm) {
    let root = create_root(algorithm, "Test root").unwrap();
    let intermediate = create_intermediate(&root, algorithm, "Test issuer").unwrap();
    let (server, key) = issue_server(&intermediate, algorithm, &[NAME.to_owned()]).unwrap();
    sandbox.write("root.pem", root.pem());
    sandbox.write("intermediate.pem", intermediate.pem());
    sandbox.write("server.pem", server.pem());
    sandbox.write("server.key", key.serialize_pem());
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
    if !have_tools(&["openssl"]) {
        return;
    }
    for &algorithm in CertAlgorithm::ALL {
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
    let other = create_root(CertAlgorithm::default(), "Test root").unwrap();
    sandbox.write("root.pem", other.pem());
    assert!(!verify(&sandbox, NAME));
}

#[test]
fn openssl_finds_the_private_key_that_belongs_to_the_certificate() {
    if !have_tools(&["openssl"]) {
        return;
    }
    for &algorithm in CertAlgorithm::ALL {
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
