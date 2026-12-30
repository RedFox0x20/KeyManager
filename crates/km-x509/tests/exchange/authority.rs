//! A small certificate authority made with OpenSSL.

use km_testkit::Sandbox;
use km_x509::chain::Certificate;
use km_x509::cms::Signer;
use km_x509::trust::Trusted;
use std::time::{SystemTime, UNIX_EPOCH};

/// The current time in seconds since 1970.
pub fn now() -> u64 {
    let time = SystemTime::now().duration_since(UNIX_EPOCH);
    time.unwrap().as_secs()
}

pub const SIGNING: &str = "keyUsage=critical,digitalSignature
subjectKeyIdentifier=hash
extendedKeyUsage=emailProtection
subjectAltName=email:alice@example.org
";
pub const ENCRYPTION: &str = "keyUsage=critical,keyEncipherment,keyAgreement
subjectKeyIdentifier=hash
";
pub const TIMESTAMP: &str = "keyUsage=critical,digitalSignature
extendedKeyUsage=critical,timeStamping
";

/// Files of the authority are `root.pem` and `root.key`; those of others are
/// named like the certificate.
pub struct Authority {
    pub sandbox: Sandbox,
}

impl Authority {
    pub fn new() -> Self {
        let authority = Self {
            sandbox: Sandbox::new(),
        };
        authority.make_root("root");
        authority
    }

    pub fn make_root(&self, name: &str) {
        self.make_key(name, "P-256");
        self.openssl(&format!(
            "req -x509 -new -key {name}.key -subj /CN={name} -not_before 20190101000000Z \
             -not_after 20490101000000Z -out {name}.pem \
             -addext keyUsage=critical,keyCertSign,cRLSign"
        ));
    }

    /// Runs OpenSSL, which must succeed. Arguments cannot contain spaces.
    pub fn openssl(&self, args: &str) -> Vec<u8> {
        let args: Vec<_> = args.split_whitespace().collect();
        self.sandbox.run_ok("openssl", &args, b"")
    }

    /// Whether OpenSSL succeeds.
    pub fn accepts(&self, args: &str) -> bool {
        let args: Vec<_> = args.split_whitespace().collect();
        self.sandbox.run("openssl", &args, b"").status.success()
    }

    fn make_key(&self, name: &str, algorithm: &str) {
        let algorithm = match algorithm {
            "P-256" | "P-384" => format!("EC -pkeyopt ec_paramgen_curve:{algorithm}"),
            "RSA" => "RSA -pkeyopt rsa_keygen_bits:2048".to_owned(),
            other => other.to_owned(),
        };
        self.openssl(&format!("genpkey -algorithm {algorithm} -out {name}.key"));
    }

    /// Makes a key and a certificate that is valid now.
    pub fn issue(&self, name: &str, algorithm: &str, extensions: &str) {
        self.make_key(name, algorithm);
        self.certify(name, "root", extensions, "-days 30");
    }

    /// Makes a certificate for a key that exists.
    pub fn certify(&self, name: &str, issuer: &str, extensions: &str, validity: &str) {
        self.sandbox.write("extensions", extensions);
        self.openssl(&format!("pkey -in {name}.key -pubout -out {name}.pub"));
        self.openssl(&format!(
            "x509 -new -force_pubkey {name}.pub -subj /CN={name} -CA {issuer}.pem \
             -CAkey {issuer}.key {validity} -extfile extensions -out new.pem"
        ));
        // OpenSSL 4 empties the output before it reads the issuer, which can be
        // the same file.
        let path = |file: &str| self.sandbox.path().join(file);
        std::fs::rename(path("new.pem"), path(&format!("{name}.pem"))).unwrap();
    }

    pub fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.sandbox.path().join(name)).unwrap()
    }

    pub fn certificate(&self, name: &str) -> Certificate {
        let text = self.read(&format!("{name}.pem"));
        Certificate::read_all(&text).unwrap().remove(0)
    }

    /// Trusts `root.pem`, and knows nothing about revocation.
    pub fn trusted(&self) -> Trusted {
        Trusted {
            authorities: vec![self.certificate("root")],
            ..Trusted::default()
        }
    }

    /// The private key in PKCS#8 format.
    pub fn key(&self, name: &str) -> Vec<u8> {
        self.openssl(&format!(
            "pkcs8 -topk8 -nocrypt -in {name}.key -outform DER"
        ))
    }

    pub fn signer(&self, name: &str) -> Signer {
        let chain = String::from_utf8(self.read(&format!("{name}.pem"))).unwrap();
        Signer::new(&chain, &self.key(name)).unwrap()
    }
}
