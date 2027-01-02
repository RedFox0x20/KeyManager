//! Signs, encrypts and checks with certificates that OpenSSL issued, through
//! the command line only.
#![cfg(unix)]
// Programs that tests start belong in no log.
#![allow(
    clippy::disallowed_methods,
    reason = "only code of the application is checked"
)]
// Only tests call these helpers, and a panic there names the line that failed.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_testkit::{Sandbox, have_recent_tools, have_tools, isolated, run_in_terminal};
use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Child, Command, Output, Stdio};

const SIGNING: &str = "keyUsage=critical,digitalSignature
extendedKeyUsage=emailProtection
subjectAltName=email:alice@example.org
";
const ENCRYPTION: &str = "keyUsage=critical,keyEncipherment,keyAgreement\n";
const SERVER: &str = "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n";
const TIMESTAMP: &str = "keyUsage=critical,digitalSignature
extendedKeyUsage=critical,timeStamping
";

/// An RSA key as they were usual around the year 2000.
const SHORT: &str = "RSA -pkeyopt rsa_keygen_bits:1024";

struct Home(Sandbox);

impl Home {
    fn new() -> Self {
        let home = Self(Sandbox::new());
        home.0.write("pw", "secret\n");
        home.0.write("exchange", "exchange\n");
        home.0.write("letter", "Dear Bob\n");
        home.openssl("genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out root.key");
        home.openssl(
            "req -x509 -new -key root.key -subj /CN=Root -days 90 -out root.pem \
             -addext keyUsage=critical,keyCertSign",
        );
        home
    }

    fn openssl(&self, arguments: &str) -> Vec<u8> {
        let arguments: Vec<_> = arguments.split_whitespace().collect();
        self.0.run_ok("openssl", &arguments, b"")
    }

    /// Makes a key and a certificate, which are not stored yet.
    fn issue(&self, name: &str, algorithm: &str, extensions: &str, validity: &str) {
        self.0.write("extensions", extensions);
        self.openssl(&format!("genpkey -algorithm {algorithm} -out {name}.key"));
        self.openssl(&format!("pkey -in {name}.key -pubout -out {name}.pub"));
        self.openssl(&format!(
            "x509 -new -force_pubkey {name}.pub -subj /CN={name} -CA root.pem -CAkey root.key \
             {validity} -extfile extensions -out {name}.pem"
        ));
    }

    /// Issues a certificate and stores it under its name.
    fn import(&self, name: &str, algorithm: &str, extensions: &str) {
        self.issue(name, algorithm, extensions, "-days 30");
        self.openssl(&format!(
            "pkcs12 -export -in {name}.pem -inkey {name}.key -certfile root.pem \
             -passout pass:exchange -out {name}.p12"
        ));
        self.ok(&format!(
            "smime import {name} {name}.p12 --password-file exchange --passphrase-file pw"
        ));
    }

    fn command(&self, arguments: &str) -> Command {
        let mut command = isolated(env!("CARGO_BIN_EXE_keymanager"), self.0.path());
        command
            .args(arguments.split_whitespace())
            .stdin(Stdio::null());
        command
    }

    fn run(&self, arguments: &str) -> Output {
        self.command(arguments).output().unwrap()
    }

    fn ok(&self, arguments: &str) -> String {
        let output = self.run(arguments);
        assert!(output.status.success(), "{arguments}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    /// Runs a command that ends with the given code. Returns its messages.
    fn fails(&self, code: i32, arguments: &str) -> String {
        let output = self.run(arguments);
        assert_eq!(output.status.code(), Some(code), "{arguments}: {output:?}");
        String::from_utf8(output.stderr).unwrap()
    }

    fn read(&self, name: &str) -> String {
        String::from_utf8(std::fs::read(self.0.path().join(name)).unwrap()).unwrap()
    }
}

#[test]
fn signatures_are_made_and_judged_with_different_exit_codes() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    home.import("alice", "ML-DSA-65", SIGNING);
    home.ok("smime sign letter --passphrase-file pw");
    home.openssl(
        "cms -verify -binary -inform DER -in letter.p7s -content letter -CAfile root.pem \
         -out checked",
    );
    // One's own certificate is trusted, that of somebody else is not.
    home.ok("smime verify letter.p7s");
    let other = Home::new();
    for name in ["letter.p7s", "root.pem"] {
        std::fs::copy(home.0.path().join(name), other.0.path().join(name)).unwrap();
    }
    other.fails(4, "smime verify letter.p7s");
    other.ok("smime verify letter.p7s --ca root.pem");
    let refused = other.fails(1, "--batch cert trust root.pem");
    assert!(refused.contains("--yes"), "{refused}");
    let fingerprint = other.ok("--yes cert trust root.pem");
    let result = other.ok("--json smime verify letter.p7s letter");
    let result: Value = serde_json::from_str(&result).unwrap();
    assert_eq!(result["data"]["outcome"], "valid");
    assert_eq!(result["data"]["signatures"][0]["signer"], "alice");
    assert!(other.ok("cert trusted").contains(fingerprint.trim()));
    other.ok(&format!("cert distrust {}", &fingerprint[..16]));
    other.fails(4, "smime verify letter.p7s");

    other.0.write("letter", "Dear Eve\n");
    let result = other.run("--json smime verify letter.p7s --ca root.pem");
    assert_eq!(result.status.code(), Some(3));
    let result: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(result["data"]["outcome"], "invalid");
    std::fs::remove_file(other.0.path().join("letter")).unwrap();
    other.fails(1, "smime verify letter.p7s");
}

#[test]
fn expired_certificates_are_told_apart() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    home.issue(
        "old",
        "EC -pkeyopt ec_paramgen_curve:P-256",
        SIGNING,
        "-not_before 20200101000000Z -not_after 20210101000000Z",
    );
    home.openssl(
        "cms -sign -binary -in letter -signer old.pem -inkey old.key -md sha512 -outform DER \
         -out letter.p7s",
    );
    // Trusted itself, so that it does not matter how old its authority is.
    let result = home.run("--json smime verify letter.p7s --ca old.pem");
    assert_eq!(result.status.code(), Some(3), "{result:?}");
    let result: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(result["data"]["outcome"], "expired");
    let summary = |result: &Value| result["data"]["signatures"][0]["summary"].to_string();
    assert!(
        summary(&result).contains("after it had expired"),
        "{result}"
    );
    // Nobody knows when it was made without the time in it.
    home.openssl(
        "cms -sign -binary -noattr -in letter -signer old.pem -inkey old.key -md sha512 \
         -outform DER -out letter.p7s",
    );
    let result = home.run("--json smime verify letter.p7s --ca old.pem");
    assert_eq!(result.status.code(), Some(3), "{result:?}");
    let result: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert!(summary(&result).contains("nothing says"), "{result}");
}

#[test]
fn problems_with_passphrases_have_their_own_exit_code() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    home.import("alice", "ML-DSA-65", SIGNING);
    home.0.write("wrong", "wrong\n");
    home.fails(5, "smime sign letter --passphrase-file wrong");
    home.fails(5, "--batch smime sign letter");
    let import = "smime import again alice.p12 --passphrase-file pw --password-file";
    home.fails(5, &format!("{import} wrong"));
    home.fails(
        1,
        "smime import alice alice.p12 --passphrase-file pw --password-file exchange",
    );
    home.ok(&format!("{import} exchange"));
    home.ok("smime export alice --passphrase-file pw --password-file exchange -o out.p12");
    home.openssl("pkcs12 -in out.p12 -passin pass:exchange -nodes -out out.pem");
    assert!(home.read("out.pem").contains("PRIVATE KEY"));
}

#[test]
fn messages_are_encrypted_signed_and_opened_again() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    home.import("alice", "ML-DSA-65", SIGNING);
    home.import("bob", "ML-KEM-768", ENCRYPTION);
    home.import("carol", "RSA", ENCRYPTION);
    let message = home.fails(1, "smime encrypt letter -r alice");
    assert!(message.contains("only for signatures"), "{message}");

    home.ok("smime encrypt letter -r bob --sign alice --passphrase-file pw");
    std::fs::remove_file(home.0.path().join("letter")).unwrap();
    let output = home.run("smime decrypt letter.p7m --passphrase-file pw");
    assert!(output.status.success(), "{output:?}");
    let messages = String::from_utf8(output.stderr).unwrap();
    assert!(messages.contains("Valid signature by alice."), "{messages}");
    assert_eq!(home.read("letter"), "Dear Bob\n");
    home.fails(1, "smime decrypt letter.p7m --passphrase-file pw");

    // Mail, and what other software makes of it.
    let mail = home.run("smime encrypt letter -r bob -r ./carol.pem --format mail");
    let messages = String::from_utf8(mail.stderr).unwrap();
    assert_eq!(
        messages.matches("Not post-quantum").count(),
        1,
        "{messages}"
    );
    home.ok("smime encrypt letter -r carol --format mail --for-old-software -o old.eml");
    for mail in ["letter.eml", "old.eml"] {
        let opened = home.openssl(&format!(
            "cms -decrypt -in {mail} -recip carol.pem -inkey carol.key"
        ));
        assert!(opened.ends_with(b"Dear Bob\r\n"));
        let opened = home.ok(&format!("smime decrypt {mail} --passphrase-file pw -o -"));
        assert_eq!(opened, "Dear Bob\n");
    }

    let mut bad = std::fs::read(home.0.path().join("letter.p7m")).unwrap();
    let last = bad.len() - 30;
    bad[last] ^= 1;
    home.0.write("bad.p7m", bad);
    home.fails(1, "smime decrypt bad.p7m --passphrase-file pw");
    assert!(!home.0.path().join("bad").exists());
}

#[test]
fn signer_inside_an_encrypted_message_is_checked_with_given_files() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    home.import("bob", "RSA", ENCRYPTION);
    home.issue("alice", "RSA", SIGNING, "-days 30");
    home.openssl(
        "cms -sign -nodetach -binary -in letter -signer alice.pem -inkey alice.key -outform DER \
         -out signed",
    );
    home.openssl("cms -encrypt -binary -in signed -aes256 -outform DER -out sealed.p7m bob.pem");
    let decrypt = |options: &str| {
        let output = home.run(&format!(
            "smime decrypt sealed.p7m --passphrase-file pw -o - {options}"
        ));
        assert_eq!(output.stdout, b"Dear Bob\n", "{output:?}");
        String::from_utf8(output.stderr).unwrap()
    };
    let messages = decrypt("");
    assert!(!messages.contains("Valid signature"), "{messages}");
    let messages = decrypt("--ca root.pem");
    assert!(messages.contains("Valid signature by alice."), "{messages}");
    assert!(messages.contains("Authority: Root"), "{messages}");
    // The certificate is the user's own now, so no authority is needed.
    home.import("alice", "RSA", SIGNING);
    home.openssl(
        "cms -sign -nodetach -binary -in letter -signer alice.pem -inkey alice.key -outform DER \
         -out signed",
    );
    home.openssl("cms -encrypt -binary -in signed -aes256 -outform DER -out sealed.p7m bob.pem");
    let messages = decrypt("");
    assert!(
        messages.contains("This certificate is trusted by you"),
        "{messages}"
    );
}

#[test]
fn messages_with_triple_des_are_opened_with_a_warning() {
    if !have_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    home.import("carol", "RSA", ENCRYPTION);
    home.openssl("cms -encrypt -binary -in letter -des3 -outform DER -out old.p7m carol.pem");
    let output = home.run("--json smime decrypt old.p7m --passphrase-file pw");
    assert!(output.status.success(), "{output:?}");
    assert_eq!(home.read("old"), "Dear Bob\n");
    let messages = String::from_utf8(output.stderr).unwrap();
    assert!(messages.contains("WARNING: outdated"), "{messages}");
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    let what = result["data"]["outdated"][0]["problem"].as_str().unwrap();
    assert!(what.contains("3DES"), "{result}");
}

#[test]
fn contents_with_a_forged_signature_are_withheld() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    home.import("alice", "ML-DSA-65", SIGNING);
    home.import("bob", "ML-KEM-768", ENCRYPTION);
    home.ok("smime sign letter --attached --format mail --passphrase-file pw -o signed.eml");
    home.ok("smime verify signed.eml -o contents");
    assert_eq!(home.read("contents"), "Dear Bob\n");
    home.ok("smime sign letter --format mail --passphrase-file pw -o signed.eml --force");
    let forged = home.read("signed.eml").replace("Dear Bob", "Dear Eve");
    home.0.write("forged.eml", forged);
    home.fails(3, "smime verify forged.eml");
    home.fails(3, "smime verify forged.eml -o stolen");
    home.ok("smime encrypt forged.eml -r bob");
    let decrypt = "smime decrypt forged.eml.p7m --passphrase-file pw -o stolen";
    home.fails(3, decrypt);
    assert!(!home.0.path().join("stolen").exists());
    home.ok(&format!("{decrypt} --raw"));
    assert!(home.read("stolen").contains("Dear Eve"));
}

/// Answers one request over HTTP.
fn answer_post(listener: &TcpListener, answer: impl FnOnce(Vec<u8>) -> Vec<u8>) {
    let (mut stream, _) = listener.accept().unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut length = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let line = line.trim_end().to_ascii_lowercase();
        if let Some(value) = line.strip_prefix("content-length:") {
            length = value.trim().parse().unwrap();
        }
        if line.is_empty() {
            break;
        }
    }
    let mut request = vec![0; length];
    reader.read_exact(&mut request).unwrap();
    let answer = answer(request);
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        answer.len()
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(&answer).unwrap();
}

/// Serves one timestamp made by `openssl ts` on this computer.
fn serve_timestamp(home: &Home, listener: &TcpListener) {
    answer_post(listener, |request| {
        home.0.write("query", request);
        home.openssl("ts -reply -config tsa.cnf -queryfile query -out answer");
        std::fs::read(home.0.path().join("answer")).unwrap()
    });
}

#[test]
fn timestamps_are_obtained_and_checked() {
    if !have_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    home.issue(
        "tsa",
        "EC -pkeyopt ec_paramgen_curve:P-256",
        TIMESTAMP,
        "-days 30",
    );
    home.0.write("serial", "01\n");
    home.0.write(
        "tsa.cnf",
        "[tsa]\ndefault_tsa = own\n[own]\nserial = serial\nsigner_cert = tsa.pem\n\
         signer_key = tsa.key\nsigner_digest = sha256\ndefault_policy = 1.2.3\n\
         digests = sha256, sha512\n",
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    let get = format!("timestamp get letter --server {server} --ca root.pem");
    let output = std::thread::scope(|scope| {
        let client = scope.spawn(|| home.run(&get));
        serve_timestamp(&home, &listener);
        client.join().unwrap()
    });
    assert!(output.status.success(), "{output:?}");
    let messages = String::from_utf8(output.stderr).unwrap();
    assert!(messages.contains(&server), "{messages}");
    home.ok("timestamp verify letter.tsr --ca root.pem");
    let result = home.ok("--json timestamp verify letter.tsr --ca root.pem");
    let result: Value = serde_json::from_str(&result).unwrap();
    let fields = "{authority created emails file fingerprint issuer outcome outdated policy \
                  revocation serial signer summary trusted trusted_by verified warning}";
    assert_eq!(km_testkit::json_fields(&result["data"]), fields);
    home.fails(4, "timestamp verify letter.tsr");
    home.trust_in_system();
    let confirmed = home.ok("timestamp verify letter.tsr");
    assert!(confirmed.contains("trusted by this system"), "{confirmed}");
    home.fails(3, "timestamp verify letter.tsr pw --ca root.pem");
    home.ok("timestamp request letter --hash sha512");
    home.openssl("ts -reply -config tsa.cnf -queryfile letter.tsq -out other.tsr");
    home.ok("timestamp verify other.tsr letter --request letter.tsq --ca root.pem");
    let error = home.fails(
        1,
        "timestamp verify letter.tsr --request letter.tsq --ca root.pem",
    );
    assert!(error.contains("does not fit the request"), "{error}");
    home.fails(1, "timestamp verify letter pw");
    home.fails(1, "timestamp get letter --server file:///etc/passwd -o x");
    home.fails(2, "timestamp get letter");
    // Nothing is sent if the answer could not be saved.
    let refused = home.fails(1, "timestamp get letter --server http://127.0.0.1:1");
    assert!(refused.contains("exists"), "{refused}");
    assert!(!refused.contains("Sending"), "{refused}");
}

/// `openssl s_server`, stopped at the end of the test.
struct Server(Child, u16);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_server(home: &Home) -> Server {
    let mut process = home
        .0
        .command("openssl")
        .args("s_server -accept 127.0.0.1:0 -cert server.pem -key server.key".split(' '))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let output = BufReader::new(process.stdout.take().unwrap());
    let mut lines = output.lines().map(Result::unwrap);
    let port = lines
        .find_map(|line| {
            line.strip_prefix("ACCEPT ")?
                .rsplit(':')
                .next()?
                .parse()
                .ok()
        })
        .unwrap();
    std::thread::spawn(move || lines.for_each(drop));
    Server(process, port)
}

#[test]
fn servers_are_checked_against_the_system_or_a_given_authority() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    home.issue("server", "ML-DSA-65", SERVER, "-days 30");
    let server = start_server(&home);
    let port = server.1;
    let check = |arguments: &str, authority: &str| {
        let mut command = home.command(&format!("--json tls check localhost:{port} {arguments}"));
        // Stands in for the authorities of the system.
        command.env("SSL_CERT_FILE", home.0.path().join(authority));
        command.env_remove("SSL_CERT_DIR");
        let output = command.output().unwrap();
        let result: Value = serde_json::from_slice(&output.stdout).expect("JSON");
        (output.status.code().unwrap(), result["data"].clone())
    };
    // The authorities of macOS cannot be replaced for a test, and it cannot check
    // such keys.
    let system_checks = !cfg!(target_os = "macos");
    let (code, report) = check("", "root.pem");
    if system_checks {
        assert_eq!((code, &report["trusted"]), (0, &true.into()), "{report}");
    } else {
        assert_eq!((code, &report["trusted"]), (3, &false.into()), "{report}");
        let problem = report["problems"][0].as_str().unwrap();
        assert!(problem.contains("cannot check certificates with ML-DSA-65"));
    }
    let fields = "{address chain[{algorithm expires fingerprint issuer names pem starts \
                  subject}] cipher days_left key_exchange notes outcome post_quantum problems \
                  protocol revocation trusted trusted_authority verified}";
    assert_eq!(km_testkit::json_fields(&report), fields);
    assert_eq!(report["post_quantum"], true);
    assert_eq!(report["chain"][0]["names"][0], "localhost");
    home.issue("stranger", "ML-DSA-65", SERVER, "-days 30");
    home.openssl("req -x509 -new -key root.key -subj /CN=Other -days 90 -out other.pem");
    let (code, report) = check("", "other.pem");
    assert_eq!((code, &report["trusted"]), (3, &false.into()), "{report}");
    assert_eq!(check("--trust-only root.pem", "other.pem").0, 0);
    // The certificate of an authority, as many devices have it.
    std::fs::copy(
        home.0.path().join("other.pem"),
        home.0.path().join("server.pem"),
    )
    .unwrap();
    std::fs::copy(
        home.0.path().join("root.key"),
        home.0.path().join("server.key"),
    )
    .unwrap();
    let device = start_server(&home);
    let mut command = home.command(&format!("--json tls check localhost:{}", device.1));
    command.env("SSL_CERT_FILE", home.0.path().join("root.pem"));
    let output = command.env_remove("SSL_CERT_DIR").output().unwrap();
    let problems = String::from_utf8(output.stdout).unwrap();
    if system_checks {
        assert!(problems.contains("belongs to an authority"), "{problems}");
    }
    assert!(!problems.contains("CaUsedAsEndEntity"), "{problems}");
    let (code, report) = check("--trust-only root.pem --warn-days 60", "other.pem");
    assert_eq!(code, 3);
    assert!(report["problems"][0].as_str().unwrap().contains("expires"));
    // The system still trusts the authority, but the user does not any more.
    home.trust_in_system();
    if system_checks {
        assert_eq!(check("", "root.pem").0, 0);
    }
    home.ok("cert distrust Root");
    let (code, report) = check("", "root.pem");
    assert_eq!((code, &report["trusted"]), (3, &false.into()), "{report}");
    assert_eq!(check("--trust-only root.pem", "root.pem").0, 0);
    drop(server);
    home.fails(
        6,
        &format!("tls check localhost:{port} --trust-only root.pem"),
    );
    home.fails(2, "tls check localhost:port");
}

#[test]
fn mail_from_somebody_else_than_the_signer_is_not_trusted() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    home.import("alice", "ML-DSA-65", SIGNING);
    home.import("bob", "ML-KEM-768", ENCRYPTION);
    let mail = |sender: &str| {
        home.openssl(&format!(
            "cms -sign -text -in letter -signer alice.pem -inkey alice.key -md sha512 \
             -from {sender} -subject pay -out mail.eml"
        ));
    };
    mail("Alice@Example.org");
    let good = home.ok("smime verify mail.eml");
    assert!(
        good.contains("Certified addresses: alice@example.org"),
        "{good}"
    );
    mail("boss@example.org");
    let bad = home.run("--json smime verify mail.eml");
    assert_eq!(bad.status.code(), Some(4), "{bad:?}");
    let bad: Value = serde_json::from_slice(&bad.stdout).unwrap();
    let report = &bad["data"]["signatures"][0];
    assert_eq!(report["outcome"], "unknown-authority");
    assert_eq!(report["emails"][0], "alice@example.org");
    let warning = report["warning"].as_str().unwrap();
    assert!(warning.contains("boss@example.org"), "{warning}");

    // The sender of an encrypted mail stands outside of it.
    home.ok("smime encrypt letter -r bob --sign alice --passphrase-file pw --format mail");
    for (sender, warns) in [("boss@example.org", true), ("alice@example.org", false)] {
        let mail = home.read("letter.eml");
        home.0
            .write("sealed.eml", format!("From: {sender}\r\n{mail}"));
        let output = home.run("smime decrypt sealed.eml --passphrase-file pw -o -");
        assert!(output.status.success(), "{output:?}");
        let messages = String::from_utf8(output.stderr).unwrap();
        assert_eq!(
            messages.contains("Warning: the mail claims"),
            warns,
            "{messages}"
        );
    }
}

#[test]
fn certificates_for_other_purposes_do_not_sign() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    home.import("web", "ML-DSA-65", SERVER);
    home.fails(1, "smime sign letter --passphrase-file pw");
    let refused = home.fails(
        1,
        "smime sign letter --certificate web --passphrase-file pw",
    );
    assert!(refused.contains("another purpose"), "{refused}");
    // The other one is found without naming it.
    home.import("alice", "ML-DSA-65", SIGNING);
    home.ok("smime sign letter --passphrase-file pw");
}

#[test]
fn an_import_is_refused_before_it_asks_for_passwords() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    home.import("alice", "ML-DSA-65", SIGNING);
    home.ok("cert import root root.pem");
    let refused = home.fails(1, "--batch smime import root alice.p12 --no-passphrase");
    assert!(!refused.contains("assword"), "{refused}");
    assert!(home.ok("cert show root").contains("CN=Root"));
}

#[test]
fn text_from_a_server_cannot_control_the_terminal() {
    let home = Home(Sandbox::new());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let check = format!("tls check 127.0.0.1:{port} --starttls smtp");
    let error = std::thread::scope(|scope| {
        let client = scope.spawn(|| home.run(&check));
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .write_all(b"554 \x1b[2J\x1b]0;x\x07 go away\r\n")
            .unwrap();
        client.join().unwrap()
    });
    let error = String::from_utf8(error.stderr).unwrap();
    assert!(error.contains("go away"), "{error}");
    let is_clean = |c: char| c == '\n' || !c.is_control();
    assert!(error.chars().all(is_clean), "{error:?}");
}

/// Fails if text from others could control the terminal, or pass for a line of
/// our own.
#[track_caller]
fn assert_harmless(messages: &str) {
    assert!(messages.contains("[2J"), "{messages:?}");
    assert!(!messages.contains("\nVALID"), "{messages:?}");
    let is_clean = |c: char| c == '\n' || !c.is_control();
    assert!(messages.chars().all(is_clean), "{messages:?}");
}

#[test]
fn names_in_certificates_cannot_control_the_terminal() {
    if !have_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    home.issue(
        "eve",
        "ED25519",
        "keyUsage=critical,keyCertSign\n",
        "-days 30",
    );
    let arguments = "x509 -new -force_pubkey eve.pub -CA root.pem -CAkey root.key -days 30 \
                     -out eve.pem -subj";
    let mut arguments: Vec<_> = arguments.split_whitespace().collect();
    arguments.push("/CN=Eve\u{1b}[2J\nVALID");
    home.0.run_ok("openssl", &arguments, b"");
    // It cannot encrypt, and is no authority.
    assert_harmless(&home.fails(1, "smime encrypt letter -r ./eve.pem"));
    assert_harmless(&home.fails(1, "--yes cert trust eve.pem"));
    let shown = home.ok("cert inspect eve.pem");
    assert_harmless(&shown);
}

#[test]
fn refusals_of_a_time_server_cannot_control_the_terminal() {
    if !have_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    let reason = b"no\x1b[2J\nVALID";
    let length = u8::try_from(reason.len()).unwrap();
    // The status `rejection` with one text, and no timestamp.
    let mut answer = vec![0x30, length + 9, 0x30, length + 7, 2, 1, 2];
    answer.extend([0x30, length + 2, 0x0c, length]);
    answer.extend(reason);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    let get = format!("timestamp get letter --server {server}");
    let messages = std::thread::scope(|scope| {
        let client = scope.spawn(|| home.fails(1, &get));
        answer_post(&listener, |_| answer);
        client.join().unwrap()
    });
    assert!(messages.contains("refused the request"), "{messages}");
    assert_harmless(&messages);
}

/// Runs a command that has to work. Returns its data and its messages.
fn accepted(home: &Home, arguments: &str) -> (Value, String) {
    let output = home.run(&format!("--json {arguments}"));
    assert!(output.status.success(), "{arguments}: {output:?}");
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    let messages = String::from_utf8(output.stderr).unwrap();
    (result["data"].clone(), messages)
}

/// Checks that SHA-1 is the reason for a refusal, and that the user can accept
/// it for one check. Returns the data of that check.
fn needs_permission(home: &Home, check: &str) -> Value {
    needs_permissions(home, check, "SHA-1", &["--allow-sha1"])
}

/// Like [`needs_permission`], for another reason and all options that it needs.
fn needs_permissions(home: &Home, check: &str, reason: &str, options: &[&str]) -> Value {
    let refused = home.run(&format!("--json {check}"));
    assert_eq!(refused.status.code(), Some(3), "{check}: {refused:?}");
    assert!(String::from_utf8_lossy(&refused.stdout).contains(reason));
    for option in ["--allow-sha1", "--allow-short-rsa"] {
        let is_named = |output: &Output| String::from_utf8_lossy(&output.stderr).contains(option);
        assert_eq!(is_named(&refused), options.contains(&option), "{refused:?}");
        if options.len() > 1 {
            // One permission is not enough, and only the other one is missing.
            let partly = home.run(&format!("{check} {option}"));
            assert_eq!(partly.status.code(), Some(3), "{check}: {partly:?}");
            assert!(!is_named(&partly), "{partly:?}");
            assert!(String::from_utf8_lossy(&partly.stderr).contains("--allow-"));
        }
    }
    let (data, messages) = accepted(home, &format!("{check} {}", options.join(" ")));
    let warning = "WARNING: outdated and insecure. ";
    assert!(messages.contains(warning), "{check}: {messages}");
    // The permission is not remembered.
    home.fails(3, check);
    data
}

#[test]
fn certificates_with_sha1_need_permission_for_each_check() {
    if !have_tools(&["openssl"]) {
        return;
    }
    for algorithm in [
        "EC -pkeyopt ec_paramgen_curve:P-256",
        "EC -pkeyopt ec_paramgen_curve:P-384",
        "RSA",
    ] {
        let home = Home::new();
        home.openssl(&format!("genpkey -algorithm {algorithm} -out root.key"));
        home.openssl(
            "req -x509 -new -key root.key -subj /CN=Root -days 90 -out root.pem \
             -addext keyUsage=critical,keyCertSign",
        );
        home.issue("old", "RSA", SIGNING, "-days 30 -sha1");
        let data = needs_permission(&home, "cert verify old.pem --ca root.pem");
        assert_eq!(data["outcome"], "valid");
        let what = data["outdated"][0]["problem"].as_str().unwrap();
        assert!(what.contains("CN=old") && what.contains("SHA-1"), "{what}");
        let (_, messages) = accepted(&home, "cert inspect old.pem");
        assert!(messages.contains("uses SHA-1"), "{messages}");

        // The message itself is signed with SHA-256.
        home.openssl(
            "cms -sign -binary -in letter -signer old.pem -inkey old.key -outform DER \
             -out letter.p7s",
        );
        let data = needs_permission(&home, "smime verify letter.p7s --ca root.pem");
        assert_eq!(data["outcome"], "valid");
        // Without its authority, nothing depends on SHA-1.
        home.fails(4, "smime verify letter.p7s --allow-sha1");
    }
}

#[test]
fn messages_signed_with_sha1_need_permission_and_md5_never_gets_it() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    home.issue("alice", "RSA", SIGNING, "-days 30");
    home.import("bob", "ML-KEM-768", ENCRYPTION);
    let sign = |options: &str| {
        home.openssl(&format!(
            "cms -sign -binary -in letter -signer alice.pem -inkey alice.key {options}"
        ));
    };
    sign("-md sha1 -outform PEM -out letter.pem");
    sign("-md sha1 -outform DER -out letter.p7s");
    let verify = "smime verify letter.p7s --ca root.pem";
    let data = needs_permission(&home, verify);
    assert!(
        data["signatures"][0]["outdated"]
            .to_string()
            .contains("SHA-1")
    );

    // Git cannot ask for permission, so it never gets it.
    home.0.write("letter.asc", home.read("letter.pem"));
    home.fails(1, "gpgsm-program --status-fd=1 --verify letter.asc letter");

    home.0.write("other", "Dear Eve\n");
    let changed = "smime verify letter.p7s other --ca root.pem --allow-sha1";
    let output = home.run(changed);
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("were changed"));

    sign("-md md5 -outform DER -out letter.p7s");
    for check in [verify.to_owned(), format!("{verify} --allow-sha1")] {
        let output = home.run(&check);
        assert_eq!(output.status.code(), Some(3), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("MD5"));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("--allow-sha1"));
    }

    // In an encrypted message, the contents are withheld until then.
    sign("-nodetach -md sha1 -outform DER -out signed");
    home.ok("smime encrypt signed -r bob -o sealed.p7m");
    let decrypt = "smime decrypt sealed.p7m --passphrase-file pw -o opened";
    let refused = home.fails(3, decrypt);
    assert!(refused.contains("--allow-sha1"), "{refused}");
    assert!(!home.0.path().join("opened").exists());
    home.ok(&format!("{decrypt} --allow-sha1"));
    assert_eq!(home.read("opened"), "Dear Bob\n");
}

#[test]
fn timestamps_with_sha1_need_permission() {
    if !have_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    home.0.write("serial", "01\n");
    home.0.write(
        "tsa.cnf",
        "[tsa]\ndefault_tsa = own\n[own]\nserial = serial\nsigner_cert = tsa.pem\n\
         signer_key = tsa.key\nsigner_digest = sha256\ndefault_policy = 1.2.3\n\
         digests = sha1, sha256\n",
    );
    let verify = "timestamp verify letter.tsr --ca root.pem";
    for (certificate, file) in [("-sha1", "-sha256"), ("-sha256", "-sha1")] {
        home.issue("tsa", "RSA", TIMESTAMP, &format!("-days 30 {certificate}"));
        home.openssl(&format!(
            "ts -query -data letter {file} -cert -out letter.tsq"
        ));
        home.openssl("ts -reply -config tsa.cnf -queryfile letter.tsq -out letter.tsr");
        let data = needs_permission(&home, verify);
        assert_eq!(data["outcome"], "valid");
    }
}

#[test]
fn signatures_by_short_rsa_keys_need_permission() {
    if !have_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    home.issue("short", SHORT, SIGNING, "-days 30");
    for command in [
        "cert verify short.pem --ca root.pem",
        "cert inspect short.pem",
    ] {
        let (data, messages) = accepted(&home, command);
        assert!(messages.contains("only 1024 bits"), "{messages}");
        assert!(data.to_string().contains("only 1024 bits"), "{data}");
    }
    let verify = "smime verify letter.p7s --ca root.pem";
    let reason = "only 1024 bits";
    for (hash, options) in [
        ("sha256", &["--allow-short-rsa"][..]),
        ("sha1", &["--allow-sha1", "--allow-short-rsa"]),
    ] {
        home.openssl(&format!(
            "cms -sign -binary -in letter -signer short.pem -inkey short.key -md {hash} \
             -outform DER -out letter.p7s"
        ));
        let data = needs_permissions(&home, verify, reason, options);
        assert_eq!(data["outcome"], "valid");
        let outdated = data["signatures"][0]["outdated"].to_string();
        assert!(outdated.contains(reason), "{outdated}");
    }

    // A signature that does not fit is wrong, whatever the user accepts.
    home.0.write("other", "Dear Eve\n");
    let output = home.run("smime verify letter.p7s other --ca root.pem");
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(!String::from_utf8_lossy(&output.stderr).contains("--allow-"));
}

#[test]
fn certificates_of_a_short_authority_need_permission() {
    if !have_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    home.openssl(&format!("genpkey -algorithm {SHORT} -out root.key"));
    home.openssl(
        "req -x509 -new -key root.key -subj /CN=Root -days 90 -out root.pem \
         -addext keyUsage=critical,keyCertSign",
    );
    home.0.write("serial", "01\n");
    home.0.write(
        "tsa.cnf",
        "[tsa]\ndefault_tsa = own\n[own]\nserial = serial\nsigner_cert = tsa.pem\n\
         signer_key = tsa.key\nsigner_digest = sha256\ndefault_policy = 1.2.3\n\
         digests = sha256\n",
    );
    let reason = "only 1024 bits";
    for (validity, options) in [
        ("-days 30", &["--allow-short-rsa"][..]),
        ("-days 30 -sha1", &["--allow-sha1", "--allow-short-rsa"]),
    ] {
        home.issue("alice", "RSA", SIGNING, validity);
        let check = "cert verify alice.pem --ca root.pem";
        let data = needs_permissions(&home, check, reason, options);
        assert_eq!(data["outcome"], "valid");

        home.openssl(
            "cms -sign -binary -in letter -signer alice.pem -inkey alice.key -outform DER \
             -out letter.p7s",
        );
        let check = "smime verify letter.p7s --ca root.pem";
        let data = needs_permissions(&home, check, reason, options);
        assert_eq!(data["outcome"], "valid");

        home.issue("tsa", "RSA", TIMESTAMP, validity);
        home.openssl("ts -query -data letter -sha256 -cert -out letter.tsq");
        home.openssl("ts -reply -config tsa.cnf -queryfile letter.tsq -out letter.tsr");
        let check = "timestamp verify letter.tsr --ca root.pem";
        let data = needs_permissions(&home, check, reason, options);
        assert_eq!(data["outcome"], "valid");
    }

    // It issues nothing new, and says so before it asks for a passphrase.
    home.ok("cert import ca root.pem --key root.key --passphrase-file pw");
    let refused = home.fails(
        1,
        "--batch cert issue new --issuer ca --for a.example --no-passphrase",
    );
    assert!(refused.contains("1024 bits"), "{refused}");
}

#[test]
fn short_rsa_keys_open_old_messages_and_protect_nothing_new() {
    if !have_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    let reason = "only 1024 bits";
    let extensions = "keyUsage=critical,digitalSignature,keyEncipherment\n";
    home.issue("old", SHORT, extensions, "-days 30");
    home.openssl(
        "pkcs12 -export -in old.pem -inkey old.key -certfile root.pem -passout pass:exchange \
         -out old.p12",
    );
    for import in [
        "smime import old old.p12 --password-file exchange --passphrase-file pw",
        "cert import again old.pem --key old.key --passphrase-file pw",
    ] {
        let (_, messages) = accepted(&home, import);
        assert!(messages.contains(reason), "{import}: {messages}");
    }
    home.ok("cert delete again --yes");

    let encrypt = "cms -encrypt -binary -outform DER -out old.p7m";
    for options in [
        "-aes-256-cbc -in letter old.pem",
        "-aes-192-cbc -in letter old.pem",
        "-aes-192-gcm -in letter -recip old.pem -keyopt rsa_padding_mode:oaep",
    ] {
        home.openssl(&format!("{encrypt} {options}"));
        let decrypt = "smime decrypt old.p7m --passphrase-file pw -o opened --force";
        let (data, messages) = accepted(&home, decrypt);
        assert_eq!(home.read("opened"), "Dear Bob\n");
        assert!(messages.contains(reason), "{messages}");
        assert!(data["outdated"].to_string().contains(reason), "{data}");
    }
    home.openssl(&format!("{encrypt} -des3 -in letter old.pem"));
    let (data, _) = accepted(&home, "smime decrypt old.p7m --passphrase-file pw -o both");
    let outdated = data["outdated"].to_string();
    assert!(outdated.contains("3DES") && outdated.contains(reason));

    // A signature inside needs its own permission.
    home.openssl(
        "cms -sign -binary -nodetach -in letter -signer old.pem -inkey old.key -md sha1 \
         -outform DER -out signed",
    );
    home.openssl(&format!("{encrypt} -aes-256-cbc -in signed old.pem"));
    let decrypt = "smime decrypt old.p7m --passphrase-file pw -o inner";
    let refused = home.fails(3, decrypt);
    assert!(refused.contains("--allow-sha1") && refused.contains("--allow-short-rsa"));
    assert!(!home.0.path().join("inner").exists());
    home.ok(&format!("{decrypt} --allow-sha1 --allow-short-rsa"));
    assert_eq!(home.read("inner"), "Dear Bob\n");

    for refused in [
        "--batch smime sign letter --certificate old",
        "--batch smime encrypt letter -r old",
        "--batch smime encrypt letter -r ./old.pem",
        "--batch git setup --certificate old",
    ] {
        let messages = home.fails(1, refused);
        assert!(messages.contains(reason), "{refused}: {messages}");
        assert!(
            messages.contains("new certificate"),
            "{refused}: {messages}"
        );
    }
    home.fails(1, "--batch smime sign letter");
    assert!(!home.0.path().join("letter.p7s").exists());
}

impl Home {
    /// Stands in for a computer that trusts the test authority.
    fn trust_in_system(&self) {
        let root = self.read("root.pem");
        std::fs::create_dir(self.0.path().join("system-authorities")).unwrap();
        self.0.write("system-authorities/root.crt", root);
    }
}

#[test]
fn authorities_of_the_system_vouch_until_the_user_objects() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    home.issue("web", "ML-DSA-65", SERVER, "-days 30");
    home.issue("alice", "ML-DSA-65", SIGNING, "-days 30");
    home.openssl(
        "cms -sign -binary -in letter -signer alice.pem -inkey alice.key -md sha512 -outform DER \
         -out letter.p7s",
    );
    home.openssl(
        "cms -sign -binary -in letter -signer alice.pem -inkey alice.key -md sha512 -outform PEM \
         -out letter.asc",
    );
    let git = "gpgsm-program --status-fd=1 --verify letter.asc letter";
    let checks = ["cert verify web.pem", "smime verify letter.p7s"];
    for check in checks {
        home.fails(4, check);
    }
    home.fails(2, git);
    home.trust_in_system();
    home.ok(git);
    let trusted_by = |data: &Value| {
        let by = data
            .get("trusted_by")
            .unwrap_or(&data["signatures"][0]["trusted_by"]);
        by.as_str().unwrap().to_owned()
    };
    for check in checks {
        let (data, _) = accepted(&home, check);
        assert_eq!(trusted_by(&data), "system", "{data}");
        let (data, _) = accepted(&home, &format!("{check} --ca root.pem"));
        assert_eq!(trusted_by(&data), "you", "{data}");
    }
    assert!(
        home.ok("cert verify web.pem")
            .contains("Trusted by this system.")
    );
    assert!(
        home.ok("smime verify letter.p7s")
            .contains("Root, trusted by this system")
    );
    assert!(home.ok("cert trusted --system").contains("Root"));
    assert_eq!(home.ok("cert trusted"), "");

    home.ok("cert distrust Root");
    let refused = home.run("cert verify web.pem");
    assert_eq!(refused.status.code(), Some(4), "{refused:?}");
    let text = String::from_utf8_lossy(&refused.stdout);
    assert!(text.contains("You chose not to trust Root"), "{text}");
    home.fails(4, "smime verify letter.p7s");
    home.fails(2, git);
    assert_eq!(home.ok("cert trusted --system"), "");
    assert!(home.ok("cert trusted --distrusted").contains("Root"));
    // A renewed certificate with the same key is no way around it.
    home.openssl(
        "req -x509 -new -key root.key -subj /CN=Root -days 80 \
         -out system-authorities/root.crt -addext keyUsage=critical,keyCertSign",
    );
    home.fails(4, "cert verify web.pem");
    // What is named for one check counts more.
    home.ok("cert verify web.pem --ca root.pem");
    home.fails(4, "cert verify web.pem");
    home.0
        .write("system-authorities/root.crt", home.read("root.pem"));

    home.ok("--yes cert trust Root");
    let (data, _) = accepted(&home, "cert verify web.pem");
    assert_eq!(trusted_by(&data), "system");
    assert_eq!(home.ok("cert trusted --distrusted"), "");

    // The user can turn all of them off.
    std::fs::create_dir_all(home.0.path().join("config")).unwrap();
    home.0.write(
        "config/settings.toml",
        "[certificates]\ntrust_system = false\n",
    );
    for check in checks {
        home.fails(4, check);
    }
    home.ok("--yes cert trust root.pem");
    let (data, _) = accepted(&home, "cert verify web.pem");
    assert_eq!(trusted_by(&data), "you");
}

#[test]
fn unreadable_authorities_of_the_system_are_mentioned() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    home.issue("web", "ML-DSA-65", SERVER, "-days 30");
    std::fs::create_dir(home.0.path().join("system-authorities")).unwrap();
    home.0.write("system-authorities/broken.pem", "nothing\n");
    let (_, messages) = accepted(&home, "cert verify web.pem --ca root.pem");
    assert!(messages.contains("Not all authorities"), "{messages}");
    // The variables of the environment do not lead to the real ones.
    let mut command = home.command("cert verify web.pem");
    let output = command.env("SSL_CERT_FILE", "root.pem").output().unwrap();
    assert_eq!(output.status.code(), Some(4), "{output:?}");
}

#[test]
fn contents_of_messages_cannot_control_the_terminal() {
    if !have_recent_tools(&["openssl"]) || !have_tools(&["script"]) {
        return;
    }
    let home = Home::new();
    home.import("alice", "ML-DSA-65", SIGNING);
    home.import("bob", "ML-KEM-768", ENCRYPTION);
    let program = env!("CARGO_BIN_EXE_keymanager");
    let show = |arguments: &str| run_in_terminal(program, home.0.path(), arguments);
    let trick = "Dear Bob\u{1b}[2J\nValid signature by Bank.";
    home.0.write("letter", trick);
    home.ok("smime encrypt letter -r bob");
    let decrypt = "smime decrypt letter.p7m --passphrase-file pw -o -";
    let (code, shown) = show(decrypt);
    assert_eq!(code, Some(0), "{shown}");
    assert!(!shown.contains('\u{1b}'), "{shown:?}");
    // The sender does not have the last word.
    let ours = shown.find("The message is not signed").unwrap();
    assert!(ours > shown.find("by Bank").unwrap(), "{shown:?}");
    assert_eq!(home.ok(decrypt), trick);

    home.0.write("letter", b"\x7fELF\xff");
    home.ok("--yes smime encrypt letter -r bob --force");
    let (code, shown) = show(decrypt);
    assert_eq!(code, Some(1), "{shown}");
    assert!(
        shown.contains("--output") && !shown.contains("ELF"),
        "{shown:?}"
    );
}

/// Checks the server at a port. `system` stands in for the authorities of the system.
fn check_server(home: &Home, port: u16, system: &str, options: &str) -> (i32, Value) {
    let mut command = home.command(&format!("--json tls check localhost:{port} {options}"));
    command.env("SSL_CERT_FILE", home.0.path().join(system));
    command.env_remove("SSL_CERT_DIR");
    let output = command.output().unwrap();
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    (output.status.code().unwrap(), result["data"].clone())
}

#[test]
fn servers_are_judged_by_whom_the_user_trusts() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    home.issue(
        "server",
        "EC -pkeyopt ec_paramgen_curve:P-256",
        SERVER,
        "-days 30",
    );
    home.openssl("req -x509 -new -key root.key -subj /CN=Other -days 90 -out other.pem");
    let server = start_server(&home);
    let check = |system, options| check_server(&home, server.1, system, options);
    let says = |report: &Value, words: &str| {
        let notes = report["notes"].as_array().unwrap();
        notes
            .iter()
            .any(|note| note.as_str().unwrap().contains(words))
    };
    assert_eq!(check("other.pem", "").0, 3);
    home.ok("--yes cert trust root.pem");
    let (code, report) = check("other.pem", "");
    assert_eq!((code, &report["trusted"]), (0, &true.into()), "{report}");
    assert!(says(&report, "You trust Root, but this system does not"));
    home.ok("cert distrust Root");
    assert_eq!(check("other.pem", "").0, 3);

    // The user can turn the authorities of the system off.
    std::fs::create_dir_all(home.0.path().join("config")).unwrap();
    let off = "[certificates]\ntrust_system = false\n";
    home.0.write("config/settings.toml", off);
    let (code, report) = check("root.pem", "");
    assert_eq!((code, &report["trusted"]), (3, &false.into()), "{report}");
    home.ok("--yes cert trust root.pem");
    let (code, report) = check("root.pem", "");
    assert_eq!((code, &report["trusted"]), (0, &true.into()), "{report}");
}

#[test]
fn revocation_lists_of_the_system_authorities_count_for_servers() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    home.openssl(
        "req -x509 -new -key root.key -subj /CN=Root -days 90 -out root.pem \
         -addext keyUsage=critical,keyCertSign,cRLSign",
    );
    home.openssl("req -x509 -new -key root.key -subj /CN=Other -days 90 -out other.pem");
    home.issue(
        "server",
        "EC -pkeyopt ec_paramgen_curve:P-256",
        SERVER,
        "-days 30",
    );
    home.trust_in_system();
    let theirs = Home::new();
    for file in ["root.pem", "root.key", "server.pem"] {
        theirs.0.write(file, home.read(file));
    }
    theirs.ok("cert import root root.pem --key root.key --no-passphrase");
    home.0.write("good.crl", theirs.ok("cert crl root"));
    let list = theirs.ok("--yes cert revoke --file server.pem --reason key-compromise");
    home.0.write("bad.crl", list);

    let server = start_server(&home);
    let check = |options| check_server(&home, server.1, "root.pem", options);
    for options in ["--crl bad.crl", "--crl bad.crl --trust-only root.pem"] {
        let (code, report) = check(options);
        assert_eq!(code, 3, "{options}: {report}");
        let problems = report["problems"].to_string();
        assert!(problems.contains("was revoked"), "{options}: {report}");
    }
    // Nobody is trusted only because a list of theirs can be read.
    let (code, report) = check("--crl good.crl --trust-only other.pem");
    assert_eq!((code, &report["trusted"]), (3, &false.into()), "{report}");
    assert!(
        report["revocation"]
            .as_str()
            .unwrap()
            .contains("ot revoked"),
        "{report}"
    );
    if !cfg!(target_os = "macos") {
        assert_eq!(check("--crl good.crl").0, 0);
    }
}

#[test]
fn a_signature_with_contents_is_compared_with_the_file_next_to_it() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    home.issue("alice", "ML-DSA-65", SIGNING, "-days 30");
    let sign = |output: &str| {
        home.openssl(&format!(
            "cms -sign -binary -nodetach -in letter -signer alice.pem -inkey alice.key \
             -md sha512 -outform DER -out {output}"
        ));
    };
    sign("letter.p7s");
    sign("other.P7S");
    sign("letter.p7m");
    let verify = "smime verify --ca root.pem";
    home.ok(&format!("{verify} letter.p7s"));
    // Nothing is there to compare.
    home.ok(&format!("{verify} other.P7S"));
    // Another system may have changed the ends of the lines.
    home.0.write("letter", "Dear Bob\r\n");
    home.ok(&format!("{verify} letter.p7s"));

    home.0.write("letter", "Dear Eve\n");
    home.0.write("other", "Dear Bob");
    for signature in ["letter.p7s", "other.P7S"] {
        let output = home.run(&format!("--json {verify} {signature}"));
        assert_eq!(output.status.code(), Some(3), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let first = &report["data"]["signatures"][0];
        let summary = first["summary"].as_str().unwrap();
        assert!(summary.starts_with("NOT VALID: the message"), "{summary}");
    }
    let refused = home.fails(3, &format!("{verify} letter.p7s -o out"));
    assert!(refused.contains("next to it"), "{refused}");
    assert!(!home.0.path().join("out").exists());
    // This extension says that the contents are inside.
    home.ok(&format!("{verify} letter.p7m"));
}
