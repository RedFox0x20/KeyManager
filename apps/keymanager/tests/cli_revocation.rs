//! Uses certificates of our own authorities for signing, encryption, git and
//! servers, before and after they were revoked.
#![cfg(unix)]
// Only tests call these helpers, and a panic there names the line that failed.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_testkit::{Sandbox, have_recent_tools, have_tools};
use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

struct Home(Sandbox);

impl Home {
    /// Has a root authority, and one below it.
    fn new() -> Self {
        let home = Self::empty();
        home.ok("cert authority create root --no-passphrase");
        home.ok("cert authority create middle --issuer root --no-passphrase");
        home.0.write("root.pem", home.ok("cert export root"));
        home
    }

    fn empty() -> Self {
        let home = Self(Sandbox::new());
        home.0.write("letter", "Dear Bob\n");
        std::fs::create_dir(home.path("config")).unwrap();
        home
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    /// Sees only this directory, no display, and our programs before others.
    fn command(&self, program: &str, arguments: &str) -> Command {
        let own = Path::new(env!("CARGO_BIN_EXE_keymanager"))
            .parent()
            .unwrap();
        let usual = std::env::var_os("PATH").unwrap();
        let path = std::iter::once(own.to_owned()).chain(std::env::split_paths(&usual));
        let mut command = Command::new(program);
        command
            .args(arguments.split_whitespace())
            .current_dir(self.0.path())
            .env("PATH", std::env::join_paths(path).unwrap())
            .env("HOME", self.0.path())
            .env("KEYMANAGER_HOME", self.0.path())
            .env("KEYMANAGER_NO_WINDOW", "1")
            .env("GIT_CONFIG_GLOBAL", self.path("config/gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdin(Stdio::null());
        for name in [
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "SSH_AUTH_SOCK",
            "GNUPGHOME",
            "XDG_CONFIG_HOME",
        ] {
            command.env_remove(name);
        }
        command
    }

    fn run(&self, arguments: &str) -> Output {
        let program = env!("CARGO_BIN_EXE_keymanager");
        self.command(program, arguments).output().unwrap()
    }

    fn ok(&self, arguments: &str) -> String {
        let output = self.run(arguments);
        assert!(output.status.success(), "{arguments}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    /// Runs a command that ends with the given code. Returns all it writes.
    fn fails(&self, code: i32, arguments: &str) -> String {
        let output = self.run(arguments);
        assert_eq!(output.status.code(), Some(code), "{arguments}: {output:?}");
        String::from_utf8([output.stdout, output.stderr].concat()).unwrap()
    }

    fn git(&self, arguments: &str) -> Output {
        self.command("git", arguments).output().unwrap()
    }

    fn openssl(&self, arguments: &str) -> String {
        let arguments: Vec<_> = arguments.split_whitespace().collect();
        String::from_utf8(self.0.run_ok("openssl", &arguments, b"")).unwrap()
    }

    fn issue(&self, name: &str, options: &str) {
        self.ok(&format!(
            "cert issue {name} --issuer middle --no-passphrase {options}"
        ));
    }

    fn revoke(&self, name: &str) {
        self.ok(&format!("--yes cert revoke {name} --reason key-compromise"));
    }

    fn copy(&self, other: &Self, name: &str) {
        std::fs::copy(other.path(name), self.path(name)).unwrap();
    }
}

const ALICE: &str = "--for alice@example.org --usage email";

#[test]
fn signatures_with_a_revoked_certificate_are_not_valid() {
    let home = Home::new();
    home.issue("alice", ALICE);
    home.ok("smime sign letter");
    let good = home.ok("smime verify letter.p7s");
    assert!(good.contains("Revocation: not revoked"), "{good}");

    // Somebody else trusts the root, but has no list.
    let other = Home::empty();
    other.copy(&home, "root.pem");
    other.copy(&home, "letter.p7s");
    let unknown = other.ok("smime verify letter.p7s --ca root.pem");
    assert!(
        unknown.contains("Revocation: no list to check"),
        "{unknown}"
    );

    home.revoke("alice");
    let bad = home.fails(3, "smime verify letter.p7s");
    assert!(bad.contains("NOT VALID"), "{bad}");
    assert!(bad.contains("alice@example.org was revoked"), "{bad}");
    let bad: Value =
        serde_json::from_str(&home.fails(3, "--json smime verify letter.p7s")).unwrap();
    assert_eq!(bad["data"]["outcome"], "invalid");
    assert_eq!(bad["data"]["signatures"][0]["revocation"], "revoked");
    let refused = home.fails(1, "smime sign letter --force");
    assert!(refused.contains("was revoked"), "{refused}");
    let refused = home.fails(1, "git setup --certificate alice --save");
    assert!(refused.contains("was revoked"), "{refused}");

    let list = home.ok("cert crl middle --latest");
    other.0.write("list.pem", list);
    let command = "smime verify letter.p7s --ca root.pem --crl";
    let bad = other.fails(3, &format!("{command} list.pem"));
    assert!(bad.contains("was revoked"), "{bad}");
    other.fails(1, &format!("{command} root.pem"));
    other.fails(1, &format!("{command} missing.pem"));

    // A new certificate for the same address takes its place.
    home.issue("alice2", ALICE);
    home.ok("smime sign letter --certificate alice@example.org --force");
    home.ok("smime verify letter.p7s");
}

#[test]
fn a_revoked_authority_takes_its_certificates_with_it() {
    let home = Home::new();
    home.issue("alice", ALICE);
    home.issue(
        "bob",
        "--for bob@example.org --usage email --algorithm ecdsa-p256",
    );
    home.ok("smime sign letter --certificate alice");
    home.revoke("middle");
    let bad = home.fails(3, "smime verify letter.p7s");
    assert!(bad.contains("the authority middle was revoked"), "{bad}");
    let refused = home.fails(1, "smime encrypt letter -r bob");
    assert!(refused.contains("middle was revoked"), "{refused}");
    let refused = home.fails(
        1,
        "cert issue late --issuer middle --for late.example.org --no-passphrase",
    );
    assert!(refused.contains("cannot issue anything"), "{refused}");
    home.revoke("alice");
    home.ok("cert crl middle");
}

#[test]
fn a_damaged_record_fails_the_checks_instead_of_counting_as_empty() {
    let home = Home::new();
    home.issue(
        "alice",
        "--for alice@example.org --usage email --algorithm ecdsa-p256",
    );
    home.ok("smime sign letter");
    home.ok("smime encrypt letter -r alice");
    home.revoke("alice");
    let record = home.path("data/certificates/middle/revoked.json");
    let text = std::fs::read_to_string(&record).unwrap();
    std::fs::write(&record, &text[..text.len() / 2]).unwrap();
    for command in [
        "smime verify letter.p7s",
        "smime encrypt letter -r alice --force",
        "smime sign letter --force",
        "tls check localhost:1",
    ] {
        let message = home.fails(1, command);
        assert!(message.contains("revoked"), "{command}: {message}");
    }
    // Reading one's own messages does not depend on it.
    home.ok("smime decrypt letter.p7m -o opened");
}

#[test]
fn nothing_is_encrypted_for_a_revoked_certificate() {
    let home = Home::new();
    home.issue(
        "bob",
        "--for bob@example.org --usage email --algorithm ml-kem-768",
    );
    home.ok("smime encrypt letter -r bob");
    home.revoke("bob");
    let refused = home.fails(1, "smime encrypt letter -r bob -o other");
    assert!(refused.contains("was revoked"), "{refused}");
    assert!(!home.path("other").exists());
    // Old messages must stay readable.
    home.ok("smime decrypt letter.p7m -o opened");
}

#[test]
fn git_reports_commits_of_a_revoked_certificate() {
    if !have_tools(&["git"]) {
        return;
    }
    for usage in [ALICE, "--subject Alice --usage code-signing"] {
        let home = Home::new();
        home.issue("alice", usage);
        for (key, value) in [("user.name", "Me"), ("user.email", "alice@example.org")] {
            home.git(&format!("config --global {key} {value}"));
        }
        home.ok("git setup --certificate alice --save");
        home.git("init --quiet repository");
        let commit = home.git("-C repository commit --quiet --allow-empty -m first");
        assert!(commit.status.success(), "{commit:?}");
        let good = home.git("-C repository verify-commit HEAD");
        assert!(good.status.success(), "{good:?}");

        home.revoke("alice");
        let bad = home.git("-C repository verify-commit --raw HEAD");
        assert!(!bad.status.success(), "{bad:?}");
        let lines = String::from_utf8(bad.stderr).unwrap();
        assert!(lines.contains("[GNUPG:] REVKEYSIG "), "{lines}");
        assert!(lines.contains("[GNUPG:] TRUST_NEVER"), "{lines}");
        assert!(!lines.contains("GOODSIG"), "{lines}");
        let state = home.git("-C repository log -1 --format=%G?");
        assert_eq!(state.stdout, b"R\n");
        let refused = home.git("-C repository commit --quiet --allow-empty -m second");
        assert!(!refused.status.success(), "{refused:?}");
    }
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
    home.0.write("server.pem", home.ok("cert export server"));
    home.0
        .write("server.key", home.ok("cert export server --key"));
    let options = "s_server -accept 127.0.0.1:0 -cert server.pem -cert_chain server.pem \
                   -key server.key";
    let mut process = home
        .command("openssl", options)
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
fn servers_with_a_revoked_certificate_are_reported() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    home.issue("server", "--for localhost --usage server");
    let server = start_server(&home);
    let check = format!("tls check localhost:{}", server.1);
    let good = home.ok(&format!("{check} --ca root"));
    assert!(good.contains("Revocation: not revoked"), "{good}");
    let other = Home::empty();
    other.copy(&home, "root.pem");
    let unknown = other.ok(&format!("{check} --ca root.pem"));
    assert!(
        unknown.contains("Revocation: no list to check"),
        "{unknown}"
    );

    home.revoke("server");
    let bad = home.fails(3, &format!("{check} --ca root"));
    assert!(bad.contains("localhost was revoked"), "{bad}");
    other
        .0
        .write("list.pem", home.ok("cert crl middle --latest"));
    let bad = other.fails(3, &format!("{check} --ca root.pem --crl list.pem"));
    assert!(bad.contains("was revoked"), "{bad}");
    // The same when the system trusts the authority.
    let program = env!("CARGO_BIN_EXE_keymanager");
    let output = home
        .command(program, &check)
        .env("SSL_CERT_FILE", home.path("root.pem"))
        .env_remove("SSL_CERT_DIR")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("localhost was revoked"), "{text}");
}

#[test]
fn a_time_server_can_be_revoked_with_the_list_of_its_authority() {
    if !have_tools(&["openssl"]) {
        return;
    }
    let home = Home::empty();
    home.0.write(
        "extensions",
        "keyUsage=critical,digitalSignature\nextendedKeyUsage=critical,timeStamping\n",
    );
    home.0.write("index.txt", "");
    home.0.write("serial", "01\n");
    home.0.write(
        "ca.cnf",
        "[ca]\ndefault_ca=own\n[own]\ndatabase=index.txt\ndefault_md=sha256\n\
         default_crl_days=5\n[tsa]\ndefault_tsa=clock\n[clock]\nserial=serial\n\
         signer_cert=tsa.pem\nsigner_key=tsa.key\nsigner_digest=sha256\n\
         default_policy=1.2.3\ndigests=sha256\n",
    );
    for name in ["root", "tsa"] {
        home.openssl(&format!(
            "genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out {name}.key"
        ));
    }
    home.openssl(
        "req -x509 -new -key root.key -subj /CN=Root -days 30 -out root.pem \
         -addext keyUsage=critical,keyCertSign,cRLSign",
    );
    home.openssl("pkey -in tsa.key -pubout -out tsa.pub");
    home.openssl(
        "x509 -new -force_pubkey tsa.pub -subj /CN=Clock -CA root.pem -CAkey root.key -days 9 \
         -extfile extensions -out tsa.pem",
    );
    home.ok("timestamp request letter");
    home.openssl("ts -reply -config ca.cnf -queryfile letter.tsq -out letter.tsr");
    let own = "ca -config ca.cnf -cert root.pem -keyfile root.key";
    home.openssl(&format!("{own} -gencrl -out empty.pem"));
    home.openssl(&format!("{own} -revoke tsa.pem"));
    home.openssl(&format!("{own} -gencrl -out list.pem"));
    let verify = "timestamp verify letter.tsr --ca root.pem";
    assert!(home.ok(verify).contains("Revocation: no list to check"));
    let good = home.ok(&format!("{verify} --crl empty.pem"));
    assert!(good.contains("Revocation: not revoked"), "{good}");
    let bad = home.fails(3, &format!("{verify} --crl list.pem"));
    assert!(bad.contains("Clock was revoked"), "{bad}");
}

#[test]
fn own_authorities_issue_post_quantum_certificates_for_encryption() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    home.0.write("pw", "secret\n");
    for (size, label) in [(768, "ML-KEM-768"), (1024, "ML-KEM-1024")] {
        let name = format!("bob{size}");
        home.ok(&format!(
            "cert issue {name} --issuer middle --for bob@example.org --usage email \
             --algorithm ml-kem-{size} --passphrase-file pw"
        ));
        let chain = home.ok(&format!("cert export {name}"));
        home.0.write("chain.pem", &chain);
        let text = home.openssl("x509 -in chain.pem -noout -text");
        for expected in [
            &format!("Public Key Algorithm: {label}"),
            "Key Encipherment",
            "email:bob@example.org",
            "E-mail Protection",
        ] {
            assert!(text.contains(expected), "{expected}: {text}");
        }
        assert!(!text.contains("Digital Signature"), "{text}");
        home.openssl("verify -CAfile root.pem -untrusted chain.pem chain.pem");

        // OpenSSL reads the private key, and it belongs to the certificate.
        let key = home.ok(&format!("cert export {name} --key"));
        assert!(key.contains("ENCRYPTED PRIVATE KEY"), "{key}");
        home.0.write("own.key", key);
        let public = home.openssl("pkey -in own.key -passin file:pw -pubout");
        assert_eq!(public, home.openssl("x509 -in chain.pem -noout -pubkey"));

        let output = home.run(&format!("smime encrypt letter -r {name} -o {name}.p7m"));
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        home.fails(5, &format!("--batch smime decrypt {name}.p7m -o opened"));
        home.ok(&format!(
            "smime decrypt {name}.p7m -o opened --force --passphrase-file pw"
        ));
        assert_eq!(std::fs::read(home.path("opened")).unwrap(), b"Dear Bob\n");
        home.ok(&format!("cert verify --stored {name} --usage email"));
    }
}

#[test]
fn keys_that_can_only_encrypt_are_refused_where_they_make_no_sense() {
    let home = Home::new();
    let key = "--algorithm ml-kem-768 --no-passphrase";
    for command in [
        "cert authority create other",
        "cert authority create other --issuer root",
        "cert self-signed other --for bob@example.org --usage email",
        "cert request other --for bob@example.org --usage email",
    ] {
        let message = home.fails(1, &format!("{command} {key}"));
        assert!(message.contains("cannot sign"), "{message}");
    }
    for usage in [
        "--for example.org --usage server",
        "--for bob@example.org --usage client",
        "--for bob@example.org --usage code-signing",
        "--for bob@example.org --usage email --usage client",
    ] {
        let message = home.fails(
            1,
            &format!("cert issue other --issuer middle {usage} {key}"),
        );
        assert!(message.contains("email and nothing else"), "{message}");
    }
    assert!(!home.path("data/certificates/other").exists());

    // A certificate for signatures leads to the right command.
    home.issue("alice", ALICE);
    let message = home.fails(1, "smime encrypt letter -r alice");
    assert!(message.contains("--algorithm ml-kem-768"), "{message}");
}

#[test]
fn revocations_at_the_same_time_are_all_kept() {
    if !have_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    let names: Vec<_> = (0..10).map(|number| format!("web{number}")).collect();
    for name in &names {
        home.issue(name, "--for www.example.org --algorithm ecdsa-p256");
    }
    std::thread::scope(|scope| {
        for name in &names {
            scope.spawn(|| home.revoke(name));
        }
    });
    home.0
        .write("list.pem", home.ok("cert crl middle --latest"));
    let list = home.openssl("crl -in list.pem -noout -text");
    assert_eq!(list.matches("Serial Number").count(), names.len(), "{list}");
}

#[test]
fn decrypting_tells_scripts_about_an_invalid_signature() {
    let home = Home::new();
    home.issue("alice", ALICE);
    home.issue(
        "bob",
        "--for bob@example.org --usage email --algorithm ecdsa-p256",
    );
    home.ok("smime encrypt letter -r bob --sign alice");
    home.ok("smime encrypt letter -r bob -o plain.p7m");
    home.ok("smime decrypt letter.p7m -o before");
    home.revoke("alice");
    let messages = home.fails(3, "smime decrypt letter.p7m -o after");
    assert!(messages.contains("NOT VALID"), "{messages}");
    let contents = std::fs::read(home.path("after")).unwrap();
    assert_eq!(contents, b"Dear Bob\n");
    home.ok("smime decrypt plain.p7m -o unsigned");
}

#[test]
fn an_unusable_time_until_the_next_list_is_refused() {
    let home = Home::new();
    home.issue("web", "--for www.example.org");
    for days in ["0", "3651", "4294967295"] {
        home.fails(2, &format!("cert crl middle --list-days {days}"));
        home.fails(2, &format!("--yes cert revoke web --list-days {days}"));
    }
    home.ok("cert crl middle --list-days 3650");
}

#[test]
fn a_revoked_certificate_is_refused_before_a_passphrase_is_needed() {
    let home = Home::new();
    home.0.write("pw", "secret\n");
    home.ok(&format!(
        "cert issue alice --issuer middle --passphrase-file pw {ALICE}"
    ));
    home.fails(5, "--batch smime sign letter --certificate alice");
    home.revoke("alice");
    let refused = home.fails(1, "--batch smime sign letter --certificate alice");
    assert!(refused.contains("was revoked"), "{refused}");
}

#[test]
fn the_list_shows_what_a_revoked_authority_issued() {
    let home = Home::new();
    home.issue("alice", ALICE);
    let state = |command: &str| {
        let text = home.ok(command);
        let mut lines = text.lines();
        lines
            .rfind(|line| line.contains("alice") || line.starts_with("Status"))
            .unwrap()
            .to_owned()
    };
    assert!(state("cert list").ends_with(" valid"));
    assert!(state("cert show alice").ends_with(" valid"));
    home.revoke("middle");
    for command in ["cert list", "cert show alice"] {
        let state = state(command);
        assert!(state.ends_with("its authority was revoked"), "{state}");
    }
}

#[test]
fn git_learns_the_start_and_the_end_of_a_signature() {
    let home = Home::new();
    home.issue("alice", ALICE);
    let output = home
        .command(
            env!("CARGO_BIN_EXE_km-gpgsm"),
            "--status-fd=2 -bsau alice@example.org",
        )
        .stdin(std::fs::File::open(home.path("letter")).unwrap())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(
        output
            .stdout
            .starts_with(b"-----BEGIN SIGNED MESSAGE-----\n")
    );
    // Older versions of git look for the second line only after another one.
    let lines = String::from_utf8(output.stderr).unwrap();
    let mut lines = lines.lines();
    let first = lines.next().unwrap();
    assert!(first.starts_with("[GNUPG:] BEGIN_SIGNING H"), "{first}");
    let second = lines.next().unwrap();
    assert!(second.starts_with("[GNUPG:] SIG_CREATED D "), "{second}");
}
