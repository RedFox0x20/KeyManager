//! Uses keys that only GnuPG has, and old kinds of keys.
#![cfg(unix)]
// Programs that tests start belong in no log.
#![allow(
    clippy::disallowed_methods,
    reason = "only code of the application is checked"
)]
// Only tests call these helpers, and a panic there names the line that failed.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_testkit::{Sandbox, have_tools, isolate};
use serde_json::Value;
use std::io::Write as _;
use std::process::{Command, Output, Stdio};

struct Home(Sandbox);

impl Home {
    fn new() -> Self {
        let home = Self(Sandbox::new());
        std::fs::create_dir(home.0.path().join("gnupg")).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(home.0.path().join("gnupg"), mode).unwrap();
        home.0.write("note", "hello\n");
        home.0.write("pw", "secret\n");
        home
    }

    fn start(&self, mut command: Command, arguments: &[&str], input: &[u8]) -> Output {
        isolate(&mut command, self.0.path());
        command
            .env("GNUPGHOME", self.0.path().join("gnupg"))
            .args(arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        // The program may stop before it has read everything.
        let _ = child.stdin.take().unwrap().write_all(input);
        child.wait_with_output().unwrap()
    }

    fn run_with(&self, arguments: &[&str], input: &[u8]) -> Output {
        let command = Command::new(env!("CARGO_BIN_EXE_keymanager"));
        self.start(command, arguments, input)
    }

    fn run(&self, arguments: &[&str]) -> Output {
        self.run_with(arguments, b"")
    }

    fn ok(&self, arguments: &[&str]) -> Output {
        let output = self.run(arguments);
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        output
    }

    fn json(&self, arguments: &[&str]) -> Value {
        let output = self.ok(&[&["--json"], arguments].concat());
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        value["data"].clone()
    }

    fn gpg(&self, arguments: &[&str], input: &[u8]) -> Vec<u8> {
        let common = "--batch --yes --quiet --pinentry-mode loopback --trust-model always";
        let mut all: Vec<_> = common.split(' ').collect();
        all.extend(["--passphrase-file", "pw"]);
        all.extend(arguments);
        let output = self.start(self.0.command("gpg"), &all, input);
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        output.stdout
    }

    /// Lets GnuPG create a key called `Ann` that signs and decrypts.
    fn generate(&self, sign: &str, encrypt: &str) -> String {
        self.gpg(&["--quick-gen-key", "Ann", sign, "sign", "never"], b"");
        let listed = String::from_utf8(self.gpg(&["--with-colons", "-k"], b"")).unwrap();
        let id = listed.lines().find(|line| line.starts_with("fpr")).unwrap();
        let id = id.split(':').nth(9).unwrap().to_owned();
        self.gpg(&["--quick-add-key", &id, encrypt, "encr", "never"], b"");
        id
    }

    fn forget(&self) {
        let _ = self.start(self.0.command("gpgconf"), &["--kill", "all"], b"");
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.0.path().join(name)).unwrap()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        self.forget();
    }
}

fn messages(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

const PW: [&str; 2] = ["--passphrase-file", "pw"];

fn with_passphrase<'a>(arguments: &[&'a str]) -> Vec<&'a str> {
    [arguments, &PW[..]].concat()
}

#[test]
fn gnupg_works_for_us_with_keys_that_only_it_has() {
    if !have_tools(&["gpg", "gpgconf"]) {
        return;
    }
    for curve in ["secp256k1", "brainpoolP512r1"] {
        let home = Home::new();
        let id = home.generate(curve, curve);
        home.forget();
        home.0.write("key.asc", home.gpg(&["--export"], b""));
        let refused = home.run(&["pgp", "import", "key.asc"]);
        assert_eq!(refused.status.code(), Some(1));
        assert!(messages(&refused).contains(curve), "{refused:?}");

        // Nobody can be asked here.
        assert_eq!(
            home.run(&["sign", "-u", "Ann", "note"]).status.code(),
            Some(5)
        );
        let signed = home.ok(&with_passphrase(&["sign", "-u", "Ann", "note"]));
        assert!(messages(&signed).contains("GnuPG made"), "{signed:?}");
        assert!(messages(&signed).contains(curve), "{signed:?}");
        let verified = home.json(&["verify", "note.asc"]);
        assert_eq!(verified["outcome"], "valid");
        assert_eq!(verified["signatures"][0]["trust"], "verified");
        assert_eq!(verified["signatures"][0]["key"], id.as_str());
        assert_eq!(verified["signatures"][0]["by_gnupg"], true);
        home.0.write("other", "changed\n");
        let wrong = home.run(&["verify", "note.asc", "other"]);
        assert_eq!(wrong.status.code(), Some(3), "{wrong:?}");

        // From standard input, and as readable text.
        let arguments = with_passphrase(&["sign", "-u", "Ann", "--clear-text", "-"]);
        let text = home.run_with(&arguments, b"hello\n").stdout;
        home.0.write("text.asc", &text);
        assert_eq!(
            home.ok(&["verify", "text.asc", "-o", "-"])
                .stdout
                .trim_ascii(),
            b"hello"
        );
        let changed = String::from_utf8(text).unwrap().replace("hello", "hallo");
        home.0.write("text.asc", changed);
        assert_eq!(home.run(&["verify", "text.asc"]).status.code(), Some(3));

        if !km_testkit::gnupg_encrypts_with(curve) {
            continue;
        }
        let sealed = home.gpg(&["-r", &id, "-es"], b"secret text");
        home.0.write("secret.pgp", &sealed);
        home.forget();
        assert_eq!(home.run(&["decrypt", "secret.pgp"]).status.code(), Some(5));
        assert!(!home.0.path().join("secret").exists());
        let opened = home.json(&with_passphrase(&["decrypt", "secret.pgp"]));
        assert_eq!(home.read("secret"), "secret text");
        assert_eq!(opened["by_gnupg"], true);
        assert_eq!(opened["signatures"][0]["outcome"], "valid");
        assert!(
            opened["outdated"][0]["problem"]
                .as_str()
                .unwrap()
                .contains(curve)
        );
        let output = home.run_with(&with_passphrase(&["decrypt", "-"]), &sealed);
        assert_eq!(output.stdout, b"secret text", "{output:?}");
    }
}

#[test]
fn signer_that_nobody_confirmed_in_gnupg_is_not_trusted() {
    if !have_tools(&["gpg", "gpgconf"]) {
        return;
    }
    let (me, other) = (Home::new(), Home::new());
    other.generate("secp256k1", "secp256k1");
    other.ok(&with_passphrase(&["sign", "-u", "Ann", "note"]));
    me.0.write("note.asc", other.read("note.asc"));
    // The key is nowhere here.
    assert_eq!(me.run(&["verify", "note.asc"]).status.code(), Some(4));
    me.gpg(&["--import"], &other.gpg(&["--export"], b""));
    let unverified = me.run(&["verify", "note.asc"]);
    assert_eq!(unverified.status.code(), Some(0));
    let strict = me.run(&["verify", "note.asc", "--require-trusted"]);
    assert_eq!(strict.status.code(), Some(4));
    let text = String::from_utf8_lossy(&unverified.stdout).into_owned();
    assert!(text.contains("have not verified"), "{text}");
}

#[test]
fn old_keys_still_work_here_with_a_warning() {
    if !have_tools(&["gpg", "gpgconf"]) {
        return;
    }
    let home = Home::new();
    let id = home.generate("dsa2048", "elg2048");
    home.0
        .write("key.asc", home.gpg(&["--export-secret-keys"], b""));
    let sealed = home.gpg(&["-r", &id, "-e"], b"secret text");
    home.0.write("secret.pgp", &sealed);
    std::fs::remove_dir_all(home.0.path().join("gnupg")).unwrap();
    let imported = home.ok(&["pgp", "import", "key.asc", "--mine"]);
    let text = messages(&imported);
    assert!(text.contains("DSA") && text.contains("ElGamal"), "{text}");
    assert!(text.contains("keymanager pgp generate"), "{text}");
    let shown = home.json(&["pgp", "show", "Ann"]);
    assert_eq!(shown["outdated"].as_array().unwrap().len(), 2);

    let signed = home.json(&with_passphrase(&["sign", "note"]));
    assert_eq!(signed["outdated"][0]["urgency"], "insecure");
    assert_eq!(home.json(&["verify", "note.asc"])["outcome"], "valid");
    let opened = home.ok(&with_passphrase(&["decrypt", "secret.pgp"]));
    assert!(messages(&opened).contains("ElGamal"), "{opened:?}");
    assert_eq!(home.read("secret"), "secret text");
    // Nothing new is encrypted with ElGamal.
    let refused = home.run(&["encrypt", "note", "-r", "Ann"]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(messages(&refused).contains("ElGamal"), "{refused:?}");
}

#[test]
fn signature_that_others_can_forge_counts_only_if_the_user_says_so() {
    if !have_tools(&["gpg", "gpgconf"]) {
        return;
    }
    let home = Home::new();
    home.gpg(&["--quick-gen-key", "Ann", "rsa3072", "sign", "never"], b"");
    home.0.write("key.asc", home.gpg(&["--export"], b""));
    home.ok(&["pgp", "import", "key.asc"]);
    let sign = |hash: &str, form: &str| {
        let options = ["--allow-weak-digest-algos", "--digest-algo", hash, form];
        home.gpg(&options, b"hello\n")
    };
    for hash in ["MD5", "RIPEMD160", "SHA1"] {
        home.0.write("note.sig", sign(hash, "-b"));
        let refused = home.run(&["verify", "note.sig"]);
        assert_eq!(refused.status.code(), Some(3), "{hash}: {refused:?}");
        assert!(String::from_utf8_lossy(&refused.stdout).contains("REFUSED"));
        let can_accept = hash == "SHA1";
        let hint = messages(&refused).contains("--allow-sha1");
        assert_eq!(hint, can_accept, "{refused:?}");
        let accepted = home.run(&["verify", "note.sig", "--allow-sha1"]);
        assert_eq!(accepted.status.success(), can_accept, "{accepted:?}");
        let warned = messages(&accepted).contains("uses SHA-1");
        assert_eq!(warned, can_accept, "{accepted:?}");
    }
    // Programs that call `km-gpg` get the answer that `gpg` gives for MD5.
    let program = Command::new(env!("CARGO_BIN_EXE_km-gpg"));
    let arguments = ["--status-fd", "1", "--verify", "note.sig", "note"];
    let answer = home.start(program, &arguments, b"");
    assert_eq!(answer.status.code(), Some(2), "{answer:?}");
    let status = String::from_utf8_lossy(&answer.stdout).into_owned();
    assert!(status.contains("ERRSIG") && !status.contains("GOODSIG"));
    // The option helps nobody who changed the file.
    home.0.write("other", "changed\n");
    let wrong = home.run(&["verify", "note.sig", "other", "--allow-sha1"]);
    assert_eq!(wrong.status.code(), Some(3), "{wrong:?}");

    for form in ["--clear-sign", "--sign"] {
        home.0.write("text.asc", sign("SHA1", form));
        assert_eq!(home.run(&["verify", "text.asc"]).status.code(), Some(3));
        home.ok(&["verify", "text.asc", "--allow-sha1"]);
    }
}

#[test]
fn old_message_stays_readable_although_its_signature_is_refused() {
    if !have_tools(&["gpg", "gpgconf"]) {
        return;
    }
    let home = Home::new();
    let id = home.generate("rsa3072", "rsa3072");
    home.0
        .write("key.asc", home.gpg(&["--export-secret-keys"], b""));
    let sealed = home.gpg(&["--digest-algo", "SHA1", "-r", &id, "-es"], b"old mail");
    home.0.write("mail.pgp", &sealed);
    home.ok(&["pgp", "import", "key.asc", "--mine"]);
    let opened = home.run(&with_passphrase(&["decrypt", "mail.pgp"]));
    assert_eq!(opened.status.code(), Some(3), "{opened:?}");
    assert!(messages(&opened).contains("REFUSED"), "{opened:?}");
    assert_eq!(home.read("mail"), "old mail");
    home.ok(&with_passphrase(&[
        "decrypt",
        "mail.pgp",
        "--force",
        "--allow-sha1",
    ]));
}

#[test]
fn gnupg_signs_and_encrypts_for_people_that_only_we_know() {
    if !have_tools(&["gpg", "gpgconf"]) {
        return;
    }
    let home = Home::new();
    home.generate("secp256k1", "secp256k1");
    home.forget();
    let new_key = |name, algorithm| {
        let args = ["pgp", "generate", name, "--no-passphrase", "--algorithm"];
        home.ok(&[&args[..], &[algorithm]].concat());
    };
    new_key("Bob", "gnupg-compatible");
    new_key("Carol", "mldsa65-mlkem768");
    let encrypt = ["encrypt", "note", "--sign", "Ann", "-r", "Bob"];

    // Nobody can be asked here, and nothing is left behind.
    assert_eq!(home.run(&encrypt).status.code(), Some(5));
    assert!(!home.0.path().join("note.pgp").exists());
    let done = home.ok(&with_passphrase(&encrypt));
    assert!(messages(&done).contains("GnuPG signed"), "{done:?}");
    // Bob is a stranger to GnuPG, and stays one.
    let known = String::from_utf8(home.gpg(&["-k"], b"")).unwrap();
    assert!(!known.contains("Bob"), "{known}");
    let opened = home.json(&["decrypt", "note.pgp", "-o", "opened"]);
    assert_eq!(home.read("opened"), "hello\n");
    assert_eq!(opened["signatures"].as_array().unwrap().len(), 1);

    let modern = home.run(&with_passphrase(&[&encrypt[..], &["-r", "Carol"]].concat()));
    assert_eq!(modern.status.code(), Some(1));
    assert!(messages(&modern).contains("post-quantum key of Carol"));
    let both = home.run(&with_passphrase(
        &[&encrypt[..], &["--password-file", "pw", "--force"]].concat(),
    ));
    assert!(messages(&both).contains("password"), "{both:?}");
    assert_eq!(both.status.code(), Some(1));
}

/// The first person that a message names may be somebody else.
#[test]
fn message_for_several_people_is_opened_with_the_key_in_gnupg() {
    // Every GnuPG can encrypt with this one, and we cannot use it.
    const CURVE: &str = "brainpoolP512r1";
    if !have_tools(&["gpg", "gpgconf"]) {
        return;
    }
    let (me, other) = (Home::new(), Home::new());
    let (mine, theirs) = (me.generate(CURVE, CURVE), other.generate(CURVE, CURVE));
    me.gpg(&["--import"], &other.gpg(&["--export"], b""));
    for recipients in [[&mine, &theirs], [&theirs, &mine]] {
        let [first, second] = recipients;
        let sealed = me.gpg(&["-r", first, "-r", second, "-e"], b"secret text");
        let output = me.run_with(&with_passphrase(&["decrypt", "-"]), &sealed);
        assert_eq!(output.stdout, b"secret text", "{output:?}");
    }
}

/// Whatever the defaults of the user allow, others must not exchange keys or
/// signatures there.
#[test]
fn folders_for_gnupg_are_private() {
    use std::os::unix::fs::PermissionsExt;
    if !have_tools(&["gpg", "gpgconf"]) {
        return;
    }
    let home = Home::new();
    home.generate("secp256k1", "secp256k1");
    home.ok(&[
        "pgp",
        "generate",
        "Bob",
        "--no-passphrase",
        "--algorithm",
        "gnupg-compatible",
    ]);
    let real = km_testkit::find_tool("gpg").unwrap();
    std::fs::create_dir(home.0.path().join("bin")).unwrap();
    let script = format!(
        "#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in */status|*/signature|*/0)\n\
         echo \"${{a##*/}} $(ls -ld \"${{a%/*}}\")\" >> \"$HOME/seen\";; esac; done\n\
         exec '{}' \"$@\"\n",
        real.display()
    );
    let fake = home.0.write("bin/gpg", script);
    std::fs::set_permissions(&fake, PermissionsExt::from_mode(0o700)).unwrap();
    let path = std::env::var_os("PATH").unwrap();
    let folders = std::iter::once(home.0.path().join("bin")).chain(std::env::split_paths(&path));
    let path = std::env::join_paths(folders).unwrap();
    for arguments in [
        &["sign", "-u", "Ann", "note"][..],
        &["encrypt", "note", "--sign", "Ann", "-r", "Bob"],
        &["verify", "note.asc"],
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_keymanager"));
        command.env("PATH", &path);
        let arguments = match arguments[0] {
            "verify" => arguments.to_vec(),
            _ => with_passphrase(arguments),
        };
        let output = home.start(command, &arguments, b"");
        assert!(output.status.success(), "{output:?}");
    }
    let seen = home.read("seen");
    for file in ["status", "signature", "0"] {
        let mut lines = seen
            .lines()
            .filter(|line| line.split(' ').next() == Some(file));
        let line = lines.next().unwrap();
        assert!(line.contains(" drwx------"), "{line}");
        assert!(lines.all(|line| line.contains(" drwx------")), "{seen}");
    }
}

#[test]
fn signature_with_an_unknown_condition_is_neither_right_nor_wrong() {
    if !have_tools(&["gpg", "gpgconf"]) {
        return;
    }
    let home = Home::new();
    home.ok(&[
        "pgp",
        "generate",
        "Bob",
        "--no-passphrase",
        "--algorithm",
        "gnupg-compatible",
    ]);
    let secret = home
        .ok(&["--yes", "pgp", "export", "Bob", "--secret"])
        .stdout;
    home.gpg(&["--import"], &secret);
    let condition = ["--sig-notation", "!x@example.org=1", "-b", "note"];
    home.gpg(&condition, b"");
    let output = home.run(&["--json", "verify", "note.sig"]);
    assert_eq!(output.status.code(), Some(4), "{output:?}");
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    let signature = &result["data"]["signatures"][0];
    assert_eq!(signature["trust"], "unknown");
    let summary = signature["summary"].as_str().unwrap();
    assert!(summary.contains("a condition"), "{summary}");
    let program = [
        "gpg-program",
        "--status-fd=1",
        "--verify",
        "note.sig",
        "note",
    ];
    let output = home.run(&program);
    let status = String::from_utf8_lossy(&output.stdout);
    assert!(
        !output.status.success() && status.contains("ERRSIG"),
        "{output:?}"
    );
    assert!(!status.contains("GOODSIG") && !status.contains("VALIDSIG"));

    let known = [
        "--yes",
        "--sig-notation",
        "!preferred-email-encoding@pgp.com=utf-8",
    ];
    home.gpg(&[&known[..], &["-b", "note"]].concat(), b"");
    assert_eq!(home.json(&["verify", "note.sig"])["outcome"], "valid");
}

#[test]
fn key_revoked_by_somebody_else_gets_a_note() {
    if !have_tools(&["gpg", "gpgconf"]) {
        return;
    }
    let home = Home::new();
    let create = |name| home.gpg(&["--quick-gen-key", name, "ed25519", "sign", "never"], b"");
    create("Friend");
    let listed = String::from_utf8(home.gpg(&["--with-colons", "-k"], b"")).unwrap();
    let friend = listed.lines().find(|line| line.starts_with("fpr")).unwrap();
    let friend = friend.split(':').nth(9).unwrap();
    let wanted = format!(
        "Key-Type: eddsa\nKey-Curve: ed25519\nKey-Usage: sign\nSubkey-Type: ecdh\n\
         Subkey-Curve: cv25519\nName-Real: Owner\nRevoker: 22:{friend}\nExpire-Date: 0\n\
         %commit\n"
    );
    home.gpg(&["--full-gen-key"], wanted.as_bytes());
    home.gpg(&["-u", "Owner", "-b", "note"], b"");
    let import = |key: &[u8]| {
        home.0.write("owner.asc", key);
        home.ok(&["pgp", "import", "owner.asc"]);
        let verified = home.ok(&["verify", "note.sig"]).stdout;
        let sealed = home.ok(&["encrypt", "note", "--force", "-r", "Owner"]);
        (String::from_utf8(verified).unwrap(), messages(&sealed))
    };
    let (verified, sealed) = import(&home.gpg(&["--export", "Owner"], b""));
    assert!(!verified.contains("revoked") && !sealed.contains("revoked"));
    let arguments = "--yes --quiet --pinentry-mode loopback --passphrase-file pw --no-tty \
                     --command-fd 0 --armor --desig-revoke Owner";
    let arguments: Vec<_> = arguments.split_whitespace().collect();
    let revocation = home.start(home.0.command("gpg"), &arguments, b"y\n0\n\ny\n");
    assert!(revocation.status.success(), "{revocation:?}");
    let (verified, sealed) = import(&revocation.stdout);
    let for_git = messages(&home.ok(&["gpg-program", "--verify", "note.sig", "note"]));
    let encrypt = [
        "gpg-program",
        "--always-trust",
        "-ea",
        "-r",
        "Owner",
        "note",
    ];
    let for_mail = messages(&home.ok(&encrypt));
    for text in [verified, sealed, for_git, for_mail] {
        assert!(text.contains("seems to be revoked"), "{text}");
        assert!(text.contains(friend), "{text}");
    }
    let owner = home.json(&["pgp", "show", "Owner"]);
    assert!(
        owner["revoked_by"].as_str().unwrap().contains(friend),
        "{owner}"
    );
    assert_eq!(owner["revocation"], Value::Null);
}
