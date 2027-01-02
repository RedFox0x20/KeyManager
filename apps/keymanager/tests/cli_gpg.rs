//! Uses `km-gpg` like programs that expect `gpg`.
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
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Home(Sandbox);

/// The options that `pass` adds to each command.
const PASS: &str = "--quiet --yes --compress-algo=none --no-encrypt-to --batch --use-agent";

impl Home {
    fn empty() -> Self {
        let home = Self(Sandbox::new());
        std::fs::create_dir(home.path().join("gnupg")).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(home.path().join("gnupg"), mode).unwrap();
        home
    }

    /// Has a post-quantum key without a passphrase, called `Me`.
    fn new() -> Self {
        let home = Self::empty();
        home.generate("Me");
        home
    }

    fn generate(&self, name: &str) {
        self.ok(&format!(
            "pgp generate {name} --no-passphrase --algorithm mldsa65-mlkem768"
        ));
    }

    fn path(&self) -> &Path {
        self.0.path()
    }

    fn isolate(&self, command: &mut Command) {
        isolate(command, self.path());
        command
            .env("KEYMANAGER_PROMPT", "window")
            .env("GNUPGHOME", self.path().join("gnupg"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
    }

    fn start(&self, program: impl Into<PathBuf>, arguments: &str, input: Option<&[u8]>) -> Output {
        let mut command = Command::new(program.into());
        self.isolate(&mut command);
        command.args(arguments.split_whitespace());
        if input.is_some() {
            command.stdin(Stdio::piped());
        }
        let mut child = command.spawn().unwrap();
        if let Some(input) = input {
            // The program may stop before it has read everything.
            let _ = child.stdin.take().unwrap().write_all(input);
        }
        child.wait_with_output().unwrap()
    }

    fn ok(&self, arguments: &str) -> String {
        let output = self.start(env!("CARGO_BIN_EXE_keymanager"), arguments, None);
        assert!(output.status.success(), "{arguments}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn gpg(&self, arguments: &str, input: &str) -> Output {
        let program = env!("CARGO_BIN_EXE_km-gpg");
        self.start(program, arguments, Some(input.as_bytes()))
    }

    fn gpg_ok(&self, arguments: &str, input: &str) -> String {
        let output = self.gpg(arguments, input);
        assert!(output.status.success(), "{arguments}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn fingerprint(&self, name: &str) -> String {
        let keys = self.ok(&format!("--json pgp show {name}"));
        let keys: Value = serde_json::from_str(&keys).unwrap();
        keys["data"]["fingerprint"].as_str().unwrap().to_owned()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let mut command = Command::new("gpgconf");
        self.isolate(&mut command);
        // Ends an agent that the real gpg started, if there is one.
        let _ = command.args(["--kill", "all"]).status();
        let mut command = Command::new("gpgconf");
        self.isolate(&mut command);
        let _ = command.arg("--remove-socketdir").status();
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn commands_of_pass_work_with_a_post_quantum_key() {
    let home = Home::new();
    let list = home.gpg_ok(&format!("{PASS} --list-keys --with-colons Me"), "");
    // The way in which pass finds the subkeys that encrypt.
    let encrypting: Vec<_> = list
        .lines()
        .map(|line| line.split(':').collect::<Vec<_>>())
        .filter(|fields| fields[0] == "sub" && fields[11].contains('e'))
        .map(|fields| fields[4].to_owned())
        .collect();
    assert_eq!(encrypting.len(), 1, "{list}");
    home.gpg_ok(&format!("-e -r Me -o entry.gpg {PASS}"), "hunter2\n");
    assert_eq!(
        home.gpg_ok(&format!("-d {PASS} entry.gpg"), ""),
        "hunter2\n"
    );
    let look = "-v --no-secmem-warning --no-permission-warning --decrypt --list-only \
                --keyid-format long entry.gpg";
    let shown = home.gpg(look, "");
    let expected = format!("gpg: public key is {}\n", encrypting[0]);
    assert_eq!(text(&shown.stderr), expected);
    // It writes over the entry when that changes.
    home.gpg_ok(&format!("-e -r Me -o entry.gpg {PASS}"), "new\n");
    assert_eq!(home.gpg_ok("-d entry.gpg", ""), "new\n");
}

#[test]
fn signed_and_encrypted_message_reports_its_signature() {
    let home = Home::new();
    let sealed = home.gpg_ok("-sea -u Me -r Me", "hello\n");
    assert!(sealed.starts_with("-----BEGIN PGP MESSAGE-----"));
    let opened = home.gpg("--status-fd 2 --decrypt", &sealed);
    assert!(opened.status.success(), "{opened:?}");
    assert_eq!(text(&opened.stdout), "hello\n");
    let status = text(&opened.stderr);
    for line in ["ENC_TO ", "GOODSIG ", "VALIDSIG ", "DECRYPTION_OKAY"] {
        assert!(status.contains(&format!("[GNUPG:] {line}")), "{status}");
    }
}

#[test]
fn every_kind_of_signature_is_made_and_accepted() {
    let home = Home::new();
    home.0.write("letter", "Dear reader\n");
    let created = home.gpg("--status-fd 2 --clearsign -u Me letter", "");
    assert!(
        text(&created.stderr).contains("SIG_CREATED C "),
        "{created:?}"
    );
    home.gpg_ok("--sign -u Me letter", "");
    home.gpg_ok("--detach-sign -u Me letter", "");
    for file in ["letter.asc", "letter.gpg", "letter.sig letter"] {
        let checked = home.gpg(&format!("--status-fd 1 --verify {file}"), "");
        assert!(checked.status.success(), "{file}: {checked:?}");
        assert!(text(&checked.stdout).contains("GOODSIG"), "{checked:?}");
    }
    assert_eq!(home.gpg_ok("-d letter.asc", ""), "Dear reader\n");
    assert_eq!(home.gpg_ok("-d letter.gpg", ""), "Dear reader\n");
    let signature = std::fs::read(home.path().join("letter.sig")).unwrap();
    assert!(signature[0] & 0x80 != 0, "the signature is not binary");
}

#[test]
fn status_goes_to_a_socket_and_after_what_is_there() {
    let home = Home::new();
    home.0
        .write("sealed", home.gpg_ok("-sea -u Me -r Me", "hello\n"));
    let shell = |script: &str, input: Stdio| {
        let mut command = Command::new("sh");
        home.isolate(&mut command);
        command.env("KM_GPG", env!("CARGO_BIN_EXE_km-gpg"));
        let output = command.args(["-c", script]).stdin(input).output().unwrap();
        assert!(output.status.success(), "{script}: {output:?}");
    };
    let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    let theirs = Stdio::from(std::os::fd::OwnedFd::from(theirs));
    shell(
        "\"$KM_GPG\" --status-fd 3 -d sealed 3<&0 0</dev/null",
        theirs,
    );
    let mut status = String::new();
    std::io::Read::read_to_string(&mut ours, &mut status).unwrap();
    assert!(
        status.contains("GOODSIG") && status.contains("DECRYPTION_OKAY"),
        "{status}"
    );
    // Several parts, and one that the caller wrote.
    let script = "exec 3>status; echo first >&3; \"$KM_GPG\" --status-fd 3 -d sealed";
    shell(script, Stdio::null());
    let file = std::fs::read_to_string(home.path().join("status")).unwrap();
    assert_eq!(file, format!("first\n{status}"));
}

#[test]
fn signature_and_data_can_come_from_pipes() {
    let home = Home::new();
    home.generate("Two");
    home.0.write("letter", "Dear reader\n");
    let signature = home.gpg_ok("-ba -u Me letter -o -", "");
    let two = home.gpg_ok("-ba -u Two letter -o -", "");
    let binary = |name: &str| {
        home.gpg_ok(&format!("--yes -b -u {name} -o {name}.sig letter"), "");
        std::fs::read(home.path().join(format!("{name}.sig"))).unwrap()
    };
    // The data is read once for each signature.
    home.0
        .write("both.sig", [binary("Me"), binary("Two")].concat());
    home.0.write("letter.asc", &signature);
    for (arguments, input) in [
        ("--verify - letter", signature.as_str()),
        ("--verify - letter", two.as_str()),
        ("--verify letter.asc /dev/stdin", "Dear reader\n"),
        ("--verify both.sig /dev/stdin", "Dear reader\n"),
        (
            "--status-fd 2 --output - --verify letter.asc -",
            "Dear reader\n",
        ),
    ] {
        home.gpg_ok(arguments, input);
    }
    let sealed = home.gpg_ok("-ea -r Me letter -o -", "");
    assert_eq!(home.gpg_ok("-d /dev/stdin", &sealed), "Dear reader\n");
    let changed = home.gpg("--verify letter.asc /dev/stdin", "Dear writer\n");
    assert_eq!(changed.status.code(), Some(1), "{changed:?}");
    assert!(!home.gpg("--verify - -", &signature).status.success());
}

#[test]
fn real_gpg_gets_what_was_read_from_a_pipe() {
    if !have_tools(&["gpg"]) {
        return;
    }
    let home = Home::new();
    let make = "--batch --passphrase= --quick-generate-key Theirs default default";
    assert!(home.start("gpg", make, None).status.success());
    home.0.write("letter", "Dear reader\n");
    let signed = home.start("gpg", "--batch -b letter", None);
    assert!(signed.status.success(), "{signed:?}");
    let sealed = home.start("gpg", "--batch -ea -r Theirs -o - letter", None);
    let sealed = text(&sealed.stdout);
    home.gpg_ok("--batch --verify letter.sig /dev/stdin", "Dear reader\n");
    assert_eq!(
        home.gpg_ok("--batch -d /dev/stdin", &sealed),
        "Dear reader\n"
    );
    let armored = home.start("gpg", "--batch -ba -o - letter", None);
    home.gpg_ok("--batch --verify /dev/stdin letter", &text(&armored.stdout));
}

/// Makes a key of somebody whose second name is that of another person, and adds it to
/// the contacts of `home`. Returns its fingerprint.
fn add_mallory(home: &Home) -> String {
    let other = Home::empty();
    other.generate("mallory@example.org");
    let names = "pgp add-name mallory@example.org victim@example.org";
    other.ok(names);
    home.0.write("key.asc", other.ok("pgp export mallory"));
    home.ok("contacts import Mallory key.asc");
    home.ok("--yes contacts trust Mallory");
    other.fingerprint("mallory")
}

#[test]
fn contact_cannot_take_the_name_of_somebody_else() {
    let home = Home::new();
    let id = add_mallory(&home);
    let list = home.gpg_ok("--list-keys --with-colons mallory@example.org", "");
    let validity = |name: &str| {
        let line = list
            .lines()
            .find(|line| line.contains(&format!(":{name}:")));
        line.unwrap().split(':').nth(1).unwrap().to_owned()
    };
    assert_eq!(validity("mallory@example.org"), "f", "{list}");
    assert_eq!(validity("victim@example.org"), "-", "{list}");
    let refused = home.gpg("--status-fd 2 -e -r victim@example.org", "x");
    assert!(
        !refused.status.success() && refused.stdout.is_empty(),
        "{refused:?}"
    );
    let message = text(&refused.stderr);
    assert!(message.contains(&format!("INV_RECP 10 {id}")), "{message}");
    assert!(message.contains("contacts add"), "{message}");
    home.gpg_ok("-ea -r mallory@example.org", "x");
    home.gpg_ok(&format!("-ea -r {id}"), "x");
    if have_tools(&["gpg"]) {
        // The key of the right person may be there.
        let make = "--batch --passphrase= --quick-generate-key victim@example.org ed25519 default";
        assert!(home.start("gpg", make, None).status.success());
        let list = home.gpg_ok("--list-keys --with-colons victim@example.org", "");
        assert!(list.contains("\nuid:u::::"), "{list}");
    }
    home.ok("contacts add Mallory --address victim@example.org");
    home.gpg_ok("-ea -r victim@example.org", "x");
}

#[test]
fn contents_cannot_imitate_us_in_a_terminal() {
    if !have_tools(&["script"]) {
        return;
    }
    let home = Home::new();
    home.0
        .write("letter", "hello\u{1b}[2Akm-gpg: Good signature");
    home.gpg_ok("-e -r Me -o sealed letter", "");
    home.0.write("letter", b"\0\xff");
    home.gpg_ok("--sign -u Me -o binary letter", "");
    let run = |arguments| {
        km_testkit::run_in_terminal(env!("CARGO_BIN_EXE_km-gpg"), home.path(), arguments)
    };
    let (code, shown) = run("-d sealed");
    assert_eq!(code, Some(0), "{shown}");
    assert!(
        shown.contains("hello\u{fffd}[2A") && !shown.contains('\u{1b}'),
        "{shown}"
    );
    let (code, shown) = run("-d binary");
    assert_eq!(code, Some(2), "{shown}");
    assert!(shown.contains("--output"), "{shown}");
}

#[test]
fn changed_text_is_withheld() {
    let home = Home::new();
    let signed = home.gpg_ok("--clearsign -u Me", "pay 1\n");
    let changed = home.gpg("--status-fd 2 -d", &signed.replace("pay 1", "pay 9"));
    assert_eq!(changed.status.code(), Some(1), "{changed:?}");
    assert!(changed.stdout.is_empty(), "{changed:?}");
    assert!(text(&changed.stderr).contains("BADSIG"), "{changed:?}");
}

#[test]
fn existing_file_is_replaced_only_when_asked() {
    let home = Home::new();
    home.0.write("out", "old");
    let refused = home.gpg("-e -r Me -o out", "new");
    assert!(!refused.status.success(), "{refused:?}");
    assert_eq!(std::fs::read(home.path().join("out")).unwrap(), b"old");
}

#[test]
fn unconfirmed_and_unknown_recipients_are_refused() {
    let home = Home::new();
    let other = Home::new();
    other.generate("Friend");
    let key = other.ok("pgp export Friend");
    home.0.write("friend.asc", &key);
    home.ok("pgp import friend.asc");
    let refused = home.gpg("--status-fd 2 -e -r Friend", "x");
    assert!(!refused.status.success() && refused.stdout.is_empty());
    let id = other.fingerprint("Friend");
    let expected = format!("INV_RECP 10 {id}");
    assert!(text(&refused.stderr).contains(&expected), "{refused:?}");
    let sealed = home.gpg("--always-trust -e -r Friend", "x");
    assert!(sealed.status.success(), "{sealed:?}");
    // The real one is asked, and has neither.
    let unknown = home.gpg("-e -r Me -r Nobody", "x");
    assert!(!unknown.status.success() && unknown.stdout.is_empty());
}

#[test]
fn similar_address_never_stands_in_for_the_right_one() {
    if !have_tools(&["gpg"]) {
        return;
    }
    let home = Home::empty();
    home.generate("joann@example.org");
    // The real one is asked, and does not have the key either.
    for arguments in ["-ea -r ann@example.org", "-ba -u ann@example.org"] {
        let refused = home.gpg(arguments, "x");
        assert!(!refused.status.success(), "{refused:?}");
        assert!(refused.stdout.is_empty(), "{refused:?}");
        let message = text(&refused.stderr);
        assert!(message.starts_with("gpg: "), "{message}");
    }
    let list = home.gpg_ok("--list-keys --with-colons ann@example.org", "");
    assert!(list.contains(":joann@example.org:"), "{list}");

    let make = "--batch --passphrase= --quick-generate-key ann@example.org default default";
    let created = home.start("gpg", make, None);
    assert!(created.status.success(), "{created:?}");
    let sealed = home.gpg_ok("--batch -ea -r ann@example.org", "secret\n");
    let opened = home.start("gpg", "--batch -d", Some(sealed.as_bytes()));
    assert_eq!(text(&opened.stdout), "secret\n", "{opened:?}");
    let list = home.gpg_ok("--list-keys --with-colons ann@example.org", "");
    assert!(list.contains(":ann@example.org:"), "{list}");
}

/// A key called `Old` that `gpg` 2.4 made and exported for this test only.
///
/// It is not a new one each time, because `sq` refuses one of some hundred keys
/// that `gpg` exports without a passphrase: those that begin with a zero byte.
const CLASSICAL_KEY: &str = "-----BEGIN PGP PRIVATE KEY BLOCK-----

lFgEazUEJxYJKwYBBAHaRw8BAQdAYPTi+NDH4H1xKHR2pBxdyMEaywsseN1kq5zq
0NacI7UAAP49QFWmvZdLPbhIKE7mLx41V+9Dlcpp9oOa0cCVv33QFhDctANPbGSI
kAQTFgoAOBYhBO42sgO5R3tK4nw6TrAMfaTOua74BQJrNQQnAhsDBQsJCAcCBhUK
CQgLAgQWAgMBAh4BAheAAAoJELAMfaTOua74VREA+wYeZglthh0YguuqeodKqNsX
+RiNaW6kQeaM/pdIynAjAP4tv3MWnzOXh331/hN80GlEVXtQjRCCAJKcNNU1A4vt
B5xdBGs1BCcSCisGAQQBl1UBBQEBB0ATBJfuVJz/kmjOCZzHuTR6YYoT4S5uvUrD
bA+tgBQsJwMBCAcAAP9qL8ctI1ElFotEjPpsu9L+5CESg8rGl+J/ARBGeP/e+BFN
iHgEGBYKACAWIQTuNrIDuUd7SuJ8Ok6wDH2kzrmu+AUCazUEJwIbDAAKCRCwDH2k
zrmu+AdvAQDUI6umQ3HIvLyMM4VU7+NhKh/2kOUj7oxo0qcpHYHy/gEAixfltH/A
zuGg3lhsV/ZUQEeOtccx+q9Esh1N+cHr0wk=
=M+Kj
-----END PGP PRIVATE KEY BLOCK-----
";

#[test]
fn real_programs_read_messages_for_a_classical_key() {
    if !have_tools(&["gpg", "sq"]) {
        return;
    }
    let home = Home::empty();
    home.0.write("old.asc", CLASSICAL_KEY);
    let known = home.start("gpg", "--batch --import old.asc", None);
    assert!(known.status.success(), "{known:?}");
    home.ok("pgp import old.asc");
    home.ok("pgp claim Old --yes");

    let sealed = home.gpg_ok("-sea -u Old -r Old", "hello\n");
    let opened = home.start("gpg", "--status-fd 2 -d", Some(sealed.as_bytes()));
    assert_eq!(text(&opened.stdout), "hello\n", "{opened:?}");
    assert!(text(&opened.stderr).contains("GOODSIG"), "{opened:?}");
    home.0.write("sealed.asc", &sealed);
    let opened = home.start("sq", "decrypt --recipient-file old.asc sealed.asc", None);
    assert_eq!(text(&opened.stdout), "hello\n", "{opened:?}");

    // Both know the key, and the list has it once, with the same facts.
    let ours = home.gpg_ok("--list-keys --with-colons", "");
    assert_eq!(
        ours.matches("\npub:").count() + usize::from(ours.starts_with("pub:")),
        1
    );
    let theirs = home.start("gpg", "--list-keys --with-colons", None);
    let facts = |list: &str| -> Vec<Vec<String>> {
        let lines = list.lines().map(|line| line.split(':').collect::<Vec<_>>());
        lines
            .filter(|fields| ["pub", "sub", "fpr"].contains(&fields[0]))
            .map(|fields| {
                [0, 2, 3, 4, 5, 6, 9, 11]
                    .iter()
                    .filter_map(|&index| fields.get(index).map(|field| (*field).to_owned()))
                    .collect()
            })
            .collect()
    };
    assert_eq!(facts(&ours), facts(&text(&theirs.stdout)));
}

#[test]
fn messages_for_other_keys_go_to_the_real_gpg() {
    if !have_tools(&["gpg"]) {
        return;
    }
    let home = Home::new();
    let make = "--batch --passphrase= --quick-generate-key Theirs default default";
    assert!(home.start("gpg", make, None).status.success());
    let sealed = home.gpg_ok("--batch -ea -r Theirs", "secret\n");
    assert_eq!(home.gpg_ok("--batch -d", &sealed), "secret\n");
    let list = home.gpg_ok("--list-secret-keys --with-colons", "");
    assert!(
        list.contains("::Me:") && list.contains("::Theirs:"),
        "{list}"
    );
}

#[test]
fn message_to_an_old_key_of_ours_opens() {
    if !have_tools(&["gpg"]) {
        return;
    }
    let home = Home::empty();
    let real = |arguments: &str| {
        let common = "--batch --yes --quiet --trust-model always --pinentry-mode loopback";
        let mut command = home.0.command("gpg");
        home.isolate(&mut command);
        // Another keyring, so that the real one cannot help afterwards.
        command.env("GNUPGHOME", home.path());
        command.args(common.split(' ')).args(["--passphrase", ""]);
        let output = command.args(arguments.split(' ')).output().unwrap();
        assert!(output.status.success(), "{arguments}: {output:?}");
        output.stdout
    };
    real("--quick-gen-key Old dsa2048 sign never");
    let listed = String::from_utf8(real("--with-colons -k")).unwrap();
    let id = listed.lines().find(|line| line.starts_with("fpr")).unwrap();
    let id = id.split(':').nth(9).unwrap();
    real(&format!("--quick-add-key {id} elg2048 encr never"));
    std::fs::write(home.path().join("text"), "secret text").unwrap();
    real(&format!("-r {id} -o sealed.gpg -e text"));
    std::fs::write(home.path().join("key"), real("--export-secret-keys")).unwrap();
    home.ok("pgp import key --mine");
    let opened = home.gpg("--batch --quiet -d sealed.gpg", "");
    assert!(opened.status.success(), "{opened:?}");
    assert_eq!(opened.stdout, b"secret text");
}

#[test]
fn secrets_for_the_real_gpg_stay_out_of_the_log() {
    let home = Home::empty();
    km_testkit::write_fake_tool(&home.path().join("bin/gpg"), "done");
    let mut command = Command::new(env!("CARGO_BIN_EXE_km-gpg"));
    home.isolate(&mut command);
    let path = std::env::var_os("PATH").unwrap();
    let folders = std::iter::once(home.path().join("bin")).chain(std::env::split_paths(&path));
    command
        .env("PATH", std::env::join_paths(folders).unwrap())
        .args(["--batch", "--passphrase", "s3cret-1", "--comment=s3cret-2"])
        .args(["--passphrase-fd", "0", "--quick-gen-key", "Bob\ns3cret-3"]);
    let output = command.output().unwrap();
    assert_eq!(text(&output.stdout), "done\n", "{output:?}");

    let log = std::fs::read_to_string(home.path().join("data/activity.jsonl")).unwrap();
    assert!(!log.contains("s3cret"), "{log}");
    // Once for the program behind `km-gpg`, and once for the real one.
    let shown = "--batch --passphrase [hidden] --comment=[hidden] --passphrase-fd 0 \
                 --quick-gen-key [hidden]";
    let commands = home.ok("log show --type command");
    let lines: Vec<_> = commands.lines().collect();
    assert_eq!(lines.len(), 2, "{commands}");
    assert!(
        lines[0].ends_with(&format!("keymanager gpg-program {shown}")),
        "{commands}"
    );
    assert!(
        lines[1].ends_with(&format!("KEYMANAGER_GPG=1 gpg {shown}")),
        "{commands}"
    );
}
