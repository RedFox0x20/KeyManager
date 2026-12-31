//! Signs, checks, encrypts and decrypts from scripts.
// Only tests call these helpers, and a panic there names the line that failed.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use assert_cmd::Command;
use km_testkit::isolated;
#[cfg(unix)]
use km_testkit::{have_tools, run_in_terminal};
use serde_json::Value;
use std::process::Output;

struct Home(tempfile::TempDir);

impl Home {
    /// A home with a protected OpenPGP key of a person with this name.
    fn new(name: &str) -> Self {
        let home = Self(tempfile::tempdir().unwrap());
        home.write("pw", "secret\n");
        home.write("bad", "wrong\n");
        home.write("note", "hello\n");
        let modern = ["--algorithm", "mldsa65-mlkem768"];
        home.ok(&[
            &["pgp", "generate", name, "--passphrase-file", "pw"],
            &modern[..],
        ]
        .concat());
        home
    }

    fn write(&self, name: &str, contents: impl AsRef<[u8]>) {
        std::fs::write(self.0.path().join(name), contents).unwrap();
    }

    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.0.path().join(name)).unwrap()
    }

    fn exists(&self, name: &str) -> bool {
        self.0.path().join(name).exists()
    }

    fn run_with(&self, arguments: &[&str], input: &[u8]) -> Output {
        Command::from_std(isolated(env!("CARGO_BIN_EXE_keymanager"), self.0.path()))
            .args(arguments)
            .write_stdin(input)
            .output()
            .unwrap()
    }

    fn run(&self, arguments: &[&str]) -> Output {
        self.run_with(arguments, b"")
    }

    fn code(&self, arguments: &[&str]) -> i32 {
        self.run(arguments).status.code().unwrap()
    }

    fn ok(&self, arguments: &[&str]) -> Vec<u8> {
        let output = self.run(arguments);
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        output.stdout
    }

    /// Imports the public key of someone else.
    fn meet(&self, other: &Self, name: &str) {
        self.write("other.asc", other.ok(&["pgp", "export", name]));
        self.ok(&["pgp", "import", "other.asc"]);
    }
}

const PW: [&str; 2] = ["--passphrase-file", "pw"];

fn with_passphrase<'a>(arguments: &[&'a str]) -> Vec<&'a str> {
    [arguments, &PW[..]].concat()
}

#[test]
fn signature_is_checked_with_distinct_exit_codes() {
    let (me, other) = (Home::new("Me"), Home::new("Other"));
    me.ok(&with_passphrase(&["sign", "note"]));
    let data = me.ok(&["--json", "verify", "note.asc"]);
    let data: Value = serde_json::from_slice(&data).unwrap();
    assert_eq!(data["data"]["outcome"], "valid");
    // Someone who lacks the key cannot tell.
    other.write("note.asc", me.read("note.asc"));
    assert_eq!(other.code(&["verify", "note.asc"]), 4);
    other.meet(&me, "Me");
    // The signature is genuine, but the name on a key proves nothing yet.
    let strict = ["verify", "note.asc", "--require-trusted"];
    let output = other.run(&["--json", "verify", "note.asc"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let warning = String::from_utf8(output.stderr).unwrap();
    assert!(warning.contains("warning: Nobody confirmed"), "{warning}");
    let data: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(data["data"]["verified"], true);
    assert_eq!(data["data"]["trusted"], false);
    assert_eq!(other.code(&strict), 4);
    other.ok(&["contacts", "import", "My friend", "other.asc"]);
    assert_eq!(other.code(&strict), 4);
    other.ok(&["contacts", "trust", "friend", "--yes"]);
    let text = String::from_utf8(other.ok(&["verify", "note.asc"])).unwrap();
    assert!(
        text.contains("by My friend, whose key you verified"),
        "{text}"
    );
    assert_eq!(
        other
            .run_with(&["verify", "note.asc", "-"], b"hello\n")
            .status
            .code(),
        Some(0)
    );
    other.ok(&["contacts", "reject", "friend"]);
    let output = other.run(&["verify", "note.asc"]);
    assert_eq!(output.status.code(), Some(3));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("that you rejected"), "{text}");
    assert_eq!(other.code(&["encrypt", "note", "-r", "Me"]), 1);
    other.ok(&["contacts", "trust", "friend", "--yes"]);
    other.write("note", "changed\n");
    assert_eq!(other.code(&["verify", "note.asc"]), 3);
    assert_eq!(other.code(&["verify", "note"]), 1);
}

#[test]
fn signing_needs_the_right_passphrase_and_keeps_existing_files() {
    let me = Home::new("Me");
    assert_eq!(me.code(&["sign", "note"]), 5);
    assert_eq!(me.code(&["sign", "note", "--passphrase-file", "bad"]), 5);
    assert!(!me.exists("note.asc"));
    me.write("note.asc", "mine");
    assert_eq!(me.code(&with_passphrase(&["sign", "note"])), 1);
    assert_eq!(me.read("note.asc"), b"mine");
    me.ok(&with_passphrase(&["sign", "note", "--force"]));
    assert_eq!(me.code(&["verify", "note.asc"]), 0);
}

#[test]
fn clear_text_stays_readable_and_is_only_returned_when_genuine() {
    let me = Home::new("Me");
    let signed = me.ok(&with_passphrase(&[
        "sign",
        "note",
        "--clear-text",
        "-o",
        "-",
    ]));
    me.write("signed", &signed);
    assert_eq!(
        me.ok(&["verify", "signed", "-o", "-"]).trim_ascii(),
        b"hello"
    );
    let changed = String::from_utf8(signed)
        .unwrap()
        .replace("hello", "goodbye");
    me.write("changed", changed);
    let output = me.run(&["verify", "changed", "-o", "-"]);
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty(), "{output:?}");
}

#[test]
fn ssh_signature_is_accepted_from_own_keys_and_allowed_signers() {
    let (me, other) = (Home::new("Me"), Home::new("Other"));
    me.ok(&["ssh", "generate", "id_me", "--no-passphrase"]);
    me.ok(&["sign", "note", "--ssh-key", "id_me"]);
    assert_eq!(me.code(&["verify", "note.sig"]), 0);
    assert_eq!(me.code(&["verify", "note.sig", "--namespace", "git"]), 3);
    other.write("note.sig", me.read("note.sig"));
    assert_eq!(other.code(&["verify", "note.sig"]), 4);
    let public = String::from_utf8(me.read("ssh/id_me.pub")).unwrap();
    other.write("allowed", format!("me@example.org {public}"));
    let args = ["verify", "note.sig", "--allowed-signers", "allowed"];
    let text = String::from_utf8(other.ok(&args)).unwrap();
    assert!(text.contains("me@example.org"), "{text}");
    other.write("note", "changed\n");
    assert_eq!(other.code(&args), 3);
}

#[test]
fn signed_message_travels_to_another_person() {
    let (me, other) = (Home::new("Me"), Home::new("Other"));
    me.meet(&other, "Other");
    let args = ["encrypt", "note", "-r", "Other", "--sign", "Me"];
    let output = me.run(&with_passphrase(&args));
    assert!(output.status.success(), "{output:?}");
    // I am not a recipient.
    assert_eq!(me.code(&["decrypt", "note.pgp", "-o", "-"]), 1);

    let message = me.read("note.pgp");
    other.write("in.txt.pgp", &message);
    assert_eq!(other.code(&["decrypt", "in.txt.pgp"]), 5);
    let output = other.run(&with_passphrase(&["decrypt", "in.txt.pgp"]));
    assert!(output.status.success(), "{output:?}");
    let messages = String::from_utf8(output.stderr).unwrap();
    assert!(messages.contains("Cannot be checked"), "{messages}");
    assert_eq!(other.read("in.txt"), b"hello\n");
    other.meet(&me, "Me");
    let args = ["decrypt", "in.txt.pgp", "-o", "-", "--force"];
    let output = other.run(&with_passphrase(&args));
    assert_eq!(output.stdout, b"hello\n");
    let messages = String::from_utf8(output.stderr).unwrap();
    assert!(messages.contains("Valid signature by Me"), "{messages}");
}

#[test]
fn note_names_recipients_that_nobody_verified() {
    let (me, other) = (Home::new("Me"), Home::new("Other"));
    me.meet(&other, "Other");
    let encrypt = |name| {
        let args = ["--batch", "encrypt", "-", "--armor", "-r", name];
        let output = me.run_with(&args, b"hello");
        assert!(output.status.success(), "{output:?}");
        assert!(output.stdout.starts_with(b"-----BEGIN PGP MESSAGE"));
        String::from_utf8(output.stderr).unwrap()
    };
    let note = encrypt("Other");
    assert!(
        note.contains("not verified that the OpenPGP key of Other is theirs")
            && note.contains("contacts import"),
        "{note}"
    );
    me.ok(&["contacts", "import", "My friend", "other.asc"]);
    let note = encrypt("Other");
    assert!(
        note.contains("OpenPGP key of My friend is theirs")
            && note.contains("`keymanager contacts trust 'My friend'`"),
        "{note}"
    );
    me.ok(&["contacts", "trust", "friend", "--yes"]);
    assert_eq!(encrypt("Other"), "");
    assert_eq!(encrypt("Me"), "");
}

#[test]
fn public_ssh_key_of_someone_else_is_not_taken_for_an_own_one() {
    let (me, other) = (Home::new("Me"), Home::new("Other"));
    me.ok(&["ssh", "generate", "id_me", "--no-passphrase"]);
    me.ok(&["sign", "note", "--ssh-key", "id_me"]);
    other.ok(&["ssh", "generate", "id_other", "--no-passphrase"]);
    other.write("ssh/friend.pub", me.read("ssh/id_me.pub"));
    other.write("note.sig", me.read("note.sig"));
    assert_eq!(other.code(&["verify", "note.sig"]), 4);
    other.ok(&["contacts", "import", "Friend", "ssh/friend.pub"]);
    assert_eq!(other.code(&["verify", "note.sig"]), 0);
    assert_eq!(other.code(&["verify", "note.sig", "--require-trusted"]), 4);
    other.ok(&["contacts", "trust", "Friend", "--yes"]);
    assert_eq!(other.code(&["verify", "note.sig"]), 0);
    // A list of signers that the user names is the only one that counts.
    other.write("nobody", "");
    let args = ["verify", "note.sig", "--allowed-signers", "nobody"];
    assert_eq!(other.code(&args), 4);
    other.ok(&["contacts", "reject", "Friend"]);
    assert_eq!(other.code(&["verify", "note.sig"]), 3);
}

#[test]
fn message_stays_readable_after_its_signer_revoked_the_key() {
    let (me, other) = (Home::new("Me"), Home::new("Other"));
    me.meet(&other, "Other");
    let args = ["encrypt", "note", "-r", "Other", "--sign", "Me"];
    me.ok(&with_passphrase(&args));
    me.ok(&with_passphrase(&["pgp", "revoke", "Me", "--yes"]));
    other.meet(&me, "Me");
    other.write("in.pgp", me.read("note.pgp"));
    let output = other.run(&with_passphrase(&["decrypt", "in.pgp", "-o", "-"]));
    assert_eq!(output.stdout, b"hello\n", "{output:?}");
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let messages = String::from_utf8(output.stderr).unwrap();
    assert!(messages.contains("Do not rely on"), "{messages}");
}

#[test]
fn every_key_is_tried_when_the_recipient_is_hidden() {
    if !km_testkit::have_tools(&["gpg"]) {
        return;
    }
    let me = Home::new("Me");
    let sandbox = km_testkit::Sandbox::new();
    for (name, file) in [("Alice", "bad"), ("Zoe", "pw")] {
        let args = ["--algorithm", "gnupg-compatible", "--passphrase-file", file];
        me.ok(&[&["pgp", "generate", name], &args[..]].concat());
    }
    sandbox.run_ok(
        "gpg",
        &["--batch", "--import"],
        &me.ok(&["pgp", "export", "Zoe"]),
    );
    let args = [
        "--batch",
        "--trust-model",
        "always",
        "-R",
        "Zoe",
        "--encrypt",
    ];
    me.write("in.pgp", sandbox.run_ok("gpg", &args, b"hello"));
    let decrypt = |file| {
        me.run(&[
            "decrypt",
            "in.pgp",
            "-o",
            "-",
            "--force",
            "--passphrase-file",
            file,
        ])
    };
    assert_eq!(decrypt("pw").stdout, b"hello");
    // This passphrase opens only the wrong key.
    assert_eq!(decrypt("bad").status.code(), Some(1));
    me.write("none", "neither");
    assert_eq!(decrypt("none").status.code(), Some(5));
}

#[test]
fn damaged_message_produces_no_file() {
    let me = Home::new("Me");
    me.write("big", vec![7; 300_000]);
    me.ok(&["encrypt", "big", "-r", "Me"]);
    let mut message = me.read("big.pgp");
    let end = message.len() - 40;
    message[end] ^= 1;
    me.write("damaged.pgp", message);
    assert_eq!(me.code(&with_passphrase(&["decrypt", "damaged.pgp"])), 1);
    assert!(!me.exists("damaged"));
    let output = me.run(&with_passphrase(&["decrypt", "damaged.pgp", "-o", "-"]));
    assert_eq!(output.stdout, [] as [u8; 0]);
}

#[test]
fn password_opens_a_message_without_any_key() {
    let me = Home::new("Me");
    let args = ["encrypt", "-", "--armor", "--password-file", "pw"];
    let output = me.run_with(&args, b"hello");
    assert!(output.status.success(), "{output:?}");
    assert!(output.stdout.starts_with(b"-----BEGIN PGP MESSAGE"));
    let decrypt = |file| {
        let args = ["decrypt", "-", "--password-file", file];
        me.run_with(&args, &output.stdout)
    };
    assert_eq!(decrypt("pw").stdout, b"hello");
    assert_eq!(decrypt("bad").status.code(), Some(5));
    // The older format notices a wrong password in another way.
    let args = ["encrypt", "note", "--for-gnupg", "--password-file", "pw"];
    me.ok(&args);
    let args = ["decrypt", "note.pgp", "-o", "-", "--password-file", "bad"];
    assert_eq!(me.code(&args), 5);
}

#[test]
fn encryption_without_a_recipient_is_refused_and_a_weak_one_is_named() {
    let me = Home::new("Me");
    assert_eq!(me.code(&["encrypt", "note"]), 1);
    let old = ["pgp", "generate", "Old", "--algorithm", "gnupg-compatible"];
    me.ok(&[&old[..], &["--no-passphrase"]].concat());
    let output = me.run(&["encrypt", "note", "-r", "Me", "-r", "Old"]);
    assert!(output.status.success(), "{output:?}");
    let warning = String::from_utf8(output.stderr).unwrap();
    assert!(
        warning.contains("Not post-quantum, because of the key of Old"),
        "{warning}"
    );
}

#[test]
fn imported_secret_key_is_trusted_only_after_a_confirmation() {
    let (me, stranger) = (Home::new("Me"), Home::new("Stranger"));
    stranger.ok(&["pgp", "generate", "Open", "--no-passphrase"]);
    stranger.ok(&with_passphrase(&["sign", "note", "--key", "Stranger"]));
    me.write("note.asc", stranger.read("note.asc"));
    let secret = ["pgp", "export", "Stranger", "--secret"];
    me.write("secret.asc", stranger.ok(&secret));

    // Not even --yes answers whether the key is one's own.
    let output = me.run(&["--yes", "pgp", "import", "secret.asc"]);
    assert!(output.status.success(), "{output:?}");
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains("is not verified"), "{message}");
    let output = me.run(&["verify", "note.asc", "--require-trusted"]);
    assert_eq!(output.status.code(), Some(4), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("keymanager pgp claim"), "{text}");

    assert_eq!(me.code(&["pgp", "claim", "Stranger"]), 1);
    me.ok(&["--yes", "pgp", "claim", "Stranger"]);
    me.ok(&["verify", "note.asc"]);
    // The key that was created here never needed it.
    me.ok(&with_passphrase(&[
        "sign", "note", "--key", "Me", "--force",
    ]));
    me.ok(&["verify", "note.asc"]);

    let other = Home::new("Other");
    other.write("note.asc", stranger.read("note.asc"));
    other.write("secret.asc", me.read("secret.asc"));
    other.ok(&["pgp", "import", "secret.asc", "--mine"]);
    other.ok(&["verify", "note.asc"]);
}

#[test]
fn imported_private_ssh_key_is_trusted_only_after_a_confirmation() {
    let (me, stranger) = (Home::new("Me"), Home::new("Stranger"));
    stranger.ok(&["ssh", "generate", "id", "--no-passphrase"]);
    stranger.ok(&["sign", "note", "--ssh-key", "id"]);
    me.write("note.sig", stranger.read("note.sig"));
    me.write("sent", stranger.read("ssh/id"));
    let output = me.run(&["ssh", "import", "sent", "--name", "sent"]);
    assert!(output.status.success(), "{output:?}");
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains("is not verified"), "{message}");
    assert_eq!(me.code(&["verify", "note.sig", "--require-trusted"]), 4);
    me.ok(&["--yes", "ssh", "claim", "sent"]);
    me.ok(&["verify", "note.sig"]);
    // A second copy of an own key is no news.
    me.ok(&["ssh", "import", "sent", "--name", "copy"]);
    me.ok(&["verify", "note.sig"]);
    me.ok(&["--yes", "ssh", "delete", "copy"]);
    // The confirmation goes with the key.
    me.ok(&["--yes", "ssh", "delete", "sent"]);
    me.ok(&["ssh", "import", "sent", "--name", "again"]);
    assert_eq!(me.code(&["verify", "note.sig", "--require-trusted"]), 4);
    me.ok(&["--yes", "ssh", "delete", "again"]);
    me.ok(&["ssh", "import", "sent", "--name", "mine", "--mine"]);
    me.ok(&["verify", "note.sig"]);
}

#[test]
fn private_ssh_keys_in_the_folder_of_ssh_are_the_users_own() {
    let (me, computer) = (Home::new("Me"), Home::new("Other"));
    computer.ok(&["ssh", "generate", "id", "--no-passphrase"]);
    computer.ok(&["sign", "note", "--ssh-key", "id"]);
    me.write("note.sig", computer.read("note.sig"));
    std::fs::create_dir_all(me.0.path().join("ssh")).unwrap();
    me.write("ssh/id", computer.read("ssh/id"));
    me.write("ssh/id.pub", computer.read("ssh/id.pub"));
    let text = String::from_utf8(me.ok(&["verify", "note.sig"])).unwrap();
    assert!(text.contains("your SSH key id"), "{text}");
}

#[test]
fn unconfirmed_ssh_key_stays_so_until_its_last_copy_is_deleted() {
    let (me, stranger) = (Home::new("Me"), Home::new("Stranger"));
    stranger.ok(&["ssh", "generate", "id", "--no-passphrase"]);
    stranger.ok(&["sign", "note", "--ssh-key", "id"]);
    me.write("note.sig", stranger.read("note.sig"));
    me.write("sent", stranger.read("ssh/id"));
    me.ok(&["ssh", "import", "sent", "--name", "one"]);
    me.ok(&["ssh", "import", "sent", "--name", "two"]);
    me.ok(&["--yes", "ssh", "delete", "one"]);
    assert_eq!(me.code(&["verify", "note.sig", "--require-trusted"]), 4);
}

/// What a sender could write to imitate our own words, and binary data.
#[cfg(unix)]
const TRICK: &str = "\rhello\u{1b}[2J\u{1b}[H\u{202e}Valid signature by Bank.";
#[cfg(unix)]
const BINARY: [&[u8]; 2] = [b"\x7fELF\xff", b"text\0more"];

#[cfg(unix)]
#[test]
fn contents_cannot_control_the_terminal() {
    if !have_tools(&["script"]) {
        return;
    }
    let home = Home::new("Me");
    let program = env!("CARGO_BIN_EXE_keymanager");
    let show = |arguments: &str| run_in_terminal(program, home.0.path(), arguments);
    let encrypt = |contents: &[u8]| {
        home.write("in", contents);
        home.ok(&["encrypt", "in", "--force", "--password-file", "pw"]);
    };
    encrypt(TRICK.as_bytes());
    let decrypt = "decrypt in.pgp -o - --password-file pw";
    let (code, shown) = show(decrypt);
    assert_eq!(code, Some(0), "{shown}");
    assert!(!shown.contains(['\u{1b}', '\u{202e}']), "{shown:?}");
    let clean = "\u{fffd}hello\u{fffd}[2J\u{fffd}[H\u{fffd}Valid signature by Bank.\r\n";
    // Our own words follow on a line of their own.
    assert!(shown.starts_with(clean), "{shown:?}");
    assert!(shown[clean.len()..].starts_with("The message is not signed"));
    // Everything else gets exactly what the sender wrote.
    let piped = home.ok(&decrypt.split(' ').collect::<Vec<_>>());
    assert_eq!(piped, TRICK.as_bytes());

    for contents in BINARY {
        encrypt(contents);
        let (code, shown) = show(decrypt);
        assert_eq!(code, Some(1), "{shown}");
        assert!(shown.contains("--output"), "{shown:?}");
        assert!(!shown.contains(['\0', '\u{7f}']) && !shown.contains("more"));
        let piped = home.ok(&decrypt.split(' ').collect::<Vec<_>>());
        assert_eq!(piped, contents);
    }

    home.write("in", TRICK);
    home.ok(&with_passphrase(&["sign", "--clear-text", "in"]));
    let (code, shown) = show("verify in.asc -o -");
    assert_eq!(code, Some(0), "{shown}");
    assert!(!shown.contains(['\u{1b}', '\u{202e}']), "{shown:?}");
    let ours = shown.rfind("Valid signature by Me.").unwrap();
    assert!(shown[..ours].ends_with('\n'), "{shown:?}");
    assert!(ours > shown.find("by Bank").unwrap());
}

#[cfg(unix)]
#[test]
fn signal_leaves_no_part_of_a_file_behind() {
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    let me = Home::new("Me");
    let mut program = isolated(env!("CARGO_BIN_EXE_keymanager"), me.0.path())
        .args(["encrypt", "-", "-r", "Me", "--output", "sealed"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let parts = || {
        let names = me.0.path().read_dir().unwrap();
        let names = names.map(|entry| entry.unwrap().file_name());
        let is_part =
            |name: &std::ffi::OsString| name.to_string_lossy().starts_with(".keymanager-");
        names.filter(is_part).count()
    };
    let start = Instant::now();
    while parts() == 0 {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "nothing is written"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let id = program.id().to_string();
    let killed = std::process::Command::new("kill").arg(id).status().unwrap();
    assert!(killed.success());
    let status = program.wait().unwrap();
    assert_eq!(status.signal(), Some(15));
    assert_eq!(parts(), 0);
}

#[cfg(unix)]
#[test]
fn a_password_is_typed_while_the_data_comes_from_a_pipe() {
    if !have_tools(&["script"]) {
        return;
    }
    let home = Home::new("Me");
    let encrypt = |options: &str| {
        let line = format!("printf data | $PROGRAM {options} encrypt - --password > out.asc");
        Command::from_std(isolated("script", home.0.path()))
            .args(["-qec", &line, "/dev/null"])
            .env("SHELL", "/bin/sh")
            .env("PROGRAM", env!("CARGO_BIN_EXE_keymanager"))
            .env_remove("KEYMANAGER_NO_TERMINAL")
            .write_stdin("typed\ntyped\n")
            .output()
            .unwrap()
    };
    let output = encrypt("");
    assert!(output.status.success(), "{output:?}");
    home.write("typed", "typed");
    let decrypt = ["decrypt", "out.asc", "-o", "-", "--password-file", "typed"];
    assert_eq!(home.ok(&decrypt), b"data");
    let output = encrypt("--batch");
    let shown = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(5));
    assert!(shown.contains("use --password-file"), "{shown}");
}

#[test]
fn json_and_contents_do_not_share_an_output() {
    let home = Home::new("Me");
    home.write("text", "hello\n");
    home.ok(&["sign", "text", "--clear-text", "--passphrase-file", "pw"]);
    let output = home.run(&["--json", "verify", "text.asc", "-o", "-"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert_eq!(home.ok(&["verify", "text.asc", "-o", "-"]), b"hello\n");
}
