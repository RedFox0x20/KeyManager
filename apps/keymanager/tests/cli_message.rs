//! Signs, checks, encrypts and decrypts from scripts.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use assert_cmd::Command;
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
        home.ok(&["pgp", "generate", name, "--passphrase-file", "pw"]);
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
        Command::cargo_bin("keymanager")
            .unwrap()
            .current_dir(self.0.path())
            .env("KEYMANAGER_HOME", self.0.path())
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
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
    assert_eq!(other.code(&["verify", "note.asc"]), 0);
    assert_eq!(
        other
            .run_with(&["verify", "note.asc", "-"], b"hello\n")
            .status
            .code(),
        Some(0)
    );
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
    assert!(output.stderr.is_empty(), "{output:?}");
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
fn public_ssh_key_of_someone_else_is_not_taken_for_an_own_one() {
    let (me, other) = (Home::new("Me"), Home::new("Other"));
    me.ok(&["ssh", "generate", "id_me", "--no-passphrase"]);
    me.ok(&["sign", "note", "--ssh-key", "id_me"]);
    other.ok(&["ssh", "generate", "id_other", "--no-passphrase"]);
    other.write("ssh/friend.pub", me.read("ssh/id_me.pub"));
    other.write("note.sig", me.read("note.sig"));
    assert_eq!(other.code(&["verify", "note.sig"]), 4);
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
    assert!(output.stdout.is_empty());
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
