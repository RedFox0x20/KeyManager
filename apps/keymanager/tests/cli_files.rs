//! age, minisign and releases from scripts.
// Programs that tests start belong in no log.
#![allow(
    clippy::disallowed_methods,
    reason = "only code of the application is checked"
)]
// Only tests call these helpers, and a panic there names the line that failed.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use assert_cmd::Command;
use km_testkit::isolated;
#[cfg(unix)]
use km_testkit::{have_tools, run_in_terminal};
use serde_json::Value;
use std::path::PathBuf;
use std::process::Output;

struct Home(tempfile::TempDir);

impl Home {
    fn new() -> Self {
        let home = Self(tempfile::tempdir().unwrap());
        home.write("pw", "secret\n");
        home.write("bad", "wrong\n");
        home.write("note", "hello\n");
        home
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn write(&self, name: &str, contents: impl AsRef<[u8]>) {
        std::fs::create_dir_all(self.path(name).parent().unwrap()).unwrap();
        std::fs::write(self.path(name), contents).unwrap();
    }

    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.path(name)).unwrap()
    }

    fn run_with(&self, arguments: &str, input: &[u8]) -> Output {
        Command::from_std(isolated(
            env!("CARGO_BIN_EXE_keymanager"),
            &self.0.path().join("home"),
        ))
        .current_dir(self.0.path())
        .args(arguments.split(' '))
        .write_stdin(input)
        .output()
        .unwrap()
    }

    fn code(&self, arguments: &str) -> i32 {
        self.run_with(arguments, b"").status.code().unwrap()
    }

    fn ok(&self, arguments: &str) -> Vec<u8> {
        let output = self.run_with(arguments, b"");
        assert!(output.status.success(), "{arguments}: {output:?}");
        output.stdout
    }

    fn json(&self, arguments: &str) -> Value {
        let output = self.run_with(&format!("--json {arguments}"), b"").stdout;
        serde_json::from_slice::<Value>(&output).unwrap()["data"].take()
    }

    /// A release that is signed with an SSH key and a minisign key.
    fn with_release() -> Self {
        let home = Self::new();
        home.ok("minisign generate m --no-passphrase");
        home.ok("ssh generate id --no-passphrase");
        home.write("r/app", "app");
        home.write("r/sub/lib", "lib");
        home.ok("release sign r --minisign-key m --ssh-key id");
        home
    }
}

#[test]
fn age_file_travels_between_people() {
    let (me, other) = (Home::new(), Home::new());
    let public = me.ok("age generate me --passphrase-file pw");
    assert!(public.starts_with(b"age1pq1"));
    assert_eq!(me.json("age list")[0]["strength"], "hybrid");
    other.write("me.pub", &public);
    other.ok("age import friend me.pub");
    other.ok("age encrypt note -r friend");
    assert_eq!(other.code("age decrypt note.age -o x"), 1);
    assert_eq!(other.code("age encrypt note -r friend"), 1);

    me.write("in.txt.age", other.read("note.age"));
    assert_eq!(me.code("age decrypt in.txt.age"), 5);
    assert_eq!(me.code("age decrypt in.txt.age --passphrase-file bad"), 5);
    assert!(!me.path("in.txt").exists());
    me.ok("age decrypt in.txt.age --passphrase-file pw");
    assert_eq!(me.read("in.txt"), b"hello\n");

    let mut damaged = me.read("in.txt.age");
    *damaged.last_mut().unwrap() ^= 1;
    me.write("damaged.age", damaged);
    let output = me.run_with("age decrypt damaged.age -o - --passphrase-file pw", b"");
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, [] as [u8; 0]);
}

#[test]
fn age_note_names_stored_recipients_that_nobody_verified() {
    let (me, other) = (Home::new(), Home::new());
    let public = other.ok("age generate other --algorithm x25519 --no-passphrase");
    me.write("other.pub", &public);
    me.ok("age generate me --no-passphrase");
    me.ok("age import friend other.pub");
    let encrypt = |recipient: &str| {
        let output = me.run_with(&format!("--batch age encrypt - -r {recipient}"), b"hi");
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stderr).unwrap()
    };
    let unverified = "not verified that the age key of";
    let note = encrypt("friend");
    assert!(note.contains(&format!("{unverified} friend")), "{note}");
    // A key that was typed, and an own one.
    let typed = String::from_utf8(public).unwrap();
    assert!(!encrypt(typed.trim()).contains(unverified));
    assert_eq!(encrypt("me"), "");
    me.ok("contacts import Ben other.pub");
    let note = encrypt("friend");
    assert!(note.contains(&format!("{unverified} Ben")), "{note}");
    me.ok("contacts trust Ben --yes");
    assert!(!encrypt("friend").contains(unverified));
    me.ok("contacts reject Ben");
    assert_eq!(me.code("age encrypt note -r friend"), 1);
    assert!(!me.path("note.age").exists());
}

#[test]
fn age_explains_mixed_and_classical_recipients() {
    let me = Home::new();
    me.ok("age generate new --no-passphrase");
    me.ok("age generate old --algorithm x25519 --no-passphrase");
    let output = me.run_with("age encrypt note -r new -r old", b"");
    assert_eq!(output.status.code(), Some(1));
    let text = String::from_utf8(output.stderr).unwrap();
    assert!(text.contains("both post-quantum and classical"), "{text}");
    assert!(!me.path("note.age").exists());
    let output = me.run_with("age encrypt - -r old --armor", b"hi");
    let text = String::from_utf8(output.stderr).unwrap();
    assert!(text.contains("Not post-quantum"), "{text}");
    assert_eq!(me.run_with("age decrypt -", &output.stdout).stdout, b"hi");
    assert_eq!(me.code("age encrypt note"), 1);
}

#[test]
fn age_password_opens_a_file() {
    let me = Home::new();
    me.ok("age encrypt note --password-file pw");
    assert_eq!(me.code("age decrypt note.age -o x --password-file bad"), 5);
    assert_eq!(me.code("age decrypt note.age -o x"), 5);
    assert_eq!(
        me.ok("age decrypt note.age -o - --password-file pw"),
        b"hello\n"
    );
    assert_eq!(me.code("age encrypt note --password-file pw -r me"), 2);
}

#[test]
fn the_right_age_key_is_found_among_several() {
    let me = Home::new();
    me.ok("age generate a --passphrase-file bad");
    me.ok("age generate b --passphrase-file pw");
    me.ok("age encrypt note -r b");
    assert_eq!(
        me.ok("age decrypt note.age -o - --passphrase-file pw"),
        b"hello\n"
    );
    // This passphrase opens only the wrong key.
    assert_eq!(
        me.code("age decrypt note.age -o x --passphrase-file bad"),
        5
    );
    assert_eq!(me.code("age delete b"), 1);
    me.ok("age delete b --yes");
    let output = me.run_with("age decrypt note.age -o x --passphrase-file bad", b"");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
}

#[test]
fn folder_is_encrypted_and_unpacked() {
    let me = Home::new();
    me.ok("age generate me --no-passphrase");
    me.write("photos/sub/a", "picture");
    me.ok("age encrypt photos/ -r me");
    std::fs::create_dir(me.path("new")).unwrap();
    me.ok("age decrypt photos.tar.age --unpack -o new");
    assert_eq!(me.read("new/photos/sub/a"), b"picture");
    me.write("new/photos/sub/a", "mine");
    assert_eq!(me.code("age decrypt photos.tar.age --unpack -o new"), 1);
    assert_eq!(me.read("new/photos/sub/a"), b"mine");
    me.ok("age decrypt photos.tar.age --unpack -o new --force");
    assert_eq!(me.read("new/photos/sub/a"), b"picture");
    assert_eq!(me.code("age decrypt photos.tar.age --unpack -o none"), 1);
}

#[test]
fn minisign_verdicts_have_distinct_exit_codes() {
    let (me, other) = (Home::new(), Home::new());
    let public = me.ok("minisign generate me --passphrase-file pw");
    assert_eq!(me.code("minisign sign note"), 5);
    assert_eq!(me.code("minisign sign note --passphrase-file bad"), 5);
    me.ok("minisign sign note --passphrase-file pw --comment version-1");
    let text = String::from_utf8(me.ok("minisign verify note.minisig")).unwrap();
    assert!(text.contains("version-1"), "{text}");
    other.write("note.minisig", me.read("note.minisig"));
    assert_eq!(other.code("minisign verify note.minisig"), 4);
    let public = String::from_utf8(public).unwrap();
    let verify = format!(
        "minisign verify note.minisig --public-key {}",
        public.trim()
    );
    other.ok(&verify);
    other.write("me.pub", &public);
    other.ok("minisign import me me.pub");
    other.ok("minisign verify note.minisig");
    other.write("note", "changed\n");
    assert_eq!(other.code("minisign verify note.minisig"), 3);
    assert_eq!(other.code("minisign verify note"), 1);
}

#[test]
fn unprotected_minisign_key_is_imported_only_on_request() {
    let me = Home::new();
    me.ok("minisign generate me --no-passphrase");
    me.write("key", me.ok("minisign export me --secret"));
    assert_eq!(me.code("minisign import copy key"), 1);
    me.ok("minisign import copy key --no-passphrase");
}

#[test]
fn post_quantum_minisign_key_is_a_choice() {
    let (me, other) = (Home::new(), Home::new());
    me.ok("minisign generate old --no-passphrase");
    let generate = "minisign generate new --algorithm slh-dsa-128s --passphrase-file pw";
    let output = me.run_with(generate, b"");
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stderr).unwrap();
    assert!(text.contains("0.12"), "{text}");
    let keys = me.json("minisign list");
    assert_eq!(keys[0]["name"], "new");
    assert_eq!(keys[0]["strength"], "post-quantum");
    assert_eq!(keys[1]["algorithm"], "ed25519");
    assert_eq!(me.code("minisign generate x --algorithm rsa"), 2);

    me.write("key", me.ok("minisign export new --secret"));
    other.write("key", me.read("key"));
    assert_eq!(
        other.code("minisign import new key --passphrase-file bad"),
        5
    );
    other.ok("minisign import new key --passphrase-file pw");
    other.write("me.pub", me.ok("minisign export new"));
    other.ok("minisign import public me.pub");
    other.ok("minisign sign note --key new --passphrase-file pw");
    me.write("note.minisig2", other.read("note.minisig2"));
    me.ok("minisign verify note.minisig2");
    me.write("note", "changed\n");
    assert_eq!(me.code("minisign verify note.minisig2"), 3);
}

#[test]
fn release_is_signed_with_both_kinds_of_minisign_keys() {
    let home = Home::with_release();
    home.ok("minisign generate pq --algorithm slh-dsa-128s --no-passphrase");
    home.ok("release sign r --minisign-key pq");
    let report = home.json("release verify r");
    assert_eq!(report["outcome"], "valid");
    assert_eq!(report["signatures"].as_array().unwrap().len(), 3);
    // Alone, it still protects the list.
    for file in ["r/SHA256SUMS.minisig", "r/SHA256SUMS.sig"] {
        std::fs::remove_file(home.path(file)).unwrap();
    }
    home.ok("release verify r");
    let list = String::from_utf8(home.read("r/SHA256SUMS")).unwrap();
    home.write("r/SHA256SUMS", list.replace("app", "apq"));
    assert_eq!(home.code("release verify r"), 3);
    assert_eq!(
        home.json("release verify r")["outcome"],
        "invalid-signature"
    );
    home.write("r/SHA256SUMS", list);
    home.write("r/app", "apP");
    assert_eq!(home.json("release verify r")["outcome"], "files-changed");
}

#[test]
fn release_problems_are_told_apart() {
    let home = Home::with_release();
    let verify = |arguments: &str| {
        let arguments = format!("release verify r{arguments}");
        let (code, mut report) = (home.code(&arguments), home.json(&arguments));
        // Whoever looks only at these must not use changed files.
        assert_eq!(report["verified"], code == 0, "{report}");
        assert_eq!(report["trusted"], code == 0, "{report}");
        let outcome = report["outcome"].take();
        (code, outcome.as_str().unwrap().to_owned())
    };
    let is = |code, outcome: &str| (code, outcome.to_owned());
    assert_eq!(verify(""), is(0, "valid"));
    home.write("r/new", "");
    assert_eq!(verify(""), is(3, "additional-files"));
    assert_eq!(verify(" --ignore-additional"), is(0, "valid"));
    std::fs::remove_file(home.path("r/new")).unwrap();
    std::fs::remove_file(home.path("r/app")).unwrap();
    assert_eq!(verify(""), is(3, "files-missing"));
    assert_eq!(verify(" --ignore-missing"), is(0, "valid"));
    let text = String::from_utf8(home.ok("release verify r --ignore-missing")).unwrap();
    assert!(text.contains("Others are missing"), "{text}");
    assert!(!text.contains("complete"), "{text}");
    home.write("r/app", "apP");
    assert_eq!(verify(" --ignore-missing"), is(3, "files-changed"));
    home.write("r/app", "app");

    let list = home.read("r/SHA256SUMS");
    let changed = String::from_utf8(list.clone())
        .unwrap()
        .replace("app", "apq");
    home.write("r/SHA256SUMS", changed);
    assert_eq!(verify(""), is(3, "invalid-signature"));
    home.write("r/SHA256SUMS", list);
    home.ok("minisign delete m --yes");
    assert_eq!(verify(""), is(0, "valid"));
    std::fs::remove_file(home.path("r/SHA256SUMS.sig")).unwrap();
    assert_eq!(verify(""), is(4, "unknown-key"));
    std::fs::remove_file(home.path("r/SHA256SUMS.minisig")).unwrap();
    assert_eq!(verify(""), is(3, "unsigned"));
}

#[test]
fn signatures_are_added_to_a_list_that_still_fits() {
    let home = Home::with_release();
    home.ok("pgp generate Me --passphrase-file pw");
    let list = home.read("r/SHA256SUMS");
    home.ok("release sign r --key Me --passphrase-file pw");
    assert_eq!(home.read("r/SHA256SUMS"), list);
    let report = home.json("release verify r");
    assert_eq!(report["signatures"].as_array().unwrap().len(), 3);
    assert_eq!(report["outcome"], "valid");
    // Another list would leave signatures behind that do not fit.
    home.write("r/app", "new");
    assert_eq!(home.code("release sign r --ssh-key id"), 1);
    assert_eq!(home.code("release sign r --ssh-key id --force"), 1);
    assert_eq!(home.read("r/SHA256SUMS"), list);
    home.ok("release sign r --ssh-key id --minisign-key m --key Me --force --passphrase-file pw");
    home.ok("release verify r");
    assert_eq!(home.code("release sign r"), 2);
}

#[test]
fn other_programs_accept_our_release() {
    if !km_testkit::have_tools(&["sha256sum", "ssh-keygen", "minisign"]) {
        return;
    }
    let home = Home::with_release();
    let public = String::from_utf8(home.read("home/ssh/id.pub")).unwrap();
    home.write("r/allowed", format!("me {public}"));
    let minisign = String::from_utf8(home.ok("minisign export m")).unwrap();
    let minisign = minisign.lines().last().unwrap().to_owned();
    let sandbox = km_testkit::Sandbox::new();
    let run = |tool: &str, arguments: &[&str]| {
        let mut command = sandbox.command(tool);
        command.current_dir(home.path("r")).args(arguments);
        command.stdin(std::fs::File::open(home.path("r/SHA256SUMS")).unwrap());
        let output = command.output().unwrap();
        assert!(output.status.success(), "{tool}: {output:?}");
    };
    run("sha256sum", &["--strict", "-c", "SHA256SUMS"]);
    run("minisign", &["-V", "-m", "SHA256SUMS", "-P", &minisign]);
    let verify = ["-Y", "verify", "-f", "allowed", "-I", "me", "-n", "file"];
    run(
        "ssh-keygen",
        &[&verify[..], &["-s", "SHA256SUMS.sig"]].concat(),
    );
}

#[test]
fn private_key_without_its_public_file_can_be_deleted() {
    let me = Home::new();
    for kind in ["age", "minisign"] {
        me.ok(&format!("{kind} generate lost --no-passphrase"));
        std::fs::remove_file(me.path(&format!("home/data/{kind}/lost.pub"))).unwrap();
        me.ok(&format!("{kind} delete lost --yes"));
        assert!(!me.path(&format!("home/data/{kind}/lost.key")).exists());
        assert_eq!(me.code(&format!("{kind} delete lost --yes")), 1);
    }
}

#[test]
fn health_looks_at_keys_for_files() {
    let me = Home::new();
    me.ok("age generate laptop --passphrase-file pw");
    assert_eq!(me.json("keys health").as_array().unwrap().len(), 1);
    me.ok("age generate old --algorithm x25519 --no-passphrase");
    let output = me.run_with("keys health", b"");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("age key old"), "{text}");
    assert!(!text.contains("laptop"), "{text}");
}

#[cfg(unix)]
#[test]
fn contents_of_an_age_file_cannot_control_the_terminal() {
    if !have_tools(&["script"]) {
        return;
    }
    let home = Home::new();
    let public = home.ok("age generate me --no-passphrase");
    let public = String::from_utf8(public).unwrap();
    let decrypt = |contents: &[u8]| {
        home.write("in", contents);
        home.ok(&format!("age encrypt in --force -r {}", public.trim()));
        assert_eq!(home.ok("age decrypt in.age -o -"), contents);
        let program = env!("CARGO_BIN_EXE_keymanager");
        run_in_terminal(program, &home.path("home"), "age decrypt ../in.age -o -")
    };
    let (code, shown) = decrypt(b"one\ntwo\x1b[2J");
    assert_eq!((code, &shown[..]), (Some(0), "one\r\ntwo\u{fffd}[2J\r\n"));
    let (code, shown) = decrypt(b"\x7fELF\xff");
    assert_eq!(code, Some(1));
    assert!(
        shown.contains("--output") && !shown.contains("ELF"),
        "{shown:?}"
    );
}

#[test]
fn passphrases_of_age_and_minisign_keys_are_changed_and_removed() {
    let home = Home::new();
    home.ok("age generate a --no-passphrase");
    home.ok("minisign generate m --no-passphrase");
    for (kind, name, secret) in [
        ("age", "a", "age export a"),
        ("minisign", "m", "minisign export m"),
    ] {
        let public = home.ok(secret);
        let passwd = format!("{kind} passwd {name}");
        let state = || home.json(&format!("{kind} list"))[0]["private_key"].take();
        assert_eq!(state(), "unencrypted");
        // Nobody can be asked for the new one.
        assert_eq!(home.code(&passwd), 5);
        home.ok(&format!("{passwd} --new-passphrase-file pw"));
        assert_eq!(state(), "encrypted");
        let remove = format!("{passwd} --no-passphrase --passphrase-file");
        assert_eq!(home.code(&format!("{remove} bad")), 5);
        assert_eq!(state(), "encrypted");
        home.ok(&format!("{remove} pw"));
        assert_eq!(state(), "unencrypted");
        assert_eq!(home.ok(secret), public);
        assert_ne!(
            home.code(&format!("{kind} passwd other --no-passphrase")),
            0
        );
    }
}
