//! Manages OpenPGP keys from scripts.
// Programs that tests start belong in no log.
#![allow(
    clippy::disallowed_methods,
    reason = "only code of the application is checked"
)]
// Only tests call these helpers, and a panic there names the line that failed.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use assert_cmd::Command;
use km_testkit::isolated;
use serde_json::Value;
use std::process::Output;

struct Home(tempfile::TempDir);

impl Home {
    fn new() -> Self {
        // Kept short: GnuPG puts sockets below this directory.
        let dir = tempfile::Builder::new().prefix("km-").tempdir().unwrap();
        std::fs::write(dir.path().join("pw"), "secret\n").unwrap();
        std::fs::write(dir.path().join("bad"), "wrong\n").unwrap();
        Self(dir)
    }

    fn run(&self, arguments: &[&str]) -> Output {
        self.run_with(arguments, b"")
    }

    fn run_with(&self, arguments: &[&str], input: &[u8]) -> Output {
        Command::from_std(isolated(env!("CARGO_BIN_EXE_keymanager"), self.0.path()))
            .arg("pgp")
            .args(arguments)
            .write_stdin(input)
            .output()
            .unwrap()
    }

    fn ok(&self, arguments: &[&str]) -> String {
        let output = self.run(arguments);
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn json(&self, arguments: &[&str]) -> Value {
        let text = self.ok(&[arguments, &["--json"]].concat());
        serde_json::from_str::<Value>(&text).unwrap()["data"].take()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        // GnuPG starts a background process for its directory.
        let gnupg = self.0.path().join("gnupg");
        if gnupg.exists() {
            let _ = std::process::Command::new("gpgconf")
                .arg("--homedir")
                .arg(gnupg)
                .args(["--kill", "all"])
                .output();
        }
    }
}

const ME: &str = "Me <me@example.org>";
const FAST: [&str; 2] = ["--algorithm", "gnupg-compatible"];
const MODERN: [&str; 2] = ["--algorithm", "mldsa65-mlkem768"];

#[test]
fn generate_creates_a_quantum_safe_key_that_expires() {
    let home = Home::new();
    let key = home.json(&[&["generate", ME, "--no-passphrase"], &MODERN[..]].concat());
    assert_eq!(key["strength"], "hybrid");
    assert_eq!(key["version"], 6);
    assert_eq!(key["names"][0]["name"], ME);
    assert!(key["expires"].is_u64());
}

#[test]
fn generate_never_waits_for_a_passphrase_without_a_terminal() {
    let output = Home::new().run(&["generate", ME]);
    assert_eq!(output.status.code(), Some(5), "{output:?}");
}

#[test]
fn unusable_expiry_is_a_usage_error() {
    let home = Home::new();
    let output = home.run(&["generate", ME, "--no-passphrase", "--expires", "soon"]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
}

#[test]
fn wrong_passphrase_has_its_own_exit_code() {
    let home = Home::new();
    home.ok(&[&["generate", ME, "--passphrase-file", "pw"], &FAST[..]].concat());
    let output = home.run(&[
        "expire",
        "me",
        "--expires",
        "never",
        "--passphrase-file",
        "bad",
    ]);
    assert_eq!(output.status.code(), Some(5), "{output:?}");
    home.ok(&[
        "expire",
        "me",
        "--expires",
        "never",
        "--passphrase-file",
        "pw",
    ]);
    assert!(home.json(&["show", "me"])["expires"].is_null());
}

#[test]
fn names_can_be_added_and_withdrawn() {
    let home = Home::new();
    home.ok(&[&["generate", ME, "--no-passphrase"], &FAST[..]].concat());
    home.ok(&["add-name", "me", "New"]);
    home.ok(&["revoke-name", "me@example", ME]);
    let names = &home.json(&["show", "new"])["names"];
    assert_eq!(names[0]["name"], "New");
    assert_eq!(names[1]["revoked"], true);
}

#[test]
fn public_key_reaches_another_person_through_a_pipe() {
    let (mine, theirs) = (Home::new(), Home::new());
    mine.ok(&[&["generate", ME, "--no-passphrase"], &FAST[..]].concat());
    let public = mine.ok(&["export", "me"]);
    let output = theirs.run_with(&["import", "-"], public.as_bytes());
    assert!(output.status.success(), "{output:?}");
    assert_eq!(theirs.json(&["show", "me"])["private_key"], "missing");
    let output = theirs.run(&["export", "me", "--secret"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
}

#[test]
fn exported_key_goes_into_a_file() {
    let home = Home::new();
    home.ok(&["generate", "Me", "--no-passphrase"]);
    let file = home.0.path().join("me.asc");
    let name = file.to_str().unwrap();
    home.ok(&["export", "Me", "--output", name]);
    let printed = home.ok(&["export", "Me"]);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), printed);
    // A file that is there stays, unless the user says otherwise.
    let refused = home.run(&["export", "Me", "--secret", "--output", name]);
    assert!(!refused.status.success(), "{refused:?}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), printed);
    let secret = ["export", "Me", "--secret", "--force", "--output", name];
    let shown = home.ok(&secret);
    assert!(!shown.contains("PRIVATE KEY"), "{shown}");
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains("PRIVATE KEY"), "{text}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = file.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn revoke_and_delete_need_confirmation() {
    let home = Home::new();
    home.ok(&[&["generate", ME, "--no-passphrase"], &FAST[..]].concat());
    for command in ["revoke", "delete"] {
        assert_eq!(home.run(&[command, "me"]).status.code(), Some(1));
        assert_eq!(home.json(&["show", "me"])["status"], "valid");
    }
    home.ok(&["revoke", "me", "--reason", "retired", "--yes"]);
    assert_eq!(home.json(&["show", "me"])["status"], "revoked");
    home.ok(&["delete", "me", "--yes"]);
    assert_eq!(home.json(&["list"]).as_array().unwrap().len(), 0);
}

#[test]
fn forgotten_passphrase_does_not_keep_a_key_in_use() {
    let home = Home::new();
    let generate = |name| {
        let args = ["generate", name, "--passphrase-file", "pw"];
        home.ok(&[&args[..], &FAST[..]].concat());
    };
    generate(ME);
    // The refusal names the way out.
    let output = home.run(&["revoke", "me", "--yes", "--passphrase-file", "bad"]);
    assert_eq!(output.status.code(), Some(5), "{output:?}");
    let messages = String::from_utf8(output.stderr).unwrap();
    assert!(messages.contains("--prepared"), "{messages}");
    // It gives no reason, so none is accepted.
    let both = ["revoke", "me", "--prepared", "--reason", "retired", "--yes"];
    assert_eq!(home.run(&both).status.code(), Some(2));
    // Also this way, somebody has to agree.
    let output = home.run(&["revoke", "me", "--prepared"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(home.json(&["show", "me"])["status"], "valid");
    home.ok(&["revoke", "me", "--prepared", "--yes"]);
    assert_eq!(home.json(&["show", "me"])["status"], "revoked");
}

/// The way back that the documentation describes.
#[test]
fn secret_key_that_an_import_replaced_can_be_restored() {
    let (mine, other) = (Home::new(), Home::new());
    mine.ok(&[&["generate", ME, "--passphrase-file", "pw"], &FAST[..]].concat());
    let secret = mine.ok(&["export", "me", "--secret"]);
    std::fs::write(other.0.path().join("key"), secret).unwrap();
    other.ok(&["import", "key"]);
    let change = ["passwd", "me", "--passphrase-file", "pw"];
    other.ok(&[&change[..], &["--new-passphrase-file", "bad"]].concat());
    other.ok(&["rotate-encryption", "me", "--passphrase-file", "bad"]);
    let newer = other.ok(&["export", "me", "--secret"]);
    let output = mine.run_with(&["import", "-"], newer.as_bytes());
    assert!(output.status.success(), "{output:?}");
    let expire = [
        "expire",
        "me",
        "--expires",
        "never",
        "--passphrase-file",
        "pw",
    ];
    assert_eq!(mine.run(&expire).status.code(), Some(5));

    // One by one, because the message has the separators of the system.
    let mut folder = mine.0.path().to_owned();
    folder.extend(["data", "openpgp", "replaced"]);
    let copy = std::fs::read_dir(&folder).unwrap().next().unwrap().unwrap();
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains(copy.path().to_str().unwrap()), "{message}");
    std::fs::copy(copy.path(), mine.0.path().join("previous")).unwrap();
    // The old passphrase still opens the copy.
    let change = ["passwd", "me", "--passphrase-file", "bad"];
    let output = mine.run(&[&change[..], &["--new-passphrase-file", "pw"]].concat());
    assert!(output.status.success(), "{output:?}");
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains(folder.to_str().unwrap()), "{message}");
    let refused = String::from_utf8(mine.run(&["delete", "me"]).stderr).unwrap();
    assert!(refused.contains("that an import replaced (1)"), "{refused}");
    mine.ok(&["delete", "me", "--yes"]);
    assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
    mine.ok(&["import", "previous", "--mine"]);
    mine.ok(&expire);
}

#[test]
fn control_characters_in_names_do_not_reach_the_terminal() {
    let home = Home::new();
    let output = home.run(&["generate", "Me\u{1b}[2J", "--no-passphrase"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
}

#[test]
fn keys_go_to_gnupg_and_back() {
    if !km_testkit::have_tools(&["gpg"]) {
        return;
    }
    let home = Home::new();
    home.ok(&[&["generate", ME, "--passphrase-file", "pw"], &FAST[..]].concat());
    home.ok(&["gnupg", "export", "me", "--secret"]);
    home.ok(&["delete", "me", "--yes"]);
    let keys = home.json(&["gnupg", "list"]);
    assert_eq!(keys[0]["private_key"], "present");
    let id = keys[0]["fingerprint"].as_str().unwrap();
    let import = ["gnupg", "import", id, "--secret", "--passphrase-file"];
    for file in ["bad", "/dev/null"] {
        let output = home.run(&[&import[..], &[file]].concat());
        assert_eq!(output.status.code(), Some(5), "{file}: {output:?}");
    }
    // Nobody is asked for the passphrase of a key that is not there.
    let output = home.run(&["gnupg", "import", "nobody@example.org", "--secret"]);
    let message = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(1), "{message}");
    assert!(message.contains("no such secret key"), "{message}");
    let imported = home.json(&[&import[..], &["pw"]].concat());
    assert_eq!(imported[0]["fingerprint"], id);
    assert_eq!(home.json(&["show", id])["private_key"], "encrypted");
}

#[test]
fn post_quantum_key_is_not_sent_to_gnupg() {
    let home = Home::new();
    home.ok(&[&["generate", ME, "--no-passphrase"], &MODERN[..]].concat());
    let output = home.run(&["gnupg", "export", "me"]);
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains("GnuPG 2.4 cannot use"), "{message}");
}
