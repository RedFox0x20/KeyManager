//! Backs up and recovers from scripts.
// Only tests call these helpers, and a panic there names the line that failed.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use assert_cmd::Command;
use km_testkit::{Sandbox, have_tools, isolated};
use serde_json::Value;
use std::process::Output;

struct Home(tempfile::TempDir);

impl Home {
    fn empty() -> Self {
        let home = Self(tempfile::tempdir().unwrap());
        home.write("pw", "correct horse\n");
        home.write("bad", "wrong\n");
        home
    }

    /// A home with a key of each kind.
    fn new() -> Self {
        let home = Self::empty();
        home.ok(&["ssh", "generate", "id_a", "--no-passphrase"]);
        home.ok(&["pgp", "generate", "Me", "--passphrase-file", "pw"]);
        home.ok(&["contacts", "add", "Anna", "--address", "anna@example.org"]);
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

    fn ok(&self, arguments: &[&str]) -> String {
        let output = self.run(arguments);
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn json(&self, arguments: &[&str]) -> Value {
        let text = self.ok(&[&["--json"], arguments].concat());
        serde_json::from_str::<Value>(&text).unwrap()["data"].take()
    }
}

const PW: [&str; 2] = ["--passphrase-file", "pw"];

fn with_passphrase<'a>(arguments: &[&'a str]) -> Vec<&'a str> {
    [arguments, &PW[..]].concat()
}

#[test]
fn backup_travels_to_another_computer() {
    let (old, new) = (Home::new(), Home::empty());
    let create = with_passphrase(&["backup", "create", "-o", "b.pgp"]);
    old.ok(&create);
    // An existing backup stays.
    assert_eq!(old.code(&create), 1);
    assert_eq!(old.code(&["backup", "inspect", "b.pgp"]), 5);
    let wrong = ["backup", "test", "b.pgp", "--passphrase-file", "bad"];
    assert_eq!(old.code(&wrong), 5);
    let list = old.ok(&with_passphrase(&["backup", "inspect", "b.pgp"]));
    assert!(list.contains(" ssh/id_a\n"), "{list}");
    assert!(list.contains(" data/contacts.json\n"), "{list}");
    // The record changes with every backup, so it would always differ.
    assert!(!list.contains("activity"), "{list}");
    let tested = old.ok(&with_passphrase(&["backup", "test", "b.pgp"]));
    assert!(!tested.contains("differs"), "{tested}");
    let tested = old.json(&with_passphrase(&["backup", "test", "b.pgp"]));
    let files = tested["files"].as_array().unwrap();
    assert!(files.len() >= 5);

    new.write("b.pgp", old.read("b.pgp"));
    let restore = |rest: &[&'static str]| {
        let start = with_passphrase(&["backup", "restore", "b.pgp"]);
        new.code(&[&start[..], rest].concat())
    };
    assert_eq!(restore(&[]), 2);
    assert_eq!(restore(&["--in-place"]), 2);
    assert_eq!(restore(&["--in-place", "--item", "ssh/id_a"]), 0);
    assert_eq!(new.read("ssh/id_a"), old.read("ssh/id_a"));
    assert!(!new.exists("data/contacts.json"));
    new.write("ssh/id_a", "mine");
    assert_eq!(restore(&["--in-place", "--item", "ssh"]), 1);
    assert_eq!(new.read("ssh/id_a"), b"mine");
    assert_eq!(restore(&["--in-place", "--item", "ssh", "--force"]), 0);
    assert_eq!(new.read("ssh/id_a"), old.read("ssh/id_a"));
    assert_eq!(restore(&["--to", "copy"]), 0);
    assert_eq!(new.read("copy/ssh/id_a"), old.read("ssh/id_a"));

    old.write("b.pgp", &old.read("b.pgp")[..2000]);
    assert_eq!(old.code(&with_passphrase(&["backup", "test", "b.pgp"])), 1);
}

#[test]
fn shares_open_the_backup_and_too_few_do_not() {
    let home = Home::new();
    let created = home.json(&["backup", "create", "-o", "b.pgp", "--split", "2/3"]);
    let shares = created["shares"].as_array().unwrap();
    assert_eq!(shares.len(), 3);
    assert_eq!(created["passphrase"], Value::Null);
    let text = |index: usize| shares[index]["text"].as_str().unwrap();
    home.write("one", text(0));
    home.write("three", format!("Hello\n\n{}\n", text(2).to_lowercase()));
    let args = ["backup", "test", "b.pgp", "--share-file", "one"];
    let output = home.run(&args);
    assert_eq!(output.status.code(), Some(1));
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains("1 of 2 shares are here"), "{message}");
    home.ok(&[&args[..], &["--share-file", "three"]].concat());

    // Typed one after the other, with a mistake.
    let broken = text(1).replace(&text(1)[10..12], "77");
    let input = format!("{}\n{broken}x\n{}\n", text(0), text(1));
    let output = home.run_with(&["backup", "combine"], input.as_bytes());
    assert!(output.status.success(), "{output:?}");
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains("Try again"), "{message}");
    home.write("recovered", output.stdout);
    let args = ["backup", "test", "b.pgp", "--passphrase-file", "recovered"];
    home.ok(&args);
}

#[test]
fn generated_passphrase_goes_to_paper_or_to_the_terminal() {
    let home = Home::new();
    let created = home.json(&["backup", "create", "-o", "a.pgp", "--recovery"]);
    let passphrase = created["passphrase"].as_str().unwrap();
    home.write("typed", passphrase.replace('-', " ").to_lowercase());
    home.ok(&["backup", "test", "a.pgp", "--passphrase-file", "typed"]);

    let args = ["backup", "create", "-o", "b.pgp", "--split", "2/3"];
    let output = home.run(&[&args[..], &["--paper", "pages.html"]].concat());
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"b.pgp\n");
    let html = String::from_utf8(home.read("pages.html")).unwrap();
    assert_eq!(html.matches("<svg").count(), 3);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file = home.0.path().join("pages.html");
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
}

#[test]
fn key_returns_from_typed_paper() {
    let home = Home::empty();
    let args = ["ssh", "generate", "small", "--no-passphrase"];
    home.ok(&[&args[..], &["--algorithm", "ed25519"]].concat());
    let args = ["backup", "paper", "--ssh", "small", "-o", "key.html"];
    let output = home.run(&args);
    assert!(output.status.success(), "{output:?}");
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains("nothing protects it"), "{message}");
    let html = String::from_utf8(home.read("key.html")).unwrap();
    let start = html.find("<pre>").unwrap() + 5;
    let end = html.find("</pre>").unwrap();
    home.write("typed", &html[start..end]);
    home.ok(&["backup", "from-paper", "typed", "-o", "key"]);
    assert_eq!(home.read("key"), home.read("ssh/small"));
    let mistake = html[start..end].replacen("b3Bl", "b3BI", 1);
    let output = home.run_with(&["backup", "from-paper", "-"], mistake.as_bytes());
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, [] as [u8; 0]);
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains("check these lines"), "{message}");

    // Post-quantum keys are too long.
    let modern = ["--algorithm", "mldsa44-ed25519"];
    home.ok(&[
        &["ssh", "generate", "large", "--no-passphrase"],
        &modern[..],
    ]
    .concat());
    let args = ["backup", "paper", "--ssh", "large", "-o", "large.html"];
    assert_eq!(home.code(&args), 1);
    assert!(!home.exists("large.html"));
}

#[test]
fn page_never_replaces_the_backup() {
    let home = Home::new();
    let folder = home.0.path().join("sub");
    std::fs::create_dir(&folder).unwrap();
    home.ok(&with_passphrase(&["backup", "create", "-o", "b"]));
    let before = home.read("b");
    #[cfg(unix)]
    std::os::unix::fs::symlink("b", home.0.path().join("link")).unwrap();
    for paper in [
        "b",
        "./b",
        "sub/../b",
        #[cfg(unix)]
        "link",
    ] {
        let arguments = ["backup", "create", "--recovery", "--force", "-o", "b"];
        let output = home.run(&[&arguments[..], &["--paper", paper]].concat());
        assert_eq!(output.status.code(), Some(1), "{paper}: {output:?}");
        let message = String::from_utf8(output.stderr).unwrap();
        assert!(message.contains("the same file"), "{message}");
        assert_eq!(home.read("b"), before);
    }
    // The same holds before either file exists.
    let new = ["backup", "create", "--recovery", "-o", "new"];
    assert_eq!(
        home.code(&[&new[..], &["--paper", "sub/../new"]].concat()),
        1
    );
    assert!(!home.exists("new"));
    // A page must not replace the key that is on it either.
    let paper = ["backup", "paper", "--file", "ssh/id_a", "--force", "-o"];
    let key = home.read("ssh/id_a");
    assert_eq!(home.code(&[&paper[..], &["ssh/id_a"]].concat()), 1);
    assert_eq!(home.read("ssh/id_a"), key);
    // Also if the key is chosen by its name.
    home.ok(&[
        "ssh",
        "generate",
        "small",
        "--no-passphrase",
        "--algorithm",
        "ed25519",
    ]);
    let paper = ["backup", "paper", "--ssh", "small", "--force", "-o"];
    let key = home.read("ssh/small");
    assert_eq!(home.code(&[&paper[..], &["ssh/small"]].concat()), 1);
    assert_eq!(home.read("ssh/small"), key);
    let file = openpgp_item(&home);
    let paper = ["backup", "paper", "--pgp", "Me", "--force", "-o", &file];
    let key = home.read(&file);
    let output = home.run(&paper);
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains("its own copy"), "{message}");
    assert_eq!(home.read(&file), key);
}

#[test]
fn restoring_brings_back_whose_keys_they_are() {
    let (old, new) = (Home::new(), Home::empty());
    old.write("note", "hello");
    old.ok(&["sign", "note", "--ssh-key", "id_a"]);
    old.ok(&with_passphrase(&["sign", "note", "--key", "Me"]));
    old.ok(&with_passphrase(&["backup", "create", "-o", "b"]));
    for name in ["b", "note", "note.sig", "note.asc"] {
        new.write(name, old.read(name));
    }
    let restore = ["backup", "restore", "b", "--in-place", "--item"];
    // Single keys take their records along.
    for item in ["ssh/id_a", &openpgp_item(&old)] {
        new.ok(&with_passphrase(&[&restore[..], &[item]].concat()));
    }
    new.ok(&["verify", "note.sig"]);
    new.ok(&["verify", "note.asc"]);
}

#[cfg(unix)]
#[test]
fn settings_that_cannot_be_written_do_not_stop_a_restore() {
    let (old, new) = (Home::new(), Home::empty());
    std::fs::create_dir_all(old.0.path().join("config")).unwrap();
    old.write("config/settings.toml", "[appearance]\n");
    old.ok(&with_passphrase(&["backup", "create", "-o", "b"]));
    new.write("b", old.read("b"));
    std::fs::create_dir_all(new.0.path().join("config")).unwrap();
    // Leads nowhere, so it cannot be written on any system or by any user.
    let link = new.0.path().join("config/settings.toml");
    std::os::unix::fs::symlink("missing/settings", &link).unwrap();
    let restore = ["--json", "backup", "restore", "b", "--in-place"];
    let restore = [&restore[..], &["--item", "config", "--item", "data"]].concat();
    let output = new.run(&with_passphrase(&restore));
    assert!(output.status.success(), "{output:?}");
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains("Skipped"), "{message}");
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    let skipped = result["data"]["skipped"].as_array().unwrap();
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0]["path"], link.to_str().unwrap());
    assert!(new.exists("data/contacts.json"));
}

/// Name of the only OpenPGP key in a backup.
fn openpgp_item(home: &Home) -> String {
    let list = home.json(&["pgp", "list"]);
    let id = list[0]["fingerprint"].as_str().unwrap();
    format!("data/openpgp/{id}.key.asc")
}

#[test]
fn public_half_in_a_backup_does_not_replace_the_secret_key() {
    let (friend, me) = (Home::empty(), Home::new());
    let item = openpgp_item(&me);
    friend.write("me.asc", me.ok(&["pgp", "export", "Me"]));
    friend.ok(&["pgp", "import", "me.asc"]);
    friend.ok(&with_passphrase(&["backup", "create", "-o", "b"]));
    me.write("b", friend.read("b"));
    let public = item.replace(".key.asc", ".pub.asc");
    let restore = ["backup", "restore", "b", "--in-place", "--force"];
    let output = me.run(&with_passphrase(
        &[&restore[..], &["--item", &public]].concat(),
    ));
    assert!(output.status.success(), "{output:?}");
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains("only the public half"), "{message}");
    assert_eq!(openpgp_item(&me), item);
    assert_eq!(me.json(&["pgp", "list"]).as_array().unwrap().len(), 1);
    me.write("note", "hello");
    me.ok(&with_passphrase(&["sign", "note", "--key", "Me"]));
    me.ok(&["verify", "note.asc"]);
}

/// The backup has the key of a stranger, which nobody confirmed.
#[test]
fn restored_ssh_key_stays_unconfirmed() {
    let (stranger, old) = (Home::new(), Home::empty());
    stranger.write("note", "hello");
    stranger.ok(&["sign", "note", "--ssh-key", "id_a"]);
    old.write("sent", stranger.read("ssh/id_a"));
    old.ok(&["ssh", "import", "sent", "--name", "sent"]);
    old.ok(&with_passphrase(&["backup", "create", "-o", "b"]));
    let bring = |home: &Home| {
        for (name, from) in [("b", &old), ("note", &stranger), ("note.sig", &stranger)] {
            home.write(name, from.read(name));
        }
    };
    let single = ["backup", "restore", "b", "--item", "ssh/sent"];
    let new = Home::empty();
    bring(&new);
    new.ok(&with_passphrase(&[&single[..], &["--in-place"]].concat()));
    assert_eq!(new.code(&["verify", "note.sig", "--require-trusted"]), 4);

    // The same in another folder.
    new.ok(&with_passphrase(&[&single[..], &["--to", "out"]].concat()));
    let records = new.0.path().join("out/data/unconfirmed-ssh");
    assert_eq!(std::fs::read_dir(records).unwrap().count(), 1);

    // What was confirmed later stays confirmed, also with all of the backup.
    new.ok(&["--yes", "ssh", "claim", "sent"]);
    new.ok(&with_passphrase(
        &[&single[..], &["--item", "data", "--in-place", "--force"]].concat(),
    ));
    new.ok(&["verify", "note.sig"]);
}

#[test]
fn ssh_key_typed_from_paper_needs_a_confirmation_among_those_of_ssh() {
    let (stranger, me) = (Home::empty(), Home::empty());
    let args = ["ssh", "generate", "id_a", "--no-passphrase"];
    stranger.ok(&[&args[..], &["--algorithm", "ed25519"]].concat());
    stranger.write("note", "hello");
    stranger.ok(&["sign", "note", "--ssh-key", "id_a"]);
    stranger.ok(&["backup", "paper", "--ssh", "id_a", "-o", "page.html"]);
    for name in ["note", "note.sig"] {
        me.write(name, stranger.read(name));
    }
    let html = String::from_utf8(stranger.read("page.html")).unwrap();
    let (_, text) = html.split_once("<pre>").unwrap();
    me.write("typed", text.split_once("</pre>").unwrap().0);
    std::fs::create_dir(me.0.path().join("ssh")).unwrap();
    me.ok(&["backup", "from-paper", "typed", "-o", "ssh/id_a"]);
    assert_eq!(me.code(&["verify", "note.sig", "--require-trusted"]), 4);
    me.ok(&["--yes", "ssh", "claim", "id_a"]);
    me.ok(&["verify", "note.sig"]);
}

/// Without the record, the key of a stranger would count as the user's own.
#[test]
fn ssh_key_from_paper_is_not_saved_when_the_doubt_cannot_be_recorded() {
    let home = Home::empty();
    let args = ["ssh", "generate", "small", "--no-passphrase"];
    home.ok(&[&args[..], &["--algorithm", "ed25519"]].concat());
    home.ok(&["backup", "paper", "--ssh", "small", "-o", "page.html"]);
    let html = String::from_utf8(home.read("page.html")).unwrap();
    let (_, text) = html.split_once("<pre>").unwrap();
    let me = Home::empty();
    me.write("typed", text.split_once("</pre>").unwrap().0);
    for folder in ["ssh", "data"] {
        std::fs::create_dir(me.0.path().join(folder)).unwrap();
    }
    // A file takes the place of the folder with the records.
    me.write("data/unconfirmed-ssh", "");
    let output = me.run(&["backup", "from-paper", "typed", "-o", "ssh/id_a"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(!me.exists("ssh/id_a"));
    // Elsewhere, ssh does not use the key, and nothing is left behind.
    std::fs::remove_file(me.0.path().join("data/unconfirmed-ssh")).unwrap();
    me.ok(&["backup", "from-paper", "typed", "-o", "elsewhere"]);
    let records = me.0.path().join("data/unconfirmed-ssh");
    assert_eq!(std::fs::read_dir(records).map_or(0, Iterator::count), 0);
}

/// Among the keys of ssh, it gets the current format, which also tells which key it
/// is, so that the doubt can be recorded.
#[test]
fn older_ssh_key_from_paper_gets_the_current_format_among_those_of_ssh() {
    if !have_tools(&["ssh-keygen"]) {
        return;
    }
    let home = Home::empty();
    let sandbox = Sandbox::new();
    let mut args: Vec<_> = "-q -t ecdsa -b 256 -m PEM -f made -N".split(' ').collect();
    args.push("correct horse");
    sandbox.run_ok("ssh-keygen", &args, b"");
    let old = std::fs::read(sandbox.path().join("made")).unwrap();
    home.write("old", &old);
    home.ok(&["backup", "paper", "--file", "old", "-o", "page.html"]);
    let html = String::from_utf8(home.read("page.html")).unwrap();
    let (_, typed) = html.split_once("<pre>").unwrap();
    home.write("typed", typed.split_once("</pre>").unwrap().0);
    std::fs::create_dir(home.0.path().join("ssh")).unwrap();
    // Nothing is known about it without the passphrase.
    let restore = ["backup", "from-paper", "typed", "-o", "ssh/old"];
    assert_eq!(home.code(&restore), 5);
    assert_eq!(
        home.code(&[&restore[..], &["--passphrase-file", "bad"]].concat()),
        5
    );
    assert!(!home.exists("ssh/old"));
    let output = home.run(&with_passphrase(&restore));
    assert!(output.status.success(), "{output:?}");
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains("not verified"), "{message}");
    let restored = home.read("ssh/old");
    assert!(restored.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----"));
    let public = std::fs::read_to_string(sandbox.path().join("made.pub")).unwrap();
    let key = home.ok(&["ssh", "public", "old"]);
    assert!(public.starts_with(key.trim()), "{key}");
    // A link in the folder of ssh leads to the file.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("../linked", home.0.path().join("ssh/link")).unwrap();
        home.write("linked", "");
        let onto = ["backup", "from-paper", "typed", "--force", "-o", "linked"];
        assert_eq!(home.code(&onto), 5);
    }
    home.ok(&["backup", "from-paper", "typed", "-o", "elsewhere"]);
    assert_eq!(home.read("elsewhere"), old);
}

#[test]
fn everything_returns_to_its_place_on_request() {
    let (old, new) = (Home::new(), Home::empty());
    old.ok(&with_passphrase(&["backup", "create", "-o", "b"]));
    new.write("b", old.read("b"));
    let restore = with_passphrase(&["backup", "restore", "b", "--in-place"]);
    let with = |rest: &[&'static str]| new.run(&[&restore[..], rest].concat());
    let both = with(&["--all", "--item", "ssh"]);
    assert_eq!(both.status.code(), Some(2));
    assert!(with(&["--all"]).status.success());
    for name in ["ssh/id_a", "data/contacts.json"] {
        assert_eq!(new.read(name), old.read(name), "{name}");
    }
    new.write("ssh/id_a", "mine");
    let output = with(&["--all"]);
    let message = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        message.contains("ssh/id_a. Nothing was restored"),
        "{message}"
    );
    assert!(message.contains("--force"), "{message}");
    assert_eq!(new.read("ssh/id_a"), b"mine");
    assert!(with(&["--all", "--force"]).status.success());
    assert_eq!(new.read("ssh/id_a"), old.read("ssh/id_a"));
}
