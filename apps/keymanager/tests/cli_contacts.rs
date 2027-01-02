//! Finds, stores and judges the keys of other people from scripts.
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
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::Output;
use std::sync::mpsc::{Receiver, channel};

struct Home(tempfile::TempDir);

impl Home {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }

    /// The public OpenPGP key of a new person with this name.
    fn key_of(name: &str) -> String {
        let home = Self::new();
        let modern = ["--algorithm", "mldsa65-mlkem768"];
        home.ok(&[&["pgp", "generate", name, "--no-passphrase"], &modern[..]].concat());
        home.ok(&["pgp", "export", name])
    }

    fn write(&self, name: &str, contents: impl AsRef<[u8]>) {
        std::fs::write(self.0.path().join(name), contents).unwrap();
    }

    fn run(&self, arguments: &[&str]) -> Output {
        Command::from_std(isolated(env!("CARGO_BIN_EXE_keymanager"), self.0.path()))
            .args(arguments)
            .output()
            .unwrap()
    }

    fn ok(&self, arguments: &[&str]) -> String {
        let output = self.run(arguments);
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    /// Runs a command that must fail, and returns its messages.
    fn fails(&self, arguments: &[&str]) -> String {
        let output = self.run(arguments);
        assert_eq!(output.status.code(), Some(1), "{arguments:?}: {output:?}");
        String::from_utf8(output.stderr).unwrap()
    }

    fn json(&self, arguments: &[&str]) -> Value {
        let text = self.ok(&[&["--json"], arguments].concat());
        serde_json::from_str::<Value>(&text).unwrap()["data"].take()
    }
}

/// Answers every request with this text, and passes on what was asked.
fn serve(body: String) -> (String, Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (sender, requests) = channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let (mut request, mut length) = (String::new(), 0);
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if let Some(value) = line.to_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
                if line.trim().is_empty() {
                    break;
                }
                request += &line;
            }
            let mut contents = vec![0; length];
            reader.read_exact(&mut contents).unwrap();
            request += &String::from_utf8(contents).unwrap();
            let _ = sender.send(request);
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(head.as_bytes()).unwrap();
        }
    });
    (format!("http://{address}"), requests)
}

const ANNA: &str = "Anna Berg <anna@example.org>";

#[test]
fn found_key_is_stored_only_on_request() {
    let home = Home::new();
    let (server, _requests) = serve(Home::key_of(ANNA));
    let find = ["contacts", "find", "anna@example.org", "--server", &server];
    let found = home.json(&find);
    assert_eq!(found[0]["name"], ANNA);
    let fields = "[{algorithm fingerprint kind name problem public_key source strength warning}]";
    assert_eq!(km_testkit::json_fields(&found), fields);
    assert_eq!(found[0]["strength"], "hybrid");
    assert_eq!(home.ok(&["contacts", "list"]), "");
    assert_eq!(home.ok(&["pgp", "list"]), "");

    let import = [&find[..], &["--import"]].concat();
    assert!(home.fails(&import).contains("--yes"));
    assert_eq!(home.ok(&["pgp", "list"]), "");
    let contact = home.json(&[&import[..], &["--yes"]].concat());
    assert_eq!(contact["name"], "Anna Berg");
    assert_eq!(contact["addresses"][0], "anna@example.org");
    assert_eq!(contact["keys"][0]["trust"], "unknown");
    assert!(home.ok(&["pgp", "list"]).contains(ANNA));
    assert!(
        home.ok(&["contacts", "export", "anna"])
            .contains("PUBLIC KEY")
    );
}

#[test]
fn changed_key_needs_confirmation() {
    let home = Home::new();
    home.write("old", Home::key_of(ANNA));
    home.write("new", Home::key_of(ANNA));
    home.ok(&["contacts", "import", "Anna", "old"]);
    let message = home.fails(&["contacts", "import", "Anna", "new"]);
    assert!(message.contains("DIFFERENT key"), "{message}");
    let keys = |home: &Home| home.json(&["contacts", "show", "Anna"])["keys"].take();
    assert_eq!(keys(&home).as_array().unwrap().len(), 1);
    // The same key again is no news.
    home.ok(&["contacts", "import", "Anna", "old"]);
    home.ok(&["contacts", "import", "Anna", "new", "--yes"]);
    let keys = keys(&home);
    let id = keys[1]["fingerprint"].as_str().unwrap();
    let message = home.fails(&["contacts", "trust", "Anna", "--yes"]);
    assert!(message.contains("several keys"), "{message}");
    home.fails(&[
        "contacts",
        "trust",
        "Anna",
        "--fingerprint",
        &"A".repeat(64),
    ]);
    // Comparing is the confirmation.
    home.ok(&["contacts", "trust", "Anna", "--fingerprint", id]);
    home.ok(&["contacts", "remove", "Anna", id, "--yes"]);
    home.ok(&["contacts", "remove", "Anna", "--yes"]);
    assert_eq!(home.json(&["contacts", "list"]), Value::Array(Vec::new()));
}

#[test]
fn ssh_keys_of_an_account_can_be_trusted_for_signatures() {
    let (anna, home) = (Home::new(), Home::new());
    anna.ok(&["ssh", "generate", "id", "--no-passphrase"]);
    anna.write("note", "hello");
    anna.ok(&["sign", "note", "--ssh-key", "id"]);
    let public = std::fs::read_to_string(anna.0.path().join("ssh/id.pub")).unwrap();
    let (server, requests) = serve(public);
    let args = ["contacts", "find", "--account", "anna", "--server", &server];
    home.ok(&[&args[..], &["--import", "--name", "Anna", "--yes"]].concat());
    assert!(requests.recv().unwrap().starts_with("GET /anna.keys "));
    let trust = ["contacts", "trust", "Anna", "--allow-signing", "--yes"];
    let message = home.fails(&trust);
    assert!(message.contains("no mail address"), "{message}");
    home.ok(&["contacts", "add", "Anna", "--address", "anna@example.org"]);
    let text = home.ok(&trust);
    assert!(text.contains("in the list of allowed signers"), "{text}");

    if km_testkit::have_tools(&["ssh-keygen"]) {
        let sandbox = km_testkit::Sandbox::new();
        for (name, file) in [
            ("signers", home.0.path().join("ssh/allowed_signers")),
            ("note.sig", anna.0.path().join("note.sig")),
        ] {
            sandbox.write(name, std::fs::read(file).unwrap());
        }
        let args = "-Y verify -f signers -I anna@example.org -n file -s note.sig";
        let args: Vec<_> = args.split(' ').collect();
        sandbox.run_ok("ssh-keygen", &args, b"hello");
    }
}

#[test]
fn removing_somebody_says_that_git_still_accepts_the_key() {
    let home = Home::new();
    let remove = || {
        let output = home.run(&["contacts", "remove", "Anna", "--yes"]);
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stderr).unwrap()
    };
    let other = Home::new();
    other.ok(&["ssh", "generate", "id", "--no-passphrase"]);
    let public = std::fs::read(other.0.path().join("ssh/id.pub")).unwrap();
    home.write("key.pub", &public);
    let add = || {
        home.ok(&["contacts", "add", "Anna", "--address", "anna@example.org"]);
        home.ok(&["contacts", "import", "Anna", "key.pub"]);
    };
    add();
    let message = remove();
    assert!(!message.contains("WARNING"), "{message}");
    add();
    home.ok(&["contacts", "trust", "Anna", "--allow-signing", "--yes"]);
    let message = remove();
    assert!(message.contains("git still accepts this key"), "{message}");
    assert!(message.contains("allowed_signers"), "{message}");

    // The list that git reads can be another one.
    if !km_testkit::have_tools(&["git"]) {
        return;
    }
    std::fs::remove_file(home.0.path().join("ssh/allowed_signers")).unwrap();
    std::fs::create_dir_all(home.0.path().join("config")).unwrap();
    home.write(
        "config/gitconfig",
        "[gpg \"ssh\"]\n\tallowedSignersFile = ~/mine\n",
    );
    home.write("mine", [&b"anna@example.org "[..], &public].concat());
    add();
    let message = remove();
    assert!(message.contains("mine"), "{message}");
}

#[test]
fn only_own_keys_are_published_and_only_after_confirmation() {
    let home = Home::new();
    let (server, requests) = serve(String::new());
    home.ok(&["pgp", "generate", "Me <me@example.org>", "--no-passphrase"]);
    let publish = ["contacts", "publish", "me@example.org", "--server", &server];
    home.fails(&publish);
    assert!(requests.try_recv().is_err());
    home.ok(&[&publish[..], &["--yes"]].concat());
    let request = requests.recv().unwrap();
    assert!(request.starts_with("POST /pks/add "), "{request}");
    assert!(request.contains("PUBLIC%20KEY") && !request.contains("PRIVATE"));

    home.write("anna", Home::key_of(ANNA));
    home.ok(&["pgp", "import", "anna"]);
    let foreign = ["contacts", "publish", "anna", "--server", &server, "--yes"];
    assert!(home.fails(&foreign).contains("someone else"));
    assert!(requests.try_recv().is_err());
    // The server has no default.
    let output = home.run(&["contacts", "publish", "me@example.org", "--yes"]);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn recipients_for_age_are_kept_as_text() {
    let home = Home::new();
    home.ok(&["contacts", "add", "Ben", "--age", "age1pq1example"]);
    assert_eq!(home.ok(&["contacts", "export", "Ben"]), "age1pq1example\n");
    home.fails(&["contacts", "add", "Ben", "--age", " "]);
}

#[test]
fn changed_recipient_for_age_needs_confirmation() {
    let home = Home::new();
    home.ok(&["contacts", "add", "Ben", "--age", "age1pq1old"]);
    let change = ["contacts", "add", "Ben", "--age", "age1pq1new"];
    let message = home.fails(&change);
    assert!(message.contains("DIFFERENT key"), "{message}");
    assert_eq!(home.ok(&["contacts", "export", "Ben"]), "age1pq1old\n");
    // Without keys, there is nothing to ask.
    home.ok(&["contacts", "add", "Ben", "--address", "ben@example.org"]);
    home.ok(&[&change[..], &["--yes"]].concat());
    let text = home.ok(&["contacts", "export", "Ben"]);
    assert_eq!(text, "age1pq1old\nage1pq1new\n");
}

#[test]
fn simultaneous_changes_are_all_kept() {
    let home = Home::new();
    home.write("old", Home::key_of(ANNA));
    home.ok(&["contacts", "import", "Anna", "old"]);
    std::thread::scope(|scope| {
        for number in 0..8 {
            let home = &home;
            scope.spawn(move || home.ok(&["contacts", "add", &format!("Person {number}")]));
        }
        scope.spawn(|| home.ok(&["contacts", "reject", "Anna"]));
    });
    let people = home.json(&["contacts", "list"]);
    assert_eq!(people.as_array().unwrap().len(), 9);
    let anna = home.json(&["contacts", "show", "Anna"]);
    assert_eq!(anna["keys"][0]["trust"], "rejected");
}

/// An encryption subkey cannot agree to belong to a key.
#[test]
fn search_for_an_encryption_subkey_finds_nothing() {
    let (anna, home) = (Home::new(), Home::new());
    anna.ok(&["pgp", "generate", ANNA, "--no-passphrase"]);
    let key = anna.json(&["pgp", "list"])[0].take();
    let id = key["subkeys"][0]["fingerprint"].as_str().unwrap();
    let (server, _requests) = serve(anna.ok(&["pgp", "export", "Anna"]));
    home.fails(&["contacts", "find", id, "--server", &server]);
    let primary = key["fingerprint"].as_str().unwrap();
    home.ok(&["contacts", "find", primary, "--server", &server]);
}
