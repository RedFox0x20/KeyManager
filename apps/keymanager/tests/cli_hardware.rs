//! Smart cards and security keys from scripts, always with simulated devices.
#![cfg(feature = "offscreen")]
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

const NAME: &str = "Alice <alice@example.org>";

struct Home(tempfile::TempDir);

/// The result inside the JSON output.
fn data(output: &[u8]) -> Value {
    serde_json::from_slice::<Value>(output).unwrap()["data"].take()
}

impl Home {
    fn new() -> Self {
        let home = Self(tempfile::tempdir().unwrap());
        for (name, text) in [
            ("pw", "secret\n"),
            ("pin", "123456\n"),
            ("admin", "12345678\n"),
            ("bad", "999999\n"),
            ("note", "hello\n"),
        ] {
            home.write(name, text);
        }
        std::fs::create_dir(home.0.path().join("config")).unwrap();
        // The screen of whoever runs the tests may be locked, and macOS and Windows tell the
        // agent, which would forget its keys.
        home.write("config/settings.toml", "[agent]\nforget_on_lock = false\n");
        home
    }

    /// A home whose card has a new key.
    fn with_card_key() -> Self {
        let home = Self::new();
        home.ok(&[
            "hardware",
            "pgp",
            "generate",
            NAME,
            "--pin-file",
            "pin",
            "--admin-pin-file",
            "admin",
        ]);
        home
    }

    fn write(&self, name: &str, contents: impl AsRef<[u8]>) {
        std::fs::write(self.0.path().join(name), contents).unwrap();
    }

    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.0.path().join(name)).unwrap()
    }

    fn command(&self, arguments: &[&str]) -> Command {
        let home = self.0.path();
        let mut command = Command::from_std(isolated(env!("CARGO_BIN_EXE_keymanager"), home));
        command
            .env("KEYMANAGER_SIMULATED_CARD", home.join("card.json"))
            // Even a mistake must not reach the devices of the user.
            .env("PCSCLITE_CSOCK_NAME", home.join("no-service"))
            .env("SSH_SK_PROVIDER", home.join("no-provider"))
            .args(arguments);
        command
    }

    fn run(&self, arguments: &[&str]) -> Output {
        self.command(arguments).output().unwrap()
    }

    fn code(&self, arguments: &[&str]) -> i32 {
        self.run(arguments).status.code().unwrap()
    }

    fn ok(&self, arguments: &[&str]) -> Vec<u8> {
        let output = self.run(arguments);
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        output.stdout
    }

    fn json(&self, arguments: &[&str]) -> Value {
        let mut all = vec!["--json"];
        all.extend(arguments);
        data(&self.ok(&all))
    }

    fn card(&self) -> Value {
        self.json(&["hardware", "show"])
    }
}

#[test]
fn a_new_key_on_the_card_signs_and_decrypts() {
    let home = Home::with_card_key();
    let fields = "{admin_pin_tries holder keys[{algorithm created fingerprint slot stored_key \
                  touch}] manufacturer name pin_tries signatures url version}";
    assert_eq!(km_testkit::json_fields(&home.card()), fields);
    let list = home.json(&["hardware", "list"]);
    assert_eq!(km_testkit::json_fields(&list), format!("[{fields}]"));
    home.ok(&["sign", "note", "--passphrase-file", "pin"]);
    home.ok(&["verify", "note.asc"]);
    home.ok(&["encrypt", "note", "-r", "Alice"]);
    std::fs::remove_file(home.0.path().join("note")).unwrap();
    home.ok(&["decrypt", "note.pgp", "--passphrase-file", "pin"]);
    assert_eq!(home.read("note"), b"hello\n");
}

#[test]
fn a_release_is_signed_by_the_card() {
    let home = Home::with_card_key();
    std::fs::create_dir(home.0.path().join("dist")).unwrap();
    home.write("dist/app", "program");
    let key = ["release", "sign", "dist", "--key", "Alice"];
    home.ok(&[&key[..], &["--passphrase-file", "pin"]].concat());
    home.ok(&["release", "verify", "dist"]);
    home.write("dist/app", "changed");
    assert_eq!(home.code(&["release", "verify", "dist"]), 3);

    // A passphrase that is meant for two keys must not be tried as a PIN.
    let generate = ["minisign", "generate", "other", "--passphrase-file", "bad"];
    home.ok(&generate);
    let both = ["--minisign-key", "other", "--force", "--passphrase-file"];
    assert_eq!(home.code(&[&key[..], &both, &["bad"]].concat()), 5);
    assert_eq!(home.card()["pin_tries"], 3);
}

#[test]
fn a_wrong_pin_uses_up_a_try_and_the_last_one_is_kept() {
    let home = Home::with_card_key();
    for left in [2, 1] {
        assert_eq!(home.code(&["sign", "note", "--passphrase-file", "bad"]), 5);
        assert_eq!(home.card()["pin_tries"], left);
    }
    // Not even the right PIN is tried without the agreement of the user.
    let output = home.run(&["--yes", "sign", "note", "--passphrase-file", "pin"]);
    assert_eq!(output.status.code(), Some(5));
    assert!(String::from_utf8_lossy(&output.stderr).contains("only one try is left"));
    assert_eq!(home.card()["pin_tries"], 1);
}

#[test]
fn a_stored_key_moves_to_the_card() {
    let home = Home::new();
    home.ok(&[
        "pgp",
        "generate",
        NAME,
        "--algorithm",
        "gnupg-compatible",
        "--passphrase-file",
        "pw",
    ]);
    home.ok(&["encrypt", "note", "-r", "Alice"]);
    let all = [
        "hardware",
        "pgp",
        "move",
        "Alice",
        "--passphrase-file",
        "pw",
        "--admin-pin-file",
        "admin",
    ];
    assert_eq!(home.code(&all), 1, "needs a confirmation");
    // An import left an earlier copy of the secret behind.
    let key = home.json(&["pgp", "show", "Alice"]);
    let copy = format!("{}-1.asc", key["fingerprint"].as_str().unwrap());
    let folder = home.0.path().join("data/openpgp/replaced");
    std::fs::create_dir(&folder).unwrap();
    std::fs::write(folder.join(copy), "secret").unwrap();
    let output = home.run(&[&["--yes"], &all[..]].concat());
    assert!(output.status.success(), "{output:?}");
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains(folder.to_str().unwrap()), "{message}");
    let card = home.card();
    assert!(card["keys"][0]["stored_key"].is_string(), "{card}");
    assert!(card["keys"][1]["stored_key"].is_string(), "{card}");
    // The passphrase no longer helps.
    let sign = ["sign", "note", "--force", "--passphrase-file"];
    assert_eq!(home.code(&[&sign[..], &["pw"]].concat()), 5);
    home.ok(&[&sign[..], &["pin"]].concat());
    home.ok(&["verify", "note.asc"]);
    home.ok(&["decrypt", "note.pgp", "--force", "--passphrase-file", "pin"]);
}

#[test]
fn a_modern_key_is_refused_by_name() {
    let home = Home::new();
    let modern = ["--algorithm", "mldsa65-mlkem768"];
    home.ok(&[&["pgp", "generate", NAME, "--no-passphrase"], &modern[..]].concat());
    let output = home.run(&["--yes", "hardware", "pgp", "move", "Alice"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("older OpenPGP format"));
}

#[test]
fn an_imported_public_key_is_linked_to_its_card() {
    let home = Home::with_card_key();
    let public = home.ok(&["pgp", "export", "Alice"]);
    home.ok(&["--yes", "pgp", "delete", "Alice"]);
    assert_eq!(home.code(&["hardware", "pgp", "link"]), 1);
    home.write("alice.asc", public);
    home.ok(&["pgp", "import", "alice.asc"]);
    assert_eq!(home.code(&["sign", "note", "--passphrase-file", "pin"]), 1);
    home.ok(&["hardware", "pgp", "link"]);
    home.ok(&["sign", "note", "--passphrase-file", "pin"]);
    home.ok(&["verify", "note.asc"]);
}

/// Anyone can add the encryption subkey of somebody else to a key.
#[test]
fn a_card_with_only_the_encryption_subkey_does_not_prove_whose_key_it_is() {
    let home = Home::new();
    let pw = ["--passphrase-file", "pw"];
    let generate = ["pgp", "generate", NAME, "--algorithm", "gnupg-compatible"];
    home.ok(&[&generate[..], &pw].concat());
    let public = home.ok(&["pgp", "export", "Alice"]);
    let move_it = ["--yes", "hardware", "pgp", "move", "Alice"];
    let decryption = ["--slot", "decryption", "--admin-pin-file", "admin"];
    home.ok(&[&move_it[..], &decryption, &pw].concat());
    // Another computer knows nothing about the key.
    let other = Home::new();
    other.write("card.json", home.read("card.json"));
    other.write("alice.asc", public);
    other.ok(&["pgp", "import", "alice.asc"]);
    let output = other.run(&["hardware", "pgp", "link"]);
    assert!(output.status.success(), "{output:?}");
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains("proves nothing"), "{message}");
}

#[test]
fn pins_name_and_touch_can_be_changed() {
    let home = Home::with_card_key();
    home.write("new", "654321\n");
    let pin = ["hardware", "pgp", "pin", "--new-pin-file", "new"];
    home.ok(&[&pin[..], &["--pin-file", "pin"]].concat());
    assert_eq!(home.code(&["sign", "note", "--passphrase-file", "pin"]), 5);
    home.ok(&["sign", "note", "--passphrase-file", "new"]);
    home.ok(&[&pin[..], &["--unblock", "--pin-file", "admin"]].concat());
    let admin = ["--admin-pin-file", "admin"];
    home.ok(&[&["hardware", "pgp", "set-name", "Alice"], &admin[..]].concat());
    home.ok(&[&["hardware", "pgp", "touch", "signing", "on"], &admin[..]].concat());
    let card = home.card();
    assert_eq!(card["holder"], "Alice");
    assert_eq!(card["keys"][0]["touch"], "on");
}

#[test]
fn a_reset_needs_the_serial_number_and_a_confirmation() {
    let home = Home::with_card_key();
    let reset = ["hardware", "pgp", "reset", "--serial"];
    assert_eq!(home.code(&[&reset[..], &["12345678"]].concat()), 1);
    assert_eq!(
        home.code(&[&["--yes"], &reset[..], &["00000000"]].concat()),
        6
    );
    assert!(home.card()["keys"][0]["fingerprint"].is_string());
    home.ok(&[&["--yes"], &reset[..], &["12345678"]].concat());
    assert!(home.card()["keys"][0]["fingerprint"].is_null());
}

#[test]
fn a_card_that_cannot_be_read_does_not_hide_the_others() {
    let home = Home::with_card_key();
    let mut cards: Value = serde_json::from_slice(&home.read("card.json")).unwrap();
    let mut broken = cards[0].clone();
    broken["serial"] = 7.into();
    broken["keys"][0]["fingerprint"] = Value::Array(vec![1.into()]);
    cards.as_array_mut().unwrap().insert(0, broken);
    home.write("card.json", cards.to_string());
    let output = home.run(&["hardware", "list"]);
    assert!(output.status.success(), "{output:?}");
    let list = String::from_utf8(output.stdout).unwrap();
    assert!(list.contains("12345678"), "{list}");
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains("00000007 cannot be read"), "{message}");

    // Without any other card, there is nothing to list.
    cards.as_array_mut().unwrap().truncate(1);
    home.write("card.json", cards.to_string());
    assert_eq!(home.code(&["hardware", "list"]), 1);
}

#[test]
fn a_new_key_on_the_card_is_not_lost_when_it_cannot_be_stored() {
    let home = Home::new();
    std::fs::create_dir(home.0.path().join("data")).unwrap();
    // A file takes the place of the folder for the keys.
    home.write("data/openpgp", "");
    let pins = ["--pin-file", "pin", "--admin-pin-file", "admin"];
    let output = home.run(&[&["hardware", "pgp", "generate", NAME][..], &pins].concat());
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains("The card has a new key"), "{message}");
    // The message has all that is needed.
    let start = message.find("-----BEGIN PGP PUBLIC KEY BLOCK").unwrap();
    home.write("alice.asc", &message[start..]);
    std::fs::remove_file(home.0.path().join("data/openpgp")).unwrap();
    home.ok(&["pgp", "import", "alice.asc"]);
    home.ok(&["hardware", "pgp", "link"]);
    home.ok(&["sign", "note", "--passphrase-file", "pin"]);
    home.ok(&["verify", "note.asc"]);
}

#[test]
fn a_missing_card_and_a_missing_service_are_explained() {
    let home = Home::with_card_key();
    home.write("card.json", "[]");
    assert_eq!(home.json(&["hardware", "list"]), serde_json::json!([]));
    assert_eq!(home.code(&["hardware", "show"]), 6);
    assert_eq!(home.code(&["sign", "note", "--passphrase-file", "pin"]), 6);
    // The real implementation, with a socket that does not exist.
    if cfg!(target_os = "linux") {
        let mut command = home.command(&["hardware", "list"]);
        let output = command
            .env_remove("KEYMANAGER_SIMULATED_CARD")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(6));
        let text = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(text.contains("smart card service is not running"), "{text}");
    }
}

/// The software security key of OpenSSH, if the environment has it.
fn dummy() -> Option<std::ffi::OsString> {
    let provider = std::env::var_os("KM_SK_DUMMY");
    let required = std::env::var_os("KM_REQUIRE_INTEROP").is_some_and(|value| value == "1");
    assert!(provider.is_some() || !required, "KM_SK_DUMMY is not set");
    if provider.is_none() {
        km_testkit::skip("KM_SK_DUMMY is not set");
    }
    provider
}

#[test]
fn an_ssh_key_on_a_security_key_is_created_listed_and_signs() {
    let Some(provider) = dummy() else { return };
    let home = Home::new();
    let run = |arguments: &[&str]| {
        let mut command = home.command(arguments);
        let output = command.env("SSH_SK_PROVIDER", &provider).output().unwrap();
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        output
    };
    let created = run(&[
        "--json",
        "hardware",
        "fido",
        "generate",
        "id_sk",
        "--passphrase-file",
        "pw",
    ]);
    assert!(String::from_utf8_lossy(&created.stderr).contains("not post-quantum"));
    let key = data(&created.stdout);
    assert_eq!(key["security_key"]["application"], "ssh:");
    assert_eq!(key["private_key"], "encrypted");
    run(&[
        "sign",
        "note",
        "--ssh-key",
        "id_sk",
        "--passphrase-file",
        "pw",
    ]);
    let public = run(&["ssh", "export", "id_sk"]).stdout;
    let public = String::from_utf8(public).unwrap();
    home.write("signers", format!("alice@example.org {public}"));
    home.ok(&["verify", "note.sig", "note", "--allowed-signers", "signers"]);
    home.write("note", "changed\n");
    let verify = ["verify", "note.sig", "note", "--allowed-signers", "signers"];
    assert_eq!(home.code(&verify), 3);
}

#[test]
fn a_security_key_asks_for_its_pin_only_if_the_user_wants_that() {
    if !km_testkit::have_tools(&["ssh-keygen"]) {
        return;
    }
    let home = Home::new();
    // The library of the device is missing, so all of them fail.
    let error = |options: &[&str]| {
        let create = ["hardware", "fido", "generate", "id_sk", "--no-passphrase"];
        let output = home.run(&[&create[..], options].concat());
        assert!(!output.status.success(), "{options:?}");
        String::from_utf8(output.stderr).unwrap()
    };
    // Only a key that needs the PIN can fail because of it.
    let hint = "leave out --verify-required";
    assert!(error(&["--verify-required"]).contains(hint));
    assert!(!error(&[]).contains(hint));
}

impl Home {
    /// Performs steps in the window, which nobody sees.
    fn window(&self, steps: &[&str]) {
        let mut arguments = vec!["gui", "--only-steps"];
        for step in steps {
            arguments.extend(["--step", step]);
        }
        self.ok(&arguments);
    }
}

#[test]
fn the_page_creates_a_key_on_the_card_after_a_click() {
    let home = Home::new();
    home.window(&[
        "click:Hardware keys",
        "click:Look for cards",
        "click:New key on the card",
        "click:Name and email address",
        "type:Carol <carol@example.org>",
        "click:PIN of the card",
        "type:123456",
        "click:Admin PIN of the card",
        "type:12345678",
        "click:Create key",
    ]);
    assert!(home.card()["keys"][2]["stored_key"].is_string());
    // The record says which key it was, as that of the command does.
    let log = String::from_utf8(home.ok(&["log", "show"])).unwrap();
    assert!(log.contains("Carol"), "{log}");
}

#[test]
fn the_page_counts_a_wrong_pin_and_changes_nothing() {
    let home = Home::with_card_key();
    home.window(&[
        "click:Hardware keys",
        "click:Look for cards",
        "click:Holder",
        "click:Admin PIN of the card",
        "type:99999999",
        "click:Save",
    ]);
    assert_eq!(home.card()["admin_pin_tries"], 2);
}

#[test]
fn the_window_opens_a_message_with_the_card() {
    let home = Home::with_card_key();
    let armored = home.ok(&["encrypt", "pw", "-r", "Alice", "--armor", "--output", "-"]);
    let message = format!("type:{}", String::from_utf8(armored).unwrap());
    home.window(&[
        "click:Encrypt & decrypt",
        "click:Decrypt",
        "click:Encrypted text or file",
        &message,
        "click:Look for the card",
        "click:PIN of the card",
        "type:123456",
        "click:Decrypt",
        // Only there once the text was decrypted.
        "click:Clear",
    ]);
}

#[test]
fn the_page_to_print_does_not_replace_its_key_in_the_window() {
    let home = Home::new();
    let generate = ["ssh", "generate", "id", "--no-passphrase"];
    home.ok(&[&generate[..], &["--algorithm", "ed25519"]].concat());
    let key = home.read("ssh/id");
    let steps = |file: &str| {
        let output = format!("type:{file}");
        home.window(&[
            "click:Backup",
            "click:Page to write",
            "key:Ctrl+A",
            &output,
            "click:Replace the page if there is one",
            "click:Make page",
        ]);
    };
    steps(home.0.path().join("ssh/id").to_str().unwrap());
    assert_eq!(home.read("ssh/id"), key);
    // The same steps make a page elsewhere.
    steps(home.0.path().join("page.html").to_str().unwrap());
    assert!(home.read("page.html").starts_with(b"<!DOCTYPE html>"));
}

#[test]
fn a_question_of_openssh_is_not_answered_without_a_display() {
    let home = Home::new();
    let mut command = home.command(&["Enter PIN for authenticator: "]);
    let output = command.env("KEYMANAGER_ASKPASS", "1").output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, [] as [u8; 0]);
}

#[test]
fn the_only_signing_secret_stays_when_it_goes_to_the_authentication_slot() {
    let home = Home::new();
    let algorithm = ["--algorithm", "gnupg-compatible"];
    let pw = ["--passphrase-file", "pw"];
    home.ok(&[&["pgp", "generate", NAME][..], &algorithm, &pw].concat());
    let slot = |slot| {
        let move_it = ["--yes", "hardware", "pgp", "move", "Alice", "--slot", slot];
        let output = home.run(&[&move_it[..], &pw, &["--admin-pin-file", "admin"]].concat());
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stderr).unwrap()
    };
    let message = slot("authentication");
    assert!(message.contains("also stays here"), "{message}");
    let sign = ["sign", "note", "--force", "--passphrase-file"];
    home.ok(&[&sign[..], &["pw"]].concat());
    home.ok(&["verify", "note.asc"]);

    // Once the slot for signing has it, the card can do everything.
    let message = slot("signing");
    assert!(!message.contains("also stays here"), "{message}");
    assert_eq!(home.code(&[&sign[..], &["pw"]].concat()), 5);
    home.ok(&[&sign[..], &["pin"]].concat());
    home.ok(&["verify", "note.asc"]);
}

/// Ends the agent of a home.
#[cfg(all(unix, debug_assertions))]
struct Agent<'a>(&'a Home);

#[cfg(all(unix, debug_assertions))]
impl Drop for Agent<'_> {
    fn drop(&mut self) {
        self.0.run(&["agent", "stop"]);
    }
}

#[cfg(all(unix, debug_assertions))]
impl Home {
    /// Signs as a program does that calls `gpg`. `pin` is what the user types;
    /// without one, nobody can be asked.
    fn gpg_signs(&self, options: &[&str], pin: Option<&str>) -> Output {
        let mut command = self.command(&["gpg-program", "--status-fd=2"]);
        command
            .args(options)
            .args(["-bsau", "Alice"])
            .env("KEYMANAGER_PROMPT", "window")
            .write_stdin("hello");
        if let Some(pin) = pin {
            command.env("KEYMANAGER_TEST_ANSWER", pin);
        }
        command.output().unwrap()
    }
}

#[test]
#[cfg(all(unix, debug_assertions))]
fn the_agent_asks_for_the_pin_and_then_uses_the_card() {
    let home = Home::with_card_key();
    let agent = Agent(&home);
    let mut start = home.command(&["agent", "start"]);
    start.env("KEYMANAGER_TEST_ANSWER", "123456");
    assert!(start.output().unwrap().status.success());
    home.ok(&["agent", "add", "--pgp", "Alice"]);
    let key = || home.json(&["agent", "status"])["keys"][0].clone();
    assert_eq!(key()["waiting"], true);
    assert_eq!(key()["device"], "the card FFFE:12345678");
    let text = String::from_utf8(home.ok(&["agent", "status"])).unwrap();
    assert!(text.contains("asks for the PIN"), "{text}");
    // Here, the user would have to type it, and there is no terminal.
    assert_ne!(home.code(&["sign", "note", "--key", "Alice"]), 0);
    let signed = home.gpg_signs(&["--batch"], None);
    assert!(signed.status.success(), "{signed:?}");
    assert_eq!(key()["waiting"], false);
    home.ok(&["sign", "note", "--key", "Alice"]);
    home.ok(&["encrypt", "note", "-r", "Alice", "--output", "note.gpg"]);
    let opened = home.ok(&["decrypt", "note.gpg", "--output", "-"]);
    assert_eq!(opened, b"hello\n");
    drop(agent);
}

#[test]
#[cfg(all(unix, debug_assertions))]
fn the_agent_learns_of_a_changed_pin() {
    let home = Home::with_card_key();
    let _agent = Agent(&home);
    let unlock = |pin: &str| {
        let signed = home.gpg_signs(&[], Some(pin));
        assert!(signed.status.success(), "{signed:?}");
    };
    let key = || home.json(&["agent", "status"])["keys"][0].clone();
    unlock("123456");
    assert_eq!(key()["waiting"], false);
    home.write("new", "654321\n");
    let change = ["hardware", "pgp", "pin", "--new-pin-file"];
    home.ok(&[&change[..], &["new", "--pin-file", "pin"]].concat());
    assert_eq!(key()["waiting"], true);
    unlock("654321");
    let by_admin = ["pin", "--unblock", "--pin-file", "admin"];
    home.ok(&[&change[..], &by_admin].concat());
    assert_eq!(key()["waiting"], true);
    assert_eq!(home.card()["pin_tries"], 3);
}

#[test]
#[cfg(all(unix, debug_assertions))]
fn the_pin_for_git_is_typed_once() {
    let home = Home::with_card_key();
    let _agent = Agent(&home);
    let refused = home.gpg_signs(&[], None);
    let error = String::from_utf8(refused.stderr).unwrap();
    assert!(error.contains("nowhere to ask"), "{error}");
    let first = home.gpg_signs(&[], Some("123456"));
    assert!(first.status.success(), "{first:?}");
    // The agent has the PIN now.
    let second = home.gpg_signs(&[], None);
    assert!(second.status.success(), "{second:?}");
    assert_eq!(home.card()["pin_tries"], 3);
}
