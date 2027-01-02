//! Goes through the pages for SSH certificates, key health and activity.
#![cfg(feature = "offscreen")]
// Programs that tests start belong in no log.
#![allow(
    clippy::disallowed_methods,
    reason = "only code of the application is checked"
)]
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed step should fail the test")]

use assert_cmd::Command;
use km_testkit::isolated;
use std::path::{Path, PathBuf};

struct Home(tempfile::TempDir);

impl Home {
    fn new() -> Self {
        let home = Self(tempfile::tempdir().unwrap());
        std::fs::create_dir(home.file("config")).unwrap();
        // The screen of whoever runs the tests may be locked, and macOS and Windows tell the
        // agent, which would forget its keys.
        let settings = "[agent]\nforget_on_lock = false\n";
        std::fs::write(home.file("config/settings.toml"), settings).unwrap();
        home
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn command(&self) -> Command {
        Command::from_std(isolated(env!("CARGO_BIN_EXE_keymanager"), self.0.path()))
    }

    fn run(&self, arguments: &str) -> String {
        let mut command = self.command();
        let output = command.args(arguments.split_whitespace()).output().unwrap();
        assert!(output.status.success(), "{arguments}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    /// Opens a page and does the steps there.
    fn click(&self, page: &str, steps: &[&str]) {
        let mut command = self.command();
        command.args(["gui", "--only-steps", "--step", &format!("click:{page}")]);
        for step in steps {
            command.args(["--step", step]);
        }
        command.assert().success();
    }
}

fn exists(path: &Path) -> bool {
    path.symlink_metadata().is_ok()
}

#[test]
fn certificate_is_issued_and_revoked_in_the_window() {
    let home = Home::new();
    home.run("ssh generate id --no-passphrase");
    let page = "SSH certificates";
    home.click(
        page,
        &[
            "click:New authority",
            "click:Name",
            "type:work",
            "click:No password (less secure)",
            "click:Create authority",
        ],
    );
    assert!(home.run("ssh-ca list").contains("work"));
    home.click(
        page,
        &[
            "click:work",
            "click:Certificate for a person",
            "click:Accounts on the servers",
            "type:alice",
            "click:Issue certificate",
        ],
    );
    assert!(exists(&home.file("ssh/id-cert.pub")));
    assert!(home.run("ssh-ca issued work").contains("alice"));
    home.click(
        page,
        &["click:alice", "click:Revoke", "click:Revoke permanently"],
    );
    assert!(home.run("ssh-ca issued work").contains("revoked"));

    // One that our records do not know, from its text.
    home.run("ssh-ca user work --key id --principal bob --force");
    std::fs::remove_dir_all(home.file("data/ssh-ca/work/issued")).unwrap();
    let text = std::fs::read_to_string(home.file("ssh/id-cert.pub")).unwrap();
    home.click(
        page,
        &[
            "click:Inspect",
            "click:Certificate",
            &format!("type:{}", text.trim()),
            "click:Revoke",
            "click:Also revoke all others for the same key, now and in future",
            "click:Revoke permanently",
        ],
    );
    assert_eq!(home.run("ssh-ca issued work"), "");
    let mut command = home.command();
    let certificate = home.file("ssh/id-cert.pub");
    let output = command
        .args(["ssh-ca", "inspect"])
        .arg(certificate)
        .output();
    assert_eq!(output.unwrap().status.code(), Some(3));
}

#[test]
fn replacing_a_key_starts_and_stops_in_the_window() {
    let home = Home::new();
    home.run("ssh generate id --algorithm ed25519 --no-passphrase");
    home.click(
        "Key health",
        &[
            "click:Replace key",
            "click:No password (less secure)",
            "click:Start",
        ],
    );
    assert!(home.run("keys rotations").contains("id ->"));
    home.click(
        "Key health",
        &[
            "click:Another host that accepts the old key",
            "type:me@server.example.org",
            "click:Add host",
        ],
    );
    let started = home.run("keys rotations");
    assert!(started.contains("me@server.example.org"), "{started}");
    home.click("Key health", &["click:Stop"]);
    assert_eq!(home.run("keys rotations"), "");
    assert!(exists(&home.file("ssh/id")));
}

#[cfg(unix)]
#[test]
fn permissions_are_fixed_in_the_window() {
    use std::os::unix::fs::PermissionsExt as _;
    let home = Home::new();
    home.run("ssh generate id --no-passphrase");
    let key = home.file("ssh/id");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    home.click("Key health", &["click:Fix permissions"]);
    let mode = std::fs::metadata(&key).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn activity_is_cleared_only_after_a_question() {
    let home = Home::new();
    home.run("ssh generate id --no-passphrase");
    home.click("Activity", &["click:Clear", "click:Cancel"]);
    assert_eq!(home.run("log show").lines().count(), 1);
    home.click("Activity", &["click:Clear", "click:Delete entries"]);
    assert_eq!(home.run("log show"), "");
}

#[test]
fn log_is_turned_off_in_the_settings() {
    let home = Home::new();
    home.click("Settings", &["click:Keep an activity log"]);
    home.run("ssh generate id --no-passphrase");
    assert_eq!(home.run("log show"), "");
}

/// Stops the agent, also when a test fails.
#[cfg(unix)]
struct Agent<'a>(&'a Home);

#[cfg(unix)]
impl Drop for Agent<'_> {
    fn drop(&mut self) {
        let _ = self.0.command().args(["agent", "stop"]).output();
    }
}

#[cfg(unix)]
#[test]
fn message_opens_in_the_window_without_the_passphrase_that_the_agent_knows() {
    let home = Home::new();
    std::fs::write(home.file("pw"), "secret\n").unwrap();
    std::fs::write(home.file("message"), "hello").unwrap();
    let pw = format!("--passphrase-file {}", home.file("pw").display());
    home.run(&format!("pgp generate Me {pw}"));
    let message = home.file("message");
    let sealed = home.run(&format!(
        "encrypt {} -r Me --armor --output -",
        message.display()
    ));
    home.run("agent start");
    let _agent = Agent(&home);
    let text = format!("type:{sealed}");
    let field = "click:Encrypted text or file";
    // First the tab, and at the end the button.
    let open = ["click:Decrypt", field, &text, "click:Decrypt"];
    // Without the agent, the passphrase has to be typed.
    let asks = [&open[..3], &["click:Password of Me"]].concat();
    home.click("Encrypt & decrypt", &asks);
    home.run(&format!("agent add --pgp Me --approval always {pw}"));
    // The button is there once the message is open.
    let opens = [&open[..], &["click:Clear"]].concat();
    home.click("Encrypt & decrypt", &opens);
}

#[cfg(unix)]
#[test]
fn agent_takes_locks_and_forgets_a_key_in_the_window() {
    let home = Home::new();
    home.run("ssh generate id --no-passphrase");
    home.run("agent start");
    let _agent = Agent(&home);
    let status = || home.run("agent status");
    // The page and its dialog have buttons with the same name.
    let add = ["click:Add key", "click:Only for signing in git"];
    home.click("Agent", &[&add[..], &["click:Add key"]].concat());
    let held = status();
    assert!(
        held.contains("id") && held.contains("only for git"),
        "{held}"
    );
    let password = "click:New password for the lock";
    let lock = ["click:Lock", password, "type:pw", "click:Lock"];
    home.click("Agent", &lock);
    assert!(status().contains("The agent is locked"), "{}", status());
    let unlock = ["click:Password of the agent", "type:pw", "click:Unlock"];
    home.click("Agent", &unlock);
    assert!(status().contains("only for git"), "{}", status());
    home.click("Agent", &["click:Show details of id", "click:Forget"]);
    assert!(!status().contains("only for git"), "{}", status());
    // Only after a question, whose button has the same name.
    home.click("Agent", &["click:Stop the agent"]);
    assert!(home.file("run/agent.sock").exists());
    home.click("Agent", &["click:Stop the agent"; 2]);
    assert!(!home.file("run/agent.sock").exists());
}

/// Creates a key called `Ann` that only GnuPG has, and returns a message for it.
#[cfg(unix)]
fn make_key_for_gnupg(home: &Home) -> String {
    use std::os::unix::fs::PermissionsExt as _;
    let folder = home.file("gnupg");
    std::fs::create_dir(&folder).unwrap();
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).unwrap();
    let gpg = |arguments: &[&str]| {
        let mut command = Command::new(km_testkit::find_tool("gpg").unwrap());
        for name in ["DISPLAY", "WAYLAND_DISPLAY", "WAYLAND_SOCKET"] {
            command.env_remove(name);
        }
        command.arg("--homedir").arg(&folder);
        command.args(["--batch", "--quiet", "--pinentry-mode", "loopback"]);
        command.args(["--passphrase", "secret"]).args(arguments);
        let output = command.write_stdin("secret text").output().unwrap();
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let curve = "brainpoolP512r1";
    gpg(&["--quick-gen-key", "Ann", curve, "sign", "never"]);
    let listed = gpg(&["--with-colons", "-k"]);
    let id = listed.lines().find(|line| line.starts_with("fpr")).unwrap();
    let id = id.split(':').nth(9).unwrap();
    gpg(&["--quick-add-key", id, curve, "encr", "never"]);
    let sealed = gpg(&["--armor", "-r", id, "-es"]);
    let kill = ["--homedir", folder.to_str().unwrap(), "--kill", "all"];
    Command::new("gpgconf").args(kill).assert().success();
    sealed
}

#[cfg(unix)]
#[test]
fn gnupg_signs_and_decrypts_for_the_window() {
    if !km_testkit::have_tools(&["gpg", "gpgconf"]) {
        return;
    }
    let home = Home::new();
    let sealed = make_key_for_gnupg(&home);
    let passphrase = "click:Password in GnuPG, if it has one";
    let steps = [
        "click:Text or file to sign",
        "type:hello",
        passphrase,
        "type:secret",
        "click:Sign",
        // The button is there once the text is signed.
        "click:Copy",
    ];
    home.click("Sign & verify", &steps);
    let text = format!("type:{sealed}");
    let steps = [
        "click:Decrypt",
        "click:Encrypted text or file",
        &text,
        passphrase,
        "type:secret",
        "click:Decrypt",
        "click:Clear",
    ];
    home.click("Encrypt & decrypt", &steps);
    let kill = home.file("gnupg");
    let kill = ["--homedir", kill.to_str().unwrap(), "--kill", "all"];
    Command::new("gpgconf").args(kill).assert().success();
}
