//! Goes through the pages for SSH certificates, key health and activity.
#![cfg(feature = "offscreen")]
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed step should fail the test")]

use assert_cmd::Command;
use std::path::{Path, PathBuf};

struct Home(tempfile::TempDir);

impl Home {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn command(&self) -> Command {
        let mut command = Command::cargo_bin("keymanager").unwrap();
        for name in [
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "WAYLAND_SOCKET",
            "SSH_AUTH_SOCK",
        ] {
            command.env_remove(name);
        }
        command.env("KEYMANAGER_HOME", self.0.path());
        command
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
        // High enough to show everything, since only that can be clicked.
        command.args(["gui", "--size", "1100x2400", "--render"]);
        command.arg(self.file("window.png"));
        command.args(["--step", &format!("click:{page}")]);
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
            "click:Store without a passphrase (less secure)",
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
        &["click:work", "click:Revoke", "click:Revoke permanently"],
    );
    assert!(home.run("ssh-ca issued work").contains("revoked"));

    // One that our records do not know, from its text.
    home.run("ssh-ca user work --key id --principal bob --force");
    std::fs::remove_dir_all(home.file("data/ssh-ca/work/issued")).unwrap();
    let text = std::fs::read_to_string(home.file("ssh/id-cert.pub")).unwrap();
    home.click(
        page,
        &[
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
            "click:Store without a passphrase (less secure)",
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
    home.click(
        "Settings",
        &["click:Remember what this program did, on this computer only"],
    );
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
    let open = ["click:Encrypted text or file", &text, "click:Decrypt"];
    // Without the agent, the passphrase has to be typed.
    let asks = [&open[..2], &["click:Passphrase of Me"]].concat();
    home.click("Encrypt & decrypt", &asks);
    home.run(&format!("agent add --pgp Me --approval always {pw}"));
    // The button is there once the message is open.
    let opens = [&open[..], &["click:Clear"]].concat();
    home.click("Encrypt & decrypt", &opens);
}
