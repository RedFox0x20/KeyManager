//! Manages SSH keys, configuration and the agent from scripts.
// Only tests call these helpers, and a panic there names the line that failed.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use assert_cmd::Command;
use std::path::PathBuf;
use std::process::Output;

struct Home(tempfile::TempDir);

impl Home {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn command(&self, arguments: &str) -> Command {
        let mut command = Command::cargo_bin("keymanager").unwrap();
        command
            .env("KEYMANAGER_HOME", self.0.path())
            .env_remove("SSH_AUTH_SOCK")
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .args(arguments.split_whitespace());
        command
    }

    fn run(&self, arguments: &str) -> Output {
        self.command(arguments).output().unwrap()
    }

    fn ok(&self, arguments: &str) -> String {
        let output = self.run(arguments);
        assert!(output.status.success(), "{arguments}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn with_config(text: &str) -> Self {
        let home = Self::new();
        std::fs::create_dir(home.file("ssh")).unwrap();
        std::fs::write(home.file("ssh/config"), text).unwrap();
        home
    }

    fn config(&self) -> String {
        std::fs::read_to_string(self.file("ssh/config")).unwrap()
    }
}

const CONFIG: &str = "# mine\nHost a\n  User old\n";

#[test]
fn generate_creates_a_post_quantum_key_by_default() {
    let home = Home::new();
    home.ok("ssh generate id --no-passphrase");
    assert!(home.ok("ssh public id").starts_with("ssh-mldsa44-ed25519 "));
}

#[test]
fn generate_never_waits_for_a_passphrase_without_a_terminal() {
    let output = Home::new().run("ssh generate id");
    assert_eq!(output.status.code(), Some(5), "{output:?}");
}

#[test]
fn generate_reports_a_name_that_is_taken() {
    let home = Home::new();
    home.ok("ssh generate id --no-passphrase");
    let output = home.run("ssh generate id --no-passphrase");
    assert_eq!(output.status.code(), Some(1));
}

#[test]
fn passphrase_comes_from_a_file() {
    let home = Home::new();
    std::fs::write(home.file("pw"), "secret\n").unwrap();
    let file = home.file("pw").display().to_string();
    home.ok(&format!("ssh generate id --passphrase-file {file}"));
    assert!(
        home.ok("--json ssh list")
            .contains("\"private_key\": \"encrypted\"")
    );
}

#[test]
fn wrong_passphrase_has_its_own_exit_code() {
    let home = Home::new();
    std::fs::write(home.file("pw"), "secret").unwrap();
    std::fs::write(home.file("bad"), "wrong").unwrap();
    let dir = home.0.path().display();
    home.ok(&format!("ssh generate id --passphrase-file {dir}/pw"));
    let output = home.run(&format!(
        "ssh passwd id --no-passphrase --passphrase-file {dir}/bad"
    ));
    assert_eq!(output.status.code(), Some(5), "{output:?}");
}

#[test]
fn comments_cannot_control_the_terminal() {
    let home = Home::new();
    home.ok("ssh generate id --no-passphrase");
    let mut public = std::fs::read_to_string(home.file("ssh/id.pub")).unwrap();
    public.truncate(public.trim_end().len());
    public += " \u{1b}]0;owned\u{7}\n";
    std::fs::write(home.file("ssh/id.pub"), public).unwrap();
    let list = home.ok("ssh list");
    assert!(list.contains("owned"), "{list}");
    assert!(!list.contains('\u{1b}') && !list.contains('\u{7}'));
}

#[test]
fn hosts_work_before_there_is_a_configuration() {
    if !km_testkit::have_tools(&["ssh"]) {
        return;
    }
    let output = Home::new().run("ssh host test keymanager.invalid");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("cannot be reached"), "{text}");
    assert!(!text.contains("configuration file"), "{text}");
}

#[test]
fn delete_needs_confirmation() {
    let home = Home::new();
    home.ok("ssh generate id --no-passphrase");
    assert_eq!(home.run("ssh delete id").status.code(), Some(1));
    assert!(home.file("ssh/id").exists());
    home.ok("ssh delete id --yes");
    assert!(!home.file("ssh/id").exists());
}

#[cfg(unix)]
#[test]
fn deleting_a_link_says_that_the_key_is_left() {
    let home = Home::new();
    home.ok("ssh generate id --no-passphrase");
    std::fs::rename(home.file("ssh/id"), home.file("real")).unwrap();
    std::os::unix::fs::symlink(home.file("real"), home.file("ssh/id")).unwrap();
    let output = home.run("ssh delete id --yes");
    let messages = String::from_utf8(output.stderr).unwrap();
    assert!(messages.contains("still exists in"), "{messages}");
    assert!(home.file("real").exists() && !home.file("ssh/id").exists());
}

#[test]
fn config_changes_are_only_shown_without_save() {
    let home = Home::with_config(CONFIG);
    let diff = home.ok("ssh config set a User new");
    assert!(diff.contains("-  User old\n+  User new"), "{diff}");
    assert_eq!(home.config(), CONFIG);
    assert!(!home.file("ssh/backups").exists());
}

#[test]
fn config_save_makes_a_backup_that_can_be_restored() {
    let home = Home::with_config(CONFIG);
    home.ok("ssh config set a User new --save");
    assert_eq!(home.config(), CONFIG.replace("old", "new"));
    let backup = home.ok("ssh config backups");
    home.ok(&format!("ssh config restore {} --save", backup.trim()));
    assert_eq!(home.config(), CONFIG);
    assert_eq!(home.ok("ssh config backups").lines().count(), 2);
}

#[test]
fn new_host_gets_all_values_of_an_option() {
    let home = Home::with_config("");
    home.ok("ssh config add-host b User=me IdentityFile=~/x IdentityFile=~/y --save");
    assert_eq!(
        home.config(),
        "Host b\n  User me\n  IdentityFile ~/x\n  IdentityFile ~/y\n"
    );
}

#[test]
fn config_that_openssh_rejects_is_not_saved() {
    if !km_testkit::have_tools(&["ssh"]) {
        return;
    }
    let home = Home::with_config(CONFIG);
    let output = home.run("ssh config set a Port nonsense --save");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(home.config(), CONFIG);
}

#[test]
fn restore_reads_only_backups() {
    let home = Home::with_config(CONFIG);
    let output = home.run("ssh config restore ../id --save");
    assert_eq!(output.status.code(), Some(1));
}

#[cfg(unix)]
#[test]
fn agent_holds_a_key_until_it_is_removed() {
    use km_testkit::{Sandbox, have_tools};
    if !have_tools(&["ssh-agent", "ssh-add"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let socket = sandbox.path().join("agent");
    let mut agent = sandbox
        .command("ssh-agent")
        .arg("-D")
        .arg("-a")
        .arg(&socket)
        .spawn()
        .unwrap();
    for _ in 0..200 {
        if socket.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    let home = Home::new();
    home.ok("ssh generate id --no-passphrase --comment test");
    let list = || {
        let mut command = home.command("ssh agent list");
        String::from_utf8(
            command
                .env("SSH_AUTH_SOCK", &socket)
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
    };
    let run = |arguments: &str| {
        let mut command = home.command(arguments);
        command.env("SSH_AUTH_SOCK", &socket).output().unwrap()
    };
    let added = run("ssh agent add id --lifetime 5");
    let with_key = list();
    let removed = run("ssh agent remove id");
    let without_key = list();
    agent.kill().unwrap();
    agent.wait().unwrap();

    assert!(added.status.success(), "{added:?}");
    assert!(with_key.starts_with("ssh-mldsa44-ed25519 "), "{with_key}");
    assert!(removed.status.success(), "{removed:?}");
    assert_eq!(without_key, "");
}
