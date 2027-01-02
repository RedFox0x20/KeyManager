//! Manages SSH keys, configuration and the agent from scripts.
// Programs that tests start belong in no log.
#![allow(
    clippy::disallowed_methods,
    reason = "only code of the application is checked"
)]
// Only tests call these helpers, and a panic there names the line that failed.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use assert_cmd::Command;
use km_testkit::{Sandbox, have_tools, isolated};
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
        let words: Vec<_> = arguments.split_whitespace().collect();
        self.command_words(&words)
    }

    fn command_words(&self, arguments: &[&str]) -> Command {
        let mut command =
            Command::from_std(isolated(env!("CARGO_BIN_EXE_keymanager"), self.0.path()));
        command.args(arguments);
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
    assert_eq!(output.status.code(), Some(6));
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
    let hosts = || std::fs::read_to_string(home.file("ssh/keymanager.conf")).unwrap();
    let section = "Host b\n  User me\n  IdentityFile ~/x\n  IdentityFile ~/y\n";
    assert_eq!(hosts(), section);
    let config = home.config();
    assert!(config.starts_with("Include "), "{config}");

    // Changes find the host there.
    home.ok("ssh config set b User you --save");
    assert_eq!(hosts(), section.replace("me", "you"));
    home.ok("ssh config remove-host b --save");
    assert_eq!(hosts(), "");
    assert_eq!(home.config(), config);
}

#[test]
fn host_of_the_main_file_is_not_added_again() {
    let home = Home::with_config(CONFIG);
    let output = home.run("ssh config add-host a User=me --save");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(!home.file("ssh/keymanager.conf").exists());
}

#[cfg(unix)]
#[test]
fn user_learns_what_a_read_only_configuration_needs() {
    use std::os::unix::fs::PermissionsExt;
    let home = Home::with_config(CONFIG);
    let read_only = std::fs::Permissions::from_mode(0o400);
    std::fs::set_permissions(home.file("ssh/config"), read_only).unwrap();
    let output = home.run("ssh config add-host b User=me --save");
    assert!(output.status.success(), "{output:?}");
    let messages = String::from_utf8_lossy(&output.stderr);
    assert!(messages.contains("\nInclude "), "{messages}");
    assert_eq!(home.config(), CONFIG);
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

/// An agent of OpenSSH, which ends with this value.
#[cfg(unix)]
struct Agent {
    sandbox: Sandbox,
    process: std::process::Child,
}

#[cfg(unix)]
impl Agent {
    fn start() -> Self {
        let sandbox = Sandbox::new();
        let socket = sandbox.path().join("agent");
        let mut command = sandbox.command("ssh-agent");
        let process = command.arg("-D").arg("-a").arg(&socket).spawn().unwrap();
        for _ in 0..200 {
            if socket.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        Self { sandbox, process }
    }

    fn socket(&self) -> PathBuf {
        self.sandbox.path().join("agent")
    }
}

#[cfg(unix)]
impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

#[cfg(unix)]
#[test]
fn agent_holds_a_key_until_it_is_removed() {
    if !have_tools(&["ssh-agent", "ssh-add"]) {
        return;
    }
    let agent = Agent::start();
    let socket = agent.socket();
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

    assert!(added.status.success(), "{added:?}");
    assert!(with_key.starts_with("ssh-"), "{with_key}");
    assert!(removed.status.success(), "{removed:?}");
    assert_eq!(without_key, "");
}

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap()
}

/// A home with the encrypted RSA key `old` in the format of older versions of
/// OpenSSH, and its public key.
fn home_with_old_key() -> (Home, String) {
    let home = Home::new();
    std::fs::create_dir(home.file("ssh")).unwrap();
    std::fs::write(home.file("pw"), "secret\n").unwrap();
    let sandbox = Sandbox::new();
    let args = "-q -t rsa -b 2048 -m PEM -N secret -C me -f made".split(' ');
    sandbox.run_ok("ssh-keygen", &args.collect::<Vec<_>>(), b"");
    std::fs::copy(sandbox.path().join("made"), home.file("ssh/old")).unwrap();
    let public = std::fs::read_to_string(sandbox.path().join("made.pub")).unwrap();
    (home, public)
}

/// Algorithm and key, without the comment.
fn blob(line: &str) -> Vec<&str> {
    line.split_whitespace().take(2).collect()
}

#[test]
fn old_key_without_public_file_is_shown_and_converted() {
    if !have_tools(&["ssh-keygen"]) {
        return;
    }
    let (home, public) = home_with_old_key();
    let original = std::fs::read(home.file("ssh/old")).unwrap();
    let list = home.run("ssh list");
    assert!(list.status.success(), "{list:?}");
    let (shown, messages) = (text(list.stdout), text(list.stderr));
    assert!(shown.contains("keymanager ssh convert old"), "{shown}");
    assert!(
        messages.contains("WARNING: outdated and insecure"),
        "{messages}"
    );
    // What needs the public key says how to get it.
    let output = home.run("ssh export old");
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(home.run("--batch ssh convert old").status.code(), Some(5));

    let output = home.run("--json ssh convert old --passphrase-file pw");
    assert!(output.status.success(), "{output:?}");
    let messages = text(output.stderr);
    assert!(messages.contains("ssh/backups/old."), "{messages}");
    assert!(
        messages.contains("keymanager keys rotate old"),
        "{messages}"
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let key = &json["data"];
    assert_eq!(key["private_key"], "encrypted");
    assert_eq!(key["old_format"], false);
    assert_eq!(key["outdated"][0]["urgency"], "aging");
    assert_eq!(blob(&home.ok("ssh export old")), blob(&public));
    let kept: Vec<_> = std::fs::read_dir(home.file("ssh/backups"))
        .unwrap()
        .collect();
    assert_eq!(kept.len(), 1);
    let kept = kept[0].as_ref().unwrap().path();
    assert_eq!(std::fs::read(kept).unwrap(), original);
    // Again, there is nothing to do, which is no failure.
    home.ok("ssh convert old");
    let output = home.run("ssh delete old --yes");
    assert!(text(output.stderr).contains("ssh/backups/old."));
}

#[cfg(unix)]
#[test]
fn old_key_is_used_without_converting_it() {
    if !have_tools(&["ssh-keygen", "ssh-agent"]) {
        return;
    }
    let (home, public) = home_with_old_key();
    let before = std::fs::read(home.file("ssh/old")).unwrap();
    std::fs::write(home.file("note"), "hello").unwrap();
    let agent = Agent::start();
    for has_public in [false, true] {
        if has_public {
            std::fs::write(home.file("ssh/old.pub"), &public).unwrap();
        }
        let output = home.run("sign note --ssh-key old --passphrase-file pw --force");
        assert!(output.status.success(), "{output:?}");
        assert!(text(output.stderr).contains("keymanager ssh convert old"));
        let sandbox = Sandbox::new();
        sandbox.write("allowed", format!("me {public}"));
        std::fs::copy(home.file("note.sig"), sandbox.path().join("note.sig")).unwrap();
        let args = "-Y verify -n file -f allowed -I me -s note.sig".split(' ');
        sandbox.run_ok("ssh-keygen", &args.collect::<Vec<_>>(), b"hello");

        let mut add = home.command("ssh agent add old --passphrase-file pw");
        let output = add.env("SSH_AUTH_SOCK", agent.socket()).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let mut list = home.command("ssh agent list");
        let output = list.env("SSH_AUTH_SOCK", agent.socket()).output().unwrap();
        assert!(text(output.stdout).starts_with("ssh-rsa "));
    }
    home.ok("release sign note --ssh-key old --passphrase-file pw --force");
    assert_eq!(std::fs::read(home.file("ssh/old")).unwrap(), before);
}

#[test]
fn old_key_is_imported_in_the_current_format() {
    if !have_tools(&["ssh-keygen"]) {
        return;
    }
    let (home, public) = home_with_old_key();
    let output = home.run("--batch ssh import copy ssh/old");
    assert_eq!(output.status.code(), Some(5), "{output:?}");
    home.ok("ssh import copy ssh/old --passphrase-file pw");
    assert_eq!(blob(&home.ok("ssh export copy")), blob(&public));
    let copy = std::fs::read_to_string(home.file("ssh/copy")).unwrap();
    assert!(copy.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
}

#[cfg(unix)]
#[test]
fn key_names_may_have_spaces() {
    if !have_tools(&["ssh-agent", "ssh"]) {
        return;
    }
    let home = Home::new();
    std::fs::write(home.file("pw"), "secret\n").unwrap();
    let agent = Agent::start();
    let ok = |arguments: &[&str]| {
        let mut command = home.command_words(arguments);
        let output = command.env("SSH_AUTH_SOCK", agent.socket()).output();
        let output = output.unwrap();
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        text(output.stdout)
    };
    ok(&[
        "ssh",
        "generate",
        "my key",
        "--no-passphrase",
        "--algorithm",
        "ed25519",
    ]);
    let public = ok(&["ssh", "export", "my key"]);
    assert!(public.starts_with("ssh-ed25519 "));
    ok(&["ssh", "passwd", "my key", "--new-passphrase-file", "pw"]);
    ok(&["ssh", "agent", "add", "my key", "--passphrase-file", "pw"]);
    assert!(ok(&["ssh", "agent", "list"]).starts_with("ssh-ed25519 "));
    ok(&["ssh", "agent", "remove", "my key"]);
    assert_eq!(ok(&["ssh", "agent", "list"]), "");

    let file = home.file("ssh/my key").display().to_string();
    let option = format!("IdentityFile={file}");
    ok(&["ssh", "config", "add-host", "web", &option, "--save"]);
    let ssh = std::process::Command::new("ssh")
        .args(["-G", "-F"])
        .args([home.file("ssh/config"), "web".into()])
        .output()
        .unwrap();
    let resolved = text(ssh.stdout);
    assert!(
        resolved.contains(&format!("identityfile {file}\n")),
        "{resolved}"
    );

    ok(&["backup", "create", "-o", "b", "--passphrase-file", "pw"]);
    ok(&["ssh", "delete", "my key", "--yes"]);
    assert_eq!(ok(&["ssh", "list"]), "");
    let restore = [
        "backup",
        "restore",
        "b",
        "--in-place",
        "--passphrase-file",
        "pw",
    ];
    ok(&[&restore[..], &["--item", "ssh/my key"]].concat());
    assert_eq!(blob(&ok(&["ssh", "export", "my key"])), blob(&public));
}

#[test]
fn host_whose_key_is_gone_is_named() {
    let home = Home::new();
    home.ok("ssh generate id --no-passphrase --algorithm ed25519");
    let key = home.file("ssh/id");
    let config = format!("Host web\n  IdentityFile \"{}\"\n", key.display());
    let file = home.file("ssh/config");
    std::fs::write(&file, &config).unwrap();
    assert!(!home.ok("ssh host list").contains("missing"));
    let output = home.run("ssh delete id --yes");
    let messages = String::from_utf8_lossy(&output.stderr);
    assert!(
        messages.contains("still names it: `Host web`"),
        "{messages}"
    );
    let list = home.ok("ssh host list");
    assert!(
        list.contains(&format!("key missing: {}", key.display())),
        "{list}"
    );
    // The host may still be needed, so only the user removes it.
    assert_eq!(std::fs::read_to_string(&file).unwrap(), config);
}
