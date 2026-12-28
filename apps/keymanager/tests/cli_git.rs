//! Lets real git sign commits with our keys and check them.
#![cfg(unix)]
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_testkit::{Sandbox, have_tools};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

struct Home {
    sandbox: Sandbox,
    agent: Option<Child>,
}

fn program() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_keymanager"))
}

impl Home {
    fn new() -> Self {
        let home = Self {
            sandbox: Sandbox::new(),
            agent: None,
        };
        home.sandbox.write("pw", "secret\n");
        std::fs::create_dir(home.path().join("config")).unwrap();
        home.git("config --global user.name Me");
        home.git("config --global user.email me@example.org");
        home
    }

    fn path(&self) -> &Path {
        self.sandbox.path()
    }

    /// Sees only this directory, no display, and our programs before others.
    fn isolate(&self, command: &mut Command) {
        let own = program().parent().unwrap().to_owned();
        let usual = std::env::var_os("PATH").unwrap();
        let path = std::iter::once(own).chain(std::env::split_paths(&usual));
        command
            .current_dir(self.path())
            .env("PATH", std::env::join_paths(path).unwrap())
            .env("HOME", self.path())
            .env("KEYMANAGER_HOME", self.path())
            .env("KEYMANAGER_PROMPT", "window")
            .env("GIT_CONFIG_GLOBAL", self.path().join("config/gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("SSH_ASKPASS_REQUIRE", "never")
            .stdin(Stdio::null());
        for name in [
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "WAYLAND_SOCKET",
            "SSH_AUTH_SOCK",
            "SSH_ASKPASS",
            "GNUPGHOME",
            "XDG_CONFIG_HOME",
        ] {
            command.env_remove(name);
        }
    }

    fn command(&self, arguments: &str) -> Command {
        let mut command = Command::new(program());
        self.isolate(&mut command);
        command.args(arguments.split_whitespace());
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

    fn json(&self, arguments: &str) -> Value {
        let output = self.ok(&format!("--json {arguments}"));
        serde_json::from_str::<Value>(&output).unwrap()["data"].take()
    }

    fn try_git(&self, arguments: &str) -> Output {
        let mut command = Command::new("git");
        self.isolate(&mut command);
        if let Some(socket) = self
            .agent
            .as_ref()
            .map(|_| self.path().join("run/agent.sock"))
        {
            command.env("SSH_AUTH_SOCK", socket);
        }
        command.args(arguments.split_whitespace()).output().unwrap()
    }

    fn git(&self, arguments: &str) -> String {
        let output = self.try_git(arguments);
        assert!(output.status.success(), "git {arguments}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn commit(&self) -> Output {
        self.git("init --quiet repository");
        self.try_git("-C repository commit --quiet --allow-empty -m first")
    }

    fn start_agent(&mut self) {
        let mut command = self.command("agent run");
        command.stderr(Stdio::null());
        self.agent = Some(command.spawn().unwrap());
        let deadline = Instant::now() + Duration::from_secs(20);
        while !self.run("agent status").status.success() {
            assert!(Instant::now() < deadline, "the agent does not start");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn fingerprint(&self) -> String {
        let keys = self.json("pgp list");
        keys[0]["fingerprint"].as_str().unwrap().to_owned()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        if let Some(mut agent) = self.agent.take() {
            let _ = agent.kill();
            let _ = agent.wait();
        }
    }
}

fn error(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn git_signs_and_accepts_commits_with_an_openpgp_key() {
    if !have_tools(&["git"]) {
        return;
    }
    for profile in ["mldsa65-mlkem768", "gnupg-compatible"] {
        let home = Home::new();
        home.ok(&format!(
            "pgp generate Me --no-passphrase --algorithm {profile}"
        ));
        home.ok("git setup --save");
        let commit = home.commit();
        assert!(commit.status.success(), "{profile}: {commit:?}");
        home.git("-C repository verify-commit HEAD");
        let shown = home.git("-C repository log -1 --format=%G?|%GF|%GP|%GS");
        let fingerprint = home.fingerprint();
        let fields: Vec<_> = shown.trim().split('|').collect();
        assert_eq!(
            (fields[0], fields[2]),
            ("G", fingerprint.as_str()),
            "{shown}"
        );
        assert!(fields[1].len() >= 40 && fields[3] == "Me", "{shown}");
        home.ok("git test");
        home.git("-C repository tag -m one v1");
        home.git("-C repository verify-tag v1");
    }
}

#[test]
fn git_rejects_a_changed_commit() {
    if !have_tools(&["git"]) {
        return;
    }
    let home = Home::new();
    home.ok("pgp generate Me --no-passphrase");
    home.ok("git setup --save");
    assert!(home.commit().status.success());
    let commit = home.git("-C repository cat-file commit HEAD");
    home.sandbox
        .write("changed", commit.replace("\n\nfirst", "\n\nother"));
    let id = home.git("-C repository hash-object -t commit -w ../changed");
    let checked = home.try_git(&format!("-C repository verify-commit {id}"));
    assert_eq!(checked.status.code(), Some(1), "{checked:?}");
    assert!(error(&checked).contains("BAD signature"), "{checked:?}");
}

#[test]
fn gnupg_checks_a_commit_that_we_signed_and_we_check_its_own() {
    if !have_tools(&["git", "gpg"]) {
        return;
    }
    let home = Home::new();
    home.ok("pgp generate Me --no-passphrase --algorithm gnupg-compatible");
    home.ok("git setup --save");
    assert!(home.commit().status.success());
    // GnuPG gets our public key and checks the commit.
    let gnupg = home.path().join("gnupg");
    std::fs::create_dir(&gnupg).unwrap();
    std::fs::set_permissions(&gnupg, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    home.sandbox.write("me.asc", home.ok("pgp export Me"));
    let gpg = |arguments: &str| {
        let mut command = Command::new("gpg");
        home.isolate(&mut command);
        let command = command.env("GNUPGHOME", &gnupg).arg("--batch");
        let output = command.args(arguments.split_whitespace()).output().unwrap();
        assert!(output.status.success(), "gpg {arguments}: {output:?}");
    };
    gpg("--import me.asc");
    let mut check = Command::new("git");
    home.isolate(&mut check);
    let checked = check
        .env("GNUPGHOME", &gnupg)
        .args([
            "-C",
            "repository",
            "-c",
            "gpg.program=gpg",
            "verify-commit",
            "HEAD",
        ])
        .output()
        .unwrap();
    assert!(checked.status.success(), "{checked:?}");
    // A key that only GnuPG has is left to it, for signing and for checking.
    gpg("--passphrase= --quick-generate-key other@example.org ed25519 sign never");
    let commit = "-C repository -c user.signingkey=other@example.org commit --allow-empty -m two";
    home.git(commit);
    let checked = home.try_git("-C repository verify-commit HEAD");
    assert!(checked.status.success(), "{checked:?}");
    assert!(error(&checked).contains("other@example.org"), "{checked:?}");
    let _ = Command::new("gpgconf")
        .env("GNUPGHOME", &gnupg)
        .args(["--kill", "all"])
        .output();
}

#[test]
fn agent_lets_git_sign_with_protected_keys() {
    if !have_tools(&["git", "ssh-keygen"]) {
        return;
    }
    let mut home = Home::new();
    home.ok("pgp generate Me --passphrase-file pw");
    home.ok("ssh generate id --passphrase-file pw");
    home.ok("git setup --save");
    // Nobody can be asked for the passphrase.
    assert!(!home.commit().status.success());
    home.start_agent();
    home.ok("agent add --pgp Me --passphrase-file pw");
    assert!(home.commit().status.success());
    home.git("-C repository verify-commit HEAD");
    home.ok("git setup --ssh-key id --save");
    let commit = "-C repository commit --allow-empty -m two";
    assert!(!home.try_git(commit).status.success());
    home.ok("agent add id --only git --passphrase-file pw");
    assert_eq!(home.json("agent status")["keys"][1]["name"], "id");
    home.git(commit);
    home.git("-C repository verify-commit HEAD");
    // Without a display, a key that needs approval is refused.
    home.ok("agent add id --approval ask --passphrase-file pw");
    assert!(!home.try_git(commit).status.success());
    home.ok("agent remove id");
    let status = home.json("agent status");
    assert_eq!(status["keys"].as_array().unwrap().len(), 1, "{status}");
    home.ok("agent stop");
    assert_eq!(home.run("agent status").status.code(), Some(1));
}

#[test]
fn setup_with_an_ssh_key_changes_nothing_before_it_is_saved() {
    if !have_tools(&["git", "ssh-keygen"]) {
        return;
    }
    let home = Home::new();
    home.ok("ssh generate id --no-passphrase");
    let read = || std::fs::read_to_string(home.path().join("config/gitconfig")).unwrap();
    let before = read();
    let plan = home.json("git setup --ssh-key id");
    assert_eq!(plan["saved"], false);
    assert!(
        home.ok("git setup --ssh-key id --nix")
            .contains("gpg.format = \"ssh\";")
    );
    assert_eq!(read(), before);
    let signers = home.path().join("ssh/allowed_signers");
    assert!(!signers.exists());
    home.ok("git setup --ssh-key id --save");
    home.ok("git test");
    let list = std::fs::read_to_string(&signers).unwrap();
    assert!(list.starts_with("me@example.org namespaces=\"git\" ssh-mldsa44-ed25519 "));
    // Doing it again finds nothing to do.
    let plan = home.json("git setup --ssh-key id --save");
    assert_eq!(plan["changes"], Value::Array(Vec::new()));
    assert!(plan["allowed_signer"].is_null());
    assert_eq!(std::fs::read_to_string(&signers).unwrap(), list);
}

#[test]
fn setup_for_one_repository_leaves_the_others_alone() {
    if !have_tools(&["git", "ssh-keygen"]) {
        return;
    }
    let home = Home::new();
    home.ok("ssh generate id --no-passphrase");
    home.git("init --quiet repository");
    home.ok("git setup --ssh-key id --repository repository --save");
    let signs = |arguments| home.json(arguments)["signs_commits"].clone();
    assert_eq!(signs("git status --repository repository"), true);
    assert_eq!(signs("git status"), false);
    home.ok("git test --repository repository");
    assert_eq!(
        home.git("-C repository count-objects").trim(),
        "0 objects, 0 kilobytes"
    );
}

#[test]
fn read_only_configuration_is_not_changed() {
    if !have_tools(&["git"]) {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let home = Home::new();
    home.ok("ssh generate id --no-passphrase");
    let file = home.path().join("config/gitconfig");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o444)).unwrap();
    let before = std::fs::read(&file).unwrap();
    let output = home.run("git setup --ssh-key id --save");
    assert!(!output.status.success());
    assert!(error(&output).contains("read-only"), "{output:?}");
    assert_eq!(std::fs::read(&file).unwrap(), before);
    assert!(!home.path().join("ssh/allowed_signers").exists());
}

/// Stores a certificate that OpenSSL issued with its own authority.
fn import_certificate(home: &Home, algorithm: &str) {
    let openssl = |arguments: &str| {
        let arguments: Vec<_> = arguments.split_whitespace().collect();
        home.sandbox.run_ok("openssl", &arguments, b"");
    };
    let root = "req -x509 -new -newkey ed25519 -nodes -keyout root.key -subj /CN=Root -days 30";
    openssl(&format!("{root} -out root.pem"));
    openssl(&format!("genpkey -algorithm {algorithm} -out me.key"));
    openssl("req -new -key me.key -subj /CN=Me -out me.csr");
    let issue = "x509 -req -in me.csr -CA root.pem -CAkey root.key -days 20 -out me.pem";
    openssl(issue);
    openssl("pkcs12 -export -in me.pem -inkey me.key -passout pass:secret -out me.p12");
    home.ok("smime import me.p12 --name work --password-file pw --no-passphrase");
}

#[test]
fn git_signs_and_accepts_commits_with_a_certificate() {
    if !have_tools(&["git", "openssl"]) {
        return;
    }
    for algorithm in ["ML-DSA-65", "EC -pkeyopt ec_paramgen_curve:P-256"] {
        let home = Home::new();
        import_certificate(&home, algorithm);
        home.ok("git setup --certificate work --save");
        assert_eq!(home.git("config --global gpg.format").trim(), "x509");
        let output = home.commit();
        assert!(output.status.success(), "{output:?}");
        let checked = home.try_git("-C repository verify-commit HEAD");
        assert!(checked.status.success(), "{checked:?}");
        assert!(error(&checked).contains("Good signature from \"Me\""));
        let status = home.git("-C repository log -1 --format=%G?%GS");
        assert_eq!(status.trim(), "GMe");
        assert!(home.ok("git test").contains("Good signature"));

        // The same commit seen by somebody who does not have the certificate.
        let entry = home.path().join("data/certificates/work");
        assert!(entry.is_dir(), "{}", entry.display());
        std::fs::remove_dir_all(entry).unwrap();
        let checked = home.try_git("-C repository verify-commit HEAD");
        assert!(!checked.status.success(), "{checked:?}");
        assert!(error(&checked).contains("vouches"), "{checked:?}");
        home.ok("--yes smime trust root.pem");
        home.git("-C repository verify-commit HEAD");

        // The same signature for another message.
        let commit = home.git("-C repository cat-file commit HEAD");
        home.sandbox
            .write("forged", commit.replace("first", "forged"));
        let forged = home.git("-C repository hash-object -t commit -w ../forged");
        let checked = home.try_git(&format!("-C repository verify-commit {}", forged.trim()));
        assert!(!checked.status.success(), "{checked:?}");
        assert!(error(&checked).contains("BAD signature"), "{checked:?}");
    }
}
