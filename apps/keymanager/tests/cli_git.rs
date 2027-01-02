//! Lets real git sign commits with our keys and check them.
#![cfg(unix)]
// Programs that tests start belong in no log.
#![allow(
    clippy::disallowed_methods,
    reason = "only code of the application is checked"
)]
// Only tests call these helpers, and a panic there names the line that failed.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_testkit::{Sandbox, have_recent_tools, have_tools, isolate};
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
        // The screen of whoever runs the tests may be locked, and macOS and Windows tell the
        // agent, which would forget its keys.
        let settings = "[agent]\nforget_on_lock = false\n";
        home.sandbox.write("config/settings.toml", settings);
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
        isolate(command, self.path());
        command
            .env("PATH", std::env::join_paths(path).unwrap())
            .env("KEYMANAGER_PROMPT", "window")
            .env("GIT_CONFIG_GLOBAL", self.path().join("config/gitconfig"))
            .stdin(Stdio::null());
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
    home.ok("agent add --pgp Me --approval always --passphrase-file pw");
    assert!(home.commit().status.success());
    home.git("-C repository verify-commit HEAD");
    home.ok("git setup --ssh-key id --save");
    let commit = "-C repository commit --allow-empty -m two";
    assert!(!home.try_git(commit).status.success());
    home.ok("agent add id --only git --approval always --passphrase-file pw");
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
    assert_eq!(home.run("agent status").status.code(), Some(6));
}

#[test]
fn setup_with_an_ssh_key_changes_nothing_before_it_is_saved() {
    if !have_tools(&["git", "ssh-keygen"]) {
        return;
    }
    let home = Home::new();
    home.ok("ssh generate id --no-passphrase --algorithm ed25519");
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
    assert!(list.starts_with("\"me@example.org\" namespaces=\"git\" ssh-ed25519 "));
    // So that OpenPGP commits of contacts can be checked too.
    assert_eq!(home.git("config --global gpg.program").trim(), "km-gpg");
    // Doing it again finds nothing to do.
    let plan = home.json("git setup --ssh-key id --save");
    assert_eq!(plan["changes"], Value::Array(Vec::new()));
    assert!(plan["allowed_signer"].is_null());
    assert_eq!(std::fs::read_to_string(&signers).unwrap(), list);
}

#[test]
fn setup_can_be_undone() {
    if !have_tools(&["git"]) {
        return;
    }
    let home = Home::new();
    home.ok("pgp generate Me --no-passphrase");
    let read = || home.git("config --global --list");
    let before = read();
    home.ok("git setup --save");
    let after = read();
    let plan = home.json("git setup --undo");
    assert_eq!(plan["changes"].as_array().unwrap().len(), 5, "{plan}");
    assert!(plan["changes"][0]["new"].is_null(), "{plan}");
    assert_eq!(read(), after);
    home.ok("git setup --undo --save");
    assert_eq!(read(), before);
    assert!(home.commit().status.success());
    let status = home.git("-C repository log -1 --format=%G?");
    assert_eq!(status.trim(), "N");
}

#[test]
fn place_of_an_appimage_is_not_saved() {
    if !have_tools(&["git"]) {
        return;
    }
    let home = Home::new();
    home.ok("pgp generate Me --no-passphrase");
    let mut setup = home.command("git setup --save");
    // Such an image is somewhere else at the next start.
    setup.env("APPDIR", program().parent().unwrap());
    setup.env("APPIMAGE", "/home/me/Key Manager.AppImage");
    let refused = setup.output().unwrap();
    assert!(!refused.status.success(), "{refused:?}");
    let expected = "ln -s '/home/me/Key Manager.AppImage' ~/.local/bin/km-gpg";
    assert!(error(&refused).contains(expected), "{refused:?}");
    assert!(!home.git("config --global --list").contains("gpg."));
}

#[test]
fn repository_uses_the_list_of_its_team() {
    if !have_tools(&["git", "ssh-keygen"]) {
        return;
    }
    let home = Home::new();
    home.ok("ssh generate id --no-passphrase --algorithm ed25519");
    home.git("init --quiet repository");
    home.git("-C repository config gpg.ssh.allowedSignersFile .signers");
    std::fs::create_dir(home.path().join("repository/inner")).unwrap();
    home.ok("git setup --ssh-key id --repository repository/inner --save");
    assert!(home.path().join("repository/.signers").is_file());
    home.git("-C repository/inner commit --quiet --allow-empty -m one");
    home.git("-C repository/inner verify-commit HEAD");
    home.ok("git test --repository repository/inner");
    assert!(!home.path().join("ssh/allowed_signers").exists());
}

#[test]
fn commit_of_a_contact_shows_the_name_that_the_user_knows() {
    if !have_tools(&["git"]) {
        return;
    }
    let (home, other) = (Home::new(), Home::new());
    let made = other
        .command("pgp generate --no-passphrase")
        .arg("Linus Torvalds <mallory@example.org>")
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    other.ok("git setup --save");
    assert!(other.commit().status.success());
    home.sandbox.write("key.asc", other.ok("pgp export Linus"));
    home.git(&format!(
        "clone --quiet {} repository",
        other.path().join("repository").display()
    ));
    home.git("config --global gpg.program km-gpg");
    let shown = || home.git("-C repository log -1 --format=%G?|%GS");
    // Nobody has the key, then nobody confirmed it.
    assert_eq!(shown().trim(), "E|");
    home.ok("contacts import Mallory key.asc");
    assert_eq!(shown().trim(), "U|Mallory <mallory@example.org>");
    let checked = home.try_git("-C repository verify-commit HEAD");
    assert!(checked.status.success(), "{checked:?}");
    assert!(error(&checked).contains("not verified"), "{checked:?}");
    home.ok("--yes contacts trust Mallory");
    assert_eq!(shown().trim(), "G|Mallory <mallory@example.org>");
    let checked = home.try_git("-C repository verify-commit HEAD");
    assert!(!error(&checked).contains("Linus"), "{checked:?}");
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
    use std::os::unix::fs::PermissionsExt;

    if !have_tools(&["git"]) {
        return;
    }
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
    home.ok("smime import work me.p12 --password-file pw --no-passphrase");
}

#[test]
fn git_signs_and_accepts_commits_with_a_certificate() {
    if !have_recent_tools(&["git", "openssl"]) {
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
        home.ok("--yes cert trust root.pem");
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

#[test]
fn certificate_that_is_not_here_is_left_to_gpgsm() {
    if !have_recent_tools(&["openssl"]) {
        return;
    }
    let home = Home::new();
    import_certificate(&home, "EC -pkeyopt ec_paramgen_curve:P-256");
    let tools = home.path().join("tools");
    std::fs::create_dir(&tools).unwrap();
    // Says that it was called, and shows its input.
    km_testkit::write_fake_tool(&tools.join("gpgsm"), "left\nEND\nexec cat\n: <<'END'");
    let run = |arguments: &str, input: Vec<u8>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_km-gpgsm"));
        home.isolate(&mut command);
        let usual = std::env::var_os("PATH").unwrap();
        let path = std::iter::once(tools.clone()).chain(std::env::split_paths(&usual));
        command
            .env("PATH", std::env::join_paths(path).unwrap())
            .args(arguments.split_whitespace())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        std::io::Write::write_all(&mut child.stdin.take().unwrap(), &input).unwrap();
        child.wait_with_output().unwrap()
    };
    for arguments in [
        "-bsau other@example.org",
        "-bsa",
        "-b -u other@example.org",
        "--verify -",
    ] {
        let output = run(arguments, b"text".to_vec());
        assert_eq!(output.stdout, b"left\ntext", "{arguments}: {output:?}");
    }
    // One that is here never is, whatever is wrong.
    let refused = run("-b -u work", b"text".to_vec());
    assert!(
        !refused.status.success() && refused.stdout.is_empty(),
        "{refused:?}"
    );

    let signature = run("--status-fd=2 -bsau work", b"text".to_vec());
    assert!(signature.status.success(), "{signature:?}");
    home.sandbox.write("text", "text");
    home.sandbox.write("signature", &signature.stdout);
    for (arguments, input) in [
        ("--verify signature text", Vec::new()),
        ("--verify - text", signature.stdout),
        ("--verify signature -", b"text".to_vec()),
        ("--verify signature /dev/stdin", b"text".to_vec()),
    ] {
        let checked = run(arguments, input);
        assert!(checked.status.success(), "{arguments}: {checked:?}");
    }
}

/// Prepares a program that sees only this home, with a keyring of GnuPG in the
/// folder `gnupg`.
fn with_gnupg(home: &Home, program: &str) -> Command {
    let mut command = Command::new(program);
    home.isolate(&mut command);
    command.env("GNUPGHOME", home.path().join("gnupg"));
    command
}

fn make_gnupg(home: &Home, usage: &str) {
    let gnupg = home.path().join("gnupg");
    std::fs::create_dir(&gnupg).unwrap();
    std::fs::set_permissions(&gnupg, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    std::fs::write(gnupg.join("gpg-agent.conf"), "enable-ssh-support\n").unwrap();
    let make = "--batch --passphrase= --quick-generate-key other@example.org ed25519";
    let mut command = with_gnupg(home, "gpg");
    let command = command.args(make.split_whitespace()).arg(usage);
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
}

fn end_gnupg(home: &Home) {
    let _ = with_gnupg(home, "gpgconf").args(["--kill", "all"]).output();
}

#[test]
fn programs_that_expect_gpg_get_all_of_it() {
    if !have_tools(&["gpg", "gpgconf"]) {
        return;
    }
    let home = Home::new();
    make_gnupg(&home, "default");
    home.sandbox.write("note", "hello\n");
    let run = |arguments: &str| {
        let mut command = with_gnupg(&home, env!("CARGO_BIN_EXE_km-gpg"));
        command.args(arguments.split_whitespace()).output().unwrap()
    };
    let outputs = [
        "--batch --with-colons --list-secret-keys",
        "--batch --clearsign -u other@example.org -o note.asc note",
        "--batch --verify note.asc",
        "--batch -bsa -o note.sig note",
        "--batch --verify note.sig note",
        "--batch --decrypt note.asc",
    ]
    .map(|arguments| {
        let output = run(arguments);
        assert!(output.status.success(), "{arguments}: {output:?}");
        output.stdout
    });
    // Without the real one, the reason is ours.
    let mut alone = with_gnupg(&home, env!("CARGO_BIN_EXE_km-gpg"));
    let alone = alone.env("PATH", home.path()).arg("--symmetric");
    let alone = alone.output().unwrap();
    end_gnupg(&home);
    assert!(String::from_utf8_lossy(&outputs[0]).contains("other@example.org"));
    assert_eq!(outputs[5], b"hello\n");
    assert_eq!(alone.status.code(), Some(2));
    assert!(error(&alone).contains("not supported"), "{alone:?}");
}

#[test]
fn keys_of_gnupg_are_offered_and_not_said_to_be_removed() {
    if !have_tools(&["gpg", "gpgconf", "ssh-add"]) {
        return;
    }
    let mut home = Home::new();
    make_gnupg(&home, "cert,auth");
    let gpg = |arguments: &[&str]| {
        let output = with_gnupg(&home, "gpg").args(arguments).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let list = gpg(&["--batch", "--with-colons", "--with-keygrip", "-K"]);
    let grip = list.lines().find_map(|line| line.strip_prefix("grp:"));
    let grip = format!("{}\n", grip.unwrap().trim_matches(':'));
    std::fs::write(home.path().join("gnupg/sshcontrol"), grip).unwrap();
    std::fs::create_dir(home.path().join("ssh")).unwrap();
    let id = list.lines().find_map(|line| line.strip_prefix("fpr:"));
    let id = format!("{}!", id.unwrap().trim_matches(':'));
    let public = gpg(&["--export-ssh-key", &id]);
    std::fs::write(home.path().join("ssh/card.pub"), public).unwrap();
    let socket = with_gnupg(&home, "gpgconf")
        .args(["--list-dirs", "agent-ssh-socket"])
        .output()
        .unwrap();
    let socket = String::from_utf8(socket.stdout).unwrap().trim().to_owned();

    home.start_agent();
    let run = |arguments: &str| {
        let mut command = home.command(arguments);
        command.env("SSH_AUTH_SOCK", &socket).output().unwrap()
    };
    let removed = run("ssh agent remove card");
    let joined = run("agent join");
    let status = home.json("agent status");
    let itself = home.run(&format!(
        "agent join {}",
        home.path().join("run/agent.sock").display()
    ));
    let settings = std::fs::read_to_string(home.path().join("config/settings.toml")).unwrap();
    let left = home.run(&format!("agent leave {socket}"));
    let after = home.json("agent status");
    end_gnupg(&home);

    assert!(!removed.status.success(), "{removed:?}");
    assert!(error(&removed).contains("sshcontrol"), "{removed:?}");
    assert!(joined.status.success(), "{joined:?}");
    assert_eq!(status["others"][0]["socket"], socket.as_str());
    assert_eq!(status["others"][0]["count"], 1);
    assert!(!itself.status.success(), "{itself:?}");
    assert!(settings.contains(&socket), "{settings}");
    assert!(left.status.success(), "{left:?}");
    assert_eq!(after["others"], serde_json::json!([]));
}

#[test]
fn deleting_the_key_that_git_uses_says_so() {
    if !have_tools(&["git", "ssh-keygen"]) {
        return;
    }
    let home = Home::new();
    home.ok("ssh generate id --no-passphrase");
    home.ok("git setup --ssh-key id --save");
    let refused = home.run("ssh delete id");
    assert_eq!(refused.status.code(), Some(1));
    let text = error(&refused);
    assert!(text.contains("Git signs with id"), "{text}");
}
