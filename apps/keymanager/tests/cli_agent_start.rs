//! The agent runs in the background, apart from the program that started it.
#![cfg(target_os = "linux")]
// Programs that tests start belong in no log.
#![allow(
    clippy::disallowed_methods,
    reason = "only code of the application is checked"
)]
// Only tests call these helpers, and a panic there names the line that failed.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_testkit::{Sandbox, have_tools, isolate};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// A directory, and the program under a name of its own. The name tells our
/// agents from others, since the system hides their variables.
struct Home(Sandbox, PathBuf);

impl Home {
    fn new() -> Self {
        let sandbox = Sandbox::new();
        let name = sandbox.path().file_name().unwrap();
        // On the same file system as the program, so that a link is possible.
        let program = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("keymanager-{}", name.display()));
        std::fs::hard_link(env!("CARGO_BIN_EXE_keymanager"), &program).unwrap();
        Self(sandbox, program)
    }

    fn socket(&self) -> PathBuf {
        self.0.path().join("run/agent.sock")
    }

    /// Lets a program run without a display and without the bus of the system.
    fn isolate(&self, command: &mut Command) {
        isolate(command, self.0.path());
        command.stdin(Stdio::null());
    }

    fn command(&self, arguments: &str) -> Command {
        let mut command = Command::new(&self.1);
        self.isolate(&mut command);
        command.args(arguments.split_whitespace());
        command
    }

    fn run(&self, arguments: &str) -> Output {
        self.command(arguments).output().unwrap()
    }

    /// Signs as git does. `answer` is what the user types; without one, nobody
    /// can be asked.
    fn sign(&self, answer: Option<&str>) -> Output {
        self.0.write("commit", "text");
        let mut command = self.command("gpg-program --status-fd=2 -bsau Me");
        command
            .env("KEYMANAGER_PROMPT", "window")
            .env_remove("KEYMANAGER_TEST_ANSWER")
            .stdin(std::fs::File::open(self.0.path().join("commit")).unwrap());
        if let Some(answer) = answer {
            command.env("KEYMANAGER_TEST_ANSWER", answer);
        }
        command.output().unwrap()
    }

    fn make_protected_key(&self) {
        self.0.write("pw", "secret\n");
        let output = self.run("pgp generate Me --passphrase-file pw");
        assert!(output.status.success(), "{output:?}");
    }

    fn make_protected_key_for_gnupg(&self) {
        self.0.write("pw", "secret\n");
        let arguments = "pgp generate Me --algorithm gnupg-compatible --passphrase-file pw";
        let output = self.run(arguments);
        assert!(output.status.success(), "{output:?}");
    }

    /// The agents that run for this directory.
    fn agents(&self) -> Vec<u32> {
        let own = format!("{}\0agent\0run\0--detached\0", self.1.display());
        let processes = std::fs::read_dir("/proc").unwrap().flatten();
        processes
            .filter_map(|entry| {
                let id = entry.file_name().to_str()?.parse().ok()?;
                let arguments = std::fs::read(entry.path().join("cmdline")).ok()?;
                (arguments == own.as_bytes()).then_some(id)
            })
            .collect()
    }

    /// One that came too late may still be ending when `agent start` returns.
    fn wait_for_one_agent(&self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.agents().len() > 1 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        self.agent();
        assert!(self.run("agent status").status.success());
    }

    fn agent(&self) -> u32 {
        let agents = self.agents();
        assert_eq!(agents.len(), 1, "{agents:?}");
        agents[0]
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        // Nobody else would end it if a test fails.
        self.run("agent stop");
        let _ = std::fs::remove_file(&self.1);
    }
}

/// Session and terminal of a process.
fn session(process: u32) -> (u32, i32) {
    let stat = std::fs::read_to_string(format!("/proc/{process}/stat")).unwrap();
    // The name before the parenthesis can contain spaces.
    let fields: Vec<_> = stat
        .rsplit_once(')')
        .unwrap()
        .1
        .split_whitespace()
        .collect();
    (fields[3].parse().unwrap(), fields[4].parse().unwrap())
}

#[test]
fn start_returns_while_the_agent_keeps_running() {
    let home = Home::new();
    // Waits until nobody has the output open any more, as a shell does.
    let output = home.run("agent start");
    assert!(output.status.success(), "{output:?}");
    let expected = format!("export SSH_AUTH_SOCK='{}'\n", home.socket().display());
    assert_eq!(String::from_utf8_lossy(&output.stdout), expected);
    assert!(home.run("agent status").status.success());
}

#[test]
fn start_keeps_an_agent_that_is_running() {
    let home = Home::new();
    let first = home.run("agent start");
    let agent = home.agent();
    let second = home.run("agent start");
    assert!(second.status.success(), "{second:?}");
    assert_eq!(first.stdout, second.stdout);
    assert_eq!(home.agent(), agent);
}

#[test]
fn several_starts_at_once_leave_one_agent() {
    let home = Home::new();
    let starts: Vec<_> = (0..4)
        .map(|_| {
            let mut command = home.command("agent start");
            command.stdout(Stdio::piped()).stderr(Stdio::piped());
            command.spawn().unwrap()
        })
        .collect();
    for start in starts {
        let output = start.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
    }
    home.wait_for_one_agent();
}

#[test]
fn several_starts_after_a_killed_agent_leave_one() {
    let home = Home::new();
    let directory = home.0.path().join("run");
    std::fs::create_dir(&directory).unwrap();
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
    std::fs::set_permissions(&directory, mode).unwrap();
    // Nobody listens there any more.
    drop(std::os::unix::net::UnixListener::bind(home.socket()).unwrap());
    let starts: Vec<_> = (0..4)
        .map(|_| home.command("agent start").spawn().unwrap())
        .collect();
    for mut start in starts {
        assert!(start.wait().unwrap().success());
    }
    home.wait_for_one_agent();
}

#[test]
fn start_tells_why_the_agent_did_not_start() {
    let home = Home::new();
    let directory = home.0.path().join("run");
    std::fs::create_dir(&directory).unwrap();
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
    std::fs::set_permissions(&directory, mode).unwrap();
    let output = home.run("agent start");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let message = String::from_utf8_lossy(&output.stderr);
    assert!(message.contains("other users can open"), "{message}");
}

#[test]
fn agent_outlives_the_terminal_that_started_it() {
    if !have_tools(&["script"]) {
        return;
    }
    let home = Home::new();
    let mut terminal = home.0.command("script");
    home.isolate(&mut terminal);
    let line = "\"$PROGRAM\" agent start";
    let output = terminal
        .args(["-qec", line, "/dev/null"])
        .env("SHELL", "/bin/sh")
        .env("PROGRAM", &home.1)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let agent = home.agent();
    assert_eq!(session(agent), (agent, 0), "has a terminal");
    assert!(home.run("agent status").status.success());
}

#[test]
fn memory_of_the_agent_is_protected() {
    let home = Home::new();
    home.run("agent start");
    let process = PathBuf::from(format!("/proc/{}", home.agent()));
    let limits = std::fs::read_to_string(process.join("limits")).unwrap();
    let core = limits.lines().find(|line| line.starts_with("Max core"));
    let core: Vec<_> = core.unwrap().split_whitespace().collect();
    assert_eq!(core[4..6], ["0", "0"], "{limits}");
    // The system checks the same for this file as for the memory.
    assert!(std::fs::read(process.join("environ")).is_err());
}

#[test]
fn agent_survives_too_many_connections() {
    let home = Home::new();
    let mut shell = Command::new("sh");
    home.isolate(&mut shell);
    let mut agent = shell
        .args(["-c", "ulimit -n 40; exec \"$0\" agent run"])
        .arg(&home.1)
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !home.run("agent status").status.success() {
        assert!(Instant::now() < deadline, "the agent did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    let connect = |_| std::os::unix::net::UnixStream::connect(home.socket()).unwrap();
    let connections: Vec<_> = (0..80).map(connect).collect();
    std::thread::sleep(Duration::from_millis(500));
    assert!(agent.try_wait().unwrap().is_none(), "the agent ended");
    drop(connections);
    assert!(home.run("agent status").status.success());
    home.run("agent stop");
    agent.wait().unwrap();
}

#[test]
fn stop_ends_the_agent_in_the_background() {
    let home = Home::new();
    home.run("agent start");
    assert!(home.run("agent stop").status.success());
    let deadline = Instant::now() + Duration::from_secs(20);
    while !home.agents().is_empty() {
        assert!(Instant::now() < deadline, "the agent still runs");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!home.socket().exists());
}

#[test]
fn agent_can_start_as_soon_as_another_one_has_stopped() {
    let home = Home::new();
    home.run("agent start");
    for _ in 0..3 {
        assert!(home.run("agent stop").status.success());
        let started = home.run("agent start");
        assert!(started.status.success(), "{started:?}");
        let messages = String::from_utf8_lossy(&started.stderr);
        assert!(!messages.contains("already running"), "{messages}");
        assert!(home.run("agent status").status.success());
    }
}

#[cfg(debug_assertions)]
#[test]
fn signing_starts_the_agent_so_that_the_user_is_asked_once() {
    let home = Home::new();
    home.make_protected_key();
    let first = home.sign(Some("secret"));
    assert!(first.status.success(), "{first:?}");
    home.agent();
    let second = home.sign(None);
    assert!(second.status.success(), "{second:?}");
}

#[test]
fn agent_is_not_locked_with_an_empty_password() {
    let home = Home::new();
    home.run("agent start");
    home.0.write("empty", "\n");
    let output = home.run("agent lock --passphrase-file empty");
    assert!(!output.status.success(), "{output:?}");
    let status = home.run("agent status");
    let status = String::from_utf8_lossy(&status.stdout);
    assert!(status.contains("holds no keys"), "{status}");
}

#[test]
fn wrong_passphrase_does_not_start_the_agent() {
    let home = Home::new();
    home.make_protected_key();
    assert!(!home.sign(Some("wrong")).status.success());
    assert_eq!(home.agents(), [] as [u32; 0]);
}

#[cfg(debug_assertions)]
#[test]
fn signing_starts_no_agent_if_it_may_not_keep_the_key() {
    let home = Home::new();
    home.make_protected_key();
    std::fs::create_dir_all(home.0.path().join("config")).unwrap();
    home.0
        .write("config/settings.toml", "[agent]\nkeep_openpgp = false\n");
    let output = home.sign(Some("secret"));
    assert!(output.status.success(), "{output:?}");
    assert_eq!(home.agents(), [] as [u32; 0]);
}

#[test]
fn agent_knows_all_keys_from_the_start_if_the_user_wants_that() {
    let home = Home::new();
    home.make_protected_key();
    std::fs::create_dir_all(home.0.path().join("config")).unwrap();
    home.0
        .write("config/settings.toml", "[agent]\noffer_keys = true\n");
    home.run("agent start");
    let status = home.run("--json agent status");
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    let keys = status["data"]["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1, "{status}");
    assert_eq!(keys[0]["waiting"], true);
}

#[test]
fn first_connection_starts_the_agent() {
    if !have_tools(&["systemd-socket-activate", "gpg", "gpg-agent", "gpgconf"]) {
        return;
    }
    let home = Home::new();
    home.make_protected_key_for_gnupg();
    let run = home.socket().parent().unwrap().to_owned();
    let gnupg_home = home.0.path().join("gnupg");
    // Without a folder in /run/user, as in a container, the socket of GnuPG is in its
    // home. The agent uses neither folder if others can open it.
    for directory in [&run, &gnupg_home] {
        std::fs::create_dir_all(directory).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(directory, mode).unwrap();
    }
    let place = gnupg_home.display().to_string();
    let find = home.0.run(
        "gpgconf",
        &["--homedir", &place, "--list-dirs", "agent-socket"],
        b"",
    );
    let gnupg = PathBuf::from(String::from_utf8(find.stdout).unwrap().trim());
    let _ = home
        .0
        .run("gpgconf", &["--homedir", &place, "--create-socketdir"], b"");
    let mut service = Command::new("systemd-socket-activate");
    home.isolate(&mut service);
    service
        .env("KEYMANAGER_TEST_ANSWER", "secret")
        .arg(format!("--listen={}", home.socket().display()))
        .arg(format!("--listen={}", gnupg.display()))
        .arg("--fdname=ssh:gnupg")
        .args(["-E", "KEYMANAGER_HOME", "-E", "KEYMANAGER_TEST_ANSWER"])
        .args(["-E", "HOME", "-E", "PATH"])
        .args(["-E", "DBUS_SYSTEM_BUS_ADDRESS"])
        .arg(&home.1)
        .args(["agent", "run"])
        .stderr(Stdio::null());
    let mut service = service.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !(home.socket().exists() && gnupg.exists()) {
        assert!(Instant::now() < deadline, "nobody listens");
        std::thread::sleep(Duration::from_millis(20));
    }
    let added = home.run("agent add --pgp Me --passphrase-file pw");
    let status = home.run("agent status");
    // Asks through the other socket.
    let ask = [
        "--homedir",
        &place,
        "--no-autostart",
        "HAVEKEY --list=9",
        "/bye",
    ];
    let info = home.0.run("gpg-connect-agent", &ask, b"");
    let stopped = home.run("agent stop");
    let ended = service.wait();
    assert!(added.status.success(), "{added:?}");
    let status = String::from_utf8_lossy(&status.stdout).into_owned();
    assert!(status.contains("`gpg` uses this agent"), "{status}");
    let info = String::from_utf8_lossy(&info.stdout).into_owned();
    assert!(info.starts_with("D ") && info.contains("OK"), "{info}");
    assert!(stopped.status.success() && ended.unwrap().success());
    // The service manager still listens there.
    assert!(home.socket().exists());
}

#[cfg(debug_assertions)]
#[test]
fn agent_asks_for_programs_that_must_not_ask() {
    let home = Home::new();
    home.make_protected_key();
    let gpg = |arguments: &str, input: &str| {
        home.0.write("input", input);
        let mut command = home.command(&format!("gpg-program {arguments}"));
        let input = std::fs::File::open(home.0.path().join("input")).unwrap();
        // An answer that this program must not use.
        command.env("KEYMANAGER_TEST_ANSWER", "wrong").stdin(input);
        command.output().unwrap()
    };
    let sealed = gpg("--batch -ea -r Me", "hello");
    assert!(sealed.status.success(), "{sealed:?}");
    let sealed = String::from_utf8(sealed.stdout).unwrap();
    let refused = gpg("--batch -d", &sealed);
    let error = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success() && error.contains("agent add"),
        "{error}"
    );
    std::fs::create_dir_all(home.0.path().join("config")).unwrap();
    home.0
        .write("config/settings.toml", "[agent]\noffer_keys = true\n");
    let mut start = home.command("agent start");
    start.env("KEYMANAGER_TEST_ANSWER", "secret");
    assert!(start.output().unwrap().status.success());
    let opened = gpg("--batch -d", &sealed);
    assert_eq!(opened.stdout, b"hello", "{opened:?}");
    let signed = gpg("--batch --clearsign -u Me", "text\n");
    assert!(signed.status.success(), "{signed:?}");
}

#[cfg(debug_assertions)]
#[test]
fn passphrase_for_a_hidden_recipient_does_not_shorten_the_time() {
    if !have_tools(&["gpg"]) {
        return;
    }
    let home = Home::new();
    home.make_protected_key_for_gnupg();
    let public = home.run("pgp export Me").stdout;
    home.0.run_ok("gpg", &["--batch", "--import"], &public);
    let seal = "--batch --trust-model always -R Me --encrypt";
    let seal: Vec<_> = seal.split(' ').collect();
    home.0
        .write("sealed", home.0.run_ok("gpg", &seal, b"hello"));
    assert!(home.run("agent start").status.success());
    let added = home.run("agent add --pgp Me --lifetime 10 --passphrase-file pw");
    assert!(added.status.success(), "{added:?}");
    // So that what is left differs from the whole time.
    std::thread::sleep(Duration::from_millis(1100));
    let mut open = Command::new(env!("CARGO_BIN_EXE_km-gpg"));
    home.isolate(&mut open);
    open.args(["-d", "sealed"])
        .env("KEYMANAGER_PROMPT", "window")
        .env("KEYMANAGER_TEST_ANSWER", "secret");
    let opened = open.output().unwrap();
    assert_eq!(opened.stdout, b"hello", "{opened:?}");
    let mut client = km_agent::client::Client::connect(&home.socket()).unwrap();
    let held = client.status().unwrap().keys;
    let limit = held[0].limits().lifetime;
    assert_eq!(limit, Some(Duration::from_secs(600)));
}

#[test]
fn gnupg_trusts_only_confirmed_keys() {
    if !have_tools(&["gpg", "gpg-agent", "gpgconf"]) {
        return;
    }
    let (home, stranger) = (Home::new(), Home::new());
    let ok = |home: &Home, arguments: &str| {
        let output = home.run(arguments);
        assert!(output.status.success(), "{arguments}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let make = "--algorithm gnupg-compatible --no-passphrase";
    ok(&home, &format!("pgp generate Me {make}"));
    ok(&stranger, &format!("pgp generate Stranger {make}"));
    let sent = ok(&stranger, "pgp export Stranger --secret");
    home.0.write("sent.asc", sent);
    ok(&home, "pgp import sent.asc");
    let fingerprint = |name: &str| {
        let key = ok(&home, &format!("--json pgp show {name}"));
        let key: serde_json::Value = serde_json::from_str(&key).unwrap();
        key["data"]["fingerprint"].as_str().unwrap().to_owned()
    };
    let (mine, theirs) = (fingerprint("Me"), fingerprint("Stranger"));
    let gpg = |arguments: &[&str]| {
        let common = ["--batch", "--no-autostart", "--homedir", "gnupg"];
        let output = home.0.run("gpg", &[&common, arguments].concat(), b"");
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let trusted = || -> Vec<String> {
        let list = gpg(&["--export-ownertrust"]);
        let lines = list.lines().filter(|line| !line.starts_with('#'));
        lines.map(str::to_owned).collect()
    };

    let shown = ok(&home, "agent gnupg setup --save");
    assert!(shown.contains("keymanager pgp claim"), "{shown}");
    assert_eq!(trusted(), [format!("{mine}:6:")]);
    // It is there all the same.
    let list = gpg(&["--with-colons", "--list-keys"]);
    assert!(list.contains(&theirs), "{list}");
    ok(&home, "agent gnupg setup --save");
    assert_eq!(trusted(), [format!("{mine}:6:")]);

    ok(&home, "--yes pgp claim Stranger");
    let shown = ok(&home, "agent gnupg setup --save");
    assert!(shown.contains(&theirs), "{shown}");
    let mut expected = [format!("{mine}:6:"), format!("{theirs}:6:")];
    expected.sort();
    let mut now = trusted();
    now.sort();
    assert_eq!(now, expected);
}

#[test]
fn gnupg_learns_about_changes_of_a_key() {
    if !have_tools(&["gpg", "gpg-agent", "gpgconf"]) {
        return;
    }
    let home = Home::new();
    let ok = |arguments: &str| {
        let output = home.run(arguments);
        assert!(output.status.success(), "{arguments}: {output:?}");
        let texts = [output.stdout, output.stderr].concat();
        String::from_utf8(texts).unwrap()
    };
    let validity = || {
        let arguments = "--batch --no-autostart --homedir gnupg --with-colons --list-keys";
        let arguments: Vec<_> = arguments.split(' ').collect();
        let list = home.0.run("gpg", &arguments, b"").stdout;
        let list = String::from_utf8(list).unwrap();
        let line = list.lines().find(|line| line.starts_with("pub:")).unwrap();
        let fields: Vec<_> = line.split(':').map(str::to_owned).collect();
        (
            fields[1].clone(),
            fields[6].starts_with("40"),
            list.matches("\nsub:").count(),
        )
    };
    let made = ok("pgp generate Me --algorithm gnupg-compatible --no-passphrase");
    assert!(!made.contains("agent gnupg setup"), "{made}");
    ok("agent gnupg setup --save");
    assert_eq!(validity(), ("u".to_owned(), false, 1));
    for (change, expected) in [
        ("pgp expire Me --expires 2099-01-01", ("u", true, 1)),
        ("pgp rotate-encryption Me", ("u", true, 2)),
        ("--yes pgp revoke Me", ("r", true, 2)),
    ] {
        let shown = ok(change);
        assert!(
            shown.contains("agent gnupg setup --save"),
            "{change}: {shown}"
        );
        assert!(
            ok("agent gnupg setup").contains("Changed key for GnuPG"),
            "{change}"
        );
        ok("agent gnupg setup --save");
        let (state, ends, subkeys) = expected;
        assert_eq!(validity(), (state.to_owned(), ends, subkeys), "{change}");
        assert!(!ok("agent gnupg setup").contains("Changed key"), "{change}");
    }
    let undone = ok("agent gnupg undo");
    assert!(
        undone.contains("disable --now keymanager-agent-gnupg.socket"),
        "{undone}"
    );
    assert!(undone.contains("enable --now gpg-agent.socket"), "{undone}");
}

#[test]
fn gpg_uses_the_agent_after_the_setup() {
    if !have_tools(&["gpg", "gpg-agent", "gpgconf"]) {
        return;
    }
    let home = Home::new();
    home.make_protected_key_for_gnupg();
    let gpg = |arguments: &str, input: &[u8]| {
        let common = "--batch --no-tty --homedir gnupg ";
        let arguments = format!("{common}{arguments}");
        let arguments: Vec<_> = arguments.split_whitespace().collect();
        home.0.run("gpg", &arguments, input)
    };
    // Without a decision of the user, nothing changes.
    assert!(home.run("agent gnupg setup").status.success());
    assert!(!home.0.path().join("config/settings.toml").exists());
    let saved = home.run("agent gnupg setup --save");
    assert!(saved.status.success(), "{saved:?}");

    let mut start = home.command("agent start");
    start
        .env("KEYMANAGER_PROMPT", "window")
        .env("KEYMANAGER_TEST_ANSWER", "secret");
    assert!(start.output().unwrap().status.success());
    let status = home.run("--json agent status");
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["data"]["gnupg"]["problem"], serde_json::Value::Null);
    assert!(status["data"]["gnupg"]["socket"].is_string(), "{status}");

    // Trusted as the user's own, so that nothing has to be forced.
    let sealed = gpg("-r Me -e", b"text");
    assert!(sealed.status.success(), "{sealed:?}");
    let opened = gpg("-d", &sealed.stdout);
    assert_eq!(opened.stdout, b"text", "{opened:?}");
    let signed = gpg("-u Me --clearsign", b"text");
    assert!(signed.status.success(), "{signed:?}");
    assert!(gpg("--verify", &signed.stdout).status.success());

    assert!(home.run("agent gnupg undo").status.success());
    let _ = home.0.run(
        "gpgconf",
        &["--homedir", "gnupg", "--remove-socketdir"],
        b"",
    );
}

#[test]
fn sha1_signature_of_an_old_dsa_key_leaves_a_warning() {
    if !have_tools(&["gpg", "gpg-agent", "gpgconf"]) {
        return;
    }
    let home = Home::new();
    home.0.write("pw", "secret\n");
    let gpg = |arguments: &str, input: &[u8]| {
        let common = "--batch --no-tty --trust-model always";
        let arguments = format!("{common} {arguments}");
        let arguments: Vec<_> = arguments.split_whitespace().collect();
        let output = home.0.run("gpg", &arguments, input);
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        output.stdout
    };
    // Made elsewhere, so that the agent of GnuPG has no secret later.
    let loopback = "--pinentry-mode loopback --passphrase-file pw";
    gpg(
        &format!("{loopback} --quick-gen-key Me dsa1024 sign never"),
        b"",
    );
    let secret = gpg(&format!("{loopback} --export-secret-keys"), b"");
    home.0.write("key", secret);
    let _ = home.0.run("gpgconf", &["--kill", "all"], b"");
    let imported = home.run("pgp import key --mine");
    assert!(imported.status.success(), "{imported:?}");
    assert!(home.run("agent gnupg setup --save").status.success());
    let mut start = home.command("agent start");
    start
        .env("KEYMANAGER_PROMPT", "window")
        .env("KEYMANAGER_TEST_ANSWER", "secret");
    assert!(start.output().unwrap().status.success());

    let status = || String::from_utf8(home.run("agent status").stdout).unwrap();
    assert!(!status().contains("WARNING: outdated"), "{}", status());
    let signed = gpg("--homedir gnupg -u Me --clearsign", b"text");
    assert!(String::from_utf8_lossy(&signed).contains("Hash: SHA1"));
    gpg("--homedir gnupg --verify", &signed);
    let warning = status();
    assert!(warning.contains("DSA key"), "{warning}");
    assert!(warning.contains("`keymanager pgp generate`"), "{warning}");
    let log = home.0.path().join("data/activity.jsonl");
    let log = std::fs::read_to_string(log).unwrap();
    assert!(log.contains("SHA-1"), "{log}");

    let _ = home.0.run(
        "gpgconf",
        &["--homedir", "gnupg", "--remove-socketdir"],
        b"",
    );
}
