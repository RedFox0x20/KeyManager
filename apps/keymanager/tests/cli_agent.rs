//! The agent forgets keys when the user leaves, and keeps what was unlocked.
//!
//! Everything happens on a private bus with a stand-in for logind, so the
//! session of the developer is neither watched nor changed.
#![cfg(target_os = "linux")]
// Programs that tests start belong in no log.
#![allow(
    clippy::disallowed_methods,
    reason = "only code of the application is checked"
)]
// Only tests call these helpers, and a panic there names the line that failed.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_testkit::{Sandbox, have_tools, isolated};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};
use zbus::blocking::Connection;
use zbus::zvariant::{OwnedFd, OwnedObjectPath, Value as Variant};

const PATIENCE: Duration = Duration::from_secs(20);
/// How the agent asks for the passphrase in a terminal.
const QUESTION: &str = "Key password: ";
const OWN_SESSION: &str = "/org/freedesktop/login1/session/_31";
const OTHER_SESSION: &str = "/org/freedesktop/login1/session/_32";
const SESSION: &str = "org.freedesktop.login1.Session";

/// Stops a program at the end of a test.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Manager {
    /// Gets the other end of each delay, which closes when the agent is ready
    /// for the computer to sleep.
    delays: Sender<std::io::PipeReader>,
}

#[zbus::interface(name = "org.freedesktop.login1.Manager")]
impl Manager {
    fn inhibit(&self, what: &str, who: &str, why: &str, mode: &str) -> OwnedFd {
        // Only for people.
        let _ = (who, why);
        assert_eq!((what, mode), ("sleep", "delay"));
        let (reader, writer) = std::io::pipe().unwrap();
        self.delays.send(reader).unwrap();
        std::os::fd::OwnedFd::from(writer).into()
    }
}

struct Session(u32);

#[zbus::interface(name = "org.freedesktop.login1.Session")]
impl Session {
    #[zbus(property)]
    fn user(&self) -> (u32, OwnedObjectPath) {
        let path = format!("/org/freedesktop/login1/user/_{}", self.0);
        (self.0, path.try_into().unwrap())
    }
}

struct Home {
    // Stopped in this order.
    _agent: Running,
    logind: Connection,
    bus: Running,
    delays: Receiver<std::io::PipeReader>,
    address: String,
    sandbox: Sandbox,
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !done() {
        assert!(Instant::now() < deadline, "not in time: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

impl Home {
    fn start(settings: &str) -> Self {
        let sandbox = Sandbox::new();
        sandbox.write("pw", "secret\n");
        std::fs::create_dir(sandbox.path().join("config")).unwrap();
        sandbox.write("config/settings.toml", settings);
        let (bus, address) = start_bus(&sandbox);
        let user = sandbox.path().metadata().unwrap().uid();
        let (sender, delays) = channel();
        let logind = zbus::blocking::connection::Builder::address(address.as_str())
            .unwrap()
            .serve_at("/org/freedesktop/login1", Manager { delays: sender })
            .unwrap()
            .serve_at(OWN_SESSION, Session(user))
            .unwrap()
            .serve_at(OTHER_SESSION, Session(user + 1))
            .unwrap()
            .name("org.freedesktop.login1")
            .unwrap()
            .build()
            .unwrap();
        let mut command = command(&sandbox, &address, "agent run");
        let agent = Running(command.stderr(Stdio::null()).spawn().unwrap());
        let home = Self {
            _agent: agent,
            logind,
            bus,
            delays,
            address,
            sandbox,
        };
        wait_until("the agent runs", || {
            home.command("agent status")
                .output()
                .unwrap()
                .status
                .success()
        });
        home
    }

    fn command(&self, arguments: &str) -> Command {
        command(&self.sandbox, &self.address, arguments)
    }

    fn ok(&self, arguments: &str) -> Vec<u8> {
        let output = self.command(arguments).output().unwrap();
        assert!(output.status.success(), "{arguments}: {output:?}");
        output.stdout
    }

    fn status(&self) -> Value {
        let output = self.ok("--json agent status");
        serde_json::from_slice::<Value>(&output).unwrap()["data"].take()
    }

    /// How many keys are ready, without those that wait for their passphrase.
    fn keys(&self) -> usize {
        let status = self.status();
        let keys = status["keys"].as_array().unwrap().iter();
        keys.filter(|key| key["waiting"] == false).count()
    }

    fn lock_and_wait(&self) {
        self.lock(OWN_SESSION);
        wait_until("no key is ready after a lock", || self.keys() == 0);
    }

    fn add_key(&self) {
        self.ok("agent add id --passphrase-file pw");
        assert_eq!(self.keys(), 1);
    }

    fn lock(&self, session: &str) {
        self.logind
            .emit_signal(None::<&str>, session, SESSION, "Lock", &())
            .unwrap();
    }

    /// What a desktop says that locks the screen by itself.
    fn hint(&self, locked: bool) {
        let changed = HashMap::from([("LockedHint", Variant::from(locked))]);
        let body = (SESSION, changed, Vec::<&str>::new());
        let interface = "org.freedesktop.DBus.Properties";
        self.logind
            .emit_signal(
                None::<&str>,
                OWN_SESSION,
                interface,
                "PropertiesChanged",
                &body,
            )
            .unwrap();
    }

    fn sleep(&self, start: bool) {
        self.logind
            .emit_signal(
                None::<&str>,
                "/org/freedesktop/login1",
                "org.freedesktop.login1.Manager",
                "PrepareForSleep",
                &start,
            )
            .unwrap();
    }
}

/// Runs the program on the private bus, without a display.
fn command(sandbox: &Sandbox, address: &str, arguments: &str) -> Command {
    let mut command = isolated(env!("CARGO_BIN_EXE_keymanager"), sandbox.path());
    command
        .env("DBUS_SYSTEM_BUS_ADDRESS", address)
        // This is what some tests are about. Without a display there is no window.
        .env_remove("KEYMANAGER_NO_WINDOW")
        .stdin(Stdio::null())
        .args(arguments.split_whitespace());
    command
}

fn start_bus(sandbox: &Sandbox) -> (Running, String) {
    let configuration = format!(
        r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <listen>unix:path={}/bus</listen>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>"#,
        sandbox.path().display()
    );
    let file = sandbox.write("bus.conf", configuration);
    let mut bus = sandbox
        .command("dbus-daemon")
        .args(["--nofork", "--nosyslog", "--print-address", "--config-file"])
        .arg(file)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut address = String::new();
    BufReader::new(bus.stdout.take().unwrap())
        .read_line(&mut address)
        .unwrap();
    (Running(bus), address.trim().to_owned())
}

#[test]
fn agent_forgets_keys_when_the_user_leaves() {
    if !have_tools(&["dbus-daemon"]) {
        return;
    }
    let home = Home::start("");
    let delay = home.delays.recv_timeout(PATIENCE).unwrap();
    home.ok("ssh generate id --passphrase-file pw");
    home.add_key();
    let left = home.status()["keys"][0]["seconds_left"].as_u64();
    assert!(matches!(left, Some(14_000..=14_400)), "{left:?}");
    assert_eq!(home.status()["misses_lock"], false);

    // Neither of these means that this user has left. They come before the
    // next signal, so they were dealt with once that one has an effect.
    home.lock(OTHER_SESSION);
    home.hint(false);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(home.keys(), 1);

    home.lock(OWN_SESSION);
    wait_until("keys are gone after a lock", || home.keys() == 0);
    home.add_key();
    home.hint(true);
    wait_until("keys are gone after a hint", || home.keys() == 0);

    home.add_key();
    home.sleep(true);
    // Ends when the agent lets the computer sleep. The keys are gone by then.
    let mut delay = delay;
    delay.read_to_end(&mut Vec::new()).unwrap();
    assert_eq!(home.keys(), 0);
    home.sleep(false);
    home.delays.recv_timeout(PATIENCE).unwrap();
}

#[test]
fn agent_forgets_keys_when_nobody_can_tell_that_the_user_leaves() {
    if !have_tools(&["dbus-daemon"]) {
        return;
    }
    let mut home = Home::start("");
    home.delays.recv_timeout(PATIENCE).unwrap();
    home.ok("ssh generate id --passphrase-file pw");
    home.add_key();
    home.bus.0.kill().unwrap();
    wait_until("keys are gone without the bus", || home.keys() == 0);
}

#[test]
fn agent_keeps_keys_at_the_lock_if_the_user_wants_that() {
    if !have_tools(&["dbus-daemon"]) {
        return;
    }
    let home = Home::start("");
    home.delays.recv_timeout(PATIENCE).unwrap();
    home.ok("ssh generate id --passphrase-file pw");
    // Changed while the agent runs.
    let settings = "[agent]\nforget_on_lock = false\nforget_after_minutes = 0\n";
    home.sandbox.write("config/settings.toml", settings);
    home.add_key();
    assert_eq!(home.status()["keys"][0]["seconds_left"], Value::Null);
    home.lock(OWN_SESSION);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(home.keys(), 1);
}

#[test]
fn agent_keeps_the_settings_that_it_could_read() {
    if !have_tools(&["dbus-daemon", "ssh-add"]) {
        return;
    }
    let home = Home::start("");
    home.delays.recv_timeout(PATIENCE).unwrap();
    home.ok("ssh generate id --no-passphrase");
    home.ok("ssh generate other --no-passphrase");
    let settings = "[agent]\nforget_on_lock = false\nforget_after_minutes = 5\n";
    home.sandbox.write("config/settings.toml", settings);
    home.ok("agent add id");
    // For example, an editor has written only a part of the file so far.
    home.sandbox.write("config/settings.toml", "[agent");
    home.lock(OWN_SESSION);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(home.keys(), 1);
    let added = home
        .sandbox
        .command("ssh-add")
        .arg("ssh/other")
        .env("SSH_AUTH_SOCK", home.sandbox.path().join("run/agent.sock"))
        .status();
    assert!(added.unwrap().success());
    let keys = home.status()["keys"].take();
    for key in keys.as_array().unwrap() {
        let left = key["seconds_left"].as_u64();
        assert!(left.is_some_and(|left| left <= 300), "{key}");
    }
}

/// Runs a line of shell in a terminal of its own, where `$PROGRAM` is ours.
fn open_terminal(home: &Home, line: &str) -> Child {
    home.sandbox
        .command("script")
        .args(["-qec", line, "/dev/null"])
        .env("SHELL", "/bin/sh")
        .env("PROGRAM", env!("CARGO_BIN_EXE_keymanager"))
        .env("KEYMANAGER_HOME", home.sandbox.path())
        .env("DBUS_SYSTEM_BUS_ADDRESS", &home.address)
        .env("SSH_AUTH_SOCK", home.sandbox.path().join("run/agent.sock"))
        .env_remove("KEYMANAGER_PROMPT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap()
}

/// Runs a line like [`open_terminal`] and waits for its end. Types the
/// passphrase when `question` appears. Returns whether it did, and what the
/// terminal showed.
fn run_in_terminal(home: &Home, line: &str, question: &str) -> (bool, String) {
    let mut terminal = open_terminal(home, line);
    let mut output = terminal.stdout.take().unwrap();
    let mut shown = Vec::new();
    let mut part = [0; 256];
    let mut asked = false;
    while let Ok(length @ 1..) = output.read(&mut part) {
        shown.extend_from_slice(&part[..length]);
        if !asked && String::from_utf8_lossy(&shown).contains(question) {
            asked = true;
            let mut input = terminal.stdin.as_ref().unwrap();
            input.write_all(b"secret\n").unwrap();
        }
    }
    let shown = String::from_utf8_lossy(&shown).into_owned();
    assert!(terminal.wait().unwrap().success(), "{shown}");
    (asked, shown)
}

/// Signs as git does it. Returns whether the passphrase was asked for.
fn sign_in_terminal(home: &Home) -> bool {
    let keys = home.ok("--json pgp list");
    let keys: Value = serde_json::from_slice(&keys).unwrap();
    let id = keys["data"][0]["fingerprint"].as_str().unwrap();
    home.sandbox.write("message", "hello");
    let line = format!("$PROGRAM gpg-program --status-fd=2 -bsau {id} < message > signature");
    let (asked, shown) = run_in_terminal(home, &line, "Password of");
    let signature = std::fs::read_to_string(home.sandbox.path().join("signature")).unwrap();
    assert!(signature.contains("BEGIN PGP SIGNATURE"), "{shown}");
    asked
}

#[test]
fn agent_asks_in_the_terminal_that_the_user_chose() {
    if !have_tools(&["dbus-daemon", "script", "ssh-keygen"]) {
        return;
    }
    let home = home_with_forgotten_key();
    let sign = "ssh-keygen -Y sign -n git -f id.pub < pw > signature";
    // Nobody can be asked, and no terminal is taken without being told.
    let (asked, _) = run_in_terminal(&home, &format!("! {sign}"), QUESTION);
    assert!(!asked);
    let line = format!("$PROGRAM agent terminal && {sign}");
    let (asked, shown) = run_in_terminal(&home, &line, QUESTION);
    assert!(asked, "{shown}");
    assert!(!shown.contains("secret"), "{shown}");
    assert_eq!(home.keys(), 1);
    // That terminal is gone by now.
    home.lock_and_wait();
    let (asked, _) = run_in_terminal(&home, &format!("! {sign}"), QUESTION);
    assert!(!asked);
}

/// An agent that forgot its only key, whose public half is in `id.pub`.
fn home_with_forgotten_key() -> Home {
    let home = Home::start("");
    home.delays.recv_timeout(PATIENCE).unwrap();
    home.ok("ssh generate id --passphrase-file pw");
    home.add_key();
    home.lock_and_wait();
    let public = home.ok("ssh export id");
    home.sandbox.write("id.pub", public);
    home
}

#[test]
fn agent_does_not_ask_where_a_line_editor_reads() {
    if !have_tools(&["dbus-daemon", "script", "ssh-keygen", "stty", "tty"]) {
        return;
    }
    let home = home_with_forgotten_key();
    let sign = "ssh-keygen -Y sign -n git -f id.pub < pw > signature";
    // The second program is what OpenSSH starts to ask for a PIN.
    let line = format!(
        "$PROGRAM agent terminal && stty -icanon && ! {sign} && \
         ! KEYMANAGER_ASKPASS=1 KEYMANAGER_ASKPASS_TERMINAL=$(tty) $PROGRAM 'PIN of the key:' && \
         echo free && stty icanon && {sign}"
    );
    let (asked, shown) = run_in_terminal(&home, &line, QUESTION);
    // The terminal is still the chosen one when the line editor has ended.
    assert!(asked, "{shown}");
    let (busy, _) = shown.split_once("free").unwrap();
    assert!(!busy.contains(QUESTION), "{shown}");
    assert!(!busy.contains("PIN of the key:"), "{shown}");
}

/// A terminal whose output is read as it comes.
struct Waiting {
    terminal: Running,
    shown: Receiver<String>,
}

impl Waiting {
    /// Lets the agent ask there until the program ends.
    fn start(home: &Home) -> Self {
        let waiting = Self::open(home, "exec $PROGRAM agent terminal --wait");
        waiting.sees("until you press Ctrl+C");
        waiting
    }

    /// Runs a line like [`open_terminal`].
    fn open(home: &Home, line: &str) -> Self {
        let mut terminal = open_terminal(home, line);
        let mut output = terminal.stdout.take().unwrap();
        let (sender, shown) = channel();
        std::thread::spawn(move || {
            let mut part = [0; 256];
            while let Ok(length @ 1..) = output.read(&mut part) {
                let text = String::from_utf8_lossy(&part[..length]).into_owned();
                if sender.send(text).is_err() {
                    break;
                }
            }
        });
        let terminal = Running(terminal);
        Self { terminal, shown }
    }

    /// Waits until this appears. Returns everything new up to then.
    fn sees(&self, text: &str) -> String {
        let mut shown = String::new();
        while !shown.contains(text) {
            match self.shown.recv_timeout(PATIENCE) {
                Ok(part) => shown.push_str(&part),
                Err(error) => panic!("no {text:?} in {shown:?}: {error}"),
            }
        }
        shown
    }

    fn types(&self, text: &str) {
        let mut input = self.terminal.0.stdin.as_ref().unwrap();
        input.write_all(text.as_bytes()).unwrap();
    }
}

/// Starts a program that needs the key, outside of any terminal.
fn sign(home: &Home) -> Running {
    let mut command = home.sandbox.command("ssh-keygen");
    command
        .args(["-Y", "sign", "-n", "git", "-f", "id.pub"])
        .env("SSH_AUTH_SOCK", home.sandbox.path().join("run/agent.sock"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    Running(command.spawn().unwrap())
}

/// Waits until the program ends. Returns whether it got its signature.
fn signs(mut program: Running) -> bool {
    let mut status = None;
    wait_until("the program ends", || {
        status = program.0.try_wait().unwrap();
        status.is_some()
    });
    status.unwrap().success()
}

#[test]
fn agent_asks_for_programs_elsewhere_in_a_terminal_that_waits() {
    if !have_tools(&["dbus-daemon", "script", "ssh-keygen"]) {
        return;
    }
    let home = home_with_forgotten_key();
    let waiting = Waiting::start(&home);
    let program = sign(&home);
    waiting.sees(QUESTION);
    waiting.types("secret\n");
    assert!(signs(program));

    // Ctrl+C also ends a question that is still open.
    home.lock_and_wait();
    let program = sign(&home);
    waiting.sees(QUESTION);
    waiting.types("\x03");
    let shown = waiting.sees("no longer asks");
    assert!(!shown.contains("secret"), "{shown}");
    assert!(!signs(program));
    assert!(
        !signs(sign(&home)),
        "asked in a terminal that was given back"
    );

    let waiting = Waiting::start(&home);
    home.ok("agent stop");
    waiting.sees("The agent has stopped");
}

#[test]
fn terminal_that_waits_ends_only_its_own_choice() {
    if !have_tools(&["dbus-daemon", "script", "ssh-keygen"]) {
        return;
    }
    let home = home_with_forgotten_key();
    let first = Waiting::start(&home);
    let second = Waiting::start(&home);
    first.types("\x03");
    first.sees("no longer asks");
    let program = sign(&home);
    second.sees(QUESTION);
    second.types("secret\n");
    assert!(signs(program));

    // Ctrl+C counts even while the agent is locked.
    home.lock_and_wait();
    home.ok("agent lock --passphrase-file pw");
    second.types("\x03");
    second.sees("no longer asks");
    home.sandbox.write("wrong", "other\n");
    let mut unlock = home.command("agent unlock --passphrase-file wrong");
    let output = unlock.output().unwrap();
    assert_eq!(output.status.code(), Some(5), "{output:?}");
    home.ok("agent unlock --passphrase-file pw");
    assert!(!signs(sign(&home)));
}

#[test]
fn question_ends_with_the_program_that_needs_the_key() {
    if !have_tools(&["dbus-daemon", "script", "ssh-keygen"]) {
        return;
    }
    let home = home_with_forgotten_key();
    let waiting = Waiting::start(&home);
    let program = sign(&home);
    waiting.sees(QUESTION);
    // Waits for its turn behind the first one.
    let next = sign(&home);
    drop(program);
    let shown = waiting.sees("no longer needed");
    let (_, after) = shown.split_once("no longer needed").unwrap();
    // The next question may have come together with this.
    if !after.contains(QUESTION) {
        waiting.sees(QUESTION);
    }
    waiting.types("guess\n");
    waiting.sees("That was not the right password.");
    waiting.types("secret\n");
    assert!(signs(next));

    // The log tells what really happened.
    let log = std::fs::read_to_string(home.sandbox.path().join("data/activity.jsonl")).unwrap();
    let count = |action: &str| log.matches(action).count();
    assert_eq!(count("Refused the use of a key"), 1, "{log}");
    assert_eq!(count("Could not unlock a key"), 1, "{log}");
    assert_eq!(count("Unlocked a key"), 1, "{log}");
    assert_eq!(count("Allowed the use of a key"), 0, "{log}");
}

#[test]
fn terminal_shows_what_is_typed_after_the_agent_ends_during_a_question() {
    if !have_tools(&["dbus-daemon", "script", "ssh-keygen", "stty"]) {
        return;
    }
    let ends_with_echo = |home: &Home, terminal: &Waiting| {
        terminal.sees(QUESTION);
        home.ok("agent stop");
        let modes = terminal.sees("end of modes");
        // GNU puts many modes on a line, and the coreutils in Rust only one.
        assert!(
            modes.split_whitespace().any(|mode| mode == "echo"),
            "{modes}"
        );
    };
    let home = home_with_forgotten_key();
    let line = "$PROGRAM agent terminal; ssh-keygen -Y sign -n git -f id.pub < pw; stty -a; \
                echo end of modes";
    ends_with_echo(&home, &Waiting::open(&home, line));

    // In its own terminal, it asks there.
    let terminal = Waiting::open(&home, "$PROGRAM agent run; stty -a; echo end of modes");
    terminal.sees("The agent is ready");
    home.delays.recv_timeout(PATIENCE).unwrap();
    home.add_key();
    home.lock_and_wait();
    let program = sign(&home);
    ends_with_echo(&home, &terminal);
    assert!(!signs(program));
}

#[test]
fn messages_are_signed_and_opened_through_the_agent() {
    if !have_tools(&["dbus-daemon"]) {
        return;
    }
    let home = Home::start("");
    home.delays.recv_timeout(PATIENCE).unwrap();
    home.ok("pgp generate Me --passphrase-file pw");
    home.sandbox.write("message", "hello");
    home.ok("encrypt message -r Me --output sealed");
    let decrypt = "decrypt sealed --output -";
    let fails = |arguments| !home.command(arguments).output().unwrap().status.success();
    assert!(fails(decrypt));
    home.ok("agent add --pgp Me --approval always --passphrase-file pw");
    assert_eq!(home.ok(decrypt), b"hello");
    home.ok("sign message --key Me --output signature");
    home.ok("verify signature message");
    // A lock ends this, until the passphrase was typed once more.
    home.lock_and_wait();
    assert!(fails(decrypt));
    home.ok(&format!("{decrypt} --passphrase-file pw"));
    assert_eq!(home.keys(), 1);
    assert_eq!(home.ok(decrypt), b"hello");
}

#[test]
fn key_that_needs_an_answer_is_refused_without_anybody_to_ask() {
    if !have_tools(&["dbus-daemon"]) {
        return;
    }
    let home = Home::start("");
    home.delays.recv_timeout(PATIENCE).unwrap();
    home.ok("pgp generate Me --passphrase-file pw");
    home.sandbox.write("message", "hello");
    let run = |arguments| {
        let output = home.command(arguments).output().unwrap();
        let error = String::from_utf8_lossy(&output.stderr).into_owned();
        (output.status.success(), error)
    };
    let hint = "--approval always";
    home.sandbox.write("bad", "wrong");
    let bad = home
        .command("agent add --pgp Me --passphrase-file bad")
        .output();
    assert_eq!(bad.unwrap().status.code(), Some(5));
    let (added, error) = run("agent add --pgp Me --passphrase-file pw");
    assert!(added && error.contains(hint), "{error}");
    let status = home.status();
    assert_eq!(status["cannot_ask"], true);
    // The JSON of a status, whose fields scripts rely on.
    let key = "{algorithm approval certificate device fingerprint logs_in_with name only \
               outdated remember_seconds seconds_left waiting}";
    let fields =
        format!("{{can_be_swapped cannot_ask gnupg keys[{key}] locked misses_lock others socket}}");
    assert_eq!(km_testkit::json_fields(&status), fields);
    assert_eq!(status["keys"][0]["approval"], "first");
    assert_eq!(status["keys"][0]["remember_seconds"], Value::Null);
    let text = String::from_utf8(home.ok("agent status")).unwrap();
    assert!(text.contains("asks at the first use by each program"));
    assert!(text.contains(hint) && !text.contains("876000"), "{text}");
    let (signed, error) = run("sign message --key Me --output signature");
    assert!(!signed && error.contains(hint), "{error}");
    // The passphrase is typed for this, so nothing else has to be asked.
    home.lock_and_wait();
    let sign = "sign message --key Me --force --output signature";
    home.ok(&format!("{sign} --passphrase-file pw"));
    home.ok(sign);
    let log = std::fs::read_to_string(home.sandbox.path().join("data/activity.jsonl")).unwrap();
    assert!(log.contains("nobody could be asked"), "{log}");
    let command = format!("agent add --pgp Me {hint} --passphrase-file pw");
    let (added, error) = run(&command);
    assert!(added && !error.contains(hint), "{error}");
    home.ok(sign);
}

#[test]
fn agent_in_the_background_leaves_the_terminal_alone() {
    if !have_tools(&["dbus-daemon", "script", "ssh-keygen", "timeout"]) {
        return;
    }
    let home = home_with_forgotten_key();
    home.ok("agent stop");
    // The shell gives each program a group of its own, and the terminal to those in
    // front. The system would stop the agent if it asked there from the background.
    let line = "set -m; $PROGRAM agent run & \
                until $PROGRAM agent status > /dev/null 2>&1; do sleep 0.1; done; \
                $PROGRAM agent add id --approval ask --passphrase-file pw; \
                timeout 10 ssh-keygen -Y sign -n git -f id.pub < pw; echo code $?; sleep 0.5; fg";
    let terminal = Waiting::open(&home, line);
    let shown = terminal.sees("code 255");
    assert!(!shown.contains("[y/N]"), "{shown}");
    // In front, it asks there, also for programs elsewhere.
    terminal.sees("agent run");
    let program = sign(&home);
    terminal.sees("[y/N]");
    terminal.types("y\n");
    assert!(signs(program));
}

/// A refusal has code 1.
#[cfg(feature = "gui")]
#[test]
fn window_that_cannot_open_is_no_refusal() {
    let sandbox = Sandbox::new();
    let mut window = isolated(env!("CARGO_BIN_EXE_keymanager"), sandbox.path());
    let mut window = window
        .args(["agent", "ask"])
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let question = br#"{"TouchCard":"Me"}"#;
    window.stdin.take().unwrap().write_all(question).unwrap();
    assert_eq!(window.wait().unwrap().code(), Some(7));
}

#[test]
fn key_added_for_ssh_asks_at_its_first_use_too() {
    if !have_tools(&["dbus-daemon", "ssh-add"]) {
        return;
    }
    let home = Home::start("");
    home.ok("ssh generate id --passphrase-file pw");
    // The way that other programs know can be a link.
    let link = home.sandbox.path().join("link");
    std::os::unix::fs::symlink(home.sandbox.path().join("run/agent.sock"), &link).unwrap();
    let add = "ssh agent add id --lifetime 5 --passphrase-file pw";
    let output = home.command(add).env("SSH_AUTH_SOCK", &link).output();
    let output = output.unwrap();
    assert!(output.status.success(), "{output:?}");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("--approval always"), "{error}");
    let key = &home.status()["keys"][0];
    assert_eq!(key["approval"], "first");
    assert!(
        key["seconds_left"].as_u64().is_some_and(|left| left <= 300),
        "{key}"
    );
}

#[test]
fn key_in_an_old_format_signs_through_the_agent() {
    if !have_tools(&["dbus-daemon", "ssh-keygen"]) {
        return;
    }
    let home = Home::start("");
    std::fs::create_dir_all(home.sandbox.path().join("ssh")).unwrap();
    let args = "-q -t ecdsa -b 521 -m PEM -N secret -f ssh/old".split(' ');
    let args: Vec<_> = args.collect();
    home.sandbox.run_ok("ssh-keygen", &args, b"");
    let public = home.sandbox.path().join("ssh/old.pub");
    std::fs::rename(&public, home.sandbox.path().join("elsewhere.pub")).unwrap();
    let add = "agent add old --approval always --passphrase-file pw";
    let output = home.command(add).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("keymanager ssh convert old"), "{error}");
    home.sandbox.write("message", "hello");
    let mut sign = home.sandbox.command("ssh-keygen");
    let output = sign
        .args(["-Y", "sign", "-n", "file", "-f", "elsewhere.pub", "message"])
        .env("SSH_AUTH_SOCK", home.sandbox.path().join("run/agent.sock"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(home.sandbox.path().join("message.sig").exists());
}

#[test]
fn passphrase_for_git_is_typed_once() {
    if !have_tools(&["dbus-daemon", "script"]) {
        return;
    }
    let home = Home::start("[agent]\nkeep_openpgp = false\n");
    home.delays.recv_timeout(PATIENCE).unwrap();
    home.ok("pgp generate Me --passphrase-file pw");
    assert!(sign_in_terminal(&home));
    assert_eq!(home.keys(), 0, "kept against the settings");

    home.sandbox.write("config/settings.toml", "");
    assert!(sign_in_terminal(&home));
    assert_eq!(home.keys(), 1);
    assert!(!sign_in_terminal(&home), "asked again");

    home.lock(OWN_SESSION);
    wait_until("keys are gone after a lock", || home.keys() == 0);
    assert!(sign_in_terminal(&home));
}

/// Signs as git does it from a desktop. `answer` takes the place of the window
/// with the question; without it, a question makes this fail.
#[cfg(debug_assertions)]
fn signs_with(home: &Home, answer: Option<&str>) -> bool {
    let keys: Value = serde_json::from_slice(&home.ok("--json pgp list")).unwrap();
    let id = keys["data"][0]["fingerprint"].as_str().unwrap();
    let message = home.sandbox.write("message", "hello");
    let mut command = home.command(&format!("gpg-program --status-fd=2 -bsau {id}"));
    command
        .env("KEYMANAGER_PROMPT", "window")
        .stdin(std::fs::File::open(message).unwrap());
    if let Some(answer) = answer {
        command.env("KEYMANAGER_TEST_ANSWER", answer);
    }
    command.output().unwrap().status.success()
}

/// Puts someone between the agent and its clients who makes the state of the
/// agent unreadable, as if it were of another version.
#[cfg(debug_assertions)]
fn disguise_version(home: &Home) {
    use std::os::unix::net::{UnixListener, UnixStream};
    let socket = home.sandbox.path().join("run/agent.sock");
    let real = home.sandbox.path().join("run/real.sock");
    std::fs::rename(&socket, &real).unwrap();
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || {
        for client in listener.incoming() {
            let (mut client, mut agent) = (client.unwrap(), UnixStream::connect(&real).unwrap());
            let mut requests = (client.try_clone().unwrap(), agent.try_clone().unwrap());
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut requests.0, &mut requests.1);
                let _ = requests.1.shutdown(std::net::Shutdown::Write);
            });
            std::thread::spawn(move || {
                let mut length = [0; 4];
                while agent.read_exact(&mut length).is_ok() {
                    let mut reply = vec![0; u32::from_be_bytes(length) as usize];
                    agent.read_exact(&mut reply).unwrap();
                    let name = b"{\"Status\":";
                    if let Some(at) = reply.windows(name.len()).position(|part| part == name) {
                        reply[at + 2] = b'X';
                    }
                    let _ = client.write_all(&[&length[..], &reply].concat());
                }
            });
        }
    });
}

#[cfg(debug_assertions)]
#[test]
fn passphrase_for_git_is_asked_once_in_a_window() {
    if !have_tools(&["dbus-daemon"]) {
        return;
    }
    for other_version in [false, true] {
        let home = Home::start("");
        home.ok("pgp generate Me --passphrase-file pw");
        if other_version {
            disguise_version(&home);
            assert!(
                !home
                    .command("agent status")
                    .output()
                    .unwrap()
                    .status
                    .success()
            );
        }
        assert!(!signs_with(&home, None), "the key was open");
        assert!(!signs_with(&home, Some("")), "signed against the user");
        assert!(signs_with(&home, Some("secret")));
        for _ in 0..3 {
            assert!(signs_with(&home, None), "asked again: {other_version}");
        }
    }
}

/// Asks the agent directly, and returns its answer.
fn ask_agent(home: &Home, message: &[u8]) -> Vec<u8> {
    let socket = home.sandbox.path().join("run/agent.sock");
    let mut stream = std::os::unix::net::UnixStream::connect(socket).unwrap();
    stream.write_all(&string(message)).unwrap();
    let mut length = [0; 4];
    stream.read_exact(&mut length).unwrap();
    let mut answer = vec![0; usize::try_from(u32::from_be_bytes(length)).unwrap()];
    stream.read_exact(&mut answer).unwrap();
    answer
}

/// Bytes with their length in front, as in the SSH protocol.
fn string(bytes: &[u8]) -> Vec<u8> {
    let length = u32::try_from(bytes.len()).unwrap().to_be_bytes();
    [&length[..], bytes].concat()
}

#[test]
fn login_with_sha1_leaves_a_warning() {
    if !have_tools(&["dbus-daemon"]) {
        return;
    }
    let home = Home::start("");
    home.ok("ssh generate id --algorithm rsa4096 --no-passphrase");
    home.ok("agent add id --approval always");
    assert_eq!(home.status()["keys"][0]["outdated"], json!([]));
    // The list has the kind of message and the number of keys in front.
    let listed = ask_agent(&home, &[11]);
    let length = u32::from_be_bytes(listed[5..9].try_into().unwrap());
    let key = &listed[9..][..usize::try_from(length).unwrap()];
    let login = [
        &string(&[1; 32])[..],
        &[50],
        &string(b"me"),
        &string(b"ssh-connection"),
        &string(b"publickey"),
        &[1],
        &string(b"ssh-rsa"),
        &string(key),
    ]
    .concat();
    // An old server accepts nothing else, which no flags stand for.
    let request = [&[13][..], &string(key), &string(&login), &[0; 4]].concat();
    assert_eq!(ask_agent(&home, &request)[0], 14);
    assert_eq!(
        home.status()["keys"][0]["outdated"][0]["urgency"],
        Value::from("insecure")
    );
    let status = String::from_utf8(home.ok("agent status")).unwrap();
    assert!(status.contains("WARNING: outdated"), "{status}");
    let log = home.sandbox.path().join("data/activity.jsonl");
    let log = std::fs::read_to_string(log).unwrap();
    assert!(log.contains("SHA-1"), "{log}");
}

#[test]
fn deleted_key_is_gone_from_every_agent_at_once() {
    if !have_tools(&["dbus-daemon", "ssh-agent", "ssh-add"]) {
        return;
    }
    let home = Home::start("[agent]\noffer_keys = false\n");
    let socket = home.sandbox.path().join("other.sock");
    let mut agent = home.sandbox.command("ssh-agent");
    let agent = agent.arg("-D").arg("-a").arg(&socket);
    let _agent = Running(agent.stdout(Stdio::null()).spawn().unwrap());
    wait_until("the other agent listens", || socket.exists());
    let run = |arguments: &str| {
        let mut command = home.command(arguments);
        let output = command.env("SSH_AUTH_SOCK", &socket).output().unwrap();
        assert!(output.status.success(), "{arguments}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    for name in ["id", "other"] {
        run(&format!("ssh generate {name} --passphrase-file pw"));
        run(&format!("agent add {name} --passphrase-file pw"));
        run(&format!("ssh agent add {name} --passphrase-file pw"));
    }
    std::fs::copy(
        home.sandbox.path().join("ssh/other"),
        home.sandbox.path().join("ssh/copy"),
    )
    .unwrap();
    let held = || (home.keys(), run("ssh agent list").lines().count());
    assert_eq!(held(), (2, 2));
    run("ssh delete id --yes");
    assert_eq!(held(), (1, 1));
    // The same key is still here under another name.
    run("ssh delete copy --yes");
    assert_eq!(held(), (1, 1));
}
