//! The agent forgets keys when the user leaves, and keeps what was unlocked.
//!
//! Everything happens on a private bus with a stand-in for logind, so the
//! session of the developer is neither watched nor changed.
#![cfg(target_os = "linux")]
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_testkit::{Sandbox, have_tools};
use serde_json::Value;
use std::collections::HashMap;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};
use zbus::blocking::Connection;
use zbus::zvariant::{OwnedFd, OwnedObjectPath, Value as Variant};

const PATIENCE: Duration = Duration::from_secs(20);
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
    fn inhibit(&self, what: &str, _who: &str, _why: &str, mode: &str) -> OwnedFd {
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
    _bus: Running,
    delays: Receiver<std::io::PipeReader>,
    address: String,
    sandbox: Sandbox,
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
            _bus: bus,
            delays,
            address,
            sandbox,
        };
        home.wait_until("the agent runs", || {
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

    fn keys(&self) -> usize {
        self.status()["keys"].as_array().unwrap().len()
    }

    fn add_key(&self) {
        self.ok("agent add id --passphrase-file pw");
        assert_eq!(self.keys(), 1);
    }

    fn wait_until(&self, what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + PATIENCE;
        while !done() {
            assert!(Instant::now() < deadline, "not in time: {what}");
            std::thread::sleep(Duration::from_millis(20));
        }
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
    let mut command = Command::new(env!("CARGO_BIN_EXE_keymanager"));
    command
        .current_dir(sandbox.path())
        .env("HOME", sandbox.path())
        .env("KEYMANAGER_HOME", sandbox.path())
        .env("DBUS_SYSTEM_BUS_ADDRESS", address)
        .stdin(Stdio::null())
        .args(arguments.split_whitespace());
    for name in [
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "WAYLAND_SOCKET",
        "SSH_AUTH_SOCK",
        "DBUS_SESSION_BUS_ADDRESS",
    ] {
        command.env_remove(name);
    }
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
    home.wait_until("keys are gone after a lock", || home.keys() == 0);
    home.add_key();
    home.hint(true);
    home.wait_until("keys are gone after a hint", || home.keys() == 0);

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

/// Signs as git does it, but types the passphrase in a terminal of its own.
/// Returns whether the passphrase was asked for.
fn sign_in_terminal(home: &Home) -> bool {
    let keys = home.ok("--json pgp list");
    let keys: Value = serde_json::from_slice(&keys).unwrap();
    let id = keys["data"][0]["fingerprint"].as_str().unwrap();
    home.sandbox.write("message", "hello");
    let line = format!("$PROGRAM gpg-program --status-fd=2 -bsau {id} < message > signature");
    let mut terminal = home.sandbox.command("script");
    let mut terminal = terminal
        .args(["-qec", &line, "/dev/null"])
        .env("SHELL", "/bin/sh")
        .env("PROGRAM", env!("CARGO_BIN_EXE_keymanager"))
        .env("KEYMANAGER_HOME", home.sandbox.path())
        .env("DBUS_SYSTEM_BUS_ADDRESS", &home.address)
        .env_remove("KEYMANAGER_PROMPT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = terminal.stdout.take().unwrap();
    let mut shown = Vec::new();
    let mut part = [0; 256];
    let mut asked = false;
    while let Ok(length @ 1..) = output.read(&mut part) {
        shown.extend_from_slice(&part[..length]);
        if !asked && String::from_utf8_lossy(&shown).contains("Passphrase of") {
            asked = true;
            let mut input = terminal.stdin.as_ref().unwrap();
            input.write_all(b"secret\n").unwrap();
        }
    }
    let shown = String::from_utf8_lossy(&shown);
    assert!(terminal.wait().unwrap().success(), "{shown}");
    let signature = std::fs::read_to_string(home.sandbox.path().join("signature")).unwrap();
    assert!(signature.contains("BEGIN PGP SIGNATURE"), "{shown}");
    asked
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
    home.wait_until("keys are gone after a lock", || home.keys() == 0);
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
