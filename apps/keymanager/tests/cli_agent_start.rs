//! The agent runs in the background, apart from the program that started it.
#![cfg(target_os = "linux")]
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_testkit::{Sandbox, have_tools};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

struct Home(Sandbox);

impl Home {
    fn new() -> Self {
        Self(Sandbox::new())
    }

    fn socket(&self) -> PathBuf {
        self.0.path().join("run/agent.sock")
    }

    /// Lets a program run without a display and without the bus of the system.
    fn isolate(&self, command: &mut Command) {
        command
            .current_dir(self.0.path())
            .env("HOME", self.0.path())
            .env("KEYMANAGER_HOME", self.0.path())
            .env("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/nonexistent")
            .stdin(Stdio::null());
        for name in [
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "WAYLAND_SOCKET",
            "SSH_AUTH_SOCK",
            "DBUS_SESSION_BUS_ADDRESS",
        ] {
            command.env_remove(name);
        }
    }

    fn command(&self, arguments: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_keymanager"));
        self.isolate(&mut command);
        command.args(arguments.split_whitespace());
        command
    }

    fn run(&self, arguments: &str) -> Output {
        self.command(arguments).output().unwrap()
    }

    /// The agents that run for this directory.
    fn agents(&self) -> Vec<u32> {
        let own = format!("KEYMANAGER_HOME={}", self.0.path().display());
        let processes = std::fs::read_dir("/proc").unwrap().flatten();
        processes
            .filter_map(|entry| {
                let id = entry.file_name().to_str()?.parse().ok()?;
                let arguments = std::fs::read(entry.path().join("cmdline")).ok()?;
                let variables = std::fs::read(entry.path().join("environ")).ok()?;
                let is_agent = arguments.ends_with(b"\0agent\0run\0--detached\0");
                (is_agent && variables.split(|b| *b == 0).any(|v| v == own.as_bytes()))
                    .then_some(id)
            })
            .collect()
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
    home.agent();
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
        .env("PROGRAM", env!("CARGO_BIN_EXE_keymanager"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let agent = home.agent();
    assert_eq!(session(agent), (agent, 0), "has a terminal");
    assert!(home.run("agent status").status.success());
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
