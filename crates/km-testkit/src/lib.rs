//! Test support for checking our output against other implementations.
//!
//! Every external tool runs with a temporary home directory, so tests can
//! never read or change the developer's own keys.
// Only tests use this crate. A panic there is a failed test and harms nothing.
// What it starts belongs in no log either.
#![expect(
    clippy::disallowed_methods,
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "test support should fail loudly"
)]

pub mod pebble;

use km_platform::tools::{POST_QUANTUM_SSH_KEY, SshSupport, Support};
use serde_json::Value;
use std::ffi::OsStr;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::LazyLock;

/// Finds a program on `PATH`.
#[must_use]
pub fn find_tool(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX)))
        .find(|candidate| candidate.is_file())
}

/// Reports whether every tool is available for a cross-check.
///
/// An `openssl` before version 3 counts as missing, since it lacks many options.
/// `KM_REQUIRE_INTEROP=0` skips all cross-checks. Each skipped one is reported,
/// see [`skip`].
///
/// # Panics
/// Panics when a tool is missing and `KM_REQUIRE_INTEROP=1` is set, as it is in
/// the development shell, so a cross-check is never skipped unnoticed there.
#[must_use]
pub fn have_tools(names: &[&str]) -> bool {
    have(names, |name| {
        find_tool(name).is_some() && !is_other_openssl(name)
    })
}

/// The same for tools that must know post-quantum algorithms, or options that
/// came at about the same time. Many systems have older ones.
///
/// # Panics
/// Panics like [`have_tools`], also when a tool is too old.
#[must_use]
pub fn have_recent_tools(names: &[&str]) -> bool {
    have(names, |name| find_tool(name).is_some() && is_recent(name))
}

fn have(names: &[&str], is_usable: impl Fn(&str) -> bool) -> bool {
    let setting = std::env::var("KM_REQUIRE_INTEROP");
    if setting.as_deref() == Ok("0") {
        skip(&format!(
            "KM_REQUIRE_INTEROP=0 turns off checks with {names:?}"
        ));
        return false;
    }
    let missing: Vec<_> = names.iter().filter(|name| !is_usable(name)).collect();
    if missing.is_empty() {
        return true;
    }
    let required = setting.as_deref() == Ok("1");
    assert!(
        !required,
        "missing or outdated reference tools: {missing:?}"
    );
    skip(&format!("missing or outdated reference tools: {missing:?}"));
    false
}

/// Reports that the current test skips a check.
///
/// `cargo test` hides messages of tests that pass, so this also adds a line to
/// the file that `KM_SKIPPED` names. `scripts/test.sh` shows it at the end.
///
/// # Panics
/// Panics when the file cannot be written.
pub fn skip(reason: &str) {
    eprintln!("SKIPPED: {reason}");
    if let Some(file) = std::env::var_os("KM_SKIPPED") {
        let thread = std::thread::current();
        let line = format!("{}: {reason}\n", thread.name().unwrap_or("a test"));
        let mut options = std::fs::OpenOptions::new();
        let mut file = options.create(true).append(true).open(file).unwrap();
        // In one piece, because other tests write to the same file.
        file.write_all(line.as_bytes()).unwrap();
    }
}

/// What a tool prints, or nothing if it does not work.
fn output_of(tool: &str, arguments: &[&str]) -> String {
    let output = Command::new(tool)
        .args(arguments)
        .stdin(Stdio::null())
        .output();
    output.map_or_else(
        |_| String::new(),
        |output| String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

/// Whether this is an `openssl` that lacks the options of version 3, as on macOS:
/// the system has `LibreSSL`, and some computers also have version 1.1.
fn is_other_openssl(name: &str) -> bool {
    static FOUND: LazyLock<bool> =
        LazyLock::new(|| !is_openssl_3(&output_of("openssl", &["version"])));
    name == "openssl" && *FOUND
}

/// Reads the answer to `openssl version`.
fn is_openssl_3(answer: &str) -> bool {
    let version = answer.strip_prefix("OpenSSL ");
    let major = version.and_then(|version| version.split('.').next());
    major.is_some_and(|major| major.parse::<u32>().is_ok_and(|major| major >= 3))
}

/// Whether `sha256sum` can write and check names with a line break or a backslash. The
/// one of macOS cannot.
#[must_use]
pub fn sha256sum_escapes_names() -> bool {
    !output_of("sha256sum", &["--version"]).contains("(Darwin)")
}

fn is_recent(name: &str) -> bool {
    static OPENSSL: LazyLock<bool> = LazyLock::new(|| {
        output_of("openssl", &["list", "-signature-algorithms"]).contains("ML-DSA-65")
    });
    // The same check as in the program, so that both always agree.
    static OPENSSH: LazyLock<bool> =
        LazyLock::new(|| SshSupport::ask().key(POST_QUANTUM_SSH_KEY) == Support::Yes);
    static GNUPG: LazyLock<bool> =
        LazyLock::new(|| is_recent_gnupg(&output_of("gpg", &["--version"])));
    // Version 2 added post-quantum keys, and the option for the others.
    static MINISIGN: LazyLock<bool> =
        LazyLock::new(|| output_of("minisign", &["-h"]).contains("SLH-DSA"));
    match name {
        "openssl" => *OPENSSL,
        "minisign" => *MINISIGN,
        // One package has them all, and only `ssh` tells what it knows.
        "ssh" | "sshd" | "ssh-add" | "ssh-agent" | "ssh-keygen" => *OPENSSH,
        "gpg" => *GNUPG,
        _ => true,
    }
}

/// Whether `gpg` encrypts and decrypts with keys on this curve. Since version 2.5,
/// with the libgcrypt of 2026, it only signs with those on secp256k1.
#[must_use]
pub fn gnupg_encrypts_with(curve: &str) -> bool {
    curve != "secp256k1"
        || gnupg_version(&output_of("gpg", &["--version"]))
            .is_some_and(|version| version < vec![2, 5])
}

/// Reads the answer to `gpg --version`. Version 2.4.5 is known to lack some
/// combinations of algorithm and usage, and 2.4.9 to have them.
fn is_recent_gnupg(answer: &str) -> bool {
    gnupg_version(answer).is_some_and(|version| version >= vec![2, 4, 9])
}

fn gnupg_version(answer: &str) -> Option<Vec<u32>> {
    let version = answer
        .lines()
        .next()
        .and_then(|line| line.rsplit(' ').next());
    let numbers = version.unwrap_or_default().split('.').map(str::parse);
    numbers.collect::<Result<_, _>>().ok()
}

/// Creates a program that prints a text, whatever it is asked.
///
/// # Panics
/// Panics when the file cannot be written.
#[cfg(unix)]
pub fn write_fake_tool(path: &Path, output: &str) {
    // Written by another process: if this one had the file open while another
    // thread starts a program, running the file could fail as busy.
    let script = "mkdir -p \"$(dirname \"$1\")\" && cat > \"$1\" && chmod 700 \"$1\"";
    let mut child = Command::new("sh")
        .args(["-c", script, "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    write!(input, "#!/bin/sh\ncat <<'END'\n{output}\nEND\n").unwrap();
    drop(input);
    assert!(child.wait().unwrap().success());
}

/// Lets a command see only this home directory: nothing of the developer's keys,
/// settings, agents and desktop. Whatever a test needs in addition is set afterwards.
pub fn isolate(command: &mut Command, home: &Path) {
    // Also those of the program that a later version adds.
    let own = std::env::vars_os().map(|(name, _)| name);
    for name in own.filter(|name| name.to_string_lossy().starts_with("KEYMANAGER_")) {
        command.env_remove(name);
    }
    for name in [
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "WAYLAND_SOCKET",
        "DBUS_SESSION_BUS_ADDRESS",
        "SSH_AUTH_SOCK",
        "SSH_AGENT_PID",
        "SSH_ASKPASS",
        "SSH_SK_PROVIDER",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "GNUPGHOME",
        "GIT_CONFIG_GLOBAL",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "XDG_RUNTIME_DIR",
    ] {
        command.env_remove(name);
    }
    command
        .current_dir(home)
        .env("HOME", home)
        .env("KEYMANAGER_HOME", home)
        .env("KEYMANAGER_NO_WINDOW", "1")
        // Otherwise a test could wait for a passphrase in the developer's terminal.
        .env("KEYMANAGER_NO_TERMINAL", "1")
        .env("SSH_ASKPASS_REQUIRE", "never")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        // Otherwise an agent would learn when the developer locks the screen.
        .env("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/nonexistent");
}

/// The names of all fields in JSON output, such as `{name keys[{id}]}`, so that a
/// test can fix them. The parts of a list may have different fields.
#[must_use]
pub fn json_fields(value: &Value) -> String {
    match value {
        Value::Object(fields) => {
            let fields = fields
                .iter()
                .map(|(name, value)| format!("{name}{}", json_fields(value)));
            format!("{{{}}}", fields.collect::<Vec<_>>().join(" "))
        }
        Value::Array(list) => {
            let mut parts: Vec<_> = list.iter().map(json_fields).collect();
            parts.sort_unstable();
            parts.dedup();
            parts.retain(|part| !part.is_empty());
            if parts.is_empty() {
                String::new()
            } else {
                format!("[{}]", parts.join(" | "))
            }
        }
        _ => String::new(),
    }
}

/// Prepares a program that sees only this home directory, see [`isolate`].
#[must_use]
pub fn isolated(program: impl AsRef<OsStr>, home: &Path) -> Command {
    let mut command = Command::new(program);
    isolate(&mut command, home);
    command
}

/// Prepares a line of shell that runs in a terminal of its own.
fn in_terminal(home: &Path, line: &str) -> Command {
    if cfg!(target_os = "macos") {
        // The one of the system, which takes other arguments than that of Linux. `PATH`
        // can lead to either.
        let mut command = isolated("/usr/bin/script", home);
        command.args(["-q", "/dev/null", "/bin/sh", "-c", line]);
        return command;
    }
    let script = find_tool("script").expect("script not found");
    let mut command = isolated(script, home);
    command.args(["-qec", line, "/dev/null"]);
    command
}

/// Runs a line of shell, where `$PROGRAM` is the program, in a terminal of its own,
/// which nobody sees, and types a text there. Returns the exit code and all that the
/// terminal got, where lines end with `\r\n`.
///
/// # Panics
/// Panics when the tool `script` is missing or fails.
#[must_use]
pub fn type_in_terminal(
    program: &str,
    home: &Path,
    line: &str,
    typed: &str,
) -> (Option<i32>, String) {
    let mut child = in_terminal(home, line)
        .env("SHELL", "/bin/sh")
        .env("PROGRAM", program)
        .env_remove("KEYMANAGER_NO_TERMINAL")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("script starts");
    // Open until the end: otherwise `script` of macOS types an end of file, which can
    // arrive before the program reads the text.
    let mut input = child.stdin.take().unwrap();
    input.write_all(typed.as_bytes()).unwrap();
    let output = child.wait_with_output().unwrap();
    drop(input);
    let shown = String::from_utf8_lossy(&output.stdout).into_owned();
    (output.status.code(), shown)
}

/// Runs a line of shell like [`type_in_terminal`], and types one answer each time that
/// this question appears. Programs such as `ssh` throw away what was typed before.
///
/// # Panics
/// Panics when the tool `script` is missing or fails.
#[must_use]
pub fn answer_in_terminal(
    program: &str,
    home: &Path,
    line: &str,
    question: &str,
    answers: &[&str],
) -> (Option<i32>, String) {
    let mut child = in_terminal(home, line)
        .env("SHELL", "/bin/sh")
        .env("PROGRAM", program)
        .env_remove("KEYMANAGER_NO_TERMINAL")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("script starts");
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    let mut answers = answers.iter();
    let mut shown = Vec::new();
    let mut seen = 0;
    let mut part = [0; 1024];
    loop {
        // Linux reports the end of a terminal as an error.
        let length = output.read(&mut part).unwrap_or_default();
        if length == 0 {
            break;
        }
        shown.extend_from_slice(&part[..length]);
        let questions = String::from_utf8_lossy(&shown).matches(question).count();
        for _ in seen..questions {
            let answer = answers.next().copied().unwrap_or_default();
            writeln!(input, "{answer}").unwrap();
        }
        seen = questions;
    }
    let status = child.wait().unwrap();
    drop(input);
    (status.code(), String::from_utf8_lossy(&shown).into_owned())
}

/// Runs a program like [`type_in_terminal`], with arguments that contain no spaces, and
/// types nothing.
///
/// # Panics
/// Panics when the tool `script` is missing or fails.
#[must_use]
pub fn run_in_terminal(program: &str, home: &Path, arguments: &str) -> (Option<i32>, String) {
    type_in_terminal(program, home, &format!("\"$PROGRAM\" {arguments}"), "")
}

/// A temporary home directory in which reference tools run.
pub struct Sandbox {
    dir: tempfile::TempDir,
}

impl Default for Sandbox {
    fn default() -> Self {
        Self::new()
    }
}

impl Sandbox {
    /// Creates an empty home directory only the current user can open.
    ///
    /// # Panics
    /// Panics when the directory cannot be created.
    #[must_use]
    pub fn new() -> Self {
        // Kept short: gpg-agent puts sockets here, and their paths are limited
        // to about 100 bytes.
        let mut builder = tempfile::Builder::new();
        builder.prefix("km-");
        // Otherwise the umask decides, and our agent refuses to put its socket into a
        // directory that others can enter.
        #[cfg(unix)]
        let private = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        #[cfg(unix)]
        builder.permissions(private);
        let dir = builder.tempdir().unwrap();
        Self { dir }
    }

    /// The sandbox directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Writes a file that only the owner can read and returns its path.
    ///
    /// # Panics
    /// Panics when the file cannot be written.
    pub fn write(&self, name: &str, contents: impl AsRef<[u8]>) -> PathBuf {
        let path = self.path().join(name);
        std::fs::write(&path, contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        path
    }

    /// Prepares a command that sees only this home directory.
    ///
    /// # Panics
    /// Panics when the tool is not on `PATH`.
    #[must_use]
    pub fn command(&self, tool: &str) -> Command {
        let program = find_tool(tool).unwrap_or_else(|| panic!("{tool} not found"));
        let mut command = Command::new(program);
        command
            .current_dir(self.path())
            .env("HOME", self.path())
            .env("GNUPGHOME", self.path())
            .env("SEQUOIA_HOME", self.path().join("sq"))
            .env_remove("SSH_AUTH_SOCK")
            .env_remove("SSH_ASKPASS")
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("WAYLAND_SOCKET");
        command
    }

    /// Runs a tool with the given standard input.
    ///
    /// # Panics
    /// Panics when the tool is missing or cannot be started.
    pub fn run<S: AsRef<OsStr>>(&self, tool: &str, args: &[S], stdin: &[u8]) -> Output {
        let mut child = self
            .command(tool)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("tool starts");
        let mut input = child.stdin.take().unwrap();
        // Written while the output is read: a tool that answers before its
        // input ends would block once a pipe is full, and so would we.
        std::thread::scope(|scope| {
            scope.spawn(move || {
                // A tool that rejects its input may exit before reading all of
                // it.
                let _ = input.write_all(stdin);
            });
            child.wait_with_output().unwrap()
        })
    }

    /// Runs a tool that must succeed and returns its standard output.
    ///
    /// # Panics
    /// Panics with the tool's messages when it fails.
    pub fn run_ok<S: AsRef<OsStr>>(&self, tool: &str, args: &[S], stdin: &[u8]) -> Vec<u8> {
        let output = self.run(tool, args, stdin);
        assert!(
            output.status.success(),
            "{tool} failed: {}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        // gpg starts an agent per home directory; stop the one belonging to
        // this sandbox. Failure only means that none was running.
        if self.path().join("private-keys-v1.d").exists() && find_tool("gpgconf").is_some() {
            let _ = self.command("gpgconf").args(["--kill", "all"]).output();
        }
        #[cfg(unix)]
        open_folders(self.path());
    }
}

/// Lets the owner change all folders below this one. Otherwise, a folder that a test
/// protected would stay behind with what is in it.
#[cfg(unix)]
fn open_folders(folder: &Path) {
    let private = std::os::unix::fs::PermissionsExt::from_mode(0o700);
    // What fails here stays behind, which changes no result of a test.
    let _ = std::fs::set_permissions(folder, private);
    for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
        // Not for links, which can lead out of the sandbox.
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            open_folders(&entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_of_gnupg_is_compared_by_its_numbers() {
        for (answer, expected) in [
            ("gpg (GnuPG) 2.4.9\nlibgcrypt 1.11.2\n", true),
            ("gpg (GnuPG) 2.4.10\n", true),
            ("gpg (GnuPG) 2.5.0\n", true),
            ("gpg (GnuPG) 2.4.5\n", false),
            ("gpg (GnuPG) 1.4.23\n", false),
            ("", false),
        ] {
            assert_eq!(is_recent_gnupg(answer), expected, "{answer:?}");
        }
    }

    #[test]
    fn openssl_is_told_apart_by_name_and_version() {
        for (answer, expected) in [
            (
                "OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10)\n",
                true,
            ),
            ("OpenSSL 3.0.13 30 Jan 2024\n", true),
            ("OpenSSL 10.0.0\n", true),
            ("OpenSSL 1.1.1w  11 Sep 2023\n", false),
            ("LibreSSL 3.3.6\n", false),
            ("", false),
        ] {
            assert_eq!(is_openssl_3(answer), expected, "{answer:?}");
        }
    }

    #[test]
    fn isolated_command_sees_nothing_of_the_developer() {
        let home = Path::new("/home/of/a/test");
        let mut command = Command::new("env");
        command.env("GNUPGHOME", "/home/developer/.gnupg");
        isolate(&mut command, home);
        let value = |name: &str| {
            let set = command.get_envs().find(|(found, _)| *found == name);
            set.and_then(|(_, value)| value)
        };
        assert_eq!(value("KEYMANAGER_HOME"), Some(home.as_os_str()));
        assert_eq!(value("HOME"), Some(home.as_os_str()));
        for name in ["GNUPGHOME", "SSH_AUTH_SOCK", "WAYLAND_DISPLAY"] {
            assert!(
                command
                    .get_envs()
                    .any(|(found, value)| found == name && value.is_none())
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn protected_folders_do_not_stay_behind() {
        use std::os::unix::fs::PermissionsExt as _;
        let (sandbox, other) = (Sandbox::new(), Sandbox::new());
        let path = sandbox.path().to_owned();
        std::fs::create_dir_all(path.join("a/b")).unwrap();
        sandbox.write("a/b/file", "");
        std::os::unix::fs::symlink(other.path(), path.join("a/link")).unwrap();
        let close = |path: &Path| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o500)).unwrap();
        };
        for folder in ["a/b", "a"] {
            close(&path.join(folder));
        }
        close(other.path());
        drop(sandbox);
        assert!(!path.exists());
        let mode = other.path().metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o500);
    }

    #[test]
    fn large_input_passes_through_a_tool() {
        if !have_tools(&["cat"]) {
            return;
        }
        let input: Vec<u8> = (0..=u8::MAX).cycle().take(1024 * 1024).collect();
        let output = Sandbox::new().run_ok::<&str>("cat", &[], &input);
        assert!(output == input, "cat returned {} bytes", output.len());
    }
}
