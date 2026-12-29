//! Test support for checking our output against other implementations.
//!
//! Every external tool runs with a temporary home directory, so tests can
//! never read or change the developer's own keys.
// Only tests use this crate. A panic there is a failed test and harms nothing.
#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "test support should fail loudly"
)]

pub mod pebble;

use std::ffi::OsStr;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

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
/// `KM_REQUIRE_INTEROP=0` skips all cross-checks. Systems may have tools that are
/// too old for post-quantum keys, where finding them is not enough.
///
/// # Panics
/// Panics when a tool is missing and `KM_REQUIRE_INTEROP=1` is set, as it is in
/// the development shell, so a cross-check is never skipped unnoticed there.
#[must_use]
pub fn have_tools(names: &[&str]) -> bool {
    let setting = std::env::var("KM_REQUIRE_INTEROP");
    if setting.as_deref() == Ok("0") {
        eprintln!("SKIPPED: KM_REQUIRE_INTEROP=0 turns off checks with {names:?}");
        return false;
    }
    let missing: Vec<_> = names.iter().filter(|n| find_tool(n).is_none()).collect();
    if missing.is_empty() {
        return true;
    }
    let required = setting.as_deref() == Ok("1");
    assert!(!required, "missing reference tools: {missing:?}");
    eprintln!("SKIPPED: missing reference tools: {missing:?}");
    false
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
        let dir = tempfile::Builder::new().prefix("km-").tempdir().unwrap();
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
