//! External programs the application works with.

use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// SSH key type that OpenSSH needs to support for our default keys.
const POST_QUANTUM_SSH_KEY: &str = "ssh-mldsa44-ed25519";

/// What is known about an external program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tool {
    /// Name shown to the user.
    pub name: &'static str,
    /// Version, or `None` when the program is not installed.
    pub version: Option<String>,
    /// Whether it can use our default post-quantum keys, if that applies.
    pub post_quantum: Option<bool>,
}

/// Prepares a program that runs in the background without opening a window.
pub fn background_command(program: impl AsRef<OsStr>) -> Command {
    #[cfg_attr(not(windows), expect(unused_mut, reason = "changed on Windows only"))]
    let mut command = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}

/// Finds a program in the directories where the system looks for programs.
#[must_use]
pub fn find_program(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    std::env::split_paths(&path)
        .map(|directory| directory.join(&file))
        .find(|candidate| candidate.is_file())
}

/// First line that the program prints on either output stream.
fn first_line(program: &str, argument: &str) -> Option<String> {
    let output = background_command(program)
        .arg(argument)
        .stdin(Stdio::null())
        .output()
        .ok()?;
    [output.stdout, output.stderr].iter().find_map(|stream| {
        let text = String::from_utf8_lossy(stream);
        let line = text.lines().next()?.trim();
        (!line.is_empty()).then(|| line.to_owned())
    })
}

fn ssh_supports_post_quantum_keys() -> bool {
    background_command("ssh")
        .args(["-Q", "key"])
        .stdin(Stdio::null())
        .output()
        .is_ok_and(|output| lists(&output.stdout, POST_QUANTUM_SSH_KEY))
}

fn lists(output: &[u8], name: &str) -> bool {
    String::from_utf8_lossy(output)
        .lines()
        .any(|line| line.trim() == name)
}

/// Looks for the programs the application can work with.
///
/// This starts several processes, so call it outside the user interface thread.
pub fn detect() -> Vec<Tool> {
    let ssh = first_line("ssh", "-V");
    vec![
        Tool {
            name: "OpenSSH",
            post_quantum: ssh.is_some().then(ssh_supports_post_quantum_keys),
            version: ssh,
        },
        Tool {
            name: "GnuPG",
            version: first_line("gpg", "--version"),
            post_quantum: None,
        },
        Tool {
            name: "Git",
            version: first_line("git", "--version"),
            post_quantum: None,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_line_is_none_for_a_missing_program() {
        assert_eq!(first_line("km-no-such-program", "--version"), None);
    }

    #[test]
    fn a_certificate_type_does_not_count_as_key_support() {
        assert!(!lists(b"ssh-mldsa44-ed25519-cert\n", POST_QUANTUM_SSH_KEY));
    }
}
