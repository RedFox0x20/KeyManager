//! External programs the application works with.

use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// SSH key type that OpenSSH needs to support for our default keys.
const POST_QUANTUM_SSH_KEY: &str = "ssh-mldsa44-ed25519";
/// Numbers of the algorithms in the OpenPGP standard that our default keys use:
/// ML-DSA-65 with Ed25519, and ML-KEM-768 with X25519.
const POST_QUANTUM_PGP_KEY: [&str; 2] = ["30", "35"];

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

/// Whether OpenSSH can use our default keys. `None` if it is not installed.
#[must_use]
pub fn ssh_supports_post_quantum_keys() -> Option<bool> {
    let output = background_command("ssh")
        .args(["-Q", "key"])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    Some(lists(&output.stdout, POST_QUANTUM_SSH_KEY))
}

/// Whether OpenSSH accepts certificates of an authority with our default kind of key,
/// as long as its configuration does not change that. Version 10.6p1 knows these keys,
/// but only 10.6p2 accepts such authorities. `None` if it is not installed.
#[must_use]
pub fn ssh_accepts_post_quantum_authorities() -> Option<bool> {
    // Only prints the settings for this host, and does not connect.
    let output = background_command("ssh")
        .args(["-G", "-F", "none", "localhost"])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    Some(accepts_authority(&output.stdout, POST_QUANTUM_SSH_KEY))
}

/// Reads the line `casignaturealgorithms ssh-ed25519,rsa-sha2-512`.
fn accepts_authority(settings: &[u8], name: &str) -> bool {
    String::from_utf8_lossy(settings)
        .lines()
        .filter_map(|line| line.trim().strip_prefix("casignaturealgorithms "))
        .any(|algorithms| algorithms.split(',').any(|algorithm| algorithm == name))
}

/// Whether GnuPG can use our default keys. `None` if it is not installed.
#[must_use]
pub fn gnupg_supports_post_quantum_keys() -> Option<bool> {
    let output = background_command("gpg")
        // Without its options, it does not create a folder either.
        .args(["--no-options", "--with-colons", "--list-config", "pubkey"])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    Some(knows_algorithms(&output.stdout))
}

/// Reads a line such as `cfg:pubkey:1;16;17`.
fn knows_algorithms(output: &[u8]) -> bool {
    let output = String::from_utf8_lossy(output);
    let mut lines = output.lines();
    let numbers = lines.find_map(|line| line.trim().strip_prefix("cfg:pubkey:"));
    numbers.is_some_and(|numbers| {
        let known: Vec<_> = numbers.split(';').collect();
        POST_QUANTUM_PGP_KEY.iter().all(|id| known.contains(id))
    })
}

fn lists(output: &[u8], name: &str) -> bool {
    String::from_utf8_lossy(output)
        .lines()
        .any(|line| line.trim() == name)
}

/// Looks for the programs the application can work with.
///
/// This starts several processes, so call it outside the user interface thread.
#[must_use]
pub fn detect() -> Vec<Tool> {
    let ssh = first_line("ssh", "-V");
    vec![
        Tool {
            name: "OpenSSH",
            post_quantum: ssh.as_ref().and_then(|_| ssh_supports_post_quantum_keys()),
            version: ssh,
        },
        Tool {
            name: "GnuPG",
            version: first_line("gpg", "--version"),
            post_quantum: gnupg_supports_post_quantum_keys(),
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
    fn gnupg_needs_both_algorithms() {
        assert!(knows_algorithms(b"cfg:pubkey:1;22;30;35\n"));
        // GnuPG 2.4, and 2.5 with a format of its own.
        assert!(!knows_algorithms(b"cfg:pubkey:1;16;17;18;19;22\n"));
        assert!(!knows_algorithms(b"cfg:pubkey:1;8;16;17;18;19;22\n"));
        assert!(!knows_algorithms(b""));
    }

    #[test]
    fn only_the_list_for_authorities_counts() {
        let accepts = |settings: &[u8]| accepts_authority(settings, POST_QUANTUM_SSH_KEY);
        assert!(accepts(
            b"user me\ncasignaturealgorithms ssh-ed25519,ssh-mldsa44-ed25519\n"
        ));
        // OpenSSH 10.6p1.
        assert!(!accepts(
            b"casignaturealgorithms ssh-ed25519,rsa-sha2-512\n\
              hostkeyalgorithms ssh-mldsa44-ed25519\n"
        ));
        assert!(!accepts(b""));
    }

    #[test]
    fn a_certificate_type_does_not_count_as_key_support() {
        assert!(!lists(b"ssh-mldsa44-ed25519-cert\n", POST_QUANTUM_SSH_KEY));
    }
}
