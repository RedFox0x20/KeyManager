//! External programs the application works with.

use crate::command::Logged as _;
use std::ffi::OsStr;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::SystemTime;

/// SSH key type that OpenSSH needs to support for our default keys. Versions 10.4 and
/// 10.5 have an experiment with another format, whose name only adds `@openssh.com`.
pub const POST_QUANTUM_SSH_KEY: &str = "ssh-mldsa44-ed25519";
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

/// Prepares a program that runs in the background without opening a window. It starts
/// with [`logged`](crate::command::Logged::logged).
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
        .logged()
        .discovery()
        .output()
        .ok()?;
    [output.stdout, output.stderr].iter().find_map(|stream| {
        let text = String::from_utf8_lossy(stream);
        let line = text.lines().next()?.trim();
        (!line.is_empty()).then(|| line.to_owned())
    })
}

/// Whether an installed program can do something.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Support {
    /// It says so.
    Yes,
    /// It lists what it can do, and this is not there.
    No,
    /// It is there, but gave no answer that we understand.
    Unknown,
    /// There is no such program.
    NotInstalled,
}

impl Support {
    /// What is certain. `None` if the program is missing or did not tell.
    #[must_use]
    pub const fn known(self) -> Option<bool> {
        match self {
            Self::Yes => Some(true),
            Self::No => Some(false),
            Self::Unknown | Self::NotInstalled => None,
        }
    }
}

/// What a program answered to the question what it can do.
///
/// Only exact names count, never the version: vendors leave algorithms out, and an
/// experiment can have almost the same name as the final algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Answer {
    NotInstalled,
    /// Empty if the program gave no useful answer.
    Names(Vec<String>),
}

impl Answer {
    fn ask(program: &str, arguments: &[&str], read: impl FnOnce(&str) -> Vec<String>) -> Self {
        let output = background_command(program)
            .args(arguments)
            .stdin(Stdio::null())
            .logged()
            .discovery()
            .output();
        match output {
            Ok(output) => Self::Names(read(&String::from_utf8_lossy(&output.stdout))),
            Err(error) if error.kind() == ErrorKind::NotFound => Self::NotInstalled,
            Err(_) => Self::Names(Vec::new()),
        }
    }

    fn has(&self, wanted: &[&str]) -> Support {
        match self {
            Self::NotInstalled => Support::NotInstalled,
            Self::Names(names) if names.is_empty() => Support::Unknown,
            Self::Names(names) => {
                let is_there = |name: &&str| names.iter().any(|known| known == name);
                if wanted.iter().all(is_there) {
                    Support::Yes
                } else {
                    Support::No
                }
            }
        }
    }
}

/// What the installed OpenSSH can do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshSupport {
    keys: Answer,
    authorities: Answer,
}

impl SshSupport {
    /// Asks the program. This takes a moment, so call it outside the user interface
    /// thread.
    #[must_use]
    pub fn ask() -> Self {
        // The second only prints the settings for this host, and does not connect.
        let settings = ["-G", "-F", "none", "localhost"];
        Self {
            keys: Answer::ask("ssh", &["-Q", "key"], key_types),
            authorities: Answer::ask("ssh", &settings, authority_algorithms),
        }
    }

    /// Understands what `ssh -Q key` and `ssh -G` printed.
    #[must_use]
    pub fn parse(keys: &str, settings: &str) -> Self {
        Self {
            keys: Answer::Names(key_types(keys)),
            authorities: Answer::Names(authority_algorithms(settings)),
        }
    }

    /// Whether it can use keys of this type, such as `ssh-ed25519`.
    #[must_use]
    pub fn key(&self, name: &str) -> Support {
        self.keys.has(&[name])
    }

    /// Whether it accepts certificates of an authority that signs with this
    /// algorithm, as long as its configuration does not change that. Version 10.6p1
    /// knows post-quantum keys, but only 10.6p2 accepts such authorities.
    #[must_use]
    pub fn authority(&self, name: &str) -> Support {
        self.authorities.has(&[name])
    }
}

/// Reads the answer to `ssh -Q key`.
fn key_types(output: &str) -> Vec<String> {
    let lines = output.lines().map(str::trim);
    lines
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Reads the line `casignaturealgorithms ssh-ed25519,rsa-sha2-512`.
fn authority_algorithms(output: &str) -> Vec<String> {
    let mut lines = output.lines();
    let list = lines.find_map(|line| line.trim().strip_prefix("casignaturealgorithms "));
    list.map_or_default(|list| list.split(',').map(str::to_owned).collect())
}

/// What the installed GnuPG can do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GnupgSupport {
    algorithms: Answer,
}

impl GnupgSupport {
    /// Asks the program. This takes a moment, so call it outside the user interface
    /// thread.
    #[must_use]
    pub fn ask() -> Self {
        // Without its options, it does not create a folder either.
        let arguments = ["--no-options", "--with-colons", "--list-config", "pubkey"];
        Self {
            algorithms: Answer::ask("gpg", &arguments, algorithm_numbers),
        }
    }

    /// Whether it can use keys with all of these algorithms, by their numbers in the
    /// OpenPGP standard.
    #[must_use]
    pub fn algorithms(&self, numbers: &[&str]) -> Support {
        self.algorithms.has(numbers)
    }
}

/// Reads a line such as `cfg:pubkey:1;16;17`.
fn algorithm_numbers(output: &str) -> Vec<String> {
    let mut lines = output.lines();
    let numbers = lines.find_map(|line| line.trim().strip_prefix("cfg:pubkey:"));
    let numbers = numbers.unwrap_or_default().split(';');
    numbers
        .filter(|number| !number.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Tells whether a program is still the same one. An upgrade changes this, even if
/// only a link leads to another file afterwards, as with Nix and Homebrew.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stamp {
    path: PathBuf,
    target: PathBuf,
    size: u64,
    modified: Option<SystemTime>,
}

impl Stamp {
    /// Looks at the program that would be started now. `None` if there is none.
    #[must_use]
    pub fn of(program: &str) -> Option<Self> {
        Self::at(find_program(program)?)
    }

    /// Looks at the program in this file.
    #[must_use]
    pub fn at(path: PathBuf) -> Option<Self> {
        let target = path.canonicalize().ok()?;
        let data = target.metadata().ok()?;
        Some(Self {
            path,
            target,
            size: data.len(),
            modified: data.modified().ok(),
        })
    }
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
            post_quantum: SshSupport::ask().key(POST_QUANTUM_SSH_KEY).known(),
            version: ssh,
        },
        Tool {
            name: "GnuPG",
            version: first_line("gpg", "--version"),
            post_quantum: GnupgSupport::ask()
                .algorithms(&POST_QUANTUM_PGP_KEY)
                .known(),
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

    // The lists are from the source of OpenSSH, and shortened to what differs.
    const KEYS_9_6: &str = "ssh-ed25519\nssh-ed25519-cert-v01@openssh.com\nssh-rsa\n";
    const KEYS_10_5: &str = "ssh-ed25519\nssh-mldsa44-ed25519@openssh.com\n\
        ssh-mldsa44-ed25519-cert-v01@openssh.com\nssh-rsa\n";
    const KEYS_10_6: &str = "ssh-ed25519\r\nssh-mldsa44-ed25519\r\nssh-mldsa44-ed25519-cert\r\n";
    const SETTINGS_10_6P1: &str = "user me\nhostkeyalgorithms ssh-mldsa44-ed25519\n\
        casignaturealgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256\n";
    const SETTINGS_10_6P2: &str = "user me\n\
        casignaturealgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256,ssh-mldsa44-ed25519\n";

    #[test]
    fn only_the_final_name_of_a_key_type_counts() {
        let support = |keys| SshSupport::parse(keys, "").key(POST_QUANTUM_SSH_KEY);
        assert_eq!(support(KEYS_9_6), Support::No);
        assert_eq!(support(KEYS_10_5), Support::No);
        assert_eq!(support(KEYS_10_6), Support::Yes);
        assert_eq!(support("ssh-mldsa44-ed25519-cert\n"), Support::No);
    }

    #[test]
    fn only_the_list_for_authorities_counts() {
        let support =
            |settings| SshSupport::parse(KEYS_10_6, settings).authority(POST_QUANTUM_SSH_KEY);
        assert_eq!(support(SETTINGS_10_6P1), Support::No);
        assert_eq!(support(SETTINGS_10_6P2), Support::Yes);
        assert_eq!(support("user me\n"), Support::Unknown);
    }

    #[test]
    fn gnupg_needs_all_algorithms() {
        let support = |output: &str| {
            let algorithms = Answer::Names(algorithm_numbers(output));
            GnupgSupport { algorithms }.algorithms(&POST_QUANTUM_PGP_KEY)
        };
        assert_eq!(support("cfg:pubkey:1;22;30;35\n"), Support::Yes);
        assert_eq!(support("cfg:pubkey:1;22;30\n"), Support::No);
        // GnuPG 2.4, and 2.5 with a format of its own.
        assert_eq!(support("cfg:pubkey:1;16;17;18;19;22\n"), Support::No);
        assert_eq!(support("cfg:pubkey:1;8;16;17;18;19;22\n"), Support::No);
        assert_eq!(support("cfg:pubkey:\n"), Support::Unknown);
        assert_eq!(support(""), Support::Unknown);
    }

    #[test]
    fn missing_program_is_not_an_old_one() {
        let answer = Answer::ask("km-no-such-program", &[], key_types);
        assert_eq!(answer.has(&["ssh-ed25519"]), Support::NotInstalled);
        assert_eq!(Stamp::of("km-no-such-program"), None);
    }

    #[cfg(unix)]
    #[test]
    fn stamp_changes_with_the_program_and_with_a_link_to_it() {
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str| dir.path().join(name);
        std::fs::write(file("old"), "1").unwrap();
        std::fs::write(file("new"), "1").unwrap();
        let link = |target: &str| {
            let _ = std::fs::remove_file(file("ssh"));
            std::os::unix::fs::symlink(file(target), file("ssh")).unwrap();
        };
        let stamp = || Stamp::at(file("ssh")).unwrap();
        link("old");
        let before = stamp();
        assert_eq!(stamp(), before);
        link("new");
        let after = stamp();
        assert_ne!(after, before);
        std::fs::write(file("new"), "22").unwrap();
        assert_ne!(stamp(), after);
    }
}
