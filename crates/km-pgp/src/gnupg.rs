//! Exchanging keys with GnuPG through its own program.

use km_platform::tools::background_command;
use secrecy::{ExposeSecret, SecretString};
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// GnuPG could not do what was asked.
#[derive(Debug, thiserror::Error)]
pub enum GnupgError {
    /// The program is missing.
    #[error("GnuPG is not installed")]
    NotInstalled,
    /// The program could not be used.
    #[error("cannot run GnuPG: {0}")]
    Io(#[from] io::Error),
    /// The program reported an error.
    #[error("GnuPG reported: {0}")]
    Failed(String),
}

/// A key in the user's GnuPG keyring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GnupgKey {
    /// Fingerprint in upper case hexadecimal digits.
    pub fingerprint: String,
    /// Names on the key.
    pub user_ids: Vec<String>,
    /// Whether the secret key is there too.
    pub secret: bool,
    /// Whether GnuPG considers the key revoked, expired or invalid.
    pub unusable: bool,
    /// Whether somebody decided how far to trust the owner of the key, be it
    /// fully or not at all.
    pub owner_judged: bool,
}

/// Where GnuPG has its agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentPlace {
    /// Where `gpg` looks for it.
    pub socket: PathBuf,
    /// The socket for other computers.
    pub extra: PathBuf,
    /// Where SSH programs look for it.
    pub ssh: Option<PathBuf>,
    /// The program itself.
    pub program: PathBuf,
}

/// The GnuPG installation of the user.
#[derive(Debug, Clone, Default)]
pub struct Gnupg {
    home: Option<PathBuf>,
    without_agent: bool,
}

impl Gnupg {
    /// Uses the given directory, or the user's own when it is `None`.
    #[must_use]
    pub const fn new(home: Option<PathBuf>) -> Self {
        Self {
            home,
            without_agent: false,
        }
    }

    /// Keeps GnuPG from starting its agent, which only secret keys need.
    #[must_use]
    pub const fn without_agent(mut self) -> Self {
        self.without_agent = true;
        self
    }

    fn command(&self, arguments: &[&str]) -> Command {
        let mut command = background_command("gpg");
        command.args(["--batch", "--no-tty", "--quiet"]);
        if let Some(home) = &self.home {
            command.arg("--homedir").arg(home);
        }
        if self.without_agent {
            command.arg("--no-autostart");
        }
        command.args(arguments);
        command
    }

    /// Runs `gpg`, which also needs its key service if the user has that. With
    /// the agent, we also kept it from being started.
    fn gpg(&self, command: impl Fn() -> Command, input: &[u8]) -> Result<Vec<u8>, GnupgError> {
        let result = Self::run(command(), input);
        // GnuPG may have made this setting just now, in a new directory.
        if result.is_err() && self.without_agent && self.uses_key_service() {
            self.configuration(&["--launch", "keyboxd"])?;
            return Self::run(command(), input);
        }
        result
    }

    fn uses_key_service(&self) -> bool {
        let home = match &self.home {
            Some(home) => Some(home.clone()),
            None => self
                .configuration(&["--list-dirs", "homedir"])
                .ok()
                .map(|home| PathBuf::from(home.trim_end())),
        };
        let settings = home.map(|home| std::fs::read_to_string(home.join("common.conf")));
        settings.is_some_and(|text| {
            text.is_ok_and(|text| text.lines().any(|line| line.trim() == "use-keyboxd"))
        })
    }

    fn configuration(&self, arguments: &[&str]) -> Result<String, GnupgError> {
        let mut command = background_command("gpgconf");
        if let Some(home) = &self.home {
            command.arg("--homedir").arg(home);
        }
        command.args(arguments);
        let answer = Self::run(command, b"")?;
        Ok(String::from_utf8_lossy(&answer).into_owned())
    }

    /// Finds out where GnuPG has its agent.
    ///
    /// # Errors
    /// Fails when GnuPG is missing or reports an error.
    pub fn agent(&self) -> Result<AgentPlace, GnupgError> {
        let directories = self.configuration(&["--list-dirs"])?;
        let components = self.configuration(&["--list-components"])?;
        let find = |text: &str, name: &str, field| {
            let mut lines = text.lines().map(|line| line.split(':'));
            let mut line = lines.find(|line| line.clone().next() == Some(name))?;
            Some(PathBuf::from(unescape_path(line.nth(field)?)))
        };
        let place = || {
            Some(AgentPlace {
                socket: find(&directories, "agent-socket", 1)?,
                extra: find(&directories, "agent-extra-socket", 1)?,
                ssh: find(&directories, "agent-ssh-socket", 1),
                program: find(&components, "gpg-agent", 2)?,
            })
        };
        place().ok_or_else(|| GnupgError::Failed("no agent was found".to_owned()))
    }

    /// Marks a key as the user's own, as GnuPG does with keys that it creates.
    ///
    /// # Errors
    /// Fails when GnuPG is missing or reports an error.
    pub fn trust_as_own(&self, fingerprint: &str) -> Result<(), GnupgError> {
        let command = || self.command(&["--import-ownertrust"]);
        // The number means `ultimate`.
        self.gpg(command, format!("{fingerprint}:6:\n").as_bytes())
            .map(drop)
    }

    fn run(mut command: Command, input: &[u8]) -> Result<Vec<u8>, GnupgError> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| match error.kind() {
                io::ErrorKind::NotFound => GnupgError::NotInstalled,
                _ => error.into(),
            })?;
        // Written from another thread: GnuPG may answer before it has read all.
        let stdin = child.stdin.take();
        let output = std::thread::scope(|scope| {
            scope.spawn(move || {
                // A program that rejects its input stops reading early. The
                // exit status tells about that.
                stdin.map(|mut stdin| stdin.write_all(input))
            });
            child.wait_with_output()
        })?;
        if output.status.success() {
            return Ok(output.stdout);
        }
        let messages = String::from_utf8_lossy(&output.stderr);
        let messages: Vec<_> = messages
            .lines()
            .map(|line| line.trim_start_matches("gpg: ").trim())
            .filter(|line| !line.is_empty())
            .collect();
        Err(GnupgError::Failed(messages.join("; ")))
    }

    /// Lists the keys in the keyring.
    ///
    /// # Errors
    /// Fails when GnuPG is missing or reports an error.
    pub fn list(&self) -> Result<Vec<GnupgKey>, GnupgError> {
        if self.home.as_ref().is_some_and(|home| !home.exists()) {
            return Ok(Vec::new());
        }
        let command = || self.command(&["--with-colons", "--with-secret", "--list-keys"]);
        let listing = self.gpg(command, b"")?;
        Ok(parse_listing(&String::from_utf8_lossy(&listing)))
    }

    /// Copies a public key out of the keyring.
    ///
    /// # Errors
    /// Fails when GnuPG does not have the key.
    pub fn export_public(&self, fingerprint: &str) -> Result<Vec<u8>, GnupgError> {
        let command = || self.command(&["--export", "--", fingerprint]);
        found(self.gpg(command, b"")?)
    }

    /// Copies a secret key out of the keyring. The copy has the same
    /// passphrase.
    ///
    /// # Errors
    /// Fails when GnuPG does not have the key or the passphrase is wrong.
    pub fn export_secret(
        &self,
        fingerprint: &str,
        passphrase: Option<&SecretString>,
    ) -> Result<SecretString, GnupgError> {
        let command = || {
            // Otherwise GnuPG would open a window of its own.
            let mut command =
                self.command(&["--pinentry-mode", "loopback", "--passphrase-fd", "0"]);
            command.args(["--armor", "--export-secret-keys", "--", fingerprint]);
            command
        };
        let passphrase = passphrase.map_or("", ExposeSecret::expose_secret);
        let mut input = zeroize::Zeroizing::new(String::with_capacity(passphrase.len() + 1));
        input.push_str(passphrase);
        input.push('\n');
        let key = found(self.gpg(command, input.as_bytes())?)?;
        String::from_utf8(key)
            .map(SecretString::from)
            .map_err(|_| GnupgError::Failed("the exported key is not text".to_owned()))
    }

    /// Adds a public or secret key to the keyring.
    ///
    /// # Errors
    /// Fails when GnuPG rejects the key, as version 2.4 does with every
    /// post-quantum key.
    pub fn import(&self, key: &[u8]) -> Result<(), GnupgError> {
        if let Some(home) = &self.home {
            km_platform::fs::create_private_dir(home)?;
        }
        self.gpg(|| self.command(&["--import"]), key).map(drop)
    }
}

/// GnuPG succeeds with no output when it does not have the key.
fn found(key: Vec<u8>) -> Result<Vec<u8>, GnupgError> {
    if key.is_empty() {
        Err(GnupgError::Failed("there is no such key".to_owned()))
    } else {
        Ok(key)
    }
}

/// Reads the format described in the file `DETAILS` of GnuPG.
fn parse_listing(text: &str) -> Vec<GnupgKey> {
    let mut keys: Vec<GnupgKey> = Vec::new();
    for line in text.lines() {
        let fields: Vec<_> = line.split(':').collect();
        let field = |index: usize| fields.get(index).copied().unwrap_or_default();
        if field(0) == "pub" {
            keys.push(GnupgKey {
                fingerprint: String::new(),
                user_ids: Vec::new(),
                secret: field(14) == "+",
                unusable: matches!(field(1), "r" | "e" | "i" | "d" | "n"),
                owner_judged: matches!(field(8), "n" | "m" | "f" | "u"),
            });
        }
        let Some(key) = keys.last_mut() else { continue };
        match field(0) {
            // Subkeys have such a line too; the first one is the primary key's.
            "fpr" if key.fingerprint.is_empty() => field(9).clone_into(&mut key.fingerprint),
            "uid" if field(1) != "r" => key.user_ids.push(unescape(field(9))),
            _ => {}
        }
    }
    keys.retain(|key| !key.fingerprint.is_empty());
    keys
}

/// Resolves the `%3a` notation that `gpgconf` uses in paths.
fn unescape_path(text: &str) -> String {
    let mut parts = text.split('%');
    let mut plain = parts.next().unwrap_or_default().as_bytes().to_vec();
    for part in parts {
        let byte = part.get(..2).map(|hex| u8::from_str_radix(hex, 16));
        match (byte, part.get(2..)) {
            (Some(Ok(byte)), Some(rest)) => {
                plain.push(byte);
                plain.extend_from_slice(rest.as_bytes());
            }
            _ => plain.extend_from_slice(&[b"%", part.as_bytes()].concat()),
        }
    }
    String::from_utf8_lossy(&plain).into_owned()
}

/// Resolves the `\x3a` notation that GnuPG uses for special characters.
fn unescape(text: &str) -> String {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("\\x") {
        bytes.extend_from_slice(&rest.as_bytes()[..start]);
        let code = rest.get(start + 2..start + 4);
        if let Some(byte) = code.and_then(|code| u8::from_str_radix(code, 16).ok()) {
            bytes.push(byte);
            rest = &rest[start + 4..];
        } else {
            bytes.extend_from_slice(b"\\x");
            rest = &rest[start + 2..];
        }
    }
    bytes.extend_from_slice(rest.as_bytes());
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_of_gpgconf_are_resolved() {
        assert_eq!(unescape_path("/a%3ab%25/%zz/ä%"), "/a:b%/%zz/ä%");
    }

    #[test]
    fn listing_keeps_the_primary_fingerprint_and_the_names() {
        let text = "tru::1:1:0:3:1:5\n\
                    pub:u:255:22:AAAA:1:::u:::scESC:::+::ed25519:::0:\n\
                    fpr:::::::::1111:\n\
                    uid:u::::1::X::Me\\x3a me <me@example.org>::::::::::0:\n\
                    sub:u:255:18:BBBB:1::::::e:::+::cv25519::\n\
                    fpr:::::::::2222:\n\
                    pub:r:255:22:CCCC:1:::-:::sc::::::ed25519:::0:\n\
                    fpr:::::::::3333:\n";
        let keys = parse_listing(text);
        assert_eq!(
            keys,
            [
                GnupgKey {
                    fingerprint: "1111".to_owned(),
                    user_ids: vec!["Me: me <me@example.org>".to_owned()],
                    secret: true,
                    unusable: false,
                    owner_judged: true,
                },
                GnupgKey {
                    fingerprint: "3333".to_owned(),
                    user_ids: vec![],
                    secret: false,
                    unusable: true,
                    owner_judged: false,
                },
            ]
        );
    }

    #[test]
    fn unescape_leaves_incomplete_codes_alone() {
        assert_eq!(unescape("a\\x3"), "a\\x3");
        assert_eq!(unescape("\\xc3\\xa9"), "é");
    }
}
