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
}

/// The GnuPG installation of the user.
#[derive(Debug, Clone, Default)]
pub struct Gnupg {
    home: Option<PathBuf>,
}

impl Gnupg {
    /// Uses the given directory, or the user's own when it is `None`.
    pub const fn new(home: Option<PathBuf>) -> Self {
        Self { home }
    }

    fn command(&self) -> Command {
        let mut command = background_command("gpg");
        command.args(["--batch", "--no-tty", "--quiet"]);
        if let Some(home) = &self.home {
            command.arg("--homedir").arg(home);
        }
        command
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
        let mut command = self.command();
        command.args(["--with-colons", "--with-secret", "--list-keys"]);
        Ok(parse_listing(&String::from_utf8_lossy(&Self::run(
            command, b"",
        )?)))
    }

    /// Copies a public key out of the keyring.
    ///
    /// # Errors
    /// Fails when GnuPG does not have the key.
    pub fn export_public(&self, fingerprint: &str) -> Result<Vec<u8>, GnupgError> {
        let mut command = self.command();
        command.args(["--export", "--", fingerprint]);
        found(Self::run(command, b"")?)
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
        let mut command = self.command();
        // Otherwise GnuPG would open a window of its own.
        command.args(["--pinentry-mode", "loopback", "--passphrase-fd", "0"]);
        command.args(["--armor", "--export-secret-keys", "--", fingerprint]);
        let passphrase = passphrase.map_or("", ExposeSecret::expose_secret);
        let mut input = zeroize::Zeroizing::new(String::with_capacity(passphrase.len() + 1));
        input.push_str(passphrase);
        input.push('\n');
        let key = found(Self::run(command, input.as_bytes())?)?;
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
        let mut command = self.command();
        command.arg("--import");
        Self::run(command, key).map(drop)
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
            });
        }
        let Some(key) = keys.last_mut() else { continue };
        match field(0) {
            // Subkeys have such a line too; the first one is the primary key's.
            "fpr" if key.fingerprint.is_empty() => key.fingerprint = field(9).to_owned(),
            "uid" if field(1) != "r" => key.user_ids.push(unescape(field(9))),
            _ => {}
        }
    }
    keys.retain(|key| !key.fingerprint.is_empty());
    keys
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
                },
                GnupgKey {
                    fingerprint: "3333".to_owned(),
                    user_ids: vec![],
                    secret: false,
                    unusable: true,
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
