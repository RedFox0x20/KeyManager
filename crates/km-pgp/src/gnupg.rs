//! Exchanging keys with GnuPG through its own program.

mod work;

pub use work::{Belief, Form, Judged};

use crate::info::outdated;
use crate::key::KeyError;
use crate::store::{is_key_id, key_digits};
use km_core::outdated::Outdated;
use km_platform::command::{Input, Logged as _, Purpose};
use km_platform::tools::{background_command, find_program};
use secrecy::SecretString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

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
    /// The passphrase in GnuPG is missing or wrong.
    #[error(transparent)]
    Key(#[from] KeyError),
    /// The settings of GnuPG ask for it.
    #[error(
        "GnuPG signed with a hash algorithm that is no longer secure, so the signature was \
         discarded; remove `digest-algo` from its settings"
    )]
    BrokenHash,
}

impl GnupgError {
    fn from_start(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::NotFound => Self::NotInstalled,
            _ => error.into(),
        }
    }
}

/// The primary key or a subkey in the keyring.
#[derive(Debug, Clone, PartialEq, Eq)]
// A key can have any combination of these, so there is no state that a check
// could forget.
#[expect(clippy::struct_excessive_bools, reason = "independent facts")]
pub struct GnupgPart {
    /// Fingerprint in upper case hexadecimal digits.
    pub fingerprint: String,
    /// Number of the algorithm in the OpenPGP standard.
    pub algorithm: u8,
    /// Size of the key.
    pub bits: Option<u32>,
    /// The curve, if the algorithm has one.
    pub curve: Option<String>,
    /// The name of the file with the secret.
    keygrip: String,
    /// Whether GnuPG has the secret, or knows the card that has it. Only
    /// [`Gnupg::own_keys`] finds this out.
    pub secret: bool,
    /// Whether the part makes signatures.
    pub signs: bool,
    /// Whether messages can be encrypted to it.
    pub encrypts: bool,
    /// Whether GnuPG considers the part revoked, expired or invalid.
    pub unusable: bool,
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
    /// The primary key, and then the subkeys.
    pub parts: Vec<GnupgPart>,
}

impl GnupgKey {
    /// The main name on the key.
    #[must_use]
    pub fn name(&self) -> &str {
        self.user_ids.first().map_or("(no name)", |name| name)
    }

    /// Whether the key can sign now.
    #[must_use]
    pub fn can_sign(&self) -> bool {
        let mut parts = self.parts.iter();
        !self.unusable && parts.any(|part| part.signs && part.secret && !part.unusable)
    }

    /// Whether the key opens messages for this key ID. Old messages stay readable
    /// after a key has expired.
    #[must_use]
    pub fn opens(&self, id: &str) -> bool {
        let mut parts = self.parts.iter();
        parts.any(|part| part.secret && is_key_id(&part.fingerprint, id))
    }

    /// Whether a fingerprint, a key ID or a part of the name means this key.
    #[must_use]
    pub fn matches(&self, query: &str) -> bool {
        if let Some(digits) = key_digits(query) {
            let mut parts = self.parts.iter();
            return parts.any(|part| is_key_id(&part.fingerprint, &digits));
        }
        let query = query.trim().to_lowercase();
        let mut names = self.user_ids.iter();
        !query.is_empty() && names.any(|name| name.to_lowercase().contains(&query))
    }

    /// What is outdated about the parts that are in use.
    #[must_use]
    pub fn outdated(&self) -> Vec<Outdated> {
        let parts = self.parts.iter().filter(|part| !part.unusable);
        let found = parts.filter_map(|p| outdated(p.algorithm, p.bits, p.curve.as_deref()));
        crate::info::distinct(found)
    }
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
    fn gpg(
        &self,
        purpose: Purpose,
        command: impl Fn() -> Command,
        input: &[u8],
    ) -> Result<Vec<u8>, GnupgError> {
        let result = Self::run(purpose, command(), input);
        // GnuPG may have made this setting just now, in a new directory.
        if result.is_err() && self.without_agent && self.uses_key_service() {
            Self::run(Purpose::Action, self.gpgconf(&["--launch", "keyboxd"]), b"")?;
            return Self::run(purpose, command(), input);
        }
        result
    }

    /// Where GnuPG keeps its files. They need not exist.
    fn directory(&self) -> Result<PathBuf, GnupgError> {
        if let Some(home) = &self.home {
            return Ok(home.clone());
        }
        let home = self.configuration(&["--list-dirs", "homedir"])?;
        Ok(PathBuf::from(unescape_percent(home.trim_end())))
    }

    fn uses_key_service(&self) -> bool {
        let settings = self
            .directory()
            .ok()
            .map(|home| std::fs::read_to_string(home.join("common.conf")));
        settings.is_some_and(|text| {
            text.is_ok_and(|text| text.lines().any(|line| line.trim() == "use-keyboxd"))
        })
    }

    fn gpgconf(&self, arguments: &[&str]) -> Command {
        let mut command = background_command("gpgconf");
        if let Some(home) = &self.home {
            command.arg("--homedir").arg(home);
        }
        command.args(arguments);
        command
    }

    /// Asks where something is.
    fn configuration(&self, arguments: &[&str]) -> Result<String, GnupgError> {
        let answer = Self::run(Purpose::Discovery, self.gpgconf(arguments), b"")?;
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
            Some(PathBuf::from(unescape_percent(line.nth(field)?)))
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
        self.gpg(
            Purpose::Action,
            command,
            format!("{fingerprint}:6:\n").as_bytes(),
        )
        .map(drop)
    }

    fn run(purpose: Purpose, mut command: Command, input: &[u8]) -> Result<Vec<u8>, GnupgError> {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .logged()
            .purpose(purpose)
            .input(Input::of(input))
            .spawn()
            .map_err(GnupgError::from_start)?;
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
        Err(GnupgError::Failed(for_people(&output.stderr)))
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
        let listing = self.gpg(Purpose::Discovery, command, b"")?;
        Ok(parse_listing(&String::from_utf8_lossy(&listing)))
    }

    /// Lists the keys whose secret GnuPG has at least in part. Starts no agent, and
    /// creates nothing if the user never used GnuPG.
    ///
    /// # Errors
    /// Fails when GnuPG is missing or reports an error.
    pub fn own_keys(&self) -> Result<Vec<GnupgKey>, GnupgError> {
        let folder = self.directory()?.join("private-keys-v1.d");
        if !folder.is_dir() {
            return Ok(Vec::new());
        }
        let quiet = self.clone().without_agent();
        let command = || quiet.command(&["--with-colons", "--with-keygrip", "--list-keys"]);
        let listing = quiet.gpg(Purpose::Discovery, command, b"")?;
        let mut keys = parse_listing(&String::from_utf8_lossy(&listing));
        for key in &mut keys {
            for part in &mut key.parts {
                part.secret = folder.join(format!("{}.key", part.keygrip)).is_file();
                key.secret |= part.secret;
            }
        }
        keys.retain(|key| key.secret);
        Ok(keys)
    }

    /// Whether the user has GnuPG and has used it.
    #[must_use]
    pub fn is_in_use(&self) -> bool {
        find_program("gpg").is_some() && self.directory().is_ok_and(|home| home.is_dir())
    }

    /// Copies a public key out of the keyring.
    ///
    /// # Errors
    /// Fails when GnuPG does not have the key.
    pub fn export_public(&self, fingerprint: &str) -> Result<Vec<u8>, GnupgError> {
        let command = || self.command(&["--export", "--", fingerprint]);
        found(self.gpg(Purpose::Discovery, command, b"")?)
    }

    /// Looks for a secret key before the user is asked for its passphrase.
    ///
    /// # Errors
    /// Fails when GnuPG does not have the secret key.
    pub fn require_secret(&self, key: &str) -> Result<(), GnupgError> {
        let command = || self.command(&["--with-colons", "--list-secret-keys", "--", key]);
        match self.gpg(Purpose::Discovery, command, b"") {
            Ok(listing) if !listing.is_empty() => Ok(()),
            Ok(_) | Err(GnupgError::Failed(_)) => {
                // Another fault also keeps GnuPG from listing the others.
                self.list()?;
                Err(GnupgError::Failed("there is no such secret key".to_owned()))
            }
            Err(error) => Err(error),
        }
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
        // Without one, GnuPG would open a window of its own.
        let empty = SecretString::default();
        let mut key = Zeroizing::new(Vec::new());
        self.write_secret(fingerprint, passphrase.unwrap_or(&empty), &mut *key)?;
        if key.is_empty() {
            return Err(no_such_key());
        }
        let text = std::str::from_utf8(&key);
        text.map(SecretString::from)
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
        self.gpg(Purpose::Action, || self.command(&["--import"]), key)
            .map(drop)
    }
}

/// The messages of a program in one line.
fn for_people(messages: &[u8]) -> String {
    let messages = String::from_utf8_lossy(messages);
    let lines = messages
        .lines()
        .map(|line| line.trim_start_matches("gpg: ").trim())
        .filter(|line| !line.is_empty());
    // GnuPG says some things twice.
    let mut different: Vec<&str> = Vec::new();
    for line in lines {
        if !different.contains(&line) {
            different.push(line);
        }
    }
    different.join("; ")
}

/// GnuPG succeeds with no output when it does not have the key.
fn found(key: Vec<u8>) -> Result<Vec<u8>, GnupgError> {
    if key.is_empty() {
        Err(no_such_key())
    } else {
        Ok(key)
    }
}

fn no_such_key() -> GnupgError {
    GnupgError::Failed("there is no such key".to_owned())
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
                parts: Vec::new(),
            });
        }
        let Some(key) = keys.last_mut() else { continue };
        if matches!(field(0), "pub" | "sub") {
            // Large letters are about the whole key.
            let has = |use_: char| field(11).contains(use_);
            key.parts.push(GnupgPart {
                fingerprint: String::new(),
                algorithm: field(3).parse().unwrap_or_default(),
                bits: field(2).parse().ok(),
                curve: Some(field(16).to_owned()).filter(|curve| !curve.is_empty()),
                keygrip: String::new(),
                secret: false,
                signs: has('s'),
                encrypts: has('e'),
                unusable: matches!(field(1), "r" | "e" | "i" | "d" | "n"),
            });
        }
        let part = key.parts.last_mut();
        match field(0) {
            // Subkeys have such a line too; the first one is the primary key's.
            "fpr" => {
                if key.fingerprint.is_empty() {
                    field(9).clone_into(&mut key.fingerprint);
                }
                if let Some(part) = part {
                    field(9).clone_into(&mut part.fingerprint);
                }
            }
            "grp" => {
                if let Some(part) = part {
                    field(9).clone_into(&mut part.keygrip);
                }
            }
            "uid" if field(1) != "r" => key.user_ids.push(unescape(field(9))),
            _ => {}
        }
    }
    keys.retain(|key| !key.fingerprint.is_empty());
    keys
}

/// Resolves the `%3a` notation that `gpgconf` uses in paths, and `gpg` in names.
fn unescape_percent(text: &str) -> String {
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
        assert_eq!(unescape_percent("/a%3ab%25/%zz/ä%"), "/a:b%/%zz/ä%");
    }

    #[test]
    fn listing_keeps_the_primary_fingerprint_and_the_names() {
        let text = "tru::1:1:0:3:1:5\n\
                    pub:u:255:22:AAAA:1:::u:::scESC:::+::ed25519:::0:\n\
                    fpr:::::::::1111:\n\
                    grp:::::::::AB12:\n\
                    uid:u::::1::X::Me\\x3a me <me@example.org>::::::::::0:\n\
                    sub:e:255:18:BBBB:1::::::e:::+::cv25519::\n\
                    fpr:::::::::2222:\n\
                    pub:r:1024:17:CCCC:1:::-:::sc:::::::::0:\n\
                    fpr:::::::::3333:\n";
        let keys = parse_listing(text);
        let [mine, other] = &keys[..] else {
            panic!("{keys:?}")
        };
        assert_eq!((&*mine.fingerprint, &*other.fingerprint), ("1111", "3333"));
        assert_eq!(mine.user_ids, ["Me: me <me@example.org>"]);
        assert_eq!(
            [mine.secret, mine.unusable, mine.owner_judged],
            [true, false, true]
        );
        assert_eq!(
            [other.secret, other.unusable, other.owner_judged],
            [false, true, false]
        );
        let [primary, subkey] = &mine.parts[..] else {
            panic!("{mine:?}")
        };
        assert_eq!((&*primary.fingerprint, &*primary.keygrip), ("1111", "AB12"));
        assert_eq!((&*subkey.fingerprint, &*subkey.keygrip), ("2222", ""));
        assert_eq!(
            [primary.signs, primary.encrypts, primary.unusable],
            [true, false, false]
        );
        assert_eq!(
            [subkey.signs, subkey.encrypts, subkey.unusable],
            [false, true, true]
        );
        assert_eq!(subkey.curve.as_deref(), Some("cv25519"));
        assert_eq!(
            (other.parts[0].algorithm, other.parts[0].bits),
            (17, Some(1024))
        );
    }

    #[test]
    fn unescape_leaves_incomplete_codes_alone() {
        assert_eq!(unescape("a\\x3"), "a\\x3");
        assert_eq!(unescape("\\xc3\\xa9"), "é");
    }
}
