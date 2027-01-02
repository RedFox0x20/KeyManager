//! SSH keys on FIDO2 security keys.
//!
//! OpenSSH does all the work with the device. This module only starts
//! `ssh-keygen` and stores what it makes. Such keys are not post-quantum.

use km_platform::command::{Input, Logged as _};
use km_platform::fs::{Existing, WriteError, write_private};
use km_platform::tools::{background_command, find_program};
use km_ssh::signature::is_signature;
use km_ssh::store::{KeyEntry, KeyStore, StoreError};
use secrecy::SecretString;
use ssh_key::{HashAlg, LineEnding, PrivateKey};
use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use tempfile::TempDir;

/// Set for the program that asks for the PIN, so that it knows its role.
pub const ASKPASS_MARKER: &str = "KEYMANAGER_ASKPASS";

/// What to do when OpenSSH does not know security keys.
#[cfg(target_os = "macos")]
const HELP: &str = "The OpenSSH that comes with macOS cannot use them; install another one with \
     `brew install openssh`.";
#[cfg(not(target_os = "macos"))]
const HELP: &str = "Install OpenSSH 8.2 or newer that was built with FIDO2 support.";

/// Work with a security key failed.
#[derive(Debug, thiserror::Error)]
pub enum FidoError {
    /// `ssh-keygen` is not there.
    #[error("OpenSSH is not installed, and security keys need its `ssh-keygen`")]
    NotInstalled,
    /// This OpenSSH was built without support.
    #[error("the installed OpenSSH cannot use security keys. {HELP}")]
    Unsupported,
    /// Old security keys know fewer algorithms and options.
    #[error(
        "the security key does not support this; try ECDSA, or fewer options such as storing the \
         key on it"
    )]
    DeviceTooOld,
    /// Nothing is plugged in.
    #[error("no security key was found; plug it in and try again")]
    NoDevice,
    /// The PIN was wrong, missing, or the user cancelled.
    #[error("the PIN is wrong or was not entered; a security key blocks itself after 8 wrong PINs")]
    WrongPin,
    /// The security key holds another key for the same purpose.
    #[error(
        "the security key already holds a key with this application and user; choose another \
         user name"
    )]
    AlreadyResident,
    /// The security key holds no SSH keys.
    #[error("there are no SSH keys stored on this security key")]
    NothingStored,
    /// OpenSSH accepts only its own kind of application names.
    #[error("the application must start with `ssh:` and have no spaces")]
    InvalidApplication,
    /// The user name cannot be stored.
    #[error("the user name for the security key has 1 to 31 printable characters")]
    InvalidUser,
    /// Something else went wrong.
    #[error("ssh-keygen failed: {0}")]
    Failed(String),
    /// The key could not be stored.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The key is damaged.
    #[error("cannot read the new key: {0}")]
    Key(#[from] ssh_key::Error),
    /// A temporary file could not be written.
    #[error(transparent)]
    Write(#[from] WriteError),
    /// A temporary file or the program could not be used.
    #[error("cannot run ssh-keygen: {0}")]
    Io(#[from] io::Error),
}

/// How the user is asked for the PIN and a touch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prompts {
    /// `ssh-keygen` uses the terminal itself.
    Terminal,
    /// This program shows a window. It gets the question as its argument and
    /// prints the answer.
    Window(PathBuf),
}

/// Algorithms for security keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FidoAlgorithm {
    /// Known by most security keys since about 2020.
    #[default]
    Ed25519,
    /// Known by all of them.
    Ecdsa,
}

/// A key to be made with a security key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewFidoKey {
    /// File name.
    pub name: String,
    /// Comment in the public key.
    pub comment: String,
    /// The algorithm.
    pub algorithm: FidoAlgorithm,
    /// What the key is for. OpenSSH uses `ssh:` when there is none.
    pub application: Option<String>,
    /// Tells several stored keys apart.
    pub user: Option<String>,
    /// Store it on the device, so that other computers can load it.
    pub resident: bool,
    /// Ask for the PIN each time.
    pub verify_required: bool,
    /// Need a touch each time. Servers refuse keys without it by default.
    pub touch_required: bool,
}

impl NewFidoKey {
    /// Checks the names before anybody is asked for a touch.
    ///
    /// # Errors
    /// Fails when OpenSSH would refuse the application or user.
    pub fn check(&self) -> Result<(), FidoError> {
        let printable = |text: &str| text.chars().all(|c| !c.is_control());
        if let Some(application) = &self.application {
            let unusable = |c: char| c.is_control() || c.is_whitespace();
            if !application.starts_with("ssh:") || application.contains(unusable) {
                return Err(FidoError::InvalidApplication);
            }
        }
        match &self.user {
            Some(user) if user.is_empty() || user.len() > 31 || !printable(user) => {
                Err(FidoError::InvalidUser)
            }
            _ => Ok(()),
        }
    }

    fn arguments(&self, file: &Path) -> Vec<OsString> {
        let kind = match self.algorithm {
            FidoAlgorithm::Ed25519 => "ed25519-sk",
            FidoAlgorithm::Ecdsa => "ecdsa-sk",
        };
        // The passphrase follows later, so that it does not appear here.
        let mut arguments: Vec<OsString> = ["-q", "-t", kind, "-N", "", "-C", &self.comment, "-f"]
            .map(OsString::from)
            .into();
        arguments.push(file.into());
        let mut options = Vec::new();
        options.extend(self.resident.then(|| "resident".to_owned()));
        options.extend(self.verify_required.then(|| "verify-required".to_owned()));
        options.extend((!self.touch_required).then(|| "no-touch-required".to_owned()));
        options.extend(self.application.iter().map(|a| format!("application={a}")));
        options.extend(self.user.iter().map(|user| format!("user={user}")));
        for option in options {
            arguments.extend(["-O".into(), option.into()]);
        }
        arguments
    }
}

/// A key that was loaded from a security key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loaded {
    /// The key as it is stored now.
    pub key: KeyEntry,
    /// Whether it was not here before.
    pub new: bool,
}

/// What became of the keys on a security key.
#[derive(Debug, Default)]
pub struct LoadedKeys {
    /// The keys that are here now.
    pub keys: Vec<Loaded>,
    /// Why others are missing.
    pub error: Option<FidoError>,
}

/// Whether a private key works only together with a security key.
#[must_use]
pub fn is_security_key(key: &PrivateKey) -> bool {
    use ssh_key::Algorithm;
    matches!(
        key.algorithm(),
        Algorithm::SkEd25519 | Algorithm::SkEcdsaSha2NistP256
    )
}

/// Runs `ssh-keygen` for work with a security key.
#[derive(Debug, Clone)]
pub struct SecurityKeys {
    prompts: Prompts,
    program: OsString,
    environment: Vec<(OsString, OsString)>,
}

fn explain(message: &str) -> FidoError {
    let has = |parts: &[&str]| parts.iter().any(|part| message.contains(part));
    if has(&[
        "SecurityKeyProvider",
        "unknown key type",
        "without provider",
        "security key support",
    ]) {
        FidoError::Unsupported
    } else if has(&["requested feature not supported"]) {
        FidoError::DeviceTooOld
    } else if has(&["device not found"]) {
        FidoError::NoDevice
    } else if has(&[
        "incorrect PIN",
        "Too many incorrect PINs",
        "incorrect passphrase",
    ]) {
        FidoError::WrongPin
    } else if has(&["Overwrite key in token"]) {
        FidoError::AlreadyResident
    } else {
        let lines: Vec<_> = message.lines().map(str::trim).collect();
        let last = lines.iter().rev().find(|line| !line.is_empty());
        FidoError::Failed(last.map_or("no reason was given", |line| line).to_owned())
    }
}

impl SecurityKeys {
    /// Uses the `ssh-keygen` of the system.
    ///
    /// # Errors
    /// Fails when there is none.
    pub fn new(prompts: Prompts) -> Result<Self, FidoError> {
        let program = find_program("ssh-keygen").ok_or(FidoError::NotInstalled)?;
        Ok(Self {
            prompts,
            program: program.into(),
            environment: Vec::new(),
        })
    }

    /// Sets an environment variable for `ssh-keygen`, such as `SSH_SK_PROVIDER`.
    #[must_use]
    pub fn env(mut self, name: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> Self {
        let pair = (name.as_ref().to_owned(), value.as_ref().to_owned());
        self.environment.push(pair);
        self
    }

    fn command(&self, directory: &Path) -> Command {
        let mut command = background_command(&self.program);
        command.current_dir(directory);
        match &self.prompts {
            Prompts::Terminal => {
                command
                    .env("SSH_ASKPASS_REQUIRE", "never")
                    // Otherwise a window could ask for the touch.
                    .env("SSH_ASKPASS", "")
                    .stderr(Stdio::inherit());
            }
            Prompts::Window(program) => {
                command
                    .env("SSH_ASKPASS_REQUIRE", "force")
                    .env("SSH_ASKPASS", program)
                    .env(ASKPASS_MARKER, "1")
                    .stderr(Stdio::piped());
            }
        }
        let environment = self.environment.iter();
        command.envs(environment.map(|(name, value)| (name, value)));
        command
    }

    /// Runs a command that may ask questions, and whose output is for the user.
    fn run(&self, directory: &Path, arguments: &[OsString]) -> Result<(), FidoError> {
        let mut command = self.command(directory);
        command.args(arguments);
        match self.prompts {
            // The normal output belongs to the result of our own program.
            Prompts::Terminal => command.stdin(Stdio::inherit()).stdout(io::stderr()),
            Prompts::Window(_) => command.stdin(Stdio::null()).stdout(Stdio::piped()),
        };
        self.finish(command.logged().spawn()?).map(drop)
    }

    fn finish(&self, child: Child) -> Result<Output, FidoError> {
        let output = child.wait_with_output()?;
        if output.status.success() {
            return Ok(output);
        }
        if self.prompts == Prompts::Terminal {
            let hint = format!("see its message above. If it mentions a provider: {HELP}");
            return Err(FidoError::Failed(hint));
        }
        // A question that nobody can answer goes to the normal output.
        let text = [output.stderr, output.stdout].concat();
        Err(explain(&String::from_utf8_lossy(&text)))
    }

    /// Lets the security key make a key, and stores it.
    ///
    /// The file is only a handle that works together with the device. A
    /// passphrase protects it further.
    ///
    /// # Errors
    /// Fails when the name is taken, no security key is there, or the user does
    /// not enter the PIN or touch it.
    pub fn create(
        &self,
        store: &KeyStore,
        new: &NewFidoKey,
        passphrase: Option<&SecretString>,
    ) -> Result<KeyEntry, FidoError> {
        new.check()?;
        store.check_new(&new.name)?;
        let directory = private_directory()?;
        let file = directory.path().join("key");
        self.run(directory.path(), &new.arguments(&file))?;
        let key = PrivateKey::from_openssh(std::fs::read(&file)?)?;
        Ok(store.add(&new.name, key, &new.comment, passphrase)?)
    }

    /// Loads the keys that are stored on a security key. The new files get the
    /// passphrase. A key that cannot be stored does not stop the others.
    ///
    /// # Errors
    /// Fails when no security key is there, it holds no keys, or the PIN is
    /// wrong.
    pub fn load(
        &self,
        store: &KeyStore,
        passphrase: Option<&SecretString>,
    ) -> Result<LoadedKeys, FidoError> {
        let directory = private_directory()?;
        self.run(
            directory.path(),
            &["-q", "-K", "-N", ""].map(OsString::from),
        )?;
        let mut files: Vec<_> = std::fs::read_dir(directory.path())?
            .filter_map(|entry| Some(entry.ok()?.path()))
            .filter(|path| path.extension().is_none_or(|end| end != "pub"))
            .collect();
        files.sort();
        if files.is_empty() {
            return Err(FidoError::NothingStored);
        }
        Ok(store_all(store, &files, passphrase))
    }

    /// Signs data in the format of `ssh-keygen -Y`.
    ///
    /// # Errors
    /// Fails when the security key is missing or the user does not touch it.
    pub fn sign(
        &self,
        key: &PrivateKey,
        namespace: &str,
        mut data: impl Read,
    ) -> Result<String, FidoError> {
        let directory = private_directory()?;
        let file = directory.path().join("key");
        let text = key.to_openssh(LineEnding::LF)?;
        write_private(&file, text.as_bytes(), Existing::Keep)?;
        let mut child = self
            .command(directory.path())
            .args(["-Y", "sign", "-n", namespace, "-f"])
            .arg(&file)
            .stdout(Stdio::piped())
            .logged()
            .input(Input::Data)
            .spawn()?;
        // It reads everything before it writes anything.
        let copied = match child.stdin.take() {
            Some(mut stdin) => io::copy(&mut data, &mut stdin).and_then(|_| stdin.flush()),
            None => Ok(()),
        };
        let output = self.finish(child)?;
        // If it stopped early, its own message says more than a broken pipe.
        copied?;
        let signature = String::from_utf8_lossy(&output.stdout).into_owned();
        if is_signature(signature.as_bytes()) {
            Ok(signature)
        } else {
            Err(FidoError::Failed("it made no signature".to_owned()))
        }
    }
}

/// Only the user can look into it, and it disappears afterwards.
fn private_directory() -> io::Result<TempDir> {
    km_platform::fs::private_temp_dir("keymanager-")
}

/// Turns the file name from `ssh-keygen` into one that is allowed here.
fn file_name(file: &Path) -> String {
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._-@+".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn store_all(store: &KeyStore, files: &[PathBuf], passphrase: Option<&SecretString>) -> LoadedKeys {
    let mut loaded = LoadedKeys::default();
    for file in files {
        match store_loaded(store, file, passphrase) {
            Ok(key) => loaded.keys.push(key),
            Err(error) => loaded.error = loaded.error.or(Some(error)),
        }
    }
    loaded
}

fn store_loaded(
    store: &KeyStore,
    file: &Path,
    passphrase: Option<&SecretString>,
) -> Result<Loaded, FidoError> {
    let key = PrivateKey::from_openssh(std::fs::read(file)?)?;
    let fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();
    let same = |entry: &KeyEntry| {
        entry.fingerprint == fingerprint && entry.private != km_ssh::store::PrivatePart::Missing
    };
    if let Some(key) = store.list()?.into_iter().find(same) {
        return Ok(Loaded { key, new: false });
    }
    let base = file_name(file);
    let names = std::iter::once(base.clone()).chain((2..100).map(|n| format!("{base}_{n}")));
    let name = names
        .into_iter()
        .find(|name| store.check_new(name).is_ok())
        // The error says what is wrong with the name.
        .unwrap_or(base);
    let comment = key.comment().to_string();
    let key = store.add(&name, key, &comment, passphrase)?;
    Ok(Loaded { key, new: true })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_that_cannot_be_stored_does_not_stop_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let from = KeyStore::new(dir.path().join("from"));
        let algorithm = km_core::algorithm::SshAlgorithm::Ed25519;
        let good = from.generate("good", algorithm, "", None).unwrap();
        let bad = dir.path().join("bad");
        std::fs::write(&bad, "no key").unwrap();
        let store = KeyStore::new(dir.path().join("ssh"));
        let loaded = store_all(&store, &[bad, good.path], None);
        assert_eq!(loaded.keys.len(), 1);
        assert_eq!(loaded.keys[0].key.fingerprint, good.fingerprint);
        assert!(loaded.error.is_some());
    }

    /// Whatever the defaults of the user allow, the handle of a key is in there.
    #[cfg(unix)]
    #[test]
    fn nobody_else_can_look_into_the_working_folder() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let (program, seen) = (dir.path().join("ssh-keygen"), dir.path().join("seen"));
        let script = format!("#!/bin/sh\nls -ld . > '{}'\nexit 1\n", seen.display());
        std::fs::write(&program, script).unwrap();
        std::fs::set_permissions(&program, PermissionsExt::from_mode(0o700)).unwrap();
        let keys = SecurityKeys {
            prompts: Prompts::Window("askpass".into()),
            program: program.into(),
            environment: Vec::new(),
        };
        let store = KeyStore::new(dir.path().join("ssh"));
        assert!(keys.load(&store, None).is_err());
        let seen = std::fs::read_to_string(seen).unwrap();
        assert!(seen.starts_with("drwx------"), "{seen}");
    }

    #[test]
    fn messages_of_openssh_are_explained() {
        let cases = [
            ("No FIDO SecurityKeyProvider specified", "Unsupported"),
            ("unknown key type ed25519-sk", "Unsupported"),
            ("Key enrollment failed: device not found", "NoDevice"),
            ("PIN incorrect\nToo many incorrect PINs", "WrongPin"),
            ("something else", "Failed(\"something else\")"),
        ];
        for (message, expected) in cases {
            assert_eq!(format!("{:?}", explain(message)), expected);
        }
    }

    #[test]
    fn unusable_application_is_refused_before_the_device_is_asked() {
        let new = NewFidoKey {
            name: "key".to_owned(),
            comment: String::new(),
            algorithm: FidoAlgorithm::Ed25519,
            application: Some("web:example".to_owned()),
            user: None,
            resident: false,
            verify_required: false,
            touch_required: true,
        };
        assert!(matches!(new.check(), Err(FidoError::InvalidApplication)));
    }
}
