//! Replaces an SSH key by a new one without losing access anywhere.
//!
//! The old key is removed from a server only after a login there with nothing
//! but the new key. Progress is kept in a file without secrets, so the work
//! can continue later.

use crate::agent_client::{self, AgentError};
use crate::authority::certificate_path;
use crate::authorized_keys::blob;
use crate::config::{Document, EditError, Scope};
use crate::login::{Login, path_option, try_login};
use crate::server::Listed;
use crate::session::{
    Asking, Client, Outcome, SessionError, TestReport, effective_settings, is_complete,
};
use crate::store::{KeyEntry, StoreError, check_existing_name};
use km_core::stored::{self, StoredError};
use km_platform::command::{Logged as _, Script};
use km_platform::fs::{Existing, WriteError, create_private_dir, private_temp_dir, write_private};
use km_platform::tools::background_command;
use serde::de::Error as _;
use serde::{Deserialize, Serialize};
use ssh_key::{HashAlg, PrivateKey, PublicKey};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

/// Version of the file with the progress.
const VERSION: u32 = 1;
/// Folder next to the keys for those that are no longer used.
const RETIRED: &str = "retired";
/// How long to wait for `ssh-agent`.
const AGENT_START: Duration = Duration::from_secs(5);

/// Exit code of the script below when the new key is not in the file.
const NEW_KEY_MISSING: i32 = 3;
const OLD_KEY_IS_AUTHORITY: i32 = 6;
/// Removes the key on the first line of standard input from the account's
/// authorized keys, if the one on the second line is there.
const REMOVE_KEY: Script = km_platform::script!("remove-key.sh");

/// A step of a rotation failed.
#[derive(Debug, thiserror::Error)]
pub enum RotationError {
    /// Nothing was started for this key.
    #[error("no replacement of `{0}` is in progress")]
    NotFound(String),
    /// Both names lead to the same key.
    #[error("the old and the new key are the same")]
    SameKey,
    /// The key is not the one the rotation was started with.
    #[error("`{0}` is no longer the key that this replacement was started with")]
    KeyChanged(String),
    /// The file with the progress cannot be used.
    #[error("cannot use {path}: {source}")]
    Unreadable {
        /// The file.
        path: PathBuf,
        /// What is wrong with it.
        source: StoredError,
    },
    /// The server does not list the new key, so the old one stays.
    #[error("the new key is not in the authorized keys on the server, so the old one stays there")]
    NewKeyMissing,
    /// Others log in with certificates that the old key signed.
    #[error(
        "the old key is also an authority for certificates (`cert-authority`) in the authorized \
         keys on the server, so nothing was removed there"
    )]
    OldKeyIsAuthority,
    /// The server ran something else than what we sent.
    #[error(
        "the server did not run the command that was sent, perhaps because the key may run only \
         one command, or because the account offers no shell"
    )]
    NoCommand,
    /// The list of keys on the server cannot be used.
    #[error("~/.ssh/authorized_keys on the server cannot be read or changed")]
    ListUnusable,
    /// The old key is not where its restrictions could be read.
    #[error(
        "the old key is not in ~/.ssh/authorized_keys on the server, so its restrictions are \
         unknown"
    )]
    OldKeyMissing,
    /// Another file has the old key too.
    #[error("the old key is in ~/.ssh/authorized_keys2 on the server, which is not supported")]
    SecondList,
    /// A line has a form that we do not know.
    #[error("this line in the authorized keys on the server is not understood: {0}")]
    LineNotUnderstood(String),
    /// The remote command failed.
    #[error("the old key could not be removed: {0}")]
    Remove(String),
    /// The server has further lists.
    #[error("the old key is still in {0} on the server")]
    StillListed(String),
    /// The key is in none of the lists that we know of.
    #[error(
        "the server still accepts the old key, although it is no longer in the lists of keys that \
         we can see there"
    )]
    StillAccepted,
    /// Nobody knows whether the old key is gone.
    #[error("it is not certain that the server no longer accepts the old key: {0}")]
    Unclear(&'static str),
    /// `ssh-agent` does not work.
    #[error("cannot run ssh-agent: {0}")]
    Agent(String),
    /// The key at fault.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The host or OpenSSH is at fault.
    #[error(transparent)]
    Session(#[from] SessionError),
    /// The configuration cannot hold the new name.
    #[error(transparent)]
    Config(#[from] EditError),
    /// A file could not be written.
    #[error(transparent)]
    Write(#[from] WriteError),
    /// A file could not be used.
    #[error("cannot access {path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
}

impl From<AgentError> for RotationError {
    fn from(error: AgentError) -> Self {
        Self::Agent(error.to_string())
    }
}

fn io_error(path: &Path) -> impl FnOnce(io::Error) -> RotationError {
    let path = path.to_owned();
    move |source| RotationError::Io { path, source }
}

/// How far the work on a host is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Step {
    /// Nothing was done yet.
    Waiting,
    /// The new key was sent to the host, but not tried yet.
    Installed,
    /// Logging in with only the new key works.
    Verified,
    /// The old key is gone from the host.
    Finished,
}

/// A host that accepts the old key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Host {
    /// Name in the configuration, or `user@host`.
    pub name: String,
    /// How far the work is.
    pub step: Step,
}

/// The replacement of one key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rotation {
    /// Files without a number count as the first version, see [`stored`].
    #[serde(default)]
    version: u32,
    /// Name of the key to replace.
    pub old: String,
    /// Its public key as one line.
    pub old_public_key: String,
    /// Name of its successor.
    pub new: String,
    /// The public key of the successor as one line.
    pub new_public_key: String,
    /// The hosts to work on.
    pub hosts: Vec<Host>,
    /// Hosts that the user wants to be left alone.
    #[serde(default)]
    skipped: Vec<String>,
}

impl Rotation {
    /// Adds a host that was found, unless the user left it out.
    pub fn add_found(&mut self, name: &str) {
        if self.skipped.iter().all(|skipped| skipped != name) {
            self.add_host(name);
        }
    }

    /// Leaves a host out, also when it is found again.
    pub fn skip_host(&mut self, name: &str) {
        self.hosts.retain(|host| host.name != name);
        if self.skipped.iter().all(|skipped| skipped != name) {
            self.skipped.push(name.to_owned());
        }
    }

    /// Adds a host, unless it is there already.
    pub fn add_host(&mut self, name: &str) {
        self.skipped.retain(|skipped| skipped != name);
        if self.hosts.iter().all(|host| host.name != name) {
            self.hosts.push(Host {
                name: name.to_owned(),
                step: Step::Waiting,
            });
        }
    }

    /// Notes how far the work on a host is.
    pub fn set_step(&mut self, name: &str, step: Step) {
        if let Some(host) = self.hosts.iter_mut().find(|host| host.name == name) {
            host.step = step;
        }
    }

    /// Whether every host works without the old key. Without any host, nobody
    /// knows, so this is false.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        !self.hosts.is_empty() && self.hosts.iter().all(|host| host.step == Step::Finished)
    }

    /// Makes sure that the stored keys still are those from the beginning.
    ///
    /// # Errors
    /// Fails when one of them was replaced. If that is the old one, retiring it
    /// would take away a key that has no successor.
    pub fn check_keys(&self, old: &KeyEntry, new: &KeyEntry) -> Result<(), RotationError> {
        for (key, public_key) in [(old, &self.old_public_key), (new, &self.new_public_key)] {
            if blob(&key.public_key) != blob(public_key) {
                return Err(RotationError::KeyChanged(key.name.clone()));
            }
        }
        Ok(())
    }
}

/// The replacements in progress, one file for each.
#[derive(Debug, Clone)]
pub struct Rotations {
    dir: PathBuf,
}

impl Rotations {
    /// Keeps the files in `dir`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn path(&self, old: &str) -> Result<PathBuf, RotationError> {
        check_existing_name(old)?;
        Ok(self.dir.join(format!("{old}.json")))
    }

    /// Starts to replace a key by another one that exists already.
    ///
    /// # Errors
    /// Fails when both are the same, or the old one is being replaced already.
    pub fn start(&self, old: &KeyEntry, new: &KeyEntry) -> Result<Rotation, RotationError> {
        if blob(&old.public_key) == blob(&new.public_key) {
            return Err(RotationError::SameKey);
        }
        let rotation = Rotation {
            version: VERSION,
            old: old.name.clone(),
            old_public_key: old.public_key.clone(),
            new: new.name.clone(),
            new_public_key: new.public_key.clone(),
            hosts: Vec::new(),
            skipped: Vec::new(),
        };
        self.write(&rotation, Existing::Keep)?;
        Ok(rotation)
    }

    fn write(&self, rotation: &Rotation, existing: Existing) -> Result<(), RotationError> {
        let path = self.path(&rotation.old)?;
        create_private_dir(&self.dir).map_err(io_error(&self.dir))?;
        let text = serde_json::to_vec_pretty(rotation)
            .map_err(io::Error::from)
            .map_err(io_error(&path))?;
        Ok(write_private(&path, &text, existing)?)
    }

    /// Changes what is stored, and returns the result. The window and the command
    /// line may work on the same replacement, so this never writes back something
    /// that was read earlier.
    ///
    /// # Errors
    /// Fails when there is none or the file cannot be written.
    pub fn update(
        &self,
        old: &str,
        change: impl FnOnce(&mut Rotation),
    ) -> Result<Rotation, RotationError> {
        self.get(old)?;
        // Ends when the file is closed.
        let _lock = km_platform::fs::lock(&self.dir.join(".lock")).map_err(io_error(&self.dir))?;
        let mut rotation = self.get(old)?;
        change(&mut rotation);
        self.write(&rotation, Existing::Replace)?;
        Ok(rotation)
    }

    /// Finds the replacement of a key.
    ///
    /// # Errors
    /// Fails when there is none or its file is damaged.
    pub fn get(&self, old: &str) -> Result<Rotation, RotationError> {
        let path = self.path(old)?;
        let text = match std::fs::read(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(RotationError::NotFound(old.to_owned()));
            }
            Err(error) => return Err(io_error(&path)(error)),
        };
        let read = stored::read(&text, stored::VERSION, VERSION);
        read.and_then(|mut rotation: Rotation| {
            if rotation.old != old {
                let text = format!("it is about the key `{}`", rotation.old);
                return Err(serde_json::Error::custom(text).into());
            }
            // Written back in the form of this version.
            rotation.version = VERSION;
            Ok(rotation)
        })
        .map_err(|source| RotationError::Unreadable { path, source })
    }

    /// Lists all replacements, sorted by the name of the old key.
    ///
    /// # Errors
    /// Fails when a file is damaged.
    pub fn list(&self) -> Result<Vec<Rotation>, RotationError> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(io_error(&self.dir)(error)),
        };
        let mut names: Vec<_> = entries
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter_map(|name| name.strip_suffix(".json").map(str::to_owned))
            .filter(|name| check_existing_name(name).is_ok())
            .collect();
        names.sort_unstable();
        names.iter().map(|name| self.get(name)).collect()
    }

    /// Forgets the progress. Both keys stay as they are.
    ///
    /// # Errors
    /// Fails when there is none or the file cannot be removed.
    pub fn forget(&self, old: &str) -> Result<(), RotationError> {
        self.get(old)?;
        let _lock = km_platform::fs::lock(&self.dir.join(".lock")).map_err(io_error(&self.dir))?;
        let path = self.path(old)?;
        std::fs::remove_file(&path).map_err(io_error(&path))
    }
}

/// Replaces `~`, `%d` and `%%` like OpenSSH does.
fn expand(value: &str) -> PathBuf {
    let home = std::env::home_dir().unwrap_or_default();
    let rest = value.strip_prefix("~/").or(value.strip_prefix("%d/"));
    let plain = |text: &str| text.replace("%%", "%");
    rest.map_or_else(
        || PathBuf::from(plain(value)),
        |rest| home.join(plain(rest)),
    )
}

/// A path as the value of `IdentityFile`, where a percent sign would start a
/// placeholder.
#[must_use]
pub fn identity_value(key: &Path) -> String {
    escape(&key.display().to_string())
}

fn escape(text: &str) -> String {
    text.replace('%', "%%")
}

/// The file that a value of `IdentityFile` names, if it does not exist any more.
///
/// Values that depend on the connection are left out. So are keys of which the public
/// file is still there, because an agent or a card can have the private part.
#[must_use]
pub fn missing_key(value: &str) -> Option<PathBuf> {
    let literal = value.replace("%%", "");
    let literal = literal.strip_prefix("%d/").unwrap_or(&literal);
    if value.eq_ignore_ascii_case("none") || literal.contains('%') || literal.contains("${") {
        return None;
    }
    let file = expand(value);
    let mut public = file.clone().into_os_string();
    public.push(".pub");
    // Without permission to look, nobody knows.
    let is_gone = |path: &Path| matches!(path.try_exists(), Ok(false));
    // OpenSSH looks for a relative path in the folder where it is started.
    (file.is_absolute() && is_gone(&file) && is_gone(Path::new(&public))).then_some(file)
}

/// Whether the value of `IdentityFile` stands for this key. It may also name
/// the public file, when an agent has the private key.
pub(crate) fn means_key(value: &str, key: &Path) -> bool {
    let value = value.strip_suffix(".pub").unwrap_or(value);
    let file = expand(value);
    let real = |path: &Path| path.canonicalize().ok();
    file == key || real(&file).is_some_and(|file| Some(file) == real(key))
}

/// For which hosts OpenSSH would use a key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostsWithKey {
    /// Hosts for which it uses the key.
    pub found: Vec<String>,
    /// Hosts for which it gave no answer, each with the reason.
    pub failed: Vec<(String, String)>,
}

/// Finds out for which of the hosts OpenSSH would use a key. This only reads
/// the configuration and connects nowhere.
///
/// # Errors
/// Fails when a name is not usable.
pub fn hosts_with_key(
    client: &Client,
    hosts: &[String],
    key: &Path,
) -> Result<HostsWithKey, RotationError> {
    let mut result = HostsWithKey::default();
    for host in hosts {
        match uses_key(client.arguments(host)?, key) {
            Ok(true) => result.found.push(host.clone()),
            Ok(false) => {}
            Err(reason) => result.failed.push((host.clone(), reason)),
        }
    }
    Ok(result)
}

/// Asks OpenSSH whether it would use a key. The error is for the user.
fn uses_key(arguments: Vec<OsString>, key: &Path) -> Result<bool, String> {
    let text = effective_settings(arguments)?;
    let mut files = text
        .lines()
        .filter_map(|line| line.strip_prefix("identityfile "));
    Ok(files.any(|file| means_key(file.trim(), key)))
}

/// Replaces the old key in a configuration file, in the sections for which
/// `include` is true. Returns how often.
pub(crate) fn replace_key(
    document: &mut Document,
    old: &KeyEntry,
    new_name: &str,
    include: impl Fn(&Scope) -> bool,
) -> Result<usize, RotationError> {
    let count = document.replace_values("IdentityFile", |scope, value| {
        if !include(scope) || !means_key(value, &old.path) {
            return None;
        }
        let (path, ending) = match value.strip_suffix(".pub") {
            Some(path) => (path, ".pub"),
            None => (value, ""),
        };
        // Keeps the way in which the folder was written, unless the value is a
        // link with another name or in another folder.
        let new = old.path.with_file_name(new_name);
        let similar = path.strip_suffix(escape(&old.name).as_str());
        let path = similar
            .map(|folder| format!("{folder}{}", escape(new_name)))
            .filter(|path| means_key(path, &new))
            .unwrap_or_else(|| identity_value(&new));
        Some(format!("{path}{ending}"))
    })?;
    Ok(count)
}

/// An `ssh-agent` of our own that holds one key and ends with this value.
#[derive(Debug)]
struct PrivateAgent {
    process: Child,
    /// Only the owner can open it.
    directory: tempfile::TempDir,
}

impl PrivateAgent {
    fn start(key: &PrivateKey) -> Result<Self, RotationError> {
        let failed = |error: io::Error| RotationError::Agent(error.to_string());
        let directory = private_temp_dir("km-").map_err(failed)?;
        let socket = directory.path().join("agent");
        let process = background_command("ssh-agent")
            .arg("-D")
            .arg("-a")
            .arg(&socket)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .logged()
            .spawn()
            .map_err(failed)?;
        // From here on, dropping the value ends the process.
        let agent = Self { process, directory };
        let deadline = Instant::now() + AGENT_START;
        while !is_listening(&socket) {
            if Instant::now() > deadline {
                return Err(RotationError::Agent("it does not start".to_owned()));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        agent_client::add_to(&socket, key)?;
        Ok(agent)
    }

    fn socket(&self) -> PathBuf {
        self.directory.path().join("agent")
    }
}

impl Drop for PrivateAgent {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// Whether an agent accepts connections at this socket. The file exists a moment before
/// that.
#[cfg(unix)]
fn is_listening(socket: &Path) -> bool {
    std::os::unix::net::UnixStream::connect(socket).is_ok()
}

#[cfg(not(unix))]
fn is_listening(socket: &Path) -> bool {
    socket.exists()
}

/// The new key, ready for logging in with nothing else.
#[derive(Debug)]
pub struct Identity {
    file: PathBuf,
    fingerprint: String,
    agent: Option<PrivateAgent>,
}

/// Result of a login with only one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyTest {
    /// What OpenSSH reported.
    pub report: TestReport,
    /// Whether the login succeeded, and with this key.
    pub works: bool,
}

/// Fingerprint of the last key that a server agreed to. Servers on the way
/// come first.
pub(crate) fn accepted_key(log: &str) -> Option<&str> {
    log.lines()
        .filter_map(|line| line.strip_prefix("debug1: Server accepts key: "))
        .next_back()?
        .split_whitespace()
        .find(|word| word.starts_with("SHA256:"))
}

/// What a server says when a key is offered to it, before anything is signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Accepted,
    Refused,
    /// It never came to that, or the connection broke.
    Unknown,
}

/// Finds the answer to a key in the messages of `ssh -v`. The key and a certificate
/// for it are offered one after the other, with the same fingerprint.
fn answer_to(log: &str, fingerprint: &str) -> Answer {
    // Servers on the way come first.
    let Some(start) = log.rfind("debug1: Remote protocol version ") else {
        return Answer::Unknown;
    };
    // The kind of what was offered last, if it was this key.
    let mut offered = None;
    // Whether each kind was refused.
    let mut refused = BTreeMap::new();
    for line in log[start..].lines() {
        if let Some(offer) = line.strip_prefix("debug1: Offering public key: ") {
            let words: Vec<_> = offer.split_whitespace().collect();
            let position = words.iter().position(|word| *word == fingerprint);
            offered = position.map(|position| words[..position].last().copied());
            if let Some(kind) = offered {
                refused.entry(kind).or_insert(false);
            }
        } else if line.starts_with("debug1: Server accepts key: ") {
            if offered.is_some() {
                return Answer::Accepted;
            }
        } else if line.starts_with("debug1: Authentications that can continue: ")
            && let Some(kind) = offered.take()
        {
            refused.insert(kind, true);
        }
    }
    if !refused.is_empty() && refused.values().all(|refused| *refused) {
        Answer::Refused
    } else {
        Answer::Unknown
    }
}

/// Asks a server whether it accepts a key, without logging in with it. This needs
/// only the public key, so no passphrase and no touch of a security key.
fn offer(
    client: &Client,
    host: &str,
    public_key: &str,
    certificate: Option<&[u8]>,
) -> Result<Answer, RotationError> {
    let Ok(key) = PublicKey::from_openssh(public_key.trim()) else {
        return Ok(Answer::Unknown);
    };
    let folder = private_temp_dir("km-").map_err(SessionError::Start)?;
    let file = folder.path().join("key");
    write_private(
        &file.with_extension("pub"),
        public_key.as_bytes(),
        Existing::Keep,
    )?;
    if let Some(certificate) = certificate {
        write_private(&certificate_path(&file), certificate, Existing::Keep)?;
    }
    let identity = Identity {
        file,
        fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
        agent: None,
    };
    let (_, log) = identity.log_in_alone(client, host)?;
    Ok(answer_to(&log, &identity.fingerprint))
}

/// Whether a server clearly refuses a key. It is only asked, so this needs no passphrase.
/// A server that cannot be asked without questions does not count as one that refuses.
///
/// # Errors
/// Fails when the host name is not usable or OpenSSH cannot be started.
pub fn refuses(client: &Client, host: &str, public_key: &str) -> Result<bool, RotationError> {
    Ok(offer(client, host, public_key, None)? == Answer::Refused)
}

impl Identity {
    /// Prepares a key. `unlocked` is needed when its file has a passphrase; it
    /// goes to an agent that nobody else knows and that ends with this value.
    ///
    /// # Errors
    /// Fails when `ssh-agent` does not work.
    pub fn new(key: &KeyEntry, unlocked: Option<&PrivateKey>) -> Result<Self, RotationError> {
        Ok(Self {
            file: key.path.clone(),
            fingerprint: key.fingerprint.clone(),
            agent: unlocked.map(PrivateAgent::start).transpose()?,
        })
    }

    /// Options with which `ssh` offers this key first and asks no questions.
    fn options(&self) -> Vec<OsString> {
        let agent = self.agent.as_ref().map_or_else(
            || OsString::from("IdentityAgent=none"),
            |agent| path_option("IdentityAgent", &agent.socket()),
        );
        vec![
            path_option("IdentityFile", &self.file),
            agent,
            "IdentitiesOnly=yes".into(),
            "PreferredAuthentications=publickey".into(),
            "BatchMode=yes".into(),
            "ConnectTimeout=10".into(),
        ]
    }

    /// Logs in with this key, and checks that the server accepted no other.
    ///
    /// Runs no command there, since a key that may run only one command would
    /// run that one, with all its effects.
    ///
    /// # Errors
    /// Fails when the host name is not usable or OpenSSH cannot be started.
    pub fn test(&self, client: &Client, host: &str) -> Result<KeyTest, RotationError> {
        let (code, log) = self.log_in_alone(client, host)?;
        let report = TestReport::parse(code, &log);
        // The configuration may name more keys, and those are tried later.
        let own = accepted_key(&log) == Some(self.fingerprint.as_str());
        Ok(KeyTest {
            works: own && report.outcome == Outcome::Success,
            report,
        })
    }

    /// Logs in and out, over a connection of its own. Returns the exit code and
    /// the messages of `ssh`.
    fn log_in_alone(
        &self,
        client: &Client,
        host: &str,
    ) -> Result<(Option<i32>, String), RotationError> {
        let mut command = background_command("ssh");
        command.args(["-T", "-v", "-N"]);
        let more = [
            // An open connection would make every test succeed.
            "ControlMaster=no",
            "ControlPath=none",
            "ClearAllForwardings=yes",
            "RemoteCommand=none",
        ];
        for option in self.options().into_iter().chain(more.map(OsString::from)) {
            command.arg("-o").arg(option);
        }
        command.args(client.arguments(host)?);
        Ok(try_login(&mut command, |_| {}).map_err(SessionError::Start)?)
    }

    /// Opens a connection with this key. The configuration may name more keys,
    /// so test this one before.
    ///
    /// # Errors
    /// Fails when the login fails.
    pub fn log_in(&self, client: &Client, host: &str) -> Result<Login, RotationError> {
        // It asks nothing, because of the options.
        let (place, stop) = (Asking::Terminal, AtomicBool::new(false));
        Ok(Login::with(
            client,
            host,
            &self.options(),
            &place,
            &stop,
            false,
        )?)
    }
}

/// Removes the old key from the account in which somebody logged in.
///
/// # Errors
/// Fails when the new key is not in the list there. The list stays as it is
/// then.
pub fn remove_old_key(login: &Login, rotation: &Rotation) -> Result<(), RotationError> {
    let (old, new) = (&rotation.old_public_key, &rotation.new_public_key);
    let input = format!("{}\n{}\n", blob(old), blob(new));
    let result = login.run(REMOVE_KEY, &input)?;
    check_removal(result.code, &result.output, &result.messages)
}

/// Makes sure that a server no longer accepts the old key, after
/// [`remove_old_key`]. Other lists can have it too, some of which only the server
/// knows, and a line can allow it from another computer than this one. So this looks
/// into all lists that can be found, and offers the key to the server once more.
///
/// # Errors
/// Fails unless both say that the key is gone.
pub fn check_old_key_gone(
    login: &Login,
    client: &Client,
    host: &str,
    rotation: &Rotation,
    old: &KeyEntry,
) -> Result<(), RotationError> {
    let public_key = &rotation.old_public_key;
    let listed = match login.account()? {
        Some(account) => login.listed(&account, public_key)?,
        None => Listed::Unknown,
    };
    if let Listed::In(files) = listed {
        return Err(RotationError::StillListed(files.join(" and ")));
    }
    let certificate = std::fs::read(certificate_path(&old.path)).ok();
    match offer(client, host, public_key, certificate.as_deref())? {
        Answer::Accepted => Err(RotationError::StillAccepted),
        Answer::Unknown => Err(RotationError::Unclear(
            "it gave no clear answer when the key was offered",
        )),
        Answer::Refused if listed == Listed::Unknown => Err(RotationError::Unclear(
            "not all lists of keys there could be read",
        )),
        Answer::Refused => Ok(()),
    }
}

/// Judges the end of [`REMOVE_KEY`]. Something else can end in the same way, but
/// does not print the same.
fn check_removal(code: Option<i32>, output: &str, messages: &str) -> Result<(), RotationError> {
    match code {
        Some(0) if is_complete(output) => Ok(()),
        Some(NEW_KEY_MISSING) => Err(RotationError::NewKeyMissing),
        Some(OLD_KEY_IS_AUTHORITY) if output.contains("keymanager-authority") => {
            Err(RotationError::OldKeyIsAuthority)
        }
        Some(4 | 5 | 255) => Err(RotationError::Remove(if messages.is_empty() {
            "the connection or the change on the server failed".to_owned()
        } else {
            messages.to_owned()
        })),
        _ => Err(RotationError::NoCommand),
    }
}

/// Moves a key into the folder `retired` next to it, where OpenSSH no longer
/// finds it. Returns the new path of the private key.
///
/// # Errors
/// Fails when a file cannot be moved.
pub fn retire(key: &KeyEntry) -> Result<PathBuf, RotationError> {
    let folder = key.path.with_file_name(RETIRED);
    create_private_dir(&folder).map_err(io_error(&folder))?;
    let endings = ["", ".pub", "-cert.pub"];
    let with = |path: &Path, ending: &str| {
        let mut path = path.as_os_str().to_owned();
        path.push(ending);
        PathBuf::from(path)
    };
    let is_free = |path: &PathBuf| {
        let taken = |ending| with(path, ending).symlink_metadata().is_ok();
        !endings.into_iter().any(taken)
    };
    let first = folder.join(&key.name);
    let target = std::iter::once(first.clone())
        .chain((2..=u32::MAX).map(|number| with(&first, &format!(".{number}"))))
        .find(is_free)
        // Never a name that is taken: moving a key there would destroy another.
        .ok_or_else(|| io_error(&first)(io::ErrorKind::AlreadyExists.into()))?;
    for ending in endings {
        let (from, to) = (with(&key.path, ending), with(&target, ending));
        if from.symlink_metadata().is_ok() {
            std::fs::rename(&from, &to).map_err(io_error(&from))?;
        }
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::KeyStore;
    use km_core::algorithm::SshAlgorithm;
    #[cfg(unix)]
    use std::{io::Write as _, process::Command};

    #[cfg(unix)]
    #[test]
    fn a_socket_without_a_listener_does_not_count() {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("agent");
        assert!(!is_listening(&socket));
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        assert!(is_listening(&socket));
        drop(listener);
        assert!(socket.exists() && !is_listening(&socket));
    }

    #[cfg(unix)]
    #[test]
    fn nobody_else_can_open_the_folder_of_the_private_agent() {
        if !km_testkit::have_tools(&["ssh-agent"]) {
            return;
        }
        let key = crate::key::generate(SshAlgorithm::Ed25519, "", None).unwrap();
        let agent = PrivateAgent::start(&key).unwrap();
        assert!(!km_platform::fs::is_exposed(agent.directory.path()).unwrap());
    }

    fn keys(dir: &Path) -> (KeyStore, KeyEntry, KeyEntry) {
        let store = KeyStore::new(dir.join("ssh"));
        let make = |name| {
            store
                .generate(name, SshAlgorithm::Ed25519, "", None)
                .unwrap()
        };
        let (old, new) = (make("old"), make("new"));
        (store, old, new)
    }

    #[test]
    fn progress_can_be_continued_later() {
        let dir = tempfile::tempdir().unwrap();
        let (_, old, new) = keys(dir.path());
        let rotations = Rotations::new(dir.path().join("rotations"));
        assert_eq!(rotations.list().unwrap(), []);
        let mut rotation;
        rotations.start(&old, &new).unwrap();
        let added = rotations.update("old", |rotation| {
            rotation.add_host("web");
            rotation.add_host("web");
        });
        assert_eq!(added.unwrap().hosts.len(), 1);
        // Based on the file, not on what was read before.
        let changed = rotations.update("old", |rotation| rotation.set_step("web", Step::Verified));
        rotation = changed.unwrap();
        assert_eq!(rotation.hosts[0].step, Step::Verified);
        assert_eq!(rotations.list().unwrap(), [rotation.clone()]);
        assert!(!rotation.is_finished());
        rotation.set_step("web", Step::Finished);
        assert!(rotation.is_finished());
        rotation.hosts.clear();
        assert!(!rotation.is_finished());
        assert!(rotations.start(&old, &new).is_err());
        assert!(rotation.check_keys(&old, &new).is_ok());
        assert!(rotation.check_keys(&old, &old).is_err());
        assert!(rotation.check_keys(&new, &new).is_err());
        rotations.forget("old").unwrap();
        assert!(matches!(
            rotations.get("old"),
            Err(RotationError::NotFound(_))
        ));
    }

    #[test]
    fn progress_of_other_versions_is_read_or_named() {
        // Written by version 0.1.0.
        let old = r#"{
          "version": 1,
          "old": "id",
          "old_public_key": "ssh-ed25519 AAAA",
          "new": "next",
          "new_public_key": "ssh-ed25519 BBBB",
          "hosts": [{"name": "web", "step": "verified"}],
          "skipped": ["git"]
        }"#;
        let dir = tempfile::tempdir().unwrap();
        let rotations = Rotations::new(dir.path());
        let file = dir.path().join("id.json");
        for text in [old, &old.replace("\"version\": 1,", "")] {
            std::fs::write(&file, text).unwrap();
            let rotation = rotations.update("id", |rotation| rotation.add_found("git"));
            let rotation = rotation.unwrap();
            assert_eq!(rotation.hosts.len(), 1);
            assert_eq!(rotation.hosts[0].step, Step::Verified);
            let written = std::fs::read_to_string(&file).unwrap();
            assert!(written.contains("\"version\": 1"), "{written}");
        }

        let newer = old.replace("\"version\": 1", "\"version\": 2");
        std::fs::write(&file, &newer).unwrap();
        for error in [
            rotations.get("id").unwrap_err(),
            rotations.update("id", |_| {}).unwrap_err(),
            rotations.list().unwrap_err(),
        ] {
            assert!(error.to_string().contains("newer version"), "{error}");
        }
        assert_eq!(std::fs::read_to_string(&file).unwrap(), newer);
        std::fs::write(&file, old.replace("\"id\"", "\"other\"")).unwrap();
        let error = rotations.get("id").unwrap_err();
        assert!(error.to_string().contains("damaged"), "{error}");
    }

    #[test]
    fn a_key_cannot_replace_itself() {
        let dir = tempfile::tempdir().unwrap();
        let (_, old, _) = keys(dir.path());
        let result = Rotations::new(dir.path()).start(&old, &old);
        assert!(matches!(result, Err(RotationError::SameKey)));
    }

    #[test]
    fn configuration_names_the_new_key_afterwards() {
        let dir = tempfile::tempdir().unwrap();
        let (_, old, _) = keys(dir.path());
        let folder = dir.path().join("ssh");
        let folder = folder.display();
        let text = format!(
            "# IdentityFile {folder}/old\nHost a\n  IdentityFile {folder}/old # main\n\
             Host b\n  identityfile={folder}/old.pub\nHost c\n  IdentityFile {folder}/older\n"
        );
        let expected = format!(
            "# IdentityFile {folder}/old\nHost a\n  IdentityFile {folder}/new # main\n\
             Host b\n  identityfile={folder}/new.pub\nHost c\n  IdentityFile {folder}/older\n"
        );
        let mut document = Document::parse(&text);
        let replace = |document: &mut Document| replace_key(document, &old, "new", |_| true);
        assert_eq!(replace(&mut document).unwrap(), 2);
        assert_eq!(document.to_string(), expected);
        assert_eq!(replace(&mut document).unwrap(), 0);
    }

    #[test]
    fn missing_key_files_are_found_and_unclear_ones_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str| dir.path().join(name);
        for name in ["key", "50% key", "card.pub"] {
            std::fs::write(file(name), "").unwrap();
        }
        let value = |name| identity_value(&file(name));
        for name in ["gone", "gone.pub", "100% gone"] {
            assert_eq!(missing_key(&value(name)), Some(file(name)), "{name}");
        }
        // The private part of `card` can be in an agent.
        for name in ["key", "50% key", "card", "card.pub"] {
            assert_eq!(missing_key(&value(name)), None, "{name}");
        }
        let folder = dir.path().display();
        for value in ["none", "gone", "~other/gone"] {
            assert_eq!(missing_key(value), None, "{value}");
        }
        for end in ["%r", "%h/gone", "${NAME}", "%%%r"] {
            assert_eq!(missing_key(&format!("{folder}/{end}")), None, "{end}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn configuration_never_names_a_file_that_does_not_exist() {
        let dir = tempfile::tempdir().unwrap();
        let (_, old, new) = keys(dir.path());
        let folder = dir.path().display();
        for link in ["my_old", "old", "other"] {
            std::os::unix::fs::symlink(&old.path, dir.path().join(link)).unwrap();
            let mut document = Document::parse(&format!("IdentityFile {folder}/{link}\n"));
            assert_eq!(
                replace_key(&mut document, &old, "new", |_| true).unwrap(),
                1
            );
            let expected = format!("IdentityFile {}\n", new.path.display());
            assert_eq!(document.to_string(), expected);
        }
    }

    #[test]
    fn retired_keys_are_kept_apart_and_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let (store, old, _) = keys(dir.path());
        let first = retire(&old).unwrap();
        assert!(first.ends_with("retired/old"));
        assert!(store.get("old").is_err());
        let again = store
            .generate("old", SshAlgorithm::Ed25519, "", None)
            .unwrap();
        let second = retire(&again).unwrap();
        assert_ne!(first, second);
        for path in [first, second] {
            assert!(path.exists());
            assert!(PathBuf::from(format!("{}.pub", path.display())).exists());
        }
    }

    #[test]
    fn last_accepted_key_belongs_to_the_target() {
        let log = "debug1: Server accepts key: /k/jump ED25519 SHA256:aaa explicit\n\
                   debug1: Server accepts key: /k/a b ED25519 SHA256:bbb explicit agent\n";
        assert_eq!(accepted_key(log), Some("SHA256:bbb"));
        assert_eq!(accepted_key("Permission denied"), None);
    }

    #[test]
    fn only_a_clear_answer_to_a_key_counts() {
        const START: &str = "debug1: Remote protocol version 2.0\n";
        const NEXT: &str = "debug1: Authentications that can continue: publickey\n";
        let offer = |what: &str| format!("debug1: Offering public key: /k/a b {what} explicit\n");
        let accept = |what: &str| format!("debug1: Server accepts key: /k/a b {what} explicit\n");
        let (old, new) = (offer("ED25519 SHA256:old"), offer("ED25519 SHA256:new"));
        let certificate = offer("ED25519-CERT SHA256:old");
        let answer = |parts: &[&str]| answer_to(&parts.concat(), "SHA256:old");
        assert_eq!(answer(&[START, NEXT, &old, NEXT]), Answer::Refused);
        let accepted = accept("ED25519 SHA256:old");
        // Without its passphrase, the login goes on with other keys.
        let next = accept("ED25519 SHA256:new");
        for log in [
            [START, &old, &accepted, "", "", "", ""],
            [START, &old, &accepted, &new, &next, "", ""],
            [START, &certificate, NEXT, &old, &accepted, "", ""],
            [
                START,
                &old,
                "debug1: Server accepts key: pkalg x\n",
                "",
                "",
                "",
                "",
            ],
        ] {
            assert_eq!(answer(&log), Answer::Accepted, "{log:?}");
        }
        for log in [
            ["", "", "", "", "", ""],
            [START, NEXT, "", "", "", ""],
            [START, NEXT, &old, "", "", ""],
            // OpenSSH had no way to sign with this key, and went on.
            [START, NEXT, &old, &new, NEXT, ""],
            [START, NEXT, &new, &next, "", ""],
            [START, &certificate, NEXT, &old, "", ""],
            // The answer of a server on the way.
            [START, &old, NEXT, START, "", ""],
        ] {
            assert_eq!(answer(&log), Answer::Unknown, "{log:?}");
        }
        assert_eq!(
            answer(&[START, &old, NEXT, START, &old, NEXT]),
            Answer::Refused
        );
    }

    #[test]
    fn forced_command_is_not_mistaken_for_a_removal() {
        let check = |code, output: &str| check_removal(Some(code), output, "");
        assert!(check(0, "Welcome\nkeymanager-end\n").is_ok());
        for code in [0, 1] {
            let result = check(code, "all done\n");
            assert!(matches!(result, Err(RotationError::NoCommand)));
        }
        let result = check(3, "");
        assert!(matches!(result, Err(RotationError::NewKeyMissing)));
    }

    #[cfg(unix)]
    fn remove(home: &Path, input: &str) -> Option<i32> {
        let mut child = Command::new("sh")
            .args(["-c", REMOVE_KEY.text])
            .env("HOME", home)
            .env("LC_ALL", "C.UTF-8")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).unwrap();
        drop(stdin);
        child.wait().unwrap().code()
    }

    #[cfg(unix)]
    #[test]
    fn remote_script_removes_only_the_old_key() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        let folder = home.path().join(".ssh");
        std::fs::create_dir(&folder).unwrap();
        let file = folder.join("authorized_keys");
        let all = "ssh-rsa OTHER x\nfrom=\"192.0.2.0/24\" ssh-ed25519 OLD me\nssh-x NEW me\n";
        std::fs::write(&file, all).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();

        assert_eq!(remove(home.path(), "OLD\nABSENT\n"), Some(3));
        assert_eq!(remove(home.path(), "\nNEW\n"), Some(4));
        assert_eq!(remove(home.path(), "OLD\n"), Some(4));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), all);

        for _ in 0..2 {
            assert_eq!(remove(home.path(), "OLD\nNEW\n"), Some(0));
            let left = std::fs::read_to_string(&file).unwrap();
            assert_eq!(left, "ssh-rsa OTHER x\nssh-x NEW me\n");
        }
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 1);
        let mode = file.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o640);
    }

    #[cfg(unix)]
    #[test]
    fn remote_script_loses_no_line_with_unusual_letters() {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join(".ssh/authorized_keys");
        std::fs::create_dir(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"ssh-x OTHER caf\xe9\na OLD \xe9\na NEW\n").unwrap();
        assert_eq!(remove(home.path(), "OLD\nNEW\n"), Some(0));
        let left = std::fs::read(&file).unwrap();
        assert_eq!(left, b"ssh-x OTHER caf\xe9\na NEW\n");

        // Some versions of grep refuse to print this, and none may lose it.
        let all = b"a OTHER \0\na OLD\na NEW\n";
        std::fs::write(&file, all).unwrap();
        let code = remove(home.path(), "OLD\nNEW\n");
        let left = std::fs::read(&file).unwrap();
        if code == Some(0) {
            assert_eq!(left, b"a OTHER \0\na NEW\n");
        } else {
            assert_eq!(left, all);
        }
    }

    #[cfg(unix)]
    #[test]
    fn remote_script_treats_authorities_with_care() {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join(".ssh/authorized_keys");
        std::fs::create_dir(file.parent().unwrap()).unwrap();
        for (all, code) in [
            ("a OLD\na NEW\ncert-authority a OLD\n", 6),
            ("a OLD\ncert-authority a NEW\n", 3),
            ("a OLD\n# a NEW\n", 3),
        ] {
            std::fs::write(&file, all).unwrap();
            assert_eq!(remove(home.path(), "OLD\nNEW\n"), Some(code), "{all}");
            assert_eq!(std::fs::read_to_string(&file).unwrap(), all);
        }
        std::fs::write(&file, "a OLD\n# cert-authority a OLD\na NEW\n").unwrap();
        assert_eq!(remove(home.path(), "OLD\nNEW\n"), Some(0));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "a NEW\n");
    }

    #[cfg(unix)]
    #[test]
    fn remote_script_keeps_a_link_to_the_list() {
        let home = tempfile::tempdir().unwrap();
        let folder = home.path().join(".ssh");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(home.path().join("list"), "a OLD\na NEW\n").unwrap();
        let link = folder.join("authorized_keys");
        std::os::unix::fs::symlink(home.path().join("list"), &link).unwrap();
        assert_eq!(remove(home.path(), "OLD\nNEW\n"), Some(0));
        assert!(link.symlink_metadata().unwrap().is_symlink());
        assert_eq!(std::fs::read_to_string(link).unwrap(), "a NEW\n");
    }
}
