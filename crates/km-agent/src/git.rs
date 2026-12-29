//! Sets up git to sign commits and tags.
//!
//! Nothing is changed before the caller has seen the [`Change`]s.

use km_platform::fs::{Access, Existing, Staged, WriteError, create_private_dir};
use km_platform::tools::background_command;
use std::fmt;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Name of the program that git calls for OpenPGP signatures.
pub const GPG_PROGRAM: &str = "km-gpg";
/// Name of the program that git calls for signatures with certificates.
pub const GPGSM_PROGRAM: &str = "km-gpgsm";

/// Git could not be set up.
#[derive(Debug, thiserror::Error)]
pub enum GitError {
    /// Git could not be started.
    #[error("cannot run git: {0}")]
    Start(#[source] io::Error),
    /// Git reported an error.
    #[error("git: {0}")]
    Failed(String),
    /// Signatures are matched with the address in commits.
    #[error("git does not know your address; set it with `git config --global user.email ADDRESS`")]
    NoAddress,
    /// The configuration cannot be written, for example with home-manager.
    #[error("{0} is read-only; add the options where the file is made")]
    ReadOnly(PathBuf),
    /// The list of signers cannot be read.
    #[error("cannot read {path}: {source}")]
    Read {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
    /// The list of signers cannot be written.
    #[error(transparent)]
    Write(#[from] WriteError),
}

/// Which repositories a setting is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// All of the user.
    Global,
    /// The one in this directory.
    Repository(PathBuf),
}

/// The key that git signs with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Key {
    /// An SSH key.
    Ssh {
        /// Path of the file with the public key.
        file: PathBuf,
        /// The public key as one line.
        public_key: String,
    },
    /// An OpenPGP key, by its fingerprint.
    OpenPgp(String),
    /// A certificate, by its name in the store.
    Certificate(String),
}

/// A setting that differs from what is needed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// Name of the option.
    pub name: &'static str,
    /// The current value.
    pub old: Option<String>,
    /// The value to set.
    pub new: String,
}

/// Everything that has to change.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// Options of git.
    pub changes: Vec<Change>,
    /// Line for the list of people whose SSH signatures git accepts, and the
    /// file with that list.
    pub signer: Option<(PathBuf, String)>,
}

impl Plan {
    /// Whether everything is set up already.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.changes.is_empty() && self.signer.is_none()
    }
}

impl fmt::Display for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for change in &self.changes {
            if let Some(old) = &change.old {
                writeln!(f, "- {} = {old}", change.name)?;
            }
            writeln!(f, "+ {} = {}", change.name, change.new)?;
        }
        if let Some((file, line)) = &self.signer {
            writeln!(f, "+ {line}\n  (in {})", file.display())?;
        }
        Ok(())
    }
}

/// How git signs now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Current {
    /// Whether commits are signed without being asked to.
    pub signs_commits: bool,
    /// `openpgp`, `ssh` or `x509`.
    pub format: String,
    /// The key, as git knows it.
    pub key: Option<String>,
    /// The address in commits.
    pub address: Option<String>,
}

/// The git program with the user's configuration.
#[derive(Debug, Clone, Default)]
pub struct Git {
    /// Used in place of the user's own configuration file.
    config: Option<PathBuf>,
}

fn quote(text: &str) -> String {
    let escaped = text
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace("${", "\\${");
    format!("\"{escaped}\"")
}

/// Expresses the changes as options for home-manager.
#[must_use]
pub fn to_home_manager(plan: &Plan) -> String {
    let mut out = String::from("programs.git.settings = {\n");
    for change in &plan.changes {
        let value = match change.new.as_str() {
            "true" => "true".to_owned(),
            value => quote(value),
        };
        out.extend(["  ", change.name, " = ", &value, ";\n"]);
    }
    out.push_str("};\n");
    out
}

impl Git {
    /// `config` replaces the configuration file of the user, which is `None`
    /// for the usual place.
    #[must_use]
    pub const fn new(config: Option<PathBuf>) -> Self {
        Self { config }
    }

    fn command(&self, scope: &Scope) -> Command {
        let mut command = background_command("git");
        // Set for programs that git starts, and would choose the repository.
        for name in ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_CONFIG"] {
            command.env_remove(name);
        }
        if let Some(config) = &self.config {
            command.env("GIT_CONFIG_GLOBAL", config);
        }
        if let Scope::Repository(directory) = scope {
            command.arg("-C").arg(directory);
        }
        command.stdin(Stdio::null());
        command
    }

    /// Reads an option as it applies in this scope.
    fn get(&self, scope: &Scope, name: &str) -> Result<Option<String>, GitError> {
        self.read(scope, &["--get", name])
    }

    /// Whether an option is on, by the rules of git: a name alone means yes, and
    /// an empty value no.
    fn is_on(&self, scope: &Scope, name: &str) -> bool {
        // Git refuses a value that is none of its words for yes and no. It then
        // cannot sign either, and the user can choose a better one.
        let value = self.read(scope, &["--type=bool", "--get", name]);
        value.is_ok_and(|value| value.as_deref() == Some("true"))
    }

    fn read(&self, scope: &Scope, arguments: &[&str]) -> Result<Option<String>, GitError> {
        let mut command = self.command(scope);
        command.arg("config");
        if *scope == Scope::Global {
            // Otherwise the repository in the current directory counts too.
            command.args(["--global", "--includes"]);
        }
        let output = command.args(arguments).output().map_err(GitError::Start)?;
        match output.status.code() {
            Some(0) => {
                let value = String::from_utf8_lossy(&output.stdout);
                Ok(Some(value.trim_end_matches('\n').to_owned()))
            }
            // Documented: the option is not set. This is also the answer when
            // there is no configuration file yet.
            Some(1) => Ok(None),
            _ => Err(failure(&output.stderr)),
        }
    }

    /// Describes how git signs now.
    ///
    /// # Errors
    /// Fails when git is missing or its configuration is broken.
    pub fn current(&self, scope: &Scope) -> Result<Current, GitError> {
        Ok(Current {
            signs_commits: self.is_on(scope, "commit.gpgsign"),
            format: self
                .get(scope, "gpg.format")?
                .unwrap_or_else(|| "openpgp".to_owned()),
            key: self.get(scope, "user.signingkey")?,
            address: self.get(scope, "user.email")?,
        })
    }

    /// Finds out what has to change so that git signs with this key.
    ///
    /// `program` is the command that makes and checks signatures, which SSH keys
    /// do not need. `signers` is the usual
    /// list of people whose SSH signatures are accepted, which is used unless
    /// git has another one.
    ///
    /// # Errors
    /// Fails when git is missing, its configuration is broken, or it does not
    /// know the address of the user.
    pub fn plan(
        &self,
        scope: &Scope,
        key: &Key,
        program: &str,
        signers: &Path,
    ) -> Result<Plan, GitError> {
        let mut plan = Plan::default();
        let mut set = |name: &'static str, new: &str| -> Result<(), GitError> {
            let old = self.get(scope, name)?;
            if old.as_deref() != Some(new) {
                let new = new.to_owned();
                plan.changes.push(Change { name, old, new });
            }
            Ok(())
        };
        set("commit.gpgsign", "true")?;
        set("tag.gpgsign", "true")?;
        match key {
            Key::OpenPgp(fingerprint) => {
                set("gpg.format", "openpgp")?;
                set("user.signingkey", fingerprint)?;
                set("gpg.program", program)?;
                // Another name for the same option. The last one in the file
                // wins, so both have to agree.
                if self.get(scope, "gpg.openpgp.program")?.is_some() {
                    set("gpg.openpgp.program", program)?;
                }
            }
            Key::Certificate(name) => {
                set("gpg.format", "x509")?;
                set("user.signingkey", name)?;
                set("gpg.x509.program", program)?;
            }
            Key::Ssh { file, public_key } => {
                set("gpg.format", "ssh")?;
                set("user.signingkey", &file.display().to_string())?;
                let option = "gpg.ssh.allowedSignersFile";
                let list = if let Some(list) = self.get(scope, option)? {
                    expand_home(&list)
                } else {
                    set(option, &signers.display().to_string())?;
                    signers.to_owned()
                };
                let address = self
                    .get(scope, "user.email")?
                    .filter(|address| !address.trim().is_empty())
                    .ok_or(GitError::NoAddress)?;
                let line = signer_line(&address, public_key);
                if !read_list(&list)?.lines().any(|old| old.trim() == line) {
                    plan.signer = Some((list, line));
                }
            }
        }
        Ok(plan)
    }

    /// The configuration file, if it cannot be changed.
    ///
    /// # Errors
    /// Fails when there is no repository in this scope.
    pub fn read_only(&self, scope: &Scope) -> Result<Option<PathBuf>, GitError> {
        let file = match (scope, &self.config) {
            (Scope::Repository(directory), _) => {
                let output = self
                    .command(scope)
                    .args(["rev-parse", "--git-path", "config"])
                    .output()
                    .map_err(GitError::Start)?;
                if !output.status.success() {
                    return Err(failure(&output.stderr));
                }
                let path = String::from_utf8_lossy(&output.stdout);
                directory.join(path.trim_end())
            }
            (Scope::Global, Some(config)) => config.clone(),
            (Scope::Global, None) => match user_config() {
                Some(file) => file,
                None => return Ok(None),
            },
        };
        let is_read_only = file.metadata().is_ok_and(|m| m.permissions().readonly());
        Ok(is_read_only.then_some(file))
    }

    /// Makes the changes.
    ///
    /// # Errors
    /// Fails when the configuration is read-only; then nothing is changed.
    pub fn apply(&self, scope: &Scope, plan: &Plan) -> Result<(), GitError> {
        if !plan.changes.is_empty()
            && let Some(file) = self.read_only(scope)?
        {
            return Err(GitError::ReadOnly(file));
        }
        // First the part that harms nobody if the other one fails.
        if let Some((file, line)) = &plan.signer {
            append_line(file, line)?;
        }
        let place = match scope {
            Scope::Global => "--global",
            Scope::Repository(_) => "--local",
        };
        if let Some(parent) = self.config.as_deref().and_then(Path::parent) {
            // Git does not create it.
            create_private_dir(parent).map_err(GitError::Start)?;
        }
        for change in &plan.changes {
            let output = self
                .command(scope)
                .args(["config", place, "--replace-all", change.name, &change.new])
                .output()
                .map_err(GitError::Start)?;
            if !output.status.success() {
                return Err(failure(&output.stderr));
            }
        }
        Ok(())
    }

    /// Signs a commit that belongs to no branch, and lets git check it. The
    /// commit is not kept. Returns what git says about the signature.
    ///
    /// Without a `terminal`, programs that need a passphrase may open a window
    /// but must not wait for input there.
    ///
    /// # Errors
    /// Fails with the message of git when it cannot sign, or does not accept
    /// the signature.
    pub fn test(&self, scope: &Scope, terminal: bool) -> Result<String, GitError> {
        let directory = tempfile::tempdir().map_err(GitError::Start)?;
        let scope = match scope {
            Scope::Global => &Scope::Repository(directory.path().join("repository")),
            Scope::Repository(_) => scope,
        };
        let run = |arguments: &[&str]| {
            let mut command = self.command(scope);
            if !terminal {
                command.env("SSH_ASKPASS_REQUIRE", "force");
                command.env("KEYMANAGER_PROMPT", "window");
            }
            let output = command
                // Keeps what is made here out of the repository.
                .env("GIT_OBJECT_DIRECTORY", directory.path())
                .args(arguments)
                .output()
                .map_err(GitError::Start)?;
            if output.status.success() {
                Ok(output)
            } else {
                Err(failure(&output.stderr))
            }
        };
        if let Scope::Repository(path) = scope
            && path.starts_with(directory.path())
        {
            std::fs::create_dir(path).map_err(GitError::Start)?;
            run(&["init", "--quiet"])?;
        }
        let id = |output: std::process::Output| {
            String::from_utf8_lossy(&output.stdout).trim().to_owned()
        };
        // These commands start no hooks.
        let tree = id(run(&["mktree"])?);
        let commit = id(run(&[
            "commit-tree",
            "-S",
            &tree,
            "-m",
            "Test of the signature",
        ])?);
        let checked = run(&["verify-commit", &commit])?;
        Ok(String::from_utf8_lossy(&checked.stderr).trim().to_owned())
    }
}

fn failure(stderr: &[u8]) -> GitError {
    let text = String::from_utf8_lossy(stderr);
    let text = text.trim();
    GitError::Failed(if text.is_empty() {
        "it failed without a message".to_owned()
    } else {
        text.to_owned()
    })
}

/// The file that `git config --global` changes.
fn user_config() -> Option<PathBuf> {
    let set = |name| std::env::var_os(name).filter(|value| !value.is_empty());
    if let Some(file) = set("GIT_CONFIG_GLOBAL") {
        return Some(file.into());
    }
    let home = std::env::home_dir()?;
    let usual = home.join(".gitconfig");
    let config = set("XDG_CONFIG_HOME").map_or_else(|| home.join(".config"), PathBuf::from);
    let other = config.join("git/config");
    Some(if !usual.exists() && other.exists() {
        other
    } else {
        usual
    })
}

fn expand_home(path: &str) -> PathBuf {
    match (path.strip_prefix("~/"), std::env::home_dir()) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => PathBuf::from(path),
    }
}

/// Entry for one's own key. It is accepted for git and nothing else.
fn signer_line(address: &str, public_key: &str) -> String {
    // The comment says nothing, and could contain anything.
    let key: Vec<_> = public_key.split_whitespace().take(2).collect();
    // The address can come from the configuration of someone else's repository,
    // and must not become a line of its own.
    let mut address = address.replace(|c: char| c == '"' || c.is_control(), "");
    if address.contains(' ') {
        address = format!("\"{address}\"");
    }
    format!("{address} namespaces=\"git\" {}", key.join(" "))
}

fn read_list(file: &Path) -> Result<String, GitError> {
    match std::fs::read_to_string(file) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        result => result.map_err(|source| GitError::Read {
            path: file.to_owned(),
            source,
        }),
    }
}

fn append_line(file: &Path, line: &str) -> Result<(), GitError> {
    let io_error = |source| WriteError::Io {
        path: file.to_owned(),
        source,
    };
    let mut text = read_list(file)?;
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(line);
    text.push('\n');
    if let Some(parent) = file.parent() {
        create_private_dir(parent).map_err(io_error)?;
    }
    let mut staged = Staged::new(file, Existing::Replace, Access::Private)?;
    staged.write_all(text.as_bytes()).map_err(io_error)?;
    Ok(staged.commit()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signer_line_leaves_out_the_comment() {
        assert_eq!(
            signer_line("me@example.org", "ssh-ed25519 AAAA my laptop\n"),
            "me@example.org namespaces=\"git\" ssh-ed25519 AAAA"
        );
    }

    #[test]
    fn address_does_not_add_a_signer() {
        let line = signer_line("me@a.org\n* ssh-ed25519 BBBB\n", "ssh-ed25519 AAAA");
        assert_eq!(
            line,
            "\"me@a.org* ssh-ed25519 BBBB\" namespaces=\"git\" ssh-ed25519 AAAA"
        );
    }

    #[test]
    fn option_is_on_by_the_rules_of_git() {
        if !km_testkit::have_tools(&["git"]) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config");
        for (line, is_on) in [
            ("gpgsign", true),
            ("gpgsign = Yes", true),
            ("gpgsign = 2", true),
            ("gpgsign =", false),
            ("gpgsign = off", false),
            ("gpgsign = perhaps", false),
            ("", false),
        ] {
            std::fs::write(&file, format!("[commit]\n{line}\n")).unwrap();
            let current = Git::new(Some(file.clone())).current(&Scope::Global);
            assert_eq!(current.unwrap().signs_commits, is_on, "{line}");
        }
    }

    #[test]
    fn appending_keeps_the_lines_before() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("new/list");
        append_line(&file, "one").unwrap();
        std::fs::write(&file, "one").unwrap();
        append_line(&file, "two").unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "one\ntwo\n");
    }

    #[test]
    fn home_manager_options_are_escaped() {
        let change = |name, new: &str| Change {
            name,
            old: None,
            new: new.to_owned(),
        };
        let plan = Plan {
            changes: vec![
                change("commit.gpgsign", "true"),
                change("user.signingkey", "/a \"b\"/${c}"),
            ],
            signer: None,
        };
        assert_eq!(
            to_home_manager(&plan),
            "programs.git.settings = {\n  commit.gpgsign = true;\n  \
             user.signingkey = \"/a \\\"b\\\"/\\${c}\";\n};\n"
        );
    }
}
