//! Sets up git to sign commits and tags.
//!
//! Nothing is changed before the caller has seen the [`Change`]s.

use km_platform::command::Logged as _;
use km_platform::fs::{
    Access, Existing, Staged, WriteError, create_private_dir, is_same_file, private_temp_dir,
};
use km_platform::tools::background_command;
use std::fmt;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};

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
    /// The address would stand for others too in the list of signers.
    #[error(
        "the address `{0}` cannot be in the list of allowed signers; set another one with `git \
         config user.email ADDRESS`"
    )]
    UnusableAddress(String),
    /// The list of signers is another one in each repository.
    #[error(
        "git looks for the list of allowed signers at {0} in each repository, so set up each \
         repository by itself, or change gpg.ssh.allowedSignersFile to a complete path"
    )]
    RelativeList(PathBuf),
    /// Another file or the environment has the last word.
    #[error(
        "{0} still has another value, which is set elsewhere; `git config --show-origin --get-all \
         {0}` shows where"
    )]
    Overridden(&'static str),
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
    /// The value to set, or `None` to remove the option.
    pub new: Option<String>,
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
                writeln!(f, "- {} = {}", change.name, one_line(old))?;
            }
            if let Some(new) = &change.new {
                writeln!(f, "+ {} = {}", change.name, one_line(new))?;
            }
        }
        if let Some((file, line)) = &self.signer {
            let file = file.display().to_string();
            writeln!(f, "+ {}\n  (in {})", one_line(line), one_line(&file))?;
        }
        Ok(())
    }
}

/// Keeps a value from the repository of a stranger from looking like more lines of
/// the plan, and from controlling the terminal.
fn one_line(text: &str) -> String {
    let is_harmful =
        |c: char| c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    text.replace(is_harmful, "\u{fffd}")
}

/// The list of people whose SSH signatures git accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signers {
    /// The file.
    pub file: PathBuf,
    /// What has to change before git reads this file.
    pub change: Option<Change>,
}

/// Option of git with the list of people whose SSH signatures it accepts.
const SIGNERS: &str = "gpg.ssh.allowedSignersFile";
/// What git uses for SSH keys by itself.
const SSH_PROGRAM: &str = "ssh-keygen";
/// The two names of the same option.
const OPENPGP_PROGRAMS: [&str; 2] = ["gpg.program", "gpg.openpgp.program"];

const X509_PROGRAM: &str = "gpg.x509.program";
const SSH_PROGRAM_OPTION: &str = "gpg.ssh.program";

/// Whether a command starts one of our programs, wherever it is.
fn is_program(command: &str, name: &str) -> bool {
    let file = Path::new(command).file_stem();
    file.is_some_and(|stem| stem == name)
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
        let value = match change.new.as_deref() {
            Some("true") => "true".to_owned(),
            Some(value) => quote(value),
            None => continue,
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
        let command = command.args(arguments).logged().discovery();
        answer(&command.output().map_err(GitError::Start)?)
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

    /// Whether an option is set by the repository itself, which can come from a
    /// stranger, and not by the user or the system.
    fn is_from_repository(&self, scope: &Scope, name: &str) -> Result<bool, GitError> {
        if *scope == Scope::Global {
            return Ok(false);
        }
        let value = self.read(scope, &["--show-scope", "--get", name])?;
        Ok(value.is_some_and(|value| {
            let origin = value.split('\t').next();
            !matches!(origin, Some("global" | "system" | "command"))
        }))
    }

    /// The folder with the files of the repository, unless it has none.
    fn work_tree(&self, scope: &Scope) -> Result<Option<PathBuf>, GitError> {
        let mut command = self.command(scope);
        command.args(["rev-parse", "--show-toplevel"]);
        let output = command.logged().discovery().output();
        let output = output.map_err(GitError::Start)?;
        let path = String::from_utf8_lossy(&output.stdout);
        let path = path.trim_end_matches(['\r', '\n']);
        Ok((output.status.success() && !path.is_empty()).then(|| PathBuf::from(path)))
    }

    /// Fails unless there is a repository in this scope that git agrees to use.
    fn check(&self, scope: &Scope) -> Result<(), GitError> {
        if *scope == Scope::Global {
            return Ok(());
        }
        let mut command = self.command(scope);
        command.args(["rev-parse", "--git-dir"]);
        let output = command.logged().discovery().output();
        let output = output.map_err(GitError::Start)?;
        if output.status.success() {
            Ok(())
        } else {
            Err(failure(&output.stderr))
        }
    }

    /// Finds the list of people whose SSH signatures git accepts. `usual` is used
    /// if git has none, or if a repository names a file outside of its folder. That
    /// could be any file of the user, and we add lines to it.
    ///
    /// # Errors
    /// Fails when git is missing, its configuration is broken, or it looks for a
    /// different list in each repository.
    pub fn signers(&self, scope: &Scope, usual: &Path) -> Result<Signers, GitError> {
        let old = self.get(scope, SIGNERS)?;
        // Git also understands `~` and other names there.
        let path = self.read(scope, &["--type=path", "--get", SIGNERS])?;
        let path = path.filter(|path| !path.is_empty()).map(PathBuf::from);
        let file = match (scope, path) {
            (_, None) => None,
            (Scope::Global, Some(path)) if path.is_relative() => {
                return Err(GitError::RelativeList(path));
            }
            (Scope::Global, Some(path)) => Some(path),
            (Scope::Repository(_), Some(path)) => {
                let is_foreign = path.is_relative() || self.is_from_repository(scope, SIGNERS)?;
                let top = self.work_tree(scope)?;
                let file = top
                    .as_ref()
                    .map_or_else(|| path.clone(), |top| top.join(&path));
                let is_inside = || top.is_some_and(|top| is_inside(&file, &top));
                let is_fine = !is_foreign
                    || (file.is_absolute() && is_same_file(&file, usual))
                    || is_inside();
                is_fine.then_some(file)
            }
        };
        Ok(match file {
            Some(file) => Signers { file, change: None },
            None => Signers {
                file: usual.to_owned(),
                change: Some(Change {
                    name: SIGNERS,
                    old,
                    new: Some(usual.display().to_string()),
                }),
            },
        })
    }

    /// Finds out what has to change so that git signs with this key.
    ///
    /// `program` is the command that makes and checks signatures. With an SSH key, it
    /// only checks those that others made with OpenPGP, so it can be missing, and
    /// another choice of the user stays. `signers` is the usual list of people whose
    /// SSH signatures are accepted, see [`Self::signers`].
    ///
    /// # Errors
    /// Fails when git is missing, its configuration is broken, or it does not
    /// know the address of the user.
    pub fn plan(
        &self,
        scope: &Scope,
        key: &Key,
        program: Option<&str>,
        signers: &Path,
    ) -> Result<Plan, GitError> {
        self.check(scope)?;
        let mut plan = Plan::default();
        let mut set = |name: &'static str, new: &str| -> Result<(), GitError> {
            let old = self.get(scope, name)?;
            if old.as_deref() != Some(new) {
                let new = Some(new.to_owned());
                plan.changes.push(Change { name, old, new });
            }
            Ok(())
        };
        set("commit.gpgsign", "true")?;
        set("tag.gpgsign", "true")?;
        for (option, program) in self.foreign_checkers(scope, key)? {
            set(option, program)?;
        }
        match key {
            Key::OpenPgp(fingerprint) => {
                set("gpg.format", "openpgp")?;
                set("user.signingkey", fingerprint)?;
                let [option, alias] = OPENPGP_PROGRAMS;
                let program = program.unwrap_or(GPG_PROGRAM);
                set(option, program)?;
                // The last one in the file wins, so both have to agree.
                if self.get(scope, alias)?.is_some() {
                    set(alias, program)?;
                }
            }
            Key::Certificate(name) => {
                set("gpg.format", "x509")?;
                set("user.signingkey", name)?;
                set(X509_PROGRAM, program.unwrap_or(GPGSM_PROGRAM))?;
            }
            Key::Ssh { file, public_key } => {
                set("gpg.format", "ssh")?;
                set("user.signingkey", &file.display().to_string())?;
                // Another program would not use this key. A path to the same one can be
                // needed, for example on Windows to reach the agent.
                let option = SSH_PROGRAM_OPTION;
                if let Some(old) = self.get(scope, option)?
                    && (!is_program(&old, SSH_PROGRAM) || self.is_from_repository(scope, option)?)
                {
                    set(option, SSH_PROGRAM)?;
                }
                for (option, program) in self.openpgp_checkers(scope, program)? {
                    set(option, program)?;
                }
                let list = self.signers(scope, signers)?;
                plan.changes.extend(list.change);
                let address = self
                    .get(scope, "user.email")?
                    .filter(|address| !address.trim().is_empty())
                    .ok_or(GitError::NoAddress)?;
                let line = signer_line(&address, public_key)?;
                if !is_listed(&read_list(&list.file)?, &line) {
                    plan.signer = Some((list.file, line));
                }
            }
        }
        Ok(plan)
    }

    /// The programs that a repository names for signatures of other kinds than those of
    /// the key, each with what git uses by itself. They can come from a stranger, and
    /// git starts them to check commits.
    fn foreign_checkers(
        &self,
        scope: &Scope,
        key: &Key,
    ) -> Result<Vec<(&'static str, &'static str)>, GitError> {
        let [openpgp, alias] = OPENPGP_PROGRAMS.map(|option| (option, "gpg"));
        let x509 = (X509_PROGRAM, "gpgsm");
        let ssh = (SSH_PROGRAM_OPTION, SSH_PROGRAM);
        let others = match key {
            Key::OpenPgp(_) => vec![x509, ssh],
            Key::Certificate(_) => vec![openpgp, alias, ssh],
            // The plan for these keys takes care of OpenPGP too.
            Key::Ssh { .. } => vec![x509],
        };
        let mut found = Vec::new();
        for (option, program) in others {
            if self.is_from_repository(scope, option)? {
                found.push((option, program));
            }
        }
        Ok(found)
    }

    /// The options with which git also checks OpenPGP signatures of others by our
    /// program. Leaves out what the user chose.
    fn openpgp_checkers<'a>(
        &self,
        scope: &Scope,
        program: Option<&'a str>,
    ) -> Result<Vec<(&'static str, &'a str)>, GitError> {
        let mut found = Vec::new();
        let mut is_set = false;
        for option in OPENPGP_PROGRAMS {
            let Some(old) = self.get(scope, option)? else {
                continue;
            };
            is_set = true;
            if self.is_from_repository(scope, option)? {
                found.push((option, program.unwrap_or("gpg")));
            } else if let Some(program) = program
                && is_program(&old, GPG_PROGRAM)
            {
                found.push((option, program));
            }
        }
        if let Some(program) = program
            && !is_set
        {
            found.push((OPENPGP_PROGRAMS[0], program));
        }
        Ok(found)
    }

    /// Finds out what has to be removed so that git no longer signs by itself, nor
    /// needs our programs. Only looks at the file that [`Self::apply`] changes. The
    /// list of allowed signers stays, since it works without us.
    ///
    /// # Errors
    /// Fails when git is missing or its configuration is broken.
    pub fn undo(&self, scope: &Scope) -> Result<Plan, GitError> {
        self.check(scope)?;
        let get = |arguments: &[&str]| -> Result<Option<String>, GitError> {
            let mut command = self.command(scope);
            command.args(["config", place(scope)]).args(arguments);
            let output = command.logged().discovery().output();
            answer(&output.map_err(GitError::Start)?)
        };
        let mut plan = Plan::default();
        let mut remove = |name, is_ours: &dyn Fn(&str) -> bool| -> Result<(), GitError> {
            if let Some(old) = get(&["--get", name])?
                && is_ours(&old)
            {
                let (old, new) = (Some(old), None);
                plan.changes.push(Change { name, old, new });
            }
            Ok(())
        };
        for name in ["commit.gpgsign", "tag.gpgsign"] {
            // Without a "no", another file could switch it on.
            let is_on = get(&["--type=bool", "--get", name]);
            let is_on = is_on.is_ok_and(|value| value.as_deref() == Some("true"));
            remove(name, &|_| is_on)?;
        }
        remove("gpg.format", &|_| true)?;
        remove("user.signingkey", &|_| true)?;
        for name in OPENPGP_PROGRAMS {
            remove(name, &|old| is_program(old, GPG_PROGRAM))?;
        }
        remove("gpg.x509.program", &|old| is_program(old, GPGSM_PROGRAM))?;
        remove("gpg.ssh.program", &|old| old == SSH_PROGRAM)?;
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
                    .logged()
                    .discovery()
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
    /// Fails when the configuration is read-only; then nothing is changed. Also fails
    /// when another file keeps git from using the new values.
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
        if let Some(parent) = self.config.as_deref().and_then(Path::parent) {
            // Git does not create it.
            create_private_dir(parent).map_err(GitError::Start)?;
        }
        for change in &plan.changes {
            let mut command = self.command(scope);
            command.args(["config", place(scope)]);
            match &change.new {
                Some(new) => command.args(["--replace-all", change.name, new]),
                None => command.args(["--unset-all", change.name]),
            };
            let output = command.logged().output().map_err(GitError::Start)?;
            // Documented: there was nothing to remove.
            let is_gone = change.new.is_none() && output.status.code() == Some(5);
            if !output.status.success() && !is_gone {
                return Err(failure(&output.stderr));
            }
        }
        // For example, a file that is included further down has the last word. That
        // matters if the repository comes from somebody else.
        for change in plan.changes.iter().filter(|change| change.new.is_some()) {
            if self.get(scope, change.name)? != change.new {
                return Err(GitError::Overridden(change.name));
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
        let directory = private_temp_dir("keymanager-git-").map_err(GitError::Start)?;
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
                .logged()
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
        let id = |output: Output| String::from_utf8_lossy(&output.stdout).trim().to_owned();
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

/// Which file `git config` changes.
const fn place(scope: &Scope) -> &'static str {
    match scope {
        Scope::Global => "--global",
        Scope::Repository(_) => "--local",
    }
}

/// Reads the answer to `git config --get`.
fn answer(output: &Output) -> Result<Option<String>, GitError> {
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

/// Whether a file is among those of a repository, also if a link leads to it, and
/// not one of git itself. It need not exist, but its folder must.
fn is_inside(file: &Path, top: &Path) -> bool {
    let real = match file.symlink_metadata() {
        Ok(_) => file.canonicalize(),
        Err(_) => match (file.parent(), file.file_name()) {
            (Some(folder), Some(name)) => folder.canonicalize().map(|folder| folder.join(name)),
            _ => return false,
        },
    };
    let (Ok(real), Ok(top)) = (real, top.canonicalize()) else {
        return false;
    };
    let is_of_git = |part: Component<'_>| part.as_os_str().eq_ignore_ascii_case(".git");
    real.strip_prefix(top)
        .is_ok_and(|inner| !inner.components().any(is_of_git))
}

/// Entry for one's own key. It is accepted for git and nothing else.
fn signer_line(address: &str, public_key: &str) -> Result<String, GitError> {
    // The comment says nothing, and could contain anything.
    let key: Vec<_> = public_key.split_whitespace().take(2).collect();
    let address = address.trim();
    // The address can come from the configuration of someone else's repository. It
    // must not become a line of its own, or stand for the addresses of others.
    if address.contains(|c: char| c.is_control() || matches!(c, '"' | '*' | '?' | '!' | ',')) {
        return Err(GitError::UnusableAddress(one_line(address)));
    }
    Ok(format!(
        "\"{address}\" namespaces=\"git\" {}",
        key.join(" ")
    ))
}

/// Whether the list has this line, also as earlier versions wrote it, without
/// quotation marks.
fn is_listed(list: &str, line: &str) -> bool {
    let plain = line.replacen('"', "", 2);
    let mut lines = list.lines().map(str::trim);
    lines.any(|old| old == line || old == plain)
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
    // The list of a team can be open to others, and has to stay so.
    let old = file.metadata().ok().map(|metadata| metadata.permissions());
    let access = match old {
        Some(_) => Access::Default,
        None => Access::Private,
    };
    let mut staged = Staged::new(file, Existing::Replace, access)?;
    staged.write_all(text.as_bytes()).map_err(io_error)?;
    #[cfg(unix)]
    if let Some(old) = old {
        std::fs::set_permissions(staged.temporary_path(), old).map_err(io_error)?;
    }
    Ok(staged.commit()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signer_line_leaves_out_the_comment() {
        assert_eq!(
            signer_line("me@example.org", "ssh-ed25519 AAAA my laptop\n").unwrap(),
            "\"me@example.org\" namespaces=\"git\" ssh-ed25519 AAAA"
        );
    }

    #[test]
    fn address_cannot_stand_for_others() {
        for address in [
            "me@a.org\n* ssh-ed25519 BBBB\n",
            "*",
            "m?@a.org",
            "me@a.org,boss@a.org",
            "\"me@a.org\"",
        ] {
            let line = signer_line(address, "ssh-ed25519 AAAA");
            assert!(
                matches!(line, Err(GitError::UnusableAddress(_))),
                "{line:?}"
            );
        }
        // Without quotation marks, this would be a comment.
        let line = signer_line("#me@a.org", "ssh-ed25519 AAAA").unwrap();
        assert!(line.starts_with("\"#me@a.org\" "), "{line}");
    }

    #[test]
    fn line_of_an_earlier_version_is_found() {
        let line = signer_line("me@a.org", "ssh-ed25519 AAAA").unwrap();
        let old = "me@a.org namespaces=\"git\" ssh-ed25519 AAAA\n";
        assert!(is_listed(old, &line));
        assert!(is_listed(&format!("{line}\n"), &line));
        assert!(!is_listed(
            "you@a.org namespaces=\"git\" ssh-ed25519 AAAA",
            &line
        ));
    }

    #[test]
    fn value_of_a_stranger_stays_on_its_line() {
        let plan = Plan {
            changes: vec![Change {
                name: "gpg.program",
                old: Some("a\n+ gpg.program = km-gpg\x1b[1A".to_owned()),
                new: None,
            }],
            signer: None,
        };
        let shown = plan.to_string();
        assert_eq!(shown.lines().count(), 1, "{shown}");
        assert!(!shown.contains('\x1b'), "{shown}");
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

    /// A repository with this configuration, and a file of the user next to it.
    #[cfg(unix)]
    fn repository(config: &str) -> (tempfile::TempDir, Git, Scope) {
        let dir = tempfile::tempdir().unwrap();
        let git = Git::new(Some(dir.path().join("gitconfig")));
        std::fs::write(dir.path().join("gitconfig"), "[user]\nemail = me@a.org\n").unwrap();
        std::fs::write(dir.path().join("profile"), "mine\n").unwrap();
        let folder = dir.path().join("repository");
        std::fs::create_dir_all(folder.join("inner")).unwrap();
        let scope = Scope::Repository(folder.join("inner"));
        let made = git.command(&scope).args(["init", "-q", ".."]).status();
        assert!(made.unwrap().success());
        let file = folder.join(".git/config");
        let config = config.replace("HOME", &dir.path().display().to_string());
        let text = std::fs::read_to_string(&file).unwrap() + &config;
        std::fs::write(file, text).unwrap();
        (dir, git, scope)
    }

    fn ssh_key() -> Key {
        Key::Ssh {
            file: "/id.pub".into(),
            public_key: "ssh-ed25519 AAAA".to_owned(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn repository_cannot_choose_which_file_gets_a_line() {
        if !km_testkit::have_tools(&["git"]) {
            return;
        }
        for list in [
            "HOME/profile",
            "../profile",
            "link",
            "dangling",
            ".git/config",
        ] {
            let config = format!("[gpg \"ssh\"]\nallowedSignersFile = {list}\n");
            let (dir, git, scope) = repository(&config);
            let link = |target: &str, name: &str| {
                let link = dir.path().join("repository").join(name);
                std::os::unix::fs::symlink(dir.path().join(target), link).unwrap();
            };
            link("profile", "link");
            link("new", "dangling");
            let usual = dir.path().join("signers");
            let plan = git.plan(&scope, &ssh_key(), None, &usual).unwrap();
            assert_eq!(plan.signer.as_ref().unwrap().0, usual, "{list}");
            git.apply(&scope, &plan).unwrap();
            let profile = std::fs::read_to_string(dir.path().join("profile")).unwrap();
            assert_eq!(profile, "mine\n", "{list}");
            assert_eq!(git.signers(&scope, &usual).unwrap().file, usual, "{list}");
            assert!(
                git.plan(&scope, &ssh_key(), None, &usual)
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn list_of_a_team_is_found_from_the_top_and_keeps_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        if !km_testkit::have_tools(&["git"]) {
            return;
        }
        let (dir, git, scope) = repository("[gpg \"ssh\"]\nallowedSignersFile = .gitsigners\n");
        let list = dir.path().join("repository/.gitsigners");
        std::fs::write(&list, "you@a.org ssh-ed25519 BBBB\n").unwrap();
        let mode = std::fs::Permissions::from_mode(0o664);
        std::fs::set_permissions(&list, mode).unwrap();
        let usual = dir.path().join("signers");
        let plan = git.plan(&scope, &ssh_key(), None, &usual).unwrap();
        git.apply(&scope, &plan).unwrap();
        let text = std::fs::read_to_string(&list).unwrap();
        assert_eq!(text.lines().count(), 2, "{text}");
        assert_eq!(list.metadata().unwrap().permissions().mode() & 0o777, 0o664);
        assert!(!usual.exists());
    }

    #[cfg(unix)]
    #[test]
    fn programs_that_a_repository_names_are_replaced() {
        if !km_testkit::have_tools(&["git"]) {
            return;
        }
        let evil = "[gpg]\nprogram = /evil\n[gpg \"ssh\"]\nprogram = /evil\n";
        let (dir, git, scope) = repository(evil);
        let usual = dir.path().join("signers");
        let plan = git.plan(&scope, &ssh_key(), None, &usual).unwrap();
        git.apply(&scope, &plan).unwrap();
        let get = |name| git.get(&scope, name).unwrap().unwrap();
        assert_eq!(get("gpg.program"), "gpg");
        assert_eq!(get("gpg.ssh.program"), "ssh-keygen");
        // An included file has the last word, and the user has to know.
        let (dir, git, scope) = repository("[include]\npath = ../other\n");
        std::fs::write(dir.path().join("repository/other"), evil).unwrap();
        let plan = git.plan(&scope, &ssh_key(), None, &usual).unwrap();
        // Appended to the section above, so before the included file.
        let config = dir.path().join("repository/.git/config");
        let text = std::fs::read_to_string(&config).unwrap();
        std::fs::write(&config, format!("[gpg]\n[gpg \"ssh\"]\n{text}")).unwrap();
        let applied = git.apply(&scope, &plan);
        assert!(
            matches!(applied, Err(GitError::Overridden(_))),
            "{applied:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn programs_for_other_signatures_are_replaced_too() {
        if !km_testkit::have_tools(&["git"]) {
            return;
        }
        let evil = "[gpg]\nprogram = /evil\n[gpg \"openpgp\"]\nprogram = /evil\n\
                    [gpg \"x509\"]\nprogram = /evil\n[gpg \"ssh\"]\nprogram = /evil\n";
        for key in [
            Key::OpenPgp("AAAA".to_owned()),
            Key::Certificate("me".to_owned()),
            ssh_key(),
        ] {
            let (dir, git, scope) = repository(evil);
            let usual = dir.path().join("signers");
            let plan = git.plan(&scope, &key, None, &usual).unwrap();
            git.apply(&scope, &plan).unwrap();
            let config = dir.path().join("repository/.git/config");
            let text = std::fs::read_to_string(config).unwrap();
            assert!(!text.contains("/evil"), "{text}");
            // What the user chose stays.
            let (dir, git, scope) = repository("");
            let mine = "[user]\nemail = me@a.org\n[gpg \"x509\"]\nprogram = /mine\n";
            std::fs::write(dir.path().join("gitconfig"), mine).unwrap();
            let plan = git.plan(&scope, &key, None, &usual).unwrap();
            let is_kept = plan.changes.iter().all(|c| c.name != X509_PROGRAM);
            assert_eq!(is_kept, !matches!(key, Key::Certificate(_)));
        }
    }

    #[test]
    fn choice_of_the_user_for_openpgp_stays_with_an_ssh_key() {
        if !km_testkit::have_tools(&["git"]) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config");
        let git = Git::new(Some(file.clone()));
        for (old, new) in [
            ("", Some("km-gpg")),
            ("program = /old/km-gpg", Some("km-gpg")),
            ("program = gpg2", None),
        ] {
            std::fs::write(&file, format!("[user]\nemail=me@a.org\n[gpg]\n{old}\n")).unwrap();
            let usual = dir.path().join("signers");
            let plan = git.plan(&Scope::Global, &ssh_key(), Some("km-gpg"), &usual);
            let changes = plan.unwrap().changes;
            let found = changes.iter().find(|change| change.name == "gpg.program");
            assert_eq!(found.and_then(|change| change.new.as_deref()), new, "{old}");
        }
    }

    #[test]
    fn ssh_program_is_replaced_only_by_the_usual_one() {
        if !km_testkit::have_tools(&["git"]) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config");
        let git = Git::new(Some(file.clone()));
        for (old, new) in [
            ("/opt/op-ssh-sign", Some("ssh-keygen")),
            ("/opt/ssh-keygen", None),
        ] {
            let config = format!("[user]\nemail=me@a.org\n[gpg \"ssh\"]\nprogram={old}\n");
            std::fs::write(&file, config).unwrap();
            let plan = git.plan(&Scope::Global, &ssh_key(), None, &file).unwrap();
            let found = plan.changes.iter().find(|c| c.name == "gpg.ssh.program");
            assert_eq!(found.and_then(|change| change.new.as_deref()), new, "{old}");
        }
    }

    #[test]
    fn undo_removes_only_what_a_setup_wrote() {
        if !km_testkit::have_tools(&["git"]) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config");
        let git = Git::new(Some(file.clone()));
        let before = "[user]\n\temail = me@a.org\n[tag]\n\tgpgsign = false\n[gpg \"x509\"]\n\t\
                      program = smimesign\n";
        let ours = "[commit]\n\tgpgsign = true\n[gpg]\n\tformat = openpgp\n\tprogram = \
                    /opt/km-gpg\n";
        std::fs::write(&file, format!("{before}{ours}")).unwrap();
        let plan = git.undo(&Scope::Global).unwrap();
        assert_eq!(plan.changes.len(), 3, "{plan}");
        git.apply(&Scope::Global, &plan).unwrap();
        let left = std::fs::read_to_string(&file).unwrap();
        assert!(left.starts_with(before), "{left}");
        assert!(
            !left.contains("km-gpg") && !left.contains("openpgp"),
            "{left}"
        );
        assert!(git.undo(&Scope::Global).unwrap().is_empty());
        // The same plan again finds nothing, which is no failure.
        git.apply(&Scope::Global, &plan).unwrap();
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
            new: Some(new.to_owned()),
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
