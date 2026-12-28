//! Where the application keeps its files.

use std::path::{Path, PathBuf};

/// The home directory could not be determined.
#[derive(Debug, thiserror::Error)]
#[error("cannot determine the home directory")]
pub struct NoHomeDirectory;

/// Locations used by the application.
#[derive(Debug, Clone)]
pub struct Paths {
    ssh: PathBuf,
    config: PathBuf,
    data: PathBuf,
    gnupg: Option<PathBuf>,
    /// Directory that only lasts while the user is logged in.
    runtime: PathBuf,
    relocated: bool,
}

impl Paths {
    /// Standard locations for the current user.
    ///
    /// Setting `KEYMANAGER_HOME` moves everything below that directory, which
    /// portable installations and tests use.
    ///
    /// # Errors
    /// Fails when the user has no home directory.
    pub fn for_user() -> Result<Self, NoHomeDirectory> {
        if let Some(root) = std::env::var_os("KEYMANAGER_HOME").filter(|v| !v.is_empty()) {
            return Ok(Self::below(Path::new(&root)));
        }
        let base = directories::BaseDirs::new().ok_or(NoHomeDirectory)?;
        let own = directories::ProjectDirs::from("", "", "keymanager").ok_or(NoHomeDirectory)?;
        Ok(Self {
            ssh: base.home_dir().join(".ssh"),
            config: own.config_dir().to_owned(),
            data: own.data_dir().to_owned(),
            runtime: match base.runtime_dir() {
                Some(directory) => directory.join("keymanager"),
                None => own.data_dir().join("run"),
            },
            gnupg: None,
            relocated: false,
        })
    }

    /// Keeps every location below `root`.
    pub fn below(root: &Path) -> Self {
        Self {
            ssh: root.join("ssh"),
            config: root.join("config"),
            data: root.join("data"),
            runtime: root.join("run"),
            gnupg: Some(root.join("gnupg")),
            relocated: true,
        }
    }

    /// Directory with SSH keys and configuration.
    pub fn ssh(&self) -> &Path {
        &self.ssh
    }

    /// The user's OpenSSH configuration.
    pub fn ssh_config(&self) -> PathBuf {
        self.ssh.join("config")
    }

    /// Hosts kept apart from the main configuration, for systems where that
    /// file is read-only.
    pub fn ssh_hosts(&self) -> PathBuf {
        self.ssh.join("keymanager.conf")
    }

    /// Whether the files are somewhere other than in the usual places.
    pub const fn is_relocated(&self) -> bool {
        self.relocated
    }

    /// Directory with OpenPGP keys, certificates and other data.
    pub fn data(&self) -> &Path {
        &self.data
    }

    /// Directory with the application's own OpenPGP keys.
    pub fn openpgp(&self) -> PathBuf {
        self.data.join("openpgp")
    }

    /// Directory of GnuPG, or `None` for the place that GnuPG chooses itself.
    pub fn gnupg(&self) -> Option<PathBuf> {
        self.gnupg.clone()
    }

    /// Where programs reach our own agent.
    pub fn agent_socket(&self) -> PathBuf {
        if cfg!(windows) {
            // Pipes have names of their own, which all users share.
            let user = std::env::var("USERNAME").unwrap_or_default();
            return PathBuf::from(format!(r"\\.\pipe\keymanager-agent-{user}"));
        }
        self.runtime.join("agent.sock")
    }

    /// Configuration file of git, or `None` for the place that git chooses.
    pub fn git_config(&self) -> Option<PathBuf> {
        self.relocated.then(|| self.config.join("gitconfig"))
    }

    /// The settings file.
    pub fn settings_file(&self) -> PathBuf {
        self.config.join("settings.toml")
    }
}
