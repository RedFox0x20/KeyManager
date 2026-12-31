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
    /// Where the user keeps files.
    home: PathBuf,
    /// Settings that the administrator provides for all users.
    system_config: Option<PathBuf>,
    relocated: bool,
}

/// The pipe of the agent. With a `place` of its own, a copy of the program does not
/// use the agent for the usual files.
fn pipe(user: &str, place: Option<&Path>) -> PathBuf {
    let mut name = format!(r"\\.\pipe\keymanager-agent-{user}");
    if let Some(place) = place {
        let place = std::path::absolute(place).unwrap_or_else(|_| place.to_owned());
        // Windows does not tell capital letters apart. Going through the parts leaves
        // out a separator at the end.
        let place: PathBuf = place.components().collect();
        let place = place.to_string_lossy().to_lowercase();
        // FNV-1a. Later versions have to find the same name, which the hash of the
        // standard library does not promise. Nothing depends on it being hard to guess.
        let hash = place.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
        });
        name = format!("{name}-{hash:016x}");
    }
    name.into()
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
            home: base.home_dir().to_owned(),
            system_config: cfg!(unix).then(|| PathBuf::from("/etc/keymanager")),
            relocated: false,
        })
    }

    /// Keeps every location below `root`.
    #[must_use]
    pub fn below(root: &Path) -> Self {
        Self {
            ssh: root.join("ssh"),
            config: root.join("config"),
            data: root.join("data"),
            runtime: root.join("run"),
            gnupg: Some(root.join("gnupg")),
            home: root.to_owned(),
            system_config: None,
            relocated: true,
        }
    }

    /// Directory with SSH keys and configuration.
    #[must_use]
    pub fn ssh(&self) -> &Path {
        &self.ssh
    }

    /// The user's OpenSSH configuration.
    #[must_use]
    pub fn ssh_config(&self) -> PathBuf {
        self.ssh.join("config")
    }

    /// The keys that may log in to this account.
    #[must_use]
    pub fn ssh_authorized_keys(&self) -> PathBuf {
        self.ssh.join("authorized_keys")
    }

    /// Root of the file system in which the SSH server has its settings.
    #[must_use]
    pub fn system_root(&self) -> &Path {
        if self.relocated {
            &self.home
        } else {
            Path::new("/")
        }
    }

    /// Hosts kept apart from the main configuration, for systems where that
    /// file is read-only.
    #[must_use]
    pub fn ssh_hosts(&self) -> PathBuf {
        self.ssh.join("keymanager.conf")
    }

    /// Directory to suggest for files that the user takes elsewhere.
    #[must_use]
    pub fn home(&self) -> &Path {
        &self.home
    }

    /// Whether the files are somewhere other than in the usual places.
    #[must_use]
    pub const fn is_relocated(&self) -> bool {
        self.relocated
    }

    /// Directory with OpenPGP keys, certificates and other data.
    #[must_use]
    pub fn data(&self) -> &Path {
        &self.data
    }

    /// Directory with the application's own OpenPGP keys.
    #[must_use]
    pub fn openpgp(&self) -> PathBuf {
        self.data.join("openpgp")
    }

    /// Directory with certificates and their private keys.
    #[must_use]
    pub fn certificates(&self) -> PathBuf {
        self.data.join("certificates")
    }

    /// Directory with the certificate authorities for SSH.
    #[must_use]
    pub fn ssh_authorities(&self) -> PathBuf {
        self.data.join("ssh-ca")
    }

    /// Progress of replacing SSH keys.
    #[must_use]
    pub fn ssh_rotations(&self) -> PathBuf {
        self.data.join("ssh-rotations")
    }

    /// Record of what the application did.
    #[must_use]
    pub fn activity_log(&self) -> PathBuf {
        self.data.join("activity.jsonl")
    }

    /// Directory of GnuPG, or `None` for the place that GnuPG chooses itself.
    #[must_use]
    pub fn gnupg(&self) -> Option<PathBuf> {
        self.gnupg.clone()
    }

    /// Where programs reach our own agent.
    #[must_use]
    pub fn agent_socket(&self) -> PathBuf {
        if cfg!(windows) {
            // Pipes have names of their own, which all users share.
            let user = std::env::var("USERNAME").unwrap_or_default();
            let place = self.relocated.then_some(self.home.as_path());
            return pipe(&user, place);
        }
        self.runtime.join("agent.sock")
    }

    /// Configuration file of git, or `None` for the place that git chooses.
    #[must_use]
    pub fn git_config(&self) -> Option<PathBuf> {
        self.relocated.then(|| self.config.join("gitconfig"))
    }

    /// The settings file.
    #[must_use]
    pub fn settings_file(&self) -> PathBuf {
        self.config.join("settings.toml")
    }

    /// Files with values for settings that the user did not choose. The program
    /// only reads them. Later ones take precedence, and any may be missing.
    #[must_use]
    pub fn default_settings_files(&self) -> Vec<PathBuf> {
        self.system_config
            .iter()
            .chain([&self.config])
            .map(|directory| directory.join("defaults.toml"))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_place_has_a_pipe_of_its_own() {
        let name = |place: Option<&str>| pipe("me", place.map(Path::new));
        assert_eq!(name(None), Path::new(r"\\.\pipe\keymanager-agent-me"));
        // Another version of the program has to find this one.
        #[cfg(unix)]
        assert_eq!(
            name(Some("/portable")),
            Path::new(r"\\.\pipe\keymanager-agent-me-a0e8134bca3fa169")
        );
        assert_eq!(name(Some("/portable/")), name(Some("/Portable")));
        assert_ne!(name(Some("/portable")), name(Some("/other")));
    }
}
