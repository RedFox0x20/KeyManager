//! What the command line and the graphical interface have in common when they
//! replace SSH keys.

use crate::cli::ssh::client;
use anyhow::{Result, bail};
use km_core::algorithm::SshAlgorithm;
use km_platform::paths::Paths;
use km_ssh::config_file::ConfigFile;
use km_ssh::config_tree::{Root, Tree, TreeFile, Usage};
use km_ssh::rotation::{Rotation, Rotations, Step};
use km_ssh::store::{KeyEntry, KeyStore, PrivatePart};
use secrecy::SecretString;
use std::path::PathBuf;

/// The configuration of OpenSSH with all files that it includes.
fn config_tree(paths: &Paths) -> Tree {
    let user = |path| Root {
        path,
        system: false,
    };
    let mut roots = vec![user(paths.ssh_config())];
    if !paths.is_relocated() {
        let folder = if cfg!(windows) {
            std::env::var_os("ProgramData").map(|folder| PathBuf::from(folder).join("ssh"))
        } else {
            Some(PathBuf::from("/etc/ssh"))
        };
        roots.extend(folder.map(|folder| Root {
            path: folder.join("ssh_config"),
            system: true,
        }));
    }
    // Also when nothing includes it yet.
    roots.push(user(paths.ssh_hosts()));
    Tree::read(&roots)
}

/// The user's own configuration files, also those that others include.
pub fn user_files(paths: &Paths) -> Result<Vec<TreeFile>> {
    // The tree leaves out what it cannot read, which would hide all hosts.
    ConfigFile::open(paths.ssh_config())?;
    let files = config_tree(paths).files().to_vec();
    Ok(files.into_iter().filter(|file| !file.system).collect())
}

/// Where OpenSSH would use a key. Connects nowhere, and runs no programs that
/// the configuration names.
pub fn usage(paths: &Paths, key: &KeyEntry) -> Result<Usage> {
    Ok(config_tree(paths).usage(&client(paths), key)?)
}

/// The places in the configuration that name a key.
pub fn mentions(paths: &Paths, key: &KeyEntry) -> Vec<String> {
    config_tree(paths).mentions(key)
}

/// A free name for the successor of a key.
pub fn successor_name(old: &str, algorithm: SshAlgorithm, existing: &[KeyEntry]) -> String {
    let base = format!("id_{}", algorithm.id().replace('-', "_"));
    let taken = |name: &str| name == old || existing.iter().any(|key| key.name == name);
    std::iter::once(base.clone())
        .chain((2..=u32::MAX).map(|number| format!("{base}_{number}")))
        .find(|name| !taken(name))
        .unwrap_or(base)
}

/// The key that takes the place of another one.
pub enum Successor {
    Existing(String),
    New {
        name: String,
        algorithm: SshAlgorithm,
        passphrase: Option<SecretString>,
    },
}

/// Creates the successor if necessary, and notes the hosts to work on.
pub fn start(paths: &Paths, old: &str, successor: &Successor) -> Result<Rotation> {
    let store = KeyStore::new(paths.ssh());
    let rotations = Rotations::new(paths.ssh_rotations());
    let old = store.get(old)?;
    if rotations.get(&old.name).is_ok() {
        bail!("{} is being replaced already", old.name);
    }
    let new = match successor {
        Successor::Existing(name) => store.get(name)?,
        Successor::New {
            name,
            algorithm,
            passphrase,
        } => {
            let key = store.generate(name, *algorithm, &old.comment, passphrase.as_ref())?;
            crate::activity::record(paths, "Created an SSH key", name);
            key
        }
    };
    if new.private == PrivatePart::Missing {
        bail!("{} has no private key here", new.name);
    }
    rotations.start(&old, &new)?;
    let hosts = usage(paths, &old)?.hosts;
    let rotation = rotations.update(&old.name, |rotation| {
        for host in &hosts {
            rotation.add_found(host);
        }
    })?;
    crate::activity::record(paths, "Started to replace an SSH key", &old.name);
    Ok(rotation)
}

/// A change to a configuration file that was not saved yet.
pub struct ConfigChange {
    pub file: ConfigFile,
    pub text: String,
    /// Whether the file belongs to the system, so that we leave it alone.
    pub system: bool,
}

impl ConfigChange {
    pub fn diff(&self) -> String {
        similar::TextDiff::from_lines(self.file.text(), &self.text)
            .unified_diff()
            .header("current", "new")
            .to_string()
    }
}

/// Replaces the old key wherever the configuration names it. Sections that can
/// apply to unknown hosts are changed only if `everywhere`, because the new key
/// is not installed on those hosts.
pub fn plan_replacement(
    paths: &Paths,
    old: &KeyEntry,
    new: &KeyEntry,
    everywhere: bool,
) -> Result<Vec<ConfigChange>> {
    let mut changes = Vec::new();
    for file in config_tree(paths).files() {
        if let Some(text) = file.with_key(old, &new.name, everywhere)? {
            changes.push(ConfigChange {
                file: ConfigFile::open(&file.path)?,
                text,
                system: file.system,
            });
        }
    }
    Ok(changes)
}

/// Names the new key for hosts where OpenSSH would not find it by itself, for
/// example because the old one had a usual name.
///
/// Returns the changes, and the hosts without a section of their own.
pub fn plan_additions(
    paths: &Paths,
    rotation: &Rotation,
    new: &KeyEntry,
) -> Result<(Vec<ConfigChange>, Vec<String>)> {
    let using = usage(paths, new)?.hosts;
    let is_ready = |step| matches!(step, Step::Verified | Step::Finished);
    let mut missing: Vec<_> = rotation
        .hosts
        .iter()
        .filter(|host| is_ready(host.step) && !using.contains(&host.name))
        .map(|host| host.name.clone())
        .collect();
    let mut changes = Vec::new();
    for file in config_tree(paths)
        .files()
        .iter()
        .filter(|file| !file.system)
    {
        let mut document = file.document.clone();
        let mut is_changed = false;
        let mut failed = None;
        missing.retain(|host| {
            if document.host(host).is_none() {
                return true;
            }
            let path = new.path.display().to_string();
            // Other keys there may be needed too.
            match document.add_value(host, "IdentityFile", &path) {
                Ok(()) => is_changed = true,
                Err(error) => failed = Some(error),
            }
            false
        });
        if let Some(error) = failed {
            return Err(error.into());
        }
        if is_changed {
            let text = document.to_string();
            changes.push(ConfigChange {
                file: ConfigFile::open(&file.path)?,
                text,
                system: false,
            });
        }
    }
    Ok((changes, missing))
}

/// What the state of a host means.
pub const fn describe_step(step: Step) -> &'static str {
    match step {
        Step::Waiting => "waits for the new key",
        Step::Installed => "has the new key, not tested yet",
        Step::Verified => "works with the new key",
        Step::Finished => "done, the old key is removed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn successor_gets_a_free_name() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::new(dir.path());
        let algorithm = SshAlgorithm::Ed25519;
        let name = |old| successor_name(old, algorithm, &store.list().unwrap());
        assert_eq!(name("work"), "id_ed25519");
        assert_eq!(name("id_ed25519"), "id_ed25519_2");
        store.generate("id_ed25519", algorithm, "", None).unwrap();
        assert_eq!(name("work"), "id_ed25519_2");
    }
}
