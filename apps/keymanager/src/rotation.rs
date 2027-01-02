//! What the command line and the graphical interface have in common when they
//! replace SSH keys.

use crate::cli::ssh::client;
use crate::messages::printable;
use crate::ssh_keys::word;
use anyhow::{Result, bail};
use km_agent::git::Scope;
use km_core::algorithm::SshAlgorithm;
use km_platform::fs::is_same_file;
use km_platform::paths::Paths;
use km_ssh::config_file::ConfigFile;
use km_ssh::config_tree::{Root, Tree, TreeFile, Usage};
use km_ssh::rotation::{Rotation, RotationError, Rotations, Step, identity_value};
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

/// A free name for a new key, in the style of `ssh-keygen`.
pub fn free_name(algorithm: SshAlgorithm, existing: &[KeyEntry]) -> String {
    numbered(format!("id_{}", algorithm.id().replace('-', "_")), existing)
}

/// This name, with a number if a key has it already.
pub fn numbered(base: String, existing: &[KeyEntry]) -> String {
    let taken = |name: &str| existing.iter().any(|key| key.name == name);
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
    // Before a new key is made, which would be left over.
    match rotations.get(&old.name) {
        Err(RotationError::NotFound(_)) => {}
        Err(error) => return Err(error.into()),
        Ok(_) => bail!("{} is being replaced already", old.name),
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

/// Says that git signs with a key that is about to go away, and how to change that.
/// `successor` is the key that takes its place, if there is one.
///
/// Only the settings for all repositories count. Nobody knows where all the
/// repositories are.
pub fn git_note(paths: &Paths, key: &KeyEntry, successor: Option<&str>) -> Option<String> {
    if !signs_in_git(paths, key) {
        return None;
    }
    let name = printable(&key.name);
    let new = successor.map_or_else(|| "NAME".to_owned(), word);
    Some(format!(
        "Git signs with {name}, which fails once the key is gone. Choose {} with `keymanager git \
         setup --ssh-key {new} --save`.",
        successor.map_or_else(|| "another key".to_owned(), printable)
    ))
}

/// Whether git signs with the key in all repositories.
pub fn signs_in_git(paths: &Paths, key: &KeyEntry) -> bool {
    let current = crate::signing_setup::git(paths).current(&Scope::Global);
    // Without git, nothing signs with it either.
    current.is_ok_and(|current| {
        let value = current.key.filter(|_| current.format == "ssh");
        value.is_some_and(|value| is_signing_key(&value, key))
    })
}

/// Whether the value of `user.signingKey` stands for an SSH key. It is a public key,
/// or the name of a file with either part of the key.
fn is_signing_key(value: &str, key: &KeyEntry) -> bool {
    let data = |line: &str| line.split_whitespace().nth(1).map(str::to_owned);
    let own = data(&key.public_key);
    let literal = value.strip_prefix("key::").unwrap_or(value);
    if own.is_some() && data(literal) == own {
        return true;
    }
    let file = match (value.strip_prefix("~/"), std::env::home_dir()) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => PathBuf::from(value),
    };
    let public = std::fs::read_to_string(&file).ok();
    let is_copy = public.is_some_and(|text| own.is_some() && data(&text) == own);
    is_copy || is_same_file(&file, &key.path)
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
            let path = identity_value(&new.path);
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
    fn new_key_gets_a_free_name() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::new(dir.path());
        let algorithm = SshAlgorithm::Ed25519;
        let name = || free_name(algorithm, &store.list().unwrap());
        assert_eq!(name(), "id_ed25519");
        store.generate("id_ed25519", algorithm, "", None).unwrap();
        assert_eq!(name(), "id_ed25519_2");
    }

    #[test]
    fn damaged_progress_leaves_no_new_key_behind() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let store = KeyStore::new(paths.ssh());
        let algorithm = SshAlgorithm::Ed25519;
        store.generate("id", algorithm, "", None).unwrap();
        std::fs::create_dir_all(paths.ssh_rotations()).unwrap();
        std::fs::write(paths.ssh_rotations().join("id.json"), "{").unwrap();
        let successor = Successor::New {
            name: "next".to_owned(),
            algorithm,
            passphrase: None,
        };
        assert!(start(&paths, "id", &successor).is_err());
        assert!(store.get("next").is_err());
    }
}
