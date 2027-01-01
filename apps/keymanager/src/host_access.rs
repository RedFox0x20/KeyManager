//! Which keys can log in to a host, which of its keys can log in here, and how both end.

use crate::activity::{LET_HOST_IN, SHUT_HOST_OUT, record};
use crate::messages::printable;
use anyhow::{Result, anyhow, bail};
use km_core::activity::Log;
use km_platform::paths::Paths;
use km_ssh::access::{KeyList, ListedKey, withdraw};
use km_ssh::login::Login;
use km_ssh::server::{Account, Listed};
use km_ssh::store::KeyStore;
use km_ssh::way_back::HostKey;

/// A key that can log in to a host.
#[derive(Debug, Clone)]
pub struct KeyThere {
    pub key: ListedKey,
    /// Its name, if it is a key of this computer.
    pub name: Option<String>,
    /// Whether it was used to find this out.
    pub is_in_use: bool,
}

impl KeyThere {
    /// The name here, or else what the list on the host says, for the user to read.
    pub fn title(&self) -> String {
        let text = self.name.as_deref().unwrap_or(&self.key.comment);
        if text.is_empty() {
            "No name".to_owned()
        } else {
            printable(text)
        }
    }
}

/// A key of a host that can log in to this computer.
#[derive(Debug, Clone)]
pub struct KeyOfHost {
    pub public_key: String,
    pub fingerprint: String,
    /// What the list here says about it.
    pub comment: String,
    /// Where the key is on the host, if we could look there.
    pub on_host: Option<HostKey>,
}

/// What is known about a host.
#[derive(Debug, Clone)]
pub struct Found {
    pub there: Vec<KeyThere>,
    /// How many lines of the list there are not understood.
    pub unclear: usize,
    /// Why no key can be removed there, and what to do instead.
    pub obstacle: Option<String>,
    pub of_host: Vec<KeyOfHost>,
}

impl Found {
    /// What the user should know before these keys are removed from the host.
    pub fn warnings(&self, chosen: &[&KeyThere]) -> Vec<&'static str> {
        let mut warnings = Vec::new();
        let logs_in = |key: &&KeyThere| !key.key.is_authority;
        let left = self.there.iter().filter(logs_in).count();
        if !chosen.is_empty() && chosen.len() >= left {
            warnings
                .push("No key will be left. Make sure that you can still log in with a password.");
        } else if chosen.iter().any(|key| key.is_in_use) {
            warnings
                .push("This computer logs in with one of these keys. It may not get in any more.");
        }
        if chosen.iter().any(|key| key.name.is_none()) {
            warnings.push(
                "At least one key is not from this computer, so it cannot be installed again from \
                 here.",
            );
        }
        warnings
    }
}

/// Name of the user on this computer.
pub fn user_name(paths: &Paths) -> String {
    let variables = ["USER", "LOGNAME", "USERNAME"];
    let name = variables.iter().find_map(|name| std::env::var(name).ok());
    name.filter(|name| !name.is_empty()).unwrap_or_else(|| {
        let folder = paths.home().file_name().unwrap_or_default();
        folder.to_string_lossy().into_owned()
    })
}

/// The account of the user on this computer.
pub fn account_here(paths: &Paths) -> Account {
    Account::here(
        paths.system_root(),
        paths.home(),
        &paths.ssh_authorized_keys(),
        &user_name(paths),
    )
}

/// Finds out everything about a host through a login.
pub fn find(login: &Login, host: &str, paths: &Paths) -> Result<Found> {
    let access = login.access()?;
    let ours = KeyStore::new(paths.ssh()).list()?;
    let there = access.list.keys.into_iter().map(|key| {
        let own = ours.iter().find(|own| own.fingerprint == key.fingerprint);
        KeyThere {
            name: own.map(|own| own.name.clone()),
            is_in_use: !key.is_authority && access.used_key.as_ref() == Some(&key.fingerprint),
            key,
        }
    });
    // The host may have a copy of a key of this computer. That is not its own.
    let is_own = |key: &HostKey| ours.iter().all(|own| own.fingerprint != key.fingerprint);
    let theirs: Vec<_> = access.own_keys.into_iter().filter(is_own).collect();
    Ok(Found {
        there: there.collect(),
        unclear: access.list.unclear,
        obstacle: access.obstacle,
        of_host: keys_of_host(host, theirs, paths)?,
    })
}

/// The keys of a host that can log in here, as far as this computer knows by itself.
pub fn find_here(host: &str, paths: &Paths) -> Result<Vec<KeyOfHost>> {
    keys_of_host(host, Vec::new(), paths)
}

/// Those keys that can log in here: `theirs`, which the host has, and what we let in.
fn keys_of_host(host: &str, theirs: Vec<HostKey>, paths: &Paths) -> Result<Vec<KeyOfHost>> {
    let list = KeyList::read(&paths.ssh_authorized_keys())?;
    let account = account_here(paths);
    // Only a help, so it does not matter if it cannot be read.
    let log = Log::new(paths.activity_log()).entries().unwrap_or_default();
    let was_let_in = |key: &ListedKey| {
        let subject = format!("{host} ({})", key.fingerprint);
        log.iter()
            .any(|entry| entry.action == LET_HOST_IN && entry.subject == subject)
    };
    let mut keys: Vec<KeyOfHost> = Vec::new();
    for key in list.keys.iter().filter(|key| !key.is_authority) {
        let on_host = theirs.iter().find(|own| own.fingerprint == key.fingerprint);
        if on_host.is_some() || was_let_in(key) {
            keys.push(KeyOfHost {
                public_key: key.public_key.clone(),
                fingerprint: key.fingerprint.clone(),
                comment: key.comment.clone(),
                on_host: on_host.cloned(),
            });
        }
    }
    // On some systems, the list is in another place.
    for key in theirs {
        let is_known = keys
            .iter()
            .any(|known| known.fingerprint == key.fingerprint);
        if !is_known && account.knows_here(&key.public_key) {
            keys.push(KeyOfHost {
                public_key: key.public_key.clone(),
                fingerprint: key.fingerprint.clone(),
                comment: String::new(),
                on_host: Some(key),
            });
        }
    }
    Ok(keys)
}

/// What shall be removed.
#[derive(Debug, Clone, Default)]
pub struct Removal {
    pub host: String,
    /// Keys that shall not log in to the host any more.
    pub there: Vec<KeyThere>,
    /// Keys of the host that shall not log in here any more.
    pub of_host: Vec<KeyOfHost>,
    /// Whether their files on the host are deleted too.
    pub delete_files: bool,
}

/// What a removal did.
#[derive(Debug, Default)]
pub struct Done {
    pub messages: Vec<String>,
    /// Whether one of the keys may still log in.
    pub is_incomplete: bool,
}

impl Removal {
    /// Whether this needs a login.
    pub fn needs_host(&self) -> bool {
        !self.there.is_empty() || self.delete_files && !self.of_host.is_empty()
    }

    /// Removes the keys. What concerns this computer comes first, since it always works.
    /// If something fails, the error also says what was done before.
    pub fn run(&self, login: impl FnOnce() -> Result<Login>, paths: &Paths) -> Result<Done> {
        let mut done = Done::default();
        match self.steps(login, paths, &mut done) {
            Err(error) if !done.messages.is_empty() => {
                let before = done.messages.join(" ");
                Err(anyhow!("{before} The rest failed: {error:#}"))
            }
            result => result.map(|()| done),
        }
    }

    fn steps(
        &self,
        login: impl FnOnce() -> Result<Login>,
        paths: &Paths,
        done: &mut Done,
    ) -> Result<()> {
        for key in &self.of_host {
            self.shut_out(key, paths)?;
            done.messages.push(format!(
                "{} can no longer log in to this computer with the key {}.",
                printable(&self.host),
                key.fingerprint
            ));
        }
        if !self.needs_host() {
            return Ok(());
        }
        let login = login()?;
        if self.delete_files {
            for key in self.of_host.iter().filter_map(|key| key.on_host.as_ref()) {
                login.delete_key(key)?;
                let name = printable(&key.name);
                let host = printable(&self.host);
                record(
                    paths,
                    "Deleted an SSH key on a host",
                    &format!("{} on {}", key.name, self.host),
                );
                done.messages
                    .push(format!("Deleted the key {name} on {host}."));
            }
        }
        // Last, because it can be the key with which we log in.
        self.remove_there(&login, paths, done)
    }

    fn shut_out(&self, key: &KeyOfHost, paths: &Paths) -> Result<()> {
        let list = paths.ssh_authorized_keys();
        let account = account_here(paths);
        let how = || account.how_to_remove("this computer");
        match withdraw(&list, &key.public_key) {
            Err(error) => bail!("{error}. {}", how()),
            Ok(_) if account.knows_here(&key.public_key) => bail!(
                "{} can still log in to this computer with the key {}. {}",
                printable(&self.host),
                key.fingerprint,
                how()
            ),
            Ok(_) => {}
        }
        let subject = format!("{} ({})", self.host, key.fingerprint);
        record(paths, SHUT_HOST_OUT, &subject);
        Ok(())
    }

    fn remove_there(&self, login: &Login, paths: &Paths, done: &mut Done) -> Result<()> {
        if self.there.is_empty() {
            return Ok(());
        }
        let keys: Vec<_> = self.there.iter().map(|key| &key.key).collect();
        login.remove_keys(&keys)?;
        let host = printable(&self.host);
        // Without a shared connection, our own key may have been the last way in.
        let listed = login
            .still_listed(&keys)
            .unwrap_or_else(|_| vec![Listed::Unknown; keys.len()]);
        for (key, listed) in self.there.iter().zip(listed) {
            let title = key.title();
            let name = key.name.as_deref().unwrap_or(&key.key.comment);
            record(
                paths,
                "Removed an SSH key from a host",
                &format!("{name} ({}) on {}", key.key.fingerprint, self.host),
            );
            done.messages.push(match listed {
                Listed::Nowhere => format!("{title} can no longer log in to {host}."),
                Listed::Unknown => format!(
                    "{title} was removed from {host}. Not every list of keys there could be \
                     checked."
                ),
                Listed::In(files) => {
                    done.is_incomplete = true;
                    format!(
                        "{title} was removed from ~/.ssh/authorized_keys on {host}, but is still \
                         in {}. Its administrator can remove it there.",
                        printable(&files.join(" and "))
                    )
                }
            });
        }
        Ok(())
    }
}
