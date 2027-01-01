//! Installs a key on a host, and lets the host log in here if the user wants that. The
//! command line and the window do the same steps, but ask and tell in their own way.

use crate::activity::{INSTALLED_SSH_KEY, LET_HOST_IN, record};
use crate::host_access::account_here;
use crate::messages::printable;
use crate::new_keys;
use anyhow::{Context as _, Result, bail};
use km_core::algorithm::SshAlgorithm;
use km_core::settings::Settings;
use km_platform::paths::Paths;
use km_platform::tools::POST_QUANTUM_SSH_KEY;
use km_ssh::host_config::{Added, Here, INCLUDE};
use km_ssh::login::Login;
use km_ssh::session::Client;
use km_ssh::store::{KeyEntry, KeyStore};
use km_ssh::way_back::{self, HostKey, Wanted};
use secrecy::SecretString;

/// The name that the user chose for a key on a host, and that key if it exists. Without a
/// name, it is the usual one.
pub type Named = (Option<String>, Option<HostKey>);

/// Talks to the user during an installation.
pub trait Guide {
    /// What happens now.
    fn step(&self, text: &str);

    /// What was done, or what the user has to know or do.
    fn tell(&self, text: &str);

    /// Whether our commands may run through this login. A key for one command would run
    /// that command instead.
    fn may_run(&self, login: &Login) -> Result<bool>;

    /// Lets the user choose a name for a new key on the host, if they have not done so.
    fn name(&self, login: &Login, wanted: &Wanted<'_>) -> Result<Named>;

    /// The passphrase for a new key on the host, if it shall have one.
    fn passphrase(&self) -> Result<Option<SecretString>>;
}

/// What became of installing a key.
#[derive(Debug)]
pub struct Deployed {
    /// Whether nothing is left to do for the user.
    pub is_complete: bool,
}

/// The same for our key alone.
#[derive(Debug, Default)]
struct Installed {
    is_complete: bool,
    /// Whether the server accepts the key, as far as it tells.
    works: bool,
}

/// An installation.
pub struct Deployment<'a> {
    pub paths: &'a Paths,
    pub client: &'a Client,
    pub host: &'a str,
    /// The key to install there, unless only the host shall log in here.
    pub key: Option<&'a KeyEntry>,
    /// How the account on the host may log in here, if it may.
    pub back: Option<Back<'a>>,
}

/// How the account on a host logs in to this computer.
pub struct Back<'a> {
    /// File name of its key there, if the user chose one.
    pub name: Option<&'a str>,
    /// How a new key is made, if not as the settings say.
    pub algorithm: Option<SshAlgorithm>,
    /// Whether the key has to be there already.
    pub must_exist: bool,
    /// What to add to the SSH configuration there, if the user wants that.
    pub here: Option<&'a Here>,
}

/// Warns that a server does not accept a key, whoever has it in the list there.
pub fn refused_kind(host: &str, name: &str, public_key: &str) -> String {
    let instead = if public_key.starts_with(POST_QUANTUM_SSH_KEY) {
        " Post-quantum keys need OpenSSH 10.6 or newer there. For older servers, create an \
         Ed25519 key."
    } else {
        ""
    };
    format!(
        "warning: {host} does not accept keys of this kind, so {name} cannot log in there \
         yet.{instead}"
    )
}

impl Deployment<'_> {
    /// Adds the key to the account on the host, and the key of that account here if both
    /// ways are wanted.
    pub fn run(&self, login: &Login, guide: &dyn Guide) -> Result<Deployed> {
        let host = &printable(self.host);
        if !guide.may_run(login)? {
            bail!("nothing was sent to {host}; add the key there in another way");
        }
        let mut is_complete = true;
        if let Some(key) = self.key {
            guide.step("Logged in. Installing the key");
            is_complete = self.let_us_in(login, key, guide)?;
        }
        if let Some(back) = &self.back {
            guide.step(&format!("Looking for the key of {host}"));
            let key = self.key_of_host(login, back, guide)?;
            is_complete &= self.let_in(&key, guide)?;
            self.configure(login, &key, back, guide);
        }
        Ok(Deployed { is_complete })
    }

    /// Installs our key, and asks the server whether it accepts it. Returns false if
    /// something is left for the user to do.
    fn let_us_in(&self, login: &Login, key: &KeyEntry, guide: &dyn Guide) -> Result<bool> {
        let host = &printable(self.host);
        let installed = self.install(login, key, guide)?;
        if !installed.works {
            // The user knows why by now.
            return Ok(installed.is_complete);
        }
        if km_ssh::rotation::refuses(self.client, self.host, &key.public_key).unwrap_or(false) {
            // For example because others may write to the home directory there.
            guide.tell(&format!(
                "warning: {host} has {} in its list, but does not accept it. Check the settings \
                 of its SSH server, and the permissions of ~ and ~/.ssh there.",
                key.name
            ));
            return Ok(false);
        }
        guide.tell(&format!("{} can now log in to {host}.", key.name));
        Ok(installed.is_complete)
    }

    fn install(&self, login: &Login, key: &KeyEntry, guide: &dyn Guide) -> Result<Installed> {
        let (host, name) = (&printable(self.host), &key.name);
        let is_refused = login.accepted().accepts(&key.public_key) == Some(false);
        if is_refused {
            guide.tell(&refused_kind(host, name, &key.public_key));
        }
        let account = login.account()?;
        if let Some(account) = account.filter(|account| !account.takes_keys()) {
            if login.knows(&account, &key.public_key)? {
                return Ok(Installed {
                    is_complete: true,
                    works: !is_refused,
                });
            }
            guide.tell(&format!(
                "{host} does not take new keys from ~/.ssh/authorized_keys, so {name} cannot log \
                 in there yet. {}",
                account.instructions(host, &key.public_key)
            ));
            return Ok(Installed::default());
        }
        login.install_key(&key.public_key)?;
        let subject = format!("{name} on {}", self.host);
        record(self.paths, INSTALLED_SSH_KEY, &subject);
        if is_refused {
            guide.tell(&format!("{name} is now in the list of keys on {host}."));
        }
        Ok(Installed {
            is_complete: true,
            works: !is_refused,
        })
    }

    /// Finds the key of the account on the host, or creates one.
    fn key_of_host(&self, login: &Login, back: &Back<'_>, guide: &dyn Guide) -> Result<HostKey> {
        let host = &printable(self.host);
        let ours = KeyStore::new(self.paths.ssh()).list()?;
        let algorithm = match back.algorithm {
            Some(algorithm) => algorithm,
            None => new_keys::ssh(&Settings::load(self.paths)?.defaults).algorithm,
        };
        let mut wanted = Wanted {
            name: back.name,
            algorithm,
            our_keys: &ours,
        };
        let mut found = login.find_key(&wanted)?;
        let chosen;
        if found.is_none() && wanted.name.is_none() {
            (chosen, found) = guide.name(login, &wanted)?;
            wanted.name = chosen.as_deref();
        }
        if let Some(key) = found {
            guide.tell(&format!(
                "{host} has the key ~/.ssh/{} already. It is used as it is. For \
                 another one, choose another file name.",
                key.name
            ));
            return Ok(key);
        }
        if back.must_exist {
            let name = wanted.name.unwrap_or_default();
            bail!(
                "{host} has no key ~/.ssh/{name} of its own; enter another name, or choose a new key"
            );
        }
        let passphrase = guide.passphrase()?;
        guide.step(&format!("Creating a key on {host}"));
        let key = login.create_key(&wanted, passphrase.as_ref())?;
        let protection = if passphrase.is_some() {
            "It is encrypted."
        } else {
            "It is not encrypted."
        };
        guide.tell(&format!(
            "Created the key ~/.ssh/{} on {host}. {protection}",
            key.name
        ));
        Ok(key)
    }

    /// Makes the host use its key for this computer. If that is not possible, the user
    /// hears what to do there, as both keys work without it.
    fn configure(&self, login: &Login, key: &HostKey, back: &Back<'_>, guide: &dyn Guide) {
        let host = &printable(self.host);
        if let Some(here) = back.here {
            guide.step(&format!(
                "Adding this computer to the configuration on {host}"
            ));
            let name = &here.name;
            match login.add_to_config(here, &key.name) {
                Ok(Added::Yes) => {
                    guide.tell(&format!(
                        "{name} is in ~/.ssh/keymanager.conf on {host} now. To log in here from \
                         there, use: ssh {name}"
                    ));
                    return;
                }
                Ok(Added::Exists) => guide.tell(&format!(
                    "warning: ~/.ssh/config on {host} has an entry named {name} already. It stays \
                     as it is."
                )),
                Ok(Added::NeedsInclude) => {
                    guide.tell(&format!(
                        "warning: ~/.ssh/config on {host} is read-only, or another program manages \
                         it. Add this line at its top: {INCLUDE}\nThen log in here from there \
                         with: ssh {name}"
                    ));
                    return;
                }
                Err(error) => guide.tell(&format!("warning: {name} was not added. {error}")),
            }
        }
        if !key.has_usual_name() {
            guide.tell(&format!(
                "OpenSSH on {host} does not try this key by itself. Use it there with ssh -i \
                 '~/.ssh/{0}', or add this line to ~/.ssh/config there: IdentityFile \
                 \"~/.ssh/{0}\"",
                key.name
            ));
        }
    }

    /// Allows the host to log in to this computer with its key. Returns false if the user
    /// has to do it instead.
    fn let_in(&self, key: &HostKey, guide: &dyn Guide) -> Result<bool> {
        let (host, fingerprint) = (&printable(self.host), &key.fingerprint);
        let list = self.paths.ssh_authorized_keys();
        let account = account_here(self.paths);
        if !account.takes_keys() {
            if account.knows_here(&key.public_key) {
                guide.tell(&format!(
                    "This computer accepts the key of {host} ({fingerprint}) already."
                ));
                return Ok(true);
            }
            guide.tell(&format!(
                "This computer does not take new keys from ~/.ssh/authorized_keys, so {host} \
                 ({fingerprint}) cannot log in here yet. {}",
                account.instructions("this computer", &key.public_key)
            ));
            return Ok(false);
        }
        let place = list.display();
        // The user can add the line there if we may not.
        let is_added = way_back::authorize(&list, &key.public_key)
            .with_context(|| format!("add this line to {place} yourself: {}", key.public_key))?;
        if is_added {
            let subject = format!("{} ({fingerprint})", self.host);
            record(self.paths, LET_HOST_IN, &subject);
            guide.tell(&format!(
                "Added the key of {host} ({fingerprint}) to {place}. It can log in here if this \
                 computer runs an SSH server that accepts this type of key. This was not tested."
            ));
        } else {
            guide.tell(&format!(
                "The key of {host} ({fingerprint}) is in {place} already."
            ));
        }
        Ok(true)
    }
}
