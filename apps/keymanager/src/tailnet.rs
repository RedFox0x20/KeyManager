//! What the command line and the graphical interface have in common when they
//! set up hosts, such as the devices of a Tailscale network.

use crate::rotation::user_files;
use anyhow::{Result, bail};
use km_platform::paths::Paths;
use km_ssh::config::{Document, Scope, check_host_name};
use km_ssh::config_file::ConfigFile;
use km_ssh::config_tree::TreeFile;
use km_ssh::rotation::identity_value;
use km_ssh::store::KeyStore;
use km_ssh::tailscale::Device;
use std::path::PathBuf;

/// Why connections fail although a device is online.
pub const NOT_DIRECT: &str = "Tailscale runs here without a network interface, so ssh cannot reach \
    the devices directly.";
/// What is missing before the separate file for hosts has an effect.
pub const NEEDS_INCLUDE: &str = "OpenSSH reads ~/.ssh/keymanager.conf only after you add `Include \
    ~/.ssh/keymanager.conf` to your configuration.";
/// Why a key makes no difference.
pub const TAILSCALE_SSH: &str = "This device uses Tailscale SSH: the rules of the network decide \
    who may log in, not keys.";

/// Name in the SSH configuration that stands for a device, if there is one.
pub fn configured_as(files: &[TreeFile], device: &Device) -> Option<String> {
    let sections = files.iter().flat_map(|file| file.document.sections());
    sections
        .filter(|section| !section.scope.is_general())
        .find_map(|section| {
            let Scope::Host(names) = &section.scope else {
                return None;
            };
            let address = section.get("HostName");
            let is_device = |name: &&String| device.is_called(address.unwrap_or(name));
            names.iter().find(is_device).cloned()
        })
}

/// A key to log in with, by its name.
#[derive(Debug, Clone, Copy)]
pub enum Key<'a> {
    Existing(&'a str),
    /// One that is created before the section is written.
    #[cfg(feature = "gui")]
    New(&'a str),
}

impl Key<'_> {
    /// Where the private key is, or will be.
    fn path(self, paths: &Paths) -> Result<PathBuf> {
        let store = KeyStore::new(paths.ssh());
        match self {
            Self::Existing(name) => Ok(store.get(name)?.path),
            #[cfg(feature = "gui")]
            Self::New(name) => {
                store.check_new(name)?;
                Ok(paths.ssh().join(name))
            }
        }
    }
}

/// A section to write for a host.
pub struct Entry<'a> {
    /// Name in the configuration.
    pub name: &'a str,
    pub address: &'a str,
    /// Account on the host, if not the one with the user's own name.
    pub user: Option<&'a str>,
    pub port: Option<u16>,
    pub key: Option<Key<'a>>,
}

impl Entry<'_> {
    /// What to log in to while the configuration does not have the section, or
    /// while the key in it does not work yet.
    pub fn login(&self) -> String {
        self.user.map_or_else(
            || self.address.to_owned(),
            |user| format!("{user}@{}", self.address),
        )
    }
}

/// A configuration file, and what it would contain with a new section.
#[derive(Debug)]
pub struct Plan {
    pub file: ConfigFile,
    pub text: String,
    /// Whether the user still has to include the file, so that OpenSSH reads it.
    pub needs_include: bool,
}

/// Checks what goes to `ssh` without the configuration.
pub fn check_login(entry: &Entry) -> Result<()> {
    check_host_name(entry.address)?;
    // OpenSSH would take these for a user, a port or a placeholder.
    if entry.address.contains(['@', '[', ']', '%']) {
        bail!(
            "`{}` is not an address; the user name and the port have fields of their own",
            entry.address
        );
    }
    if let Some(user) = entry.user
        && (check_host_name(user).is_err() || user.contains(['@', ':', '[', ']', '%']))
    {
        bail!("`{user}` cannot be a user name");
    }
    Ok(())
}

/// Whether OpenSSH would not read a new section, because another program manages
/// the main file, and it does not include the separate one for hosts.
#[cfg(feature = "gui")]
pub fn needs_include(paths: &Paths) -> bool {
    ConfigFile::open(paths.ssh_config())
        .is_ok_and(|main| main.is_managed() && !includes_hosts(&main))
}

/// Whether the main file includes the separate one, and not only for the named
/// host in whose section the line is.
fn includes_hosts(main: &ConfigFile) -> bool {
    let includes = Document::parse(main.text()).includes();
    includes.iter().any(|(scope, files)| {
        scope.is_general() && files.iter().any(|f| f.ends_with("keymanager.conf"))
    })
}

/// Adds a section to the main file, or to the separate one for hosts if another
/// program manages the main file. Writes nothing.
pub fn plan(paths: &Paths, entry: &Entry) -> Result<Plan> {
    check_login(entry)?;
    check_host_name(entry.name)?;
    // OpenSSH would take these for a user, a port or a pattern.
    if entry.name.contains(['@', ':', '[', ']', '%']) {
        bail!("`{}` cannot be the name of a host", entry.name);
    }
    let is_taken = |file: &TreeFile| {
        file.document.sections().iter().any(|section| {
            matches!(&section.scope, Scope::Host(names)
                if names.iter().any(|name| name.eq_ignore_ascii_case(entry.name)))
        })
    };
    if let Some(file) = user_files(paths)?.iter().find(|file| is_taken(file)) {
        let place = file.path.display();
        bail!("there is a host named {} already in {place}", entry.name);
    }
    let main = ConfigFile::open(paths.ssh_config())?;
    let (file, needs_include) = if main.is_managed() {
        (ConfigFile::open(paths.ssh_hosts())?, !includes_hosts(&main))
    } else {
        (main, false)
    };
    let mut document = Document::parse(file.text());
    document.add_host(entry.name)?;
    document.set(entry.name, "HostName", entry.address)?;
    if let Some(user) = entry.user {
        document.set(entry.name, "User", user)?;
    }
    if let Some(port) = entry.port {
        document.set(entry.name, "Port", &port.to_string())?;
    }
    if let Some(key) = entry.key {
        let path = key.path(paths)?;
        document.set(entry.name, "IdentityFile", &identity_value(&path))?;
    }
    Ok(Plan {
        file,
        text: document.to_string(),
        needs_include,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENTRY: Entry = Entry {
        name: "web",
        address: "web.example.ts.net",
        user: Some("me"),
        port: None,
        key: None,
    };

    fn home(config: &str) -> (tempfile::TempDir, Paths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        std::fs::create_dir(paths.ssh()).unwrap();
        std::fs::write(paths.ssh_config(), config).unwrap();
        (dir, paths)
    }

    #[test]
    fn section_goes_before_general_ones() {
        let (_dir, paths) = home("Host *\n  User other\n");
        let plan = plan(&paths, &ENTRY).unwrap();
        let section = "Host web\n  HostName web.example.ts.net\n  User me\n";
        assert!(plan.text.starts_with(section), "{}", plan.text);
        assert!(!plan.needs_include);
    }

    #[test]
    fn port_is_written_if_it_is_known() {
        let (_dir, paths) = home("");
        let port = Some(2222);
        let plan = plan(&paths, &Entry { port, ..ENTRY }).unwrap();
        assert!(plan.text.contains("  Port 2222\n"), "{}", plan.text);
    }

    #[test]
    fn address_must_be_nothing_else() {
        for address in ["", "-oX", "me@web", "[::1]", "a b", "%h"] {
            assert!(
                check_login(&Entry { address, ..ENTRY }).is_err(),
                "{address}"
            );
        }
        for user in ["-x", "a@b", "a b"] {
            let user = Some(user);
            assert!(check_login(&Entry { user, ..ENTRY }).is_err(), "{user:?}");
        }
        assert!(
            check_login(&Entry {
                address: "::1",
                ..ENTRY
            })
            .is_ok()
        );
    }

    #[test]
    fn name_that_is_taken_is_refused() {
        // The other name in the section counts too.
        let (_dir, paths) = home("Host old WEB\n  User other\n");
        let error = plan(&paths, &ENTRY).unwrap_err().to_string();
        assert!(error.contains("already"), "{error}");
    }

    #[test]
    fn missing_key_is_refused() {
        let (_dir, paths) = home("");
        let entry = Entry {
            key: Some(Key::Existing("missing")),
            ..ENTRY
        };
        assert!(plan(&paths, &entry).is_err());
    }

    #[cfg(feature = "gui")]
    #[test]
    fn section_names_a_key_that_is_created_later() {
        let (_dir, paths) = home("");
        let entry = |key| Entry {
            key: Some(key),
            ..ENTRY
        };
        let before = plan(&paths, &entry(Key::New("later"))).unwrap().text;
        let path = paths.ssh().join("later").display().to_string();
        assert!(before.contains(&path), "{before}");
        assert!(!paths.ssh().join("later").exists());

        let algorithm = km_core::algorithm::SshAlgorithm::Ed25519;
        KeyStore::new(paths.ssh())
            .generate("later", algorithm, "", None)
            .unwrap();
        let after = plan(&paths, &entry(Key::Existing("later"))).unwrap().text;
        assert_eq!(after, before);
        // The name is taken now.
        assert!(plan(&paths, &entry(Key::New("later"))).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn managed_file_is_left_alone() {
        use std::os::unix::fs::PermissionsExt;
        for (config, needs_include) in [
            ("", true),
            ("Include ~/.ssh/keymanager.conf\n", false),
            ("Host other\n  Include ~/.ssh/keymanager.conf\n", true),
        ] {
            let (_dir, paths) = home(config);
            let read_only = std::fs::Permissions::from_mode(0o400);
            std::fs::set_permissions(paths.ssh_config(), read_only).unwrap();
            let plan = plan(&paths, &ENTRY).unwrap();
            assert_eq!(plan.file.path(), paths.ssh_hosts());
            assert_eq!(plan.needs_include, needs_include);
        }
    }
}
