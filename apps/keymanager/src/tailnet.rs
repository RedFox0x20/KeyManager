//! What the command line and the graphical interface have in common when they
//! set up devices of a Tailscale network.

use crate::rotation::user_files;
use anyhow::{Result, bail};
use km_platform::paths::Paths;
use km_ssh::config::{Document, Scope, check_host_name};
use km_ssh::config_file::ConfigFile;
use km_ssh::config_tree::TreeFile;
use km_ssh::store::KeyStore;
use km_ssh::tailscale::Device;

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

/// A section to write for a device.
pub struct Entry<'a> {
    /// Name in the configuration.
    pub name: &'a str,
    pub address: &'a str,
    /// Account on the device, if not the one with the user's own name.
    pub user: Option<&'a str>,
    /// Name of the key to log in with.
    pub key: Option<&'a str>,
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

/// Adds a section to the main file, or to the separate one for hosts if another
/// program manages the main file. Writes nothing.
pub fn plan(paths: &Paths, entry: &Entry) -> Result<Plan> {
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
        let includes = Document::parse(main.text()).includes();
        let is_included = includes
            .iter()
            .any(|(_, files)| files.iter().any(|f| f.ends_with("keymanager.conf")));
        (ConfigFile::open(paths.ssh_hosts())?, !is_included)
    } else {
        (main, false)
    };
    let mut document = Document::parse(file.text());
    document.add_host(entry.name)?;
    document.set(entry.name, "HostName", entry.address)?;
    if let Some(user) = entry.user {
        document.set(entry.name, "User", user)?;
    }
    if let Some(key) = entry.key {
        let key = KeyStore::new(paths.ssh()).get(key)?;
        document.set(entry.name, "IdentityFile", &key.path.display().to_string())?;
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
            key: Some("missing"),
            ..ENTRY
        };
        assert!(plan(&paths, &entry).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn managed_file_is_left_alone() {
        use std::os::unix::fs::PermissionsExt;
        for (config, needs_include) in [("", true), ("Include ~/.ssh/keymanager.conf\n", false)] {
            let (_dir, paths) = home(config);
            let read_only = std::fs::Permissions::from_mode(0o400);
            std::fs::set_permissions(paths.ssh_config(), read_only).unwrap();
            let plan = plan(&paths, &ENTRY).unwrap();
            assert_eq!(plan.file.path(), paths.ssh_hosts());
            assert_eq!(plan.needs_include, needs_include);
        }
    }
}
