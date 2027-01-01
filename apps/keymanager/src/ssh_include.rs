//! The line in the user's SSH configuration that lets OpenSSH read the hosts of this
//! program, which are in a file of their own.

use crate::activity::record;
use anyhow::Result;
use km_platform::fs::{Existing, create_private_dir, write_private};
use km_platform::paths::Paths;
use km_ssh::config::Document;
use km_ssh::config_file::ConfigFile;

/// Remembers that the line was there once. If it is gone later, the user removed it.
const MARK: &str = "ssh-config-included";

/// How the line names the file.
fn included(paths: &Paths) -> String {
    if paths.is_relocated() {
        // The short form means the real home.
        paths.ssh_hosts().display().to_string()
    } else {
        "~/.ssh/keymanager.conf".to_owned()
    }
}

/// Adds the line when this program runs for the first time, and returns whether it did.
/// Later, the main file belongs to the user alone.
pub fn include_once(paths: &Paths) -> Result<bool> {
    let mark = paths.data().join(MARK);
    if mark.exists() {
        return Ok(false);
    }
    let mut main = ConfigFile::open(paths.ssh_config())?;
    let mut document = Document::parse(main.text());
    let is_missing = !document.includes_our_hosts();
    if is_missing {
        if main.is_managed() {
            // It may be possible later.
            return Ok(false);
        }
        document.include_first(&included(paths))?;
        main.save(&document.to_string())?;
        let path = main.path().display().to_string();
        record(paths, "Changed the SSH configuration", &path);
    }
    create_private_dir(paths.data())?;
    write_private(&mark, b"", Existing::Replace)?;
    Ok(is_missing)
}

/// What the user has to do before OpenSSH reads the hosts of this program, if anything.
pub fn advice(paths: &Paths) -> Option<String> {
    let main = ConfigFile::open(paths.ssh_config()).ok()?;
    if Document::parse(main.text()).includes_our_hosts() {
        return None;
    }
    let file = included(paths);
    Some(if main.is_managed() {
        format!(
            "~/.ssh/config is read-only, so OpenSSH does not find the hosts of Key Manager yet. \
             Add this line at its top:\nInclude {file}\nWith home-manager, add this option:\n\
             programs.ssh.includes = [ \"{file}\" ];"
        )
    } else {
        format!(
            "OpenSSH does not find the hosts of Key Manager yet. Add this line at the top of \
             ~/.ssh/config:\nInclude {file}"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home(config: Option<&str>) -> (tempfile::TempDir, Paths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        std::fs::create_dir(paths.ssh()).unwrap();
        if let Some(config) = config {
            std::fs::write(paths.ssh_config(), config).unwrap();
        }
        (dir, paths)
    }

    fn read(paths: &Paths) -> String {
        std::fs::read_to_string(paths.ssh_config()).unwrap()
    }

    #[test]
    fn line_is_added_only_the_first_time() {
        for before in [None, Some("Host a\n  User me\n")] {
            let (_dir, paths) = home(before);
            assert!(advice(&paths).is_some());
            assert!(include_once(&paths).unwrap());
            // Not the file in the real home.
            let line = format!("Include {}\n", paths.ssh_hosts().display());
            let text = read(&paths);
            assert!(text.starts_with(&line), "{text}");
            assert!(text.ends_with(before.unwrap_or_default()), "{text}");
            assert_eq!(advice(&paths), None);

            // The user does not want it.
            std::fs::write(paths.ssh_config(), "").unwrap();
            assert!(!include_once(&paths).unwrap());
            assert_eq!(read(&paths), "");
            assert!(advice(&paths).is_some());
        }
    }

    #[test]
    fn file_that_has_the_line_stays_as_it_is() {
        let text = "Include ~/.ssh/keymanager.conf\n";
        let (_dir, paths) = home(Some(text));
        assert!(!include_once(&paths).unwrap());
        assert_eq!(read(&paths), text);
        assert!(!paths.ssh().join("backups").exists());
        std::fs::write(paths.ssh_config(), "").unwrap();
        assert!(!include_once(&paths).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn user_adds_the_line_to_a_read_only_file() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, paths) = home(Some("Host a\n"));
        let allow = |mode| {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(paths.ssh_config(), mode).unwrap();
        };
        allow(0o400);
        assert!(!include_once(&paths).unwrap());
        assert_eq!(read(&paths), "Host a\n");
        let text = advice(&paths).unwrap();
        assert!(
            text.contains("read-only") && text.contains("\nInclude "),
            "{text}"
        );
        // It is added once that is possible.
        allow(0o600);
        assert!(include_once(&paths).unwrap());
    }
}
