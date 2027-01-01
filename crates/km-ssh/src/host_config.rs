//! Adds this computer to the SSH configuration of the account on a host, so that
//! logging in from there needs only a name.

use crate::config::{Document, EditError, check_host_name};
use crate::login::Login;
use crate::session::{SessionError, is_complete};

/// Prints the configuration on the host.
const READ_CONFIG: &str = include_str!("scripts/read-config.sh");
/// Replaces it, if it is still the same.
const WRITE_CONFIG: &str = include_str!("scripts/write-config.sh");

/// How a host can reach this computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Here {
    /// Name for the configuration there.
    pub name: String,
    /// Address, as the host sees it.
    pub address: String,
    /// The user's account on this computer.
    pub user: String,
}

/// What became of the entry on a host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Added {
    /// It is there now.
    Yes,
    /// There was one with this name, which stays as it is.
    Exists,
    /// Another program manages the file, so that it must not be changed.
    Managed,
}

impl Here {
    /// Whether an entry can be made from this.
    ///
    /// # Errors
    /// Names the part that is not usable.
    pub fn check(&self) -> Result<(), EditError> {
        // OpenSSH would take these for a user, a port or a pattern.
        let special = ['@', '[', ']', '%'];
        for (text, is_name) in [
            (&self.name, true),
            (&self.address, false),
            (&self.user, true),
        ] {
            if check_host_name(text).is_err()
                || text.contains(special)
                || (is_name && text.contains(':'))
            {
                return Err(EditError::InvalidValue(text.clone()));
            }
        }
        Ok(())
    }

    fn add_to(&self, document: &mut Document, key: &str) -> Result<(), EditError> {
        self.check()?;
        let name = &self.name;
        document.add_host(name)?;
        document.set(name, "HostName", &self.address)?;
        document.set(name, "User", &self.user)?;
        document.set(name, "IdentityFile", &format!("~/.ssh/{key}"))
    }

    /// The lines that a configuration gets. `key` is the file name of the key there.
    ///
    /// # Errors
    /// Fails when a part is not usable.
    pub fn lines(&self, key: &str) -> Result<String, EditError> {
        let mut document = Document::parse("");
        self.add_to(&mut document, key)?;
        Ok(document.to_string())
    }
}

/// Takes apart what [`READ_CONFIG`] printed: how the file is, and its contents.
/// Greetings of the shell may precede it.
fn parse(output: &str) -> Option<(&str, &str)> {
    let mark = "keymanager-config ";
    let start = if output.starts_with(mark) {
        0
    } else {
        output.find(&format!("\n{mark}"))? + 1
    };
    let (state, rest) = output.get(start + mark.len()..)?.split_once('\n')?;
    // The script adds a line break, as the last line may have none.
    let (text, _) = rest.rsplit_once("\nkeymanager-end\n").or_else(|| {
        // Nothing but the end follows if there is no file.
        rest.strip_suffix("keymanager-end\n").map(|text| (text, ""))
    })?;
    Some((state.trim(), text))
}

impl Login {
    /// Adds this computer to the configuration on the host. The old file is copied
    /// first.
    ///
    /// # Errors
    /// Fails when the file cannot be read, understood or changed.
    pub fn add_to_config(&self, here: &Here, key: &str) -> Result<Added, SessionError> {
        let failed = |text: String| SessionError::Config(text);
        let result = self.run(READ_CONFIG, "")?;
        let Some((state, text)) = parse(&result.output).filter(|_| result.code == Some(0)) else {
            return Err(failed(result.messages));
        };
        if state == "linked" {
            return Ok(Added::Managed);
        }
        // Writing it back would destroy letters that are not UTF-8.
        if text.contains('\u{fffd}') {
            return Err(failed("the file has letters that are not UTF-8".to_owned()));
        }
        let mut document = Document::parse(text);
        match here.add_to(&mut document, key) {
            Ok(()) => {}
            Err(EditError::HostExists(_)) => return Ok(Added::Exists),
            Err(error) => return Err(failed(error.to_string())),
        }
        let text = document.to_string();
        let result = self.run(WRITE_CONFIG, &format!("{state}\n{}\n{text}", text.len()))?;
        match result.code {
            Some(0) if is_complete(&result.output) => Ok(Added::Yes),
            Some(6) => Err(failed("the file has changed in the meantime".to_owned())),
            _ => Err(failed(result.messages)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn here() -> Here {
        Here {
            name: "desk".to_owned(),
            address: "desk.example.org".to_owned(),
            user: "me".to_owned(),
        }
    }

    const LINES: &str = "Host desk\n  HostName desk.example.org\n  User me\n  \
                         IdentityFile ~/.ssh/id_desk\n";

    #[test]
    fn entry_names_the_key_of_the_host() {
        assert_eq!(here().lines("id_desk").unwrap(), LINES);
        for address in ["", "a b", "-x", "a\nHost *", "me@desk"] {
            let address = address.to_owned();
            assert!(Here { address, ..here() }.lines("id_desk").is_err());
        }
    }

    #[test]
    fn answer_is_understood_after_greetings() {
        let text = |file: &str| format!("Hi\nkeymanager-config 1 2\n{file}\nkeymanager-end\n");
        for file in ["", "Host a", "Host a\n", "# keymanager-end\nx\n"] {
            assert_eq!(parse(&text(file)), Some(("1 2", file)), "{file:?}");
        }
        assert_eq!(parse("keymanager-config 1 2\nHost a\n"), None);
    }

    #[cfg(unix)]
    mod scripts {
        use super::*;
        use std::io::Write as _;
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        use std::path::Path;
        use std::process::{Command, Stdio};

        fn run(home: &Path, script: &str, input: &str) -> (Option<i32>, String) {
            let mut child = Command::new("sh")
                .args(["-c", script])
                .env("HOME", home)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(input.as_bytes()).unwrap();
            drop(stdin);
            let output = child.wait_with_output().unwrap();
            let text = String::from_utf8(output.stdout).unwrap();
            (output.status.code(), text)
        }

        #[test]
        fn configuration_is_replaced_only_if_it_is_still_the_same() {
            let home = tempfile::tempdir().unwrap();
            let folder = home.path().join(".ssh");
            let config = folder.join("config");
            let read = || {
                let (code, output) = run(home.path(), READ_CONFIG, "");
                assert_eq!(code, Some(0));
                let (state, text) = parse(&output).unwrap();
                (state.to_owned(), text.to_owned())
            };
            let write = |state: &str, size: usize, text: &str| {
                run(
                    home.path(),
                    WRITE_CONFIG,
                    &format!("{state}\n{size}\n{text}"),
                )
                .0
            };
            assert_eq!(read(), ("missing".to_owned(), String::new()));
            assert_eq!(write("missing", 7, "Host a\n"), Some(0));
            assert_eq!(write("missing", 7, "Host b\n"), Some(6));

            let mode = std::fs::Permissions::from_mode(0o640);
            std::fs::set_permissions(&config, mode).unwrap();
            let (state, text) = read();
            assert_eq!(text, "Host a\n");
            // Something was cut off on the way.
            assert_eq!(write(&state, 9, "Host b\n"), Some(4));
            assert_eq!(read().1, "Host a\n");
            assert_eq!(write(&state, 6, "Host b"), Some(0));
            assert_eq!(read().1, "Host b");
            let mode = std::fs::metadata(&config).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o640);

            let copies = std::fs::read_dir(folder.join("backups")).unwrap();
            let copies: Vec<_> = copies
                .map(|copy| std::fs::read_to_string(copy.unwrap().path()).unwrap())
                .collect();
            assert_eq!(copies, ["Host a\n"]);
            // Nothing else is left behind.
            assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 2);

            std::fs::rename(&config, folder.join("other")).unwrap();
            symlink("other", &config).unwrap();
            assert_eq!(read().0, "linked");
        }
    }
}
