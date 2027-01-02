//! The keys of servers that OpenSSH remembers, and how to forget one.
//!
//! `ssh-keygen` finds the entries, so that hashed names work too.

use crate::config_file::{back_up, is_managed};
use crate::session::{Client, SessionError, effective_settings};
use km_platform::command::{Logged as _, Purpose};
use km_platform::fs::{Existing, WriteError, private_temp_dir, write_private};
use km_platform::tools::background_command;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;

/// The port that is not part of the name of a server.
const USUAL_PORT: &str = "22";

/// The remembered keys could not be read or changed.
#[derive(Debug, thiserror::Error)]
pub enum KnownHostsError {
    /// The host is not usable.
    #[error(transparent)]
    Session(#[from] SessionError),
    /// OpenSSH refuses its configuration.
    #[error("OpenSSH cannot tell where it keeps the keys of servers: {0}")]
    Settings(String),
    /// `ssh-keygen` failed.
    #[error("ssh-keygen cannot use {path}: {reason}")]
    Keygen {
        /// The file.
        path: PathBuf,
        /// What it said.
        reason: String,
    },
    /// Another program manages the file, so edits here would be lost.
    #[error("{0} is read-only or managed by another program, such as home-manager")]
    Managed(PathBuf),
    /// Something was added in the meantime.
    #[error("{0} was just changed by another program, so try again")]
    ChangedOutside(PathBuf),
    /// The backup failed, so nothing was changed.
    #[error("nothing was changed, because the backup failed: {0}")]
    Backup(#[source] WriteError),
    /// The file could not be written.
    #[error(transparent)]
    Write(#[from] WriteError),
    /// A file could not be read.
    #[error("cannot access {path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
}

/// What a line about a server means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Meaning {
    /// The server has this key.
    Key,
    /// Certificates by this key are accepted (`@cert-authority`).
    Authority,
    /// The key must not be accepted (`@revoked`).
    Revoked,
}

/// A line about a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownKey {
    /// The file that has it.
    pub file: PathBuf,
    /// Number of the line, starting with 1.
    pub line: usize,
    /// What it means.
    pub meaning: Meaning,
    /// Kind of the key, as OpenSSH calls it, such as `ED25519`.
    pub kind: String,
    /// SHA-256 fingerprint.
    pub fingerprint: String,
}

/// Where OpenSSH looks for the key of a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownHost {
    /// Name of the server in the files: the `HostKeyAlias`, or the name or address
    /// with the port if that is not 22.
    pub name: String,
    /// The files of the user that exist.
    pub files: Vec<PathBuf>,
    /// The files of the system that exist, which are never changed here.
    pub system_files: Vec<PathBuf>,
}

/// The result of forgetting a server.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Forgotten {
    /// The lines that are gone.
    pub removed: Vec<KnownKey>,
    /// Lines about the server that stay: those of the system, and those about
    /// authorities and revoked keys.
    pub left: Vec<KnownKey>,
    /// Copies of the files as they were.
    pub backups: Vec<PathBuf>,
}

/// Takes the names of files apart. OpenSSH prints them with spaces between them and
/// no quotes, so names with spaces are recognised by their existence. Files that do
/// not exist are left out.
fn existing_files(names: &str) -> Vec<PathBuf> {
    let words: Vec<_> = names.split(' ').collect();
    let mut files = Vec::new();
    let mut start = 0;
    while start < words.len() {
        let mut ends = (start + 1..=words.len()).rev();
        let found = ends.find_map(|end| {
            let path = PathBuf::from(words[start..end].join(" "));
            path.is_file().then_some((path, end))
        });
        start = found.as_ref().map_or(start + 1, |(_, end)| *end);
        files.extend(found.map(|(path, _)| path));
    }
    files
}

/// Understands the settings that `ssh -G` prints.
fn parse_settings(settings: &str) -> Option<KnownHost> {
    let get = |name: &str| {
        let mut lines = settings.lines();
        lines.find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
    };
    let files = |name| get(name).map_or_default(existing_files);
    let name = match (get("hostkeyalias"), get("port")?) {
        (Some(alias), _) => alias.to_owned(),
        (None, USUAL_PORT) => get("hostname")?.to_owned(),
        (None, port) => format!("[{}]:{port}", get("hostname")?),
    };
    Some(KnownHost {
        name,
        files: files("userknownhostsfile"),
        system_files: files("globalknownhostsfile"),
    })
}

/// Runs `ssh-keygen` on a file. The result has its exit code.
fn keygen(
    purpose: Purpose,
    arguments: &[&str],
    name: &str,
    file: &Path,
) -> io::Result<std::process::Output> {
    background_command("ssh-keygen")
        .args(arguments)
        .arg(name)
        .arg("-f")
        .arg(file)
        .stdin(Stdio::null())
        .logged()
        .purpose(purpose)
        .output()
}

/// Understands what `ssh-keygen -l -F` prints: a line with the place, and one with
/// the key.
fn parse_keys(output: &str, file: &Path) -> Vec<KnownKey> {
    let mut keys = Vec::new();
    let mut place = None;
    for line in output.lines() {
        if let Some((_, found)) = line
            .strip_prefix("# Host ")
            .and_then(|line| line.split_once(" found: line "))
        {
            let mut words = found.split_whitespace();
            let number = words.next().and_then(|number| number.parse().ok());
            let meaning = match words.next() {
                Some("CA") => Meaning::Authority,
                Some("REVOKED") => Meaning::Revoked,
                _ => Meaning::Key,
            };
            place = number.map(|number| (number, meaning));
        } else if let Some((line_number, meaning)) = place.take() {
            let mut words = line.split_whitespace().skip(1);
            if let (Some(kind), Some(fingerprint)) = (words.next(), words.next()) {
                keys.push(KnownKey {
                    file: file.to_owned(),
                    line: line_number,
                    meaning,
                    kind: kind.to_owned(),
                    fingerprint: fingerprint.to_owned(),
                });
            }
        }
    }
    keys
}

impl Client {
    /// Finds out under which name and in which files OpenSSH remembers the key of a
    /// host. Connects nowhere, but `Match exec` in the configuration runs its
    /// program, as for every connection.
    ///
    /// # Errors
    /// Fails when the host name is not usable or OpenSSH refuses its configuration.
    pub fn known_host(&self, host: &str) -> Result<KnownHost, KnownHostsError> {
        let settings = effective_settings(self.arguments(host)?);
        let settings = settings.map_err(KnownHostsError::Settings)?;
        parse_settings(&settings)
            .ok_or_else(|| KnownHostsError::Settings("`ssh -G` did not name the server".to_owned()))
    }
}

impl KnownHost {
    /// Everything that OpenSSH remembers about the server.
    ///
    /// # Errors
    /// Fails when `ssh-keygen` is missing or cannot read a file.
    pub fn keys(&self) -> Result<Vec<KnownKey>, KnownHostsError> {
        let mut keys = Vec::new();
        for file in self.files.iter().chain(&self.system_files) {
            keys.extend(self.keys_in(file)?);
        }
        Ok(keys)
    }

    fn keys_in(&self, file: &Path) -> Result<Vec<KnownKey>, KnownHostsError> {
        let output =
            keygen(Purpose::Discovery, &["-l", "-F"], &self.name, file).map_err(|source| {
                let path = "ssh-keygen".into();
                KnownHostsError::Io { path, source }
            })?;
        // It ends with 1 if there is nothing.
        if !matches!(output.status.code(), Some(0 | 1)) {
            return Err(refused(file, &output.stderr));
        }
        Ok(parse_keys(&String::from_utf8_lossy(&output.stdout), file))
    }

    /// Makes OpenSSH forget the keys of the server, so that it asks about the next
    /// one as for a new server. Do this only if the user knows why the key changed.
    ///
    /// A line that names several servers goes as a whole. Each file is copied to the
    /// folder `backups` next to it before it changes.
    ///
    /// # Errors
    /// Fails when a file cannot be read or changed. That file is as before then, but
    /// others may have changed already.
    pub fn forget(&self) -> Result<Forgotten, KnownHostsError> {
        let mut result = Forgotten::default();
        for file in &self.files {
            let mut keys = self.keys_in(file)?;
            keys.retain(|key| key.meaning == Meaning::Key);
            if !keys.is_empty() {
                result.backups.push(self.forget_in(file)?);
                result.removed.append(&mut keys);
            }
        }
        result.left = self.keys()?;
        Ok(result)
    }

    /// Lets `ssh-keygen` work on a copy. It would replace a link by a file, and
    /// overwrite an older copy that the user may need.
    fn forget_in(&self, file: &Path) -> Result<PathBuf, KnownHostsError> {
        let failed = |path: &Path| {
            let path = path.to_owned();
            move |source| KnownHostsError::Io { path, source }
        };
        if is_managed(file) {
            return Err(KnownHostsError::Managed(file.to_owned()));
        }
        let before = std::fs::read(file).map_err(failed(file))?;
        let folder = private_temp_dir("km-").map_err(failed(&std::env::temp_dir()))?;
        let copy = folder.path().join("known_hosts");
        write_private(&copy, &before, Existing::Keep)?;
        let output = keygen(Purpose::Action, &["-R"], &self.name, &copy)
            .map_err(failed("ssh-keygen".as_ref()))?;
        if !output.status.success() {
            let message = String::from_utf8_lossy(&output.stderr);
            let message = message.replace(&copy.display().to_string(), "the file");
            return Err(refused(file, message.as_bytes()));
        }
        let after = std::fs::read(&copy).map_err(failed(&copy))?;

        let name = file.file_name().unwrap_or("known_hosts".as_ref());
        let backups = file.with_file_name("backups");
        let backup = back_up(&backups, &name.to_string_lossy(), &before);
        let backup = backup.map_err(KnownHostsError::Backup)?;
        // A login in the meantime may have added a server.
        if std::fs::read(file).map_err(failed(file))? != before {
            return Err(KnownHostsError::ChangedOutside(file.to_owned()));
        }
        write_private(file, &after, Existing::Replace)?;
        Ok(backup)
    }
}

fn refused(file: &Path, messages: &[u8]) -> KnownHostsError {
    let messages = String::from_utf8_lossy(messages);
    let lines: Vec<_> = messages.lines().map(str::trim).collect();
    KnownHostsError::Keygen {
        path: file.to_owned(),
        reason: lines.join("; "),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn key() -> (String, String) {
        let algorithm = km_core::algorithm::SshAlgorithm::Ed25519;
        let key = crate::key::generate(algorithm, "", None).unwrap();
        let public = key.public_key();
        let fingerprint = public.fingerprint(ssh_key::HashAlg::Sha256).to_string();
        (public.to_openssh().unwrap(), fingerprint)
    }

    #[test]
    fn name_and_files_are_found_like_openssh_does() {
        if !km_testkit::have_tools(&["ssh"]) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let [spaced, second] = ["a folder/known hosts", "second"].map(|n| dir.path().join(n));
        write(&spaced, "");
        write(&second, "");
        let config = dir.path().join("config");
        let text = format!(
            "Host *\n  GlobalKnownHostsFile {}\n  UserKnownHostsFile /no/such \"{}\" {}\n\
             Host alias\n  Port 2222\n  HostKeyAlias Web\n\
             Host port\n  HostName WEB.example.org\n  Port 2222\n",
            second.display(),
            spaced.display(),
            second.display(),
        );
        write(&config, &text);
        let client = Client::with_config(config);
        for (host, name) in [
            ("alias", "web"),
            ("port", "[web.example.org]:2222"),
            ("Plain", "plain"),
        ] {
            let known = client.known_host(host).unwrap();
            assert_eq!(known.name.to_lowercase(), name);
            assert_eq!(known.files, [spaced.clone(), second.clone()]);
            assert_eq!(known.system_files, std::slice::from_ref(&second));
        }
        let port = client.with_port(Some(23)).known_host("plain").unwrap();
        assert_eq!(port.name, "[plain]:23");
    }

    #[test]
    fn only_this_server_is_forgotten() {
        if !km_testkit::have_tools(&["ssh-keygen"]) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let [plain, hashed, system] =
            ["one/known", "two/known", "system"].map(|n| dir.path().join(n));
        let ((old, old_print), (other, _)) = (key(), key());
        let stays = format!("[web]:2222 {other}\nmail {old}\n");
        write(
            &plain,
            &format!("# mine\nweb,192.0.2.1 {old}\n@cert-authority web {other}\n{stays}"),
        );
        write(&hashed, &format!("web {old}\n{stays}"));
        let status = background_command("ssh-keygen")
            .args(["-q", "-H", "-f"])
            .arg(&hashed)
            .stderr(Stdio::null())
            .status();
        assert!(status.unwrap().success());
        std::fs::remove_file(dir.path().join("two/known.old")).unwrap();
        write(&system, &format!("web {old}\n"));
        let host = |name: &str| KnownHost {
            name: name.to_owned(),
            files: vec![plain.clone(), hashed.clone()],
            system_files: vec![system.clone()],
        };
        let web = host("web");
        assert_eq!(web.keys().unwrap().len(), 4);

        let before = std::fs::read(&plain).unwrap();
        let result = web.forget().unwrap();
        let places: Vec<_> = result.removed.iter().map(|k| (&k.file, k.line)).collect();
        assert_eq!(places, [(&plain, 2), (&hashed, 1)]);
        assert!(
            result
                .removed
                .iter()
                .all(|k| k.fingerprint == old_print && k.kind == "ED25519")
        );
        let left: Vec<_> = result.left.iter().map(|k| (&k.file, k.meaning)).collect();
        assert_eq!(
            left,
            [(&plain, Meaning::Authority), (&system, Meaning::Key)]
        );
        assert_eq!(std::fs::read(&result.backups[0]).unwrap(), before);
        let text = std::fs::read_to_string(&plain).unwrap();
        assert_eq!(
            text,
            format!("# mine\n@cert-authority web {other}\n{stays}")
        );
        // No copy that nobody told about.
        for folder in ["one", "two"] {
            assert_eq!(
                std::fs::read_dir(dir.path().join(folder)).unwrap().count(),
                2
            );
        }
        for name in ["mail", "[web]:2222"] {
            assert_eq!(host(name).keys().unwrap().len(), 2, "{name}");
        }
        let again = web.forget().unwrap();
        assert_eq!((again.removed.len(), again.backups.len()), (0, 0));
    }

    #[test]
    fn file_that_ssh_keygen_refuses_stays_as_it_is() {
        if !km_testkit::have_tools(&["ssh-keygen"]) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("known");
        let text = format!("web {}\nweb nonsense\n", key().0);
        write(&file, &text);
        let web = KnownHost {
            name: "web".to_owned(),
            files: vec![file.clone()],
            system_files: Vec::new(),
        };
        let error = web.forget().unwrap_err();
        assert!(matches!(error, KnownHostsError::Keygen { .. }), "{error}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
        let mut permissions = file.metadata().unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&file, permissions).unwrap();
        assert!(matches!(web.forget(), Err(KnownHostsError::Managed(_))));
    }

    #[cfg(unix)]
    #[test]
    fn link_to_the_file_stays() {
        if !km_testkit::have_tools(&["ssh-keygen"]) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let [real, link] = ["real", "link"].map(|name| dir.path().join(name));
        write(&real, &format!("web {}\n", key().0));
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let web = KnownHost {
            name: "web".to_owned(),
            files: vec![link.clone()],
            system_files: Vec::new(),
        };
        assert_eq!(web.forget().unwrap().removed.len(), 1);
        assert!(link.symlink_metadata().unwrap().is_symlink());
        assert_eq!(std::fs::read(&real).unwrap(), b"");
    }
}
