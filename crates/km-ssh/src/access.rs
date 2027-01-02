//! Who can log in to an account, and how to end that.
//!
//! A host sends the lines of its list as they are. They are taken apart here, and go
//! back without a change when they have to be removed, so that no other line can be
//! meant.

use crate::authorized_keys::{blob, end_of_options, is_authority};
use crate::login::{Commands, Login};
use crate::server::Listed;
use crate::session::{Asking, Client, SessionError, is_complete};
use crate::store::check_existing_name;
use crate::way_back::{HostKey, has_key};
use km_platform::command::Script;
use km_platform::fs::{Existing, WriteError, write_private};
use ssh_key::{HashAlg, PublicKey};
use std::io;
use std::path::Path;
use std::sync::atomic::AtomicBool;

const LIST_KEYS: Script = km_platform::script!("list-keys.sh");
const REMOVE_LINES: Script = km_platform::script!("remove-lines.sh");
const DELETE_KEY: Script = km_platform::script!("delete-key.sh");

/// Exit codes of the scripts.
const NOT_THERE: i32 = 3;
const UNUSABLE: i32 = 5;

/// Keys on a host could not be read or changed.
#[derive(Debug, thiserror::Error)]
pub enum AccessError {
    /// The connection does not work.
    #[error(transparent)]
    Session(#[from] SessionError),
    /// The list cannot be read or changed.
    #[error("the list of keys on the server cannot be used{}", reason(.0))]
    Unusable(String),
    /// Something changed since it was read.
    #[error("the keys on the server have changed meanwhile, so nothing was removed; try again")]
    Changed,
    /// Our script did not run to its end.
    #[error("the server did not run the command that was sent{}", reason(.0))]
    NoCommand(String),
    /// The server does not tell whether the key that logs in may run commands.
    #[error("the server does not tell whether it would run our commands")]
    Unclear,
}

fn reason(messages: &str) -> String {
    if messages.is_empty() {
        String::new()
    } else {
        format!(": {messages}")
    }
}

/// A key in a list of authorized keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedKey {
    /// SHA-256 fingerprint.
    pub fingerprint: String,
    /// Such as `ssh-ed25519`.
    pub algorithm: String,
    /// What the line says about the key. Anybody can have chosen it.
    pub comment: String,
    /// Restrictions, as they are in the list.
    pub options: String,
    /// Whether it lets others in by signing their certificates, and not itself.
    pub is_authority: bool,
    /// Type and key, without the comment.
    pub public_key: String,
    /// The lines with this key, exactly as they are.
    lines: Vec<String>,
}

/// The contents of a list of authorized keys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyList {
    /// In the order of the file.
    pub keys: Vec<ListedKey>,
    /// How many lines are not understood. They are never removed.
    pub unclear: usize,
}

impl ListedKey {
    /// The lines with this key, exactly as they are in the list.
    #[must_use]
    pub fn lines(&self) -> &[String] {
        &self.lines
    }
}

impl KeyList {
    /// Understands the lines of a list.
    #[must_use]
    pub fn parse<'a>(lines: impl Iterator<Item = &'a str>) -> Self {
        let mut list = Self::default();
        for line in lines {
            let text = line.trim();
            if text.is_empty() || text.starts_with('#') {
                continue;
            }
            let Some(key) = parse_line(line) else {
                list.unclear += 1;
                continue;
            };
            let same = |other: &&mut ListedKey| {
                other.fingerprint == key.fingerprint && other.is_authority == key.is_authority
            };
            if let Some(known) = list.keys.iter_mut().find(same) {
                known.lines.extend(key.lines);
            } else {
                list.keys.push(key);
            }
        }
        list
    }

    /// Reads a list on this computer. A missing one is empty.
    ///
    /// # Errors
    /// Fails when the file cannot be read.
    pub fn read(file: &Path) -> io::Result<Self> {
        match std::fs::read(file) {
            Ok(text) => Ok(Self::parse(String::from_utf8_lossy(&text).split('\n'))),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error),
        }
    }
}

fn parse_line(line: &str) -> Option<ListedKey> {
    let text = line.trim();
    // Letters that are not UTF-8 got lost, so the line could not be found again.
    if text
        .chars()
        .any(|c| c == char::REPLACEMENT_CHARACTER || c.is_control() && c != '\t')
    {
        return None;
    }
    let read = |text: &str| {
        let mut words = text.trim_start().splitn(2, [' ', '\t']);
        let (kind, rest) = (words.next()?, words.next()?.trim_start());
        let (data, comment) = rest.split_once([' ', '\t']).unwrap_or((rest, ""));
        let public_key = format!("{kind} {data}");
        let key = PublicKey::from_openssh(&public_key).ok()?;
        Some((key, public_key, comment.trim().to_owned()))
    };
    let (options, (key, public_key, comment)) = if let Some(found) = read(text) {
        ("", found)
    } else {
        let (options, rest) = text.split_at(end_of_options(text)?);
        (options, read(rest)?)
    };
    Some(ListedKey {
        fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
        algorithm: key.algorithm().to_string(),
        comment,
        options: options.to_owned(),
        is_authority: is_authority(options),
        public_key,
        lines: vec![line.to_owned()],
    })
}

/// What is known about the keys of an account on a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    /// The keys that can log in there.
    pub list: KeyList,
    /// The public keys in `~/.ssh` there, with which the account can log in elsewhere.
    pub own_keys: Vec<HostKey>,
    /// Why removing a key from that list does not work or has no effect, and what to do
    /// instead.
    pub obstacle: Option<String>,
    /// Fingerprint of the key that logged in to find this out, if it was one.
    pub used_key: Option<String>,
}

/// Understands what [`LIST_KEYS`] printed. Greetings of the shell may precede it.
fn parse(output: &str) -> Option<(KeyList, Vec<HostKey>)> {
    if !is_complete(output) {
        return None;
    }
    // Keeps a carriage return, which belongs to the line in the file.
    let mut lines = output.split('\n').skip_while(|l| *l != "keymanager-list");
    lines.next()?;
    let (mut list, mut own_keys) = (Vec::new(), Vec::new());
    let mut is_list = true;
    let mut name = None;
    for line in lines {
        if line == "keymanager-keys" {
            is_list = false;
        } else if line == "keymanager-end" {
            break;
        } else if let Some(text) = line.strip_prefix(':') {
            if is_list {
                list.push(text);
            } else if let Some(name) = name.take()
                && let Some(key) = own_key(name, text)
            {
                own_keys.push(key);
            }
        } else if let Some(text) = line.strip_prefix('=') {
            name = Some(text);
        }
    }
    Some((KeyList::parse(list.into_iter()), own_keys))
}

fn own_key(name: &str, line: &str) -> Option<HostKey> {
    check_existing_name(name).ok()?;
    let key = parse_line(line).filter(|key| key.options.is_empty())?;
    Some(HostKey {
        name: name.to_owned(),
        public_key: format!("{} {}", key.public_key, key.comment)
            .trim()
            .to_owned(),
        fingerprint: key.fingerprint,
    })
}

impl Login {
    /// Logs in without asking any questions, for work in the background.
    ///
    /// # Errors
    /// Fails when the login needs an answer, or the server may run something else than
    /// our commands.
    pub fn quiet(client: &Client, host: &str) -> Result<Self, AccessError> {
        let options = ["BatchMode=yes".into(), "ConnectTimeout=10".into()];
        // It asks nothing, because of the options.
        let (place, stop) = (Asking::Terminal, AtomicBool::new(false));
        let login = Self::with(client, host, &options, &place, &stop, false)?;
        match login.commands() {
            Commands::Allowed => Ok(login),
            Commands::Forced => Err(SessionError::ForcedCommand.into()),
            Commands::Unknown => Err(AccessError::Unclear),
        }
    }

    /// Finds out which keys can log in to the account, and which ones it has itself.
    ///
    /// # Errors
    /// Fails when the list there cannot be read.
    pub fn access(&self) -> Result<Access, AccessError> {
        let account = self.account()?.filter(|account| !account.takes_keys());
        let result = self.look(LIST_KEYS, "")?;
        if result.code == Some(UNUSABLE) {
            return Err(AccessError::Unusable(result.messages));
        }
        let (list, own_keys) =
            parse(&result.output).ok_or(AccessError::NoCommand(result.messages))?;
        Ok(Access {
            list,
            own_keys,
            obstacle: account.map(|account| account.how_to_remove("the server")),
            used_key: self.used_key().map(str::to_owned),
        })
    }

    /// Removes keys from the list of the account. Either all of them go or none.
    ///
    /// # Errors
    /// Fails when the list has changed since [`Self::access`], or cannot be changed.
    pub fn remove_keys(&self, keys: &[&ListedKey]) -> Result<(), AccessError> {
        let mut input = String::new();
        for line in keys.iter().flat_map(|key| &key.lines) {
            input.push_str(line);
            input.push('\n');
        }
        input.push_str("keymanager-end\n");
        self.change(REMOVE_LINES, &input)
    }

    /// Finds out whether keys that were removed are in another list of the server. The
    /// results have the same order.
    ///
    /// # Errors
    /// Fails when the connection does not work any more.
    pub fn still_listed(&self, keys: &[&ListedKey]) -> Result<Vec<Listed>, AccessError> {
        let Some(account) = self.account()? else {
            return Ok(vec![Listed::Unknown; keys.len()]);
        };
        keys.iter()
            .map(|key| Ok(self.listed(&account, &key.public_key)?))
            .collect()
    }

    /// Deletes a key of the account, with its private part. This cannot be undone.
    ///
    /// # Errors
    /// Fails when the file there holds another key by now, or cannot be deleted.
    pub fn delete_key(&self, key: &HostKey) -> Result<(), AccessError> {
        if check_existing_name(&key.name).is_err() {
            return Err(AccessError::Changed);
        }
        let input = format!("{}\n{}\n", key.name, blob(&key.public_key));
        self.change(DELETE_KEY, &input)
    }

    fn change(&self, script: Script, input: &str) -> Result<(), AccessError> {
        let result = self.run(script, input)?;
        match result.code {
            Some(0) if is_complete(&result.output) => Ok(()),
            Some(NOT_THERE) => Err(AccessError::Changed),
            Some(UNUSABLE) => Err(AccessError::Unusable(result.messages)),
            _ => Err(AccessError::NoCommand(result.messages)),
        }
    }
}

/// Removes a key from a list of authorized keys on this computer. Returns whether it
/// was there. Other lines stay as they are, also those where the key is an authority.
///
/// # Errors
/// Fails when the key is not valid, or the list cannot be read or changed.
pub fn withdraw(list: &Path, public_key: &str) -> Result<bool, WriteError> {
    let failed = |source| WriteError::Io {
        path: list.to_owned(),
        source,
    };
    let key = PublicKey::from_openssh(public_key.trim())
        .map_err(|_| failed(io::ErrorKind::InvalidInput.into()))?;
    let contents = match std::fs::read(list) {
        Ok(contents) => contents,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(failed(error)),
    };
    // As bytes, so that lines in another encoding survive.
    let left: Vec<u8> = contents
        .split_inclusive(|byte| *byte == b'\n')
        .filter(|line| !has_key(&String::from_utf8_lossy(line), &key))
        .flatten()
        .copied()
        .collect();
    if left.len() == contents.len() {
        return Ok(false);
    }
    write_private(list, &left, Existing::Replace)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use km_core::algorithm::SshAlgorithm;

    fn public_key() -> String {
        let key = crate::key::generate(SshAlgorithm::Ed25519, "", None).unwrap();
        let text = key.public_key().to_openssh().unwrap();
        text.trim().to_owned()
    }

    #[test]
    fn list_is_taken_apart() {
        let (one, two) = (public_key(), public_key());
        let text = format!(
            "# {one}\n\n{one} me@home\nno-pty,command=\"echo \\\"a b\\\"\" {two}\t an old laptop\n\
             cert-authority {one}\nfrom=\"10.*\" {one}\nnonsense\n{two} caf\u{fffd}\n"
        );
        let list = KeyList::parse(text.split('\n'));
        assert_eq!(list.unclear, 2);
        let about: Vec<_> = list
            .keys
            .iter()
            .map(|key| (key.comment.as_str(), key.is_authority, key.lines.len()))
            .collect();
        let expected = [
            ("me@home", false, 2),
            ("an old laptop", false, 1),
            ("", true, 1),
        ];
        assert_eq!(about, expected);
        assert_eq!(list.keys[1].options, "no-pty,command=\"echo \\\"a b\\\"\"");
        assert_eq!(list.keys[1].public_key, two);
    }

    #[test]
    fn answer_of_a_host_cannot_end_early() {
        let (one, two) = (public_key(), public_key());
        let output = format!(
            "Welcome!\nkeymanager-list\n:{one} a\r\n:keymanager-end\n:{two}\n\nkeymanager-keys\n\
             =id\n:{two} back\n\n=../x\n:{one}\n\n=odd\n:no-pty {one}\n\nkeymanager-end\n"
        );
        let (list, own) = parse(&output).unwrap();
        assert_eq!(list.keys.len(), 2);
        assert_eq!(list.keys[0].lines, [format!("{one} a\r")]);
        assert_eq!(list.unclear, 1);
        let names: Vec<_> = own.iter().map(|key| key.name.as_str()).collect();
        assert_eq!(names, ["id"]);
        assert_eq!(own[0].fingerprint, list.keys[1].fingerprint);
        assert!(parse(output.trim_end().trim_end_matches("keymanager-end")).is_none());
    }

    #[test]
    fn key_is_removed_from_the_list_here_and_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("authorized_keys");
        let (one, two) = (public_key(), public_key());
        assert!(!withdraw(&list, &one).unwrap());
        let rest = [
            b"# caf\xe9\n".as_slice(),
            format!("cert-authority {one}\n{two}").as_bytes(),
        ]
        .concat();
        let contents = [format!("no-pty {one} x\n{one}\n").as_bytes(), &rest].concat();
        std::fs::write(&list, contents).unwrap();
        assert!(withdraw(&list, &format!("{one} other comment")).unwrap());
        assert_eq!(std::fs::read(&list).unwrap(), rest);
        assert!(!withdraw(&list, &one).unwrap());
    }

    /// Runs a script with this home, and returns its exit code and output.
    #[cfg(unix)]
    fn run(script: &str, home: &Path, input: &str) -> (Option<i32>, String) {
        use std::io::Write as _;
        use std::process::{Command, Stdio};
        let mut child = Command::new("sh")
            .args(["-c", script])
            .env("HOME", home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        // A script that ends early does not read everything.
        let _ = stdin.write_all(input.as_bytes());
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        )
    }

    #[cfg(unix)]
    #[test]
    fn script_removes_exactly_the_lines_it_gets() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join(".ssh");
        std::fs::create_dir(&folder).unwrap();
        let list = folder.join("authorized_keys");
        let text = "# note\n\na b -x\n  a b\na b c\n*\nlast";
        let write = || std::fs::write(&list, text).unwrap();
        write();
        std::fs::set_permissions(&list, std::fs::Permissions::from_mode(0o640)).unwrap();
        for (input, code) in [
            ("a b\nkeymanager-end\n", 3),
            ("a b c\na b d\nkeymanager-end\n", 3),
            ("a b c\n", 4),
            ("keymanager-end\n", 4),
        ] {
            assert_eq!(
                run(REMOVE_LINES.text, dir.path(), input).0,
                Some(code),
                "{input}"
            );
            assert_eq!(std::fs::read_to_string(&list).unwrap(), text, "{input}");
        }
        let (code, output) = run(
            REMOVE_LINES.text,
            dir.path(),
            "  a b\n*\nlast\nkeymanager-end\n",
        );
        assert_eq!((code, output.as_str()), (Some(0), "keymanager-end\n"));
        let left = std::fs::read_to_string(&list).unwrap();
        assert_eq!(left, "# note\n\na b -x\na b c\n");
        let mode = list.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o640);
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn scripts_list_keys_and_delete_only_the_right_one() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join(".ssh");
        std::fs::create_dir(&folder).unwrap();
        let (one, two) = (public_key(), public_key());
        let (code, output) = run(LIST_KEYS.text, dir.path(), "");
        assert_eq!(code, Some(0));
        assert_eq!(parse(&output).unwrap(), (KeyList::default(), Vec::new()));

        for (name, text) in [
            ("authorized_keys", &one),
            ("id", &"private".to_owned()),
            ("id.pub", &two),
            ("id-cert.pub", &one),
            ("other.pub", &one),
        ] {
            std::fs::write(folder.join(name), text).unwrap();
        }
        let (_, output) = run(LIST_KEYS.text, dir.path(), "");
        assert!(!output.contains("private"), "{output}");
        let (list, own) = parse(&output).unwrap();
        assert_eq!(list.keys[0].public_key, one);
        let names: Vec<_> = own.iter().map(|key| key.name.as_str()).collect();
        assert_eq!(names, ["id", "other"]);

        let input = |key: &str| format!("id\n{}\n", blob(key));
        assert_eq!(run(DELETE_KEY.text, dir.path(), &input(&one)).0, Some(3));
        assert!(folder.join("id").exists());
        assert_eq!(run(DELETE_KEY.text, dir.path(), &input(&two)).0, Some(0));
        let mut left: Vec<_> = std::fs::read_dir(&folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        left.sort();
        assert_eq!(left, ["authorized_keys", "other.pub"]);
    }
}
