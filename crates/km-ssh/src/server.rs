//! Finds out whether an SSH server reads the list of keys that we can change.
//!
//! On NixOS, for example, the keys can come from the configuration of the
//! system alone. The server then ignores `~/.ssh/authorized_keys`, so a key that
//! we add there would silently have no effect.

use crate::config::nix_string;
use crate::login::Login;
use crate::session::{SessionError, is_complete};
use crate::way_back::{has_key, options_for};
use ssh_key::PublicKey;
use std::fmt::Write as _;
use std::path::Path;

/// Where the program can add keys, in the home directory.
const OWN_LIST: &str = ".ssh/authorized_keys";
/// What OpenSSH reads unless its settings say otherwise.
const USUAL_LISTS: [&str; 2] = [OWN_LIST, ".ssh/authorized_keys2"];
/// Files there cannot be changed, and a new configuration replaces them.
const NIX_STORE: &str = "/nix/store/";

/// Prints what is needed to know about the account and the server. Files of
/// settings come in the order in which they are usually included, each after
/// `Match all`, which ends a section of the file before it.
///
/// Contains no single quotes, because the remote shell gets it as `sh -c '…'`.
const EXAMINE: &str = "echo keymanager-user; id -un; echo keymanager-home; echo \"$HOME\"; \
    if [ -e /etc/NIXOS ]; then echo keymanager-nixos; fi; \
    echo keymanager-link; readlink -f ~/.ssh/authorized_keys; echo keymanager-settings; \
    for f in /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config; do \
    if [ -r \"$f\" ]; then cat \"$f\"; echo; echo Match all; fi; done; \
    echo keymanager-end";

/// Prints the lines with a key from the files whose names follow the encoded
/// key on standard input, each file after its name.
///
/// Files that exist but cannot be read are named too. If a folder on the way is
/// closed to us, nobody can tell whether the file exists, so that counts as well.
const SEARCH: &str = "LC_ALL=C; export LC_ALL; read -r key && [ -n \"$key\" ] || exit 4; \
    while IFS= read -r f; do if [ -r \"$f\" ]; then echo \"keymanager-list $f\"; \
    grep -hF -- \"$key\" \"$f\"; [ $? -le 1 ] || echo \"keymanager-unreadable $f\"; else \
    d=$f; while [ ! -e \"$d\" ] && [ ! -L \"$d\" ]; do d=$(dirname -- \"$d\"); done; \
    if [ \"$d\" = \"$f\" ] || [ ! -x \"$d\" ]; then echo \"keymanager-unreadable $f\"; fi; \
    fi; done; echo keymanager-end";

/// Whether the lists of a server have a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Listed {
    /// These files have it, also if it may only sign certificates there.
    In(Vec<String>),
    /// All lists could be read, and none has it.
    Nowhere,
    /// Some list could not be read, so nobody knows.
    Unknown,
}

/// An account into which keys can log in, on this computer or another one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// Name of the user.
    pub user: String,
    /// Whether the system is NixOS.
    pub is_nixos: bool,
    /// Whether the list in the home directory is a link into the Nix store.
    is_in_nix_store: bool,
    /// Whether the server reads the list in the home directory.
    reads_own_list: bool,
    /// The files that the server reads, with full paths.
    lists: Vec<String>,
    /// Files that it reads for some accounts, and maybe for this one.
    possible: Vec<String>,
    /// Names of lists that have a part that we cannot fill in.
    unknown_names: Vec<String>,
}

/// The words of a line in the settings, in which quotes may group letters.
fn words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    for letter in line.chars() {
        match letter {
            '"' => quoted = !quoted,
            '#' if !quoted && word.is_empty() => break,
            ' ' | '\t' | '\r' | '=' if !quoted => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
            }
            _ => word.push(letter),
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

/// Replaces the placeholders in the name of a list.
fn expand(pattern: &str, home: &str, user: &str) -> String {
    let mut path = String::new();
    let mut letters = pattern.chars();
    while let Some(letter) = letters.next() {
        if letter != '%' {
            path.push(letter);
            continue;
        }
        match letters.next() {
            Some('h') => path.push_str(home),
            Some('u') => path.push_str(user),
            Some('%') | None => path.push('%'),
            // Such as the numeric ID of the user, which we do not know.
            Some(other) => path.extend(['%', other]),
        }
    }
    if path.starts_with('/') {
        path
    } else {
        format!("{home}/{path}")
    }
}

/// Whether [`expand`] leaves a placeholder in this name.
fn has_unknown_placeholder(pattern: &str) -> bool {
    let known = ["%%", "%h", "%u"];
    let rest = known.iter().fold(pattern.to_owned(), |rest, name| {
        // Something stays between the parts, so that no new placeholder appears.
        rest.replace(name, "/")
    });
    rest.contains('%')
}

impl Account {
    /// Works out which lists the server reads for an account. `own_list` is
    /// where the list in the home directory really is.
    fn new(settings: &str, home: &str, user: &str, own_list: &str, is_nixos: bool) -> Self {
        let own = format!("{home}/{OWN_LIST}");
        let expand_all = |patterns: &[String]| -> Vec<String> {
            let patterns = patterns.iter().filter(|p| !p.eq_ignore_ascii_case("none"));
            patterns.map(|p| expand(p, home, user)).collect()
        };
        let mut general = None;
        let mut in_section = false;
        let mut possible = Vec::new();
        let mut unknown_names = Vec::new();
        for line in settings.lines() {
            let words = words(line);
            let Some((name, values)) = words.split_first() else {
                continue;
            };
            if name.eq_ignore_ascii_case("Match") {
                in_section = !matches!(values, [all] if all.eq_ignore_ascii_case("all"));
            } else if name.eq_ignore_ascii_case("AuthorizedKeysFile") {
                let lists = expand_all(values);
                if in_section {
                    // Whether it applies is not known.
                    possible.extend(lists);
                } else if general.is_none() {
                    // The first value counts.
                    general = Some(lists);
                    unknown_names = values
                        .iter()
                        .filter(|name| has_unknown_placeholder(name))
                        .cloned()
                        .collect();
                }
            }
        }
        let lists = general.unwrap_or_else(|| expand_all(&USUAL_LISTS.map(str::to_owned)));
        // Assumes the best about the sections.
        let reads_own_list = lists.contains(&own) || possible.contains(&own);
        possible.retain(|list| !lists.contains(list));
        Self {
            user: user.to_owned(),
            is_nixos,
            is_in_nix_store: own_list.starts_with(NIX_STORE),
            reads_own_list,
            lists,
            possible,
            unknown_names,
        }
    }

    /// Examines the account of the user on this computer. `system` is the root
    /// of the file system.
    #[must_use]
    pub fn here(system: &Path, home: &Path, own_list: &Path, user: &str) -> Self {
        let folder = system.join("etc/ssh");
        let mut files: Vec<_> = std::fs::read_dir(folder.join("sshd_config.d"))
            .into_iter()
            .flatten()
            .filter_map(|entry| Some(entry.ok()?.path()))
            .filter(|path| path.extension().is_some_and(|ending| ending == "conf"))
            .collect();
        files.sort_unstable();
        files.push(folder.join("sshd_config"));
        let mut settings = String::new();
        for file in files {
            // Without the right to read them, assume the usual settings.
            if let Ok(text) = std::fs::read(file) {
                settings.push_str(&String::from_utf8_lossy(&text));
                settings.push_str("\nMatch all\n");
            }
        }
        // For a link to nowhere, its target matters too.
        let real = own_list
            .canonicalize()
            .or_else(|_| own_list.read_link())
            .unwrap_or_else(|_| own_list.to_owned());
        Self::new(
            &settings,
            &home.display().to_string(),
            user,
            &real.display().to_string(),
            system.join("etc/NIXOS").exists(),
        )
    }

    /// Whether a key has an effect once it is added to the list in the home
    /// directory, and the list may be changed.
    #[must_use]
    pub const fn takes_keys(&self) -> bool {
        self.reads_own_list && !self.is_in_nix_store
    }

    /// Whether one of the lists here that the server reads has the key already.
    #[must_use]
    pub fn knows_here(&self, public_key: &str) -> bool {
        let Ok(key) = PublicKey::from_openssh(public_key.trim()) else {
            return false;
        };
        self.lists.iter().any(|list| {
            std::fs::read(list).is_ok_and(|text| {
                let text = String::from_utf8_lossy(&text);
                text.lines().any(|line| has_key(line, &key))
            })
        })
    }

    /// Tells how to add a key where we cannot do it. `place` names the computer.
    #[must_use]
    pub fn instructions(&self, place: &str, public_key: &str) -> String {
        let key = public_key.trim();
        let mut text = String::new();
        // Writing to a string cannot fail.
        let _ = if self.is_nixos {
            write!(
                text,
                "Add the key to the NixOS configuration of {place}, and rebuild it:\n\n  \
                 users.users.{}.openssh.authorizedKeys.keys = [\n    {}\n  ];\n",
                nix_string(&self.user),
                nix_string(key)
            )
        } else if self.reads_own_list {
            write!(
                text,
                "Add this line to the configuration that creates ~/{OWN_LIST} on {place}, for \
                 example of home-manager:\n\n{key}\n"
            )
        } else if self.lists.is_empty() {
            write!(
                text,
                "The SSH server of {place} reads no files with keys. Its administrator has to allow \
                 this key:\n\n{key}\n"
            )
        } else {
            write!(
                text,
                "The SSH server of {place} reads keys only from {}. Its administrator has to add this \
                 line:\n\n{key}\n",
                self.lists.join(" and ")
            )
        };
        text
    }
}

/// Understands what [`EXAMINE`] printed. Greetings of the shell may precede it.
fn parse(output: &str) -> Option<Account> {
    if !is_complete(output) {
        return None;
    }
    let (_, output) = output.split_once("keymanager-user\n")?;
    let (user, output) = output.split_once("\nkeymanager-home\n")?;
    let (home, output) = output.split_once('\n')?;
    let (start, output) = output.split_once("keymanager-link\n")?;
    let (link, settings) = output.split_once("keymanager-settings\n")?;
    let settings = settings.rsplit_once("keymanager-end")?.0;
    let is_nixos = start.contains("keymanager-nixos");
    Some(Account::new(settings, home, user, link.trim(), is_nixos))
}

impl Login {
    /// Examines the account on the host, or returns `None` when the host does
    /// not tell enough.
    ///
    /// # Errors
    /// Fails when the connection does not work, or the key that logged in may
    /// run only one command.
    pub fn account(&self) -> Result<Option<Account>, SessionError> {
        Ok(parse(&self.run(EXAMINE, "")?.output))
    }

    /// Whether one of the lists that the server reads has the key already. This is
    /// also false when a list could not be read; see [`Self::listed`] for a key that
    /// has to be gone.
    ///
    /// # Errors
    /// As for [`Self::account`].
    pub fn knows(&self, account: &Account, public_key: &str) -> Result<bool, SessionError> {
        let Ok(key) = PublicKey::from_openssh(public_key.trim()) else {
            return Ok(false);
        };
        let output = self.search(&account.lists, public_key)?;
        Ok(finds(&output, &key))
    }

    /// Finds out which lists of the server have a key, also those that it may read
    /// only for other accounts.
    ///
    /// # Errors
    /// As for [`Self::account`].
    pub fn listed(&self, account: &Account, public_key: &str) -> Result<Listed, SessionError> {
        let files = [account.lists.as_slice(), &account.possible].concat();
        Ok(listed(
            &self.search(&files, public_key)?,
            account,
            public_key,
        ))
    }

    fn search(&self, files: &[String], public_key: &str) -> Result<String, SessionError> {
        let encoded = crate::authorized_keys::blob(public_key);
        let mut input = format!("{encoded}\n");
        for file in files {
            input.push_str(file);
            input.push('\n');
        }
        Ok(self.run(SEARCH, &input)?.output)
    }
}

/// Whether [`SEARCH`] found a line that lets the key log in.
fn finds(output: &str, key: &PublicKey) -> bool {
    is_complete(output) && output.lines().any(|line| has_key(line, key))
}

/// Understands what [`SEARCH`] printed about all files of an account. Whatever is
/// not clear makes the result unknown, unless the key was found anyway.
fn listed(output: &str, account: &Account, public_key: &str) -> Listed {
    let Ok(key) = PublicKey::from_openssh(public_key.trim()) else {
        return Listed::Unknown;
    };
    let mut is_clear = is_complete(output) && account.unknown_names.is_empty();
    let mut found: Vec<String> = Vec::new();
    let mut current = None;
    for line in output.lines() {
        if let Some(file) = line.strip_prefix("keymanager-list ") {
            current = Some(file);
        } else if let Some(file) = line.strip_prefix("keymanager-unreadable ") {
            // Lists of other accounts are usually closed to this one.
            is_clear &= account.possible.iter().any(|possible| possible == file);
        } else if line == "keymanager-end" {
            current = None;
        } else if let Some(file) = current {
            if options_for(line, &key).is_some() {
                found.push(file.to_owned());
            } else if !line.trim_start().starts_with('#') {
                // Such as a note of `grep` that the file has unusual contents.
                is_clear = false;
            }
        }
    }
    found.dedup();
    match (found.is_empty(), is_clear) {
        (false, _) => Listed::In(found),
        (true, true) => Listed::Nowhere,
        (true, false) => Listed::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "ssh-ed25519 AAAA me@${x}";

    fn account(settings: &str) -> Account {
        Account::new(settings, "/home/me", "me", "/home/me/.ssh/x", false)
    }

    #[test]
    fn scripts_can_be_quoted_for_the_remote_shell() {
        assert!(!EXAMINE.contains('\'') && !SEARCH.contains('\''));
    }

    #[cfg(unix)]
    #[test]
    fn keys_are_found_in_lines_with_unusual_letters() {
        use crate::key::generate;
        use std::io::Write as _;
        use std::process::{Command, Stdio};
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("a list");
        let key = generate(km_core::algorithm::SshAlgorithm::Ed25519, "", None).unwrap();
        let line = key.public_key().to_openssh().unwrap();
        let search = |before: &str| {
            let contents = [before.as_bytes(), line.as_bytes(), b" caf\xe9\n"].concat();
            std::fs::write(&list, contents).unwrap();
            let mut child = Command::new("sh")
                .args(["-c", SEARCH])
                .env("LC_ALL", "C.UTF-8")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let encoded = crate::authorized_keys::blob(&line);
            let input = format!("{encoded}\n/nonexistent\n{}\n", list.display());
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(input.as_bytes()).unwrap();
            drop(stdin);
            let output = child.wait_with_output().unwrap().stdout;
            finds(&String::from_utf8_lossy(&output), key.public_key())
        };
        assert!(search("no-pty "));
        assert!(!search("cert-authority "));
        assert!(!search("# "));
    }

    #[cfg(unix)]
    #[test]
    fn a_key_is_gone_only_if_every_list_could_be_read() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name).display().to_string();
        let make = || crate::key::generate(km_core::algorithm::SshAlgorithm::Ed25519, "", None);
        let (key, other) = (make().unwrap(), make().unwrap());
        let [line, other] = [key, other].map(|key| key.public_key().to_openssh().unwrap());
        let settings = format!(
            "AuthorizedKeysFile {} {}\nMatch User git\nAuthorizedKeysFile {}\n",
            path("first"),
            path("closed/second"),
            path("git")
        );
        let search = |settings: &str| {
            let account = account(settings);
            let files = [account.lists.as_slice(), &account.possible].concat();
            let mut child = std::process::Command::new("sh")
                .args(["-c", SEARCH])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let encoded = crate::authorized_keys::blob(&line);
            let input = format!("{encoded}\n{}\n", files.join("\n"));
            let mut stdin = child.stdin.take().unwrap();
            std::io::Write::write_all(&mut stdin, input.as_bytes()).unwrap();
            drop(stdin);
            let output = child.wait_with_output().unwrap().stdout;
            let output = String::from_utf8_lossy(&output).into_owned();
            // An answer that was cut off says nothing.
            let cut = output.replace("keymanager-end", "");
            assert_ne!(listed(&cut, &account, &line), Listed::Nowhere);
            listed(&output, &account, &line)
        };
        assert_eq!(search(&settings), Listed::Nowhere);
        std::fs::write(path("first"), format!("{other}\n# {line}\n")).unwrap();
        assert_eq!(search(&settings), Listed::Nowhere);
        // We do not know the number of the user.
        let numbered = format!("AuthorizedKeysFile {} /keys/%U\n", path("first"));
        assert_eq!(search(&numbered), Listed::Unknown);

        for text in [
            format!("no-pty\t{line}\n"),
            format!("cert-authority {line}\n"),
        ] {
            for name in ["first", "git"] {
                let before = std::fs::read(path(name)).unwrap_or_default();
                std::fs::write(path(name), &text).unwrap();
                assert_eq!(search(&settings), Listed::In(vec![path(name)]), "{text}");
                std::fs::write(path(name), before).unwrap();
            }
        }

        // An administrator can read everything.
        let folder = dir.path().join("closed");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(path("closed/second"), &line).unwrap();
        let allow = |path: String, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        allow(path("closed/second"), 0o000);
        if std::fs::read(path("closed/second")).is_ok() {
            return;
        }
        assert_eq!(search(&settings), Listed::Unknown);
        allow(path("closed"), 0o600);
        assert_eq!(search(&settings), Listed::Unknown);
        allow(path("closed"), 0o700);
        std::fs::remove_file(path("closed/second")).unwrap();
        // Lists of others are usually closed.
        allow(path("git"), 0o000);
        assert_eq!(search(&settings), Listed::Nowhere);
    }

    #[test]
    fn own_list_is_read_unless_the_settings_say_otherwise() {
        for (settings, expected) in [
            ("", true),
            ("AuthorizedKeysFile .ssh/authorized_keys", true),
            (
                "authorizedkeysfile=/x \"%h/.ssh/authorized_keys\" # a",
                true,
            ),
            ("AuthorizedKeysFile /home/%u/.ssh/authorized_keys", true),
            ("AuthorizedKeysFile /etc/ssh/authorized_keys.d/%u", false),
            ("AuthorizedKeysFile none", false),
            ("# AuthorizedKeysFile none", true),
            // The first one counts.
            (
                "AuthorizedKeysFile /x\nAuthorizedKeysFile .ssh/authorized_keys",
                false,
            ),
            ("Match User x\nAuthorizedKeysFile /x", true),
            (
                "Match User x\nMatch all\nAuthorizedKeysFile /x\nMatch all",
                false,
            ),
            // Perhaps this user is meant.
            (
                "AuthorizedKeysFile /x\nMatch User me\nAuthorizedKeysFile .ssh/authorized_keys",
                true,
            ),
        ] {
            assert_eq!(account(settings).takes_keys(), expected, "{settings}");
        }
    }

    #[test]
    fn list_in_the_nix_store_cannot_be_changed() {
        let list = "/nix/store/abc-files/.ssh/authorized_keys";
        let account = Account::new("", "/home/me", "me", list, false);
        assert!(!account.takes_keys());
        assert!(account.instructions("web", KEY).contains("home-manager"));
    }

    #[test]
    fn placeholders_are_replaced_and_unknown_ones_kept() {
        let path = expand("/keys/%u%%h/%U%", "/home/me", "me");
        assert_eq!(path, "/keys/me%h/%U%");
        assert_eq!(expand("%h/keys", "/home/me", "me"), "/home/me/keys");
    }

    #[test]
    fn instructions_name_the_place() {
        let settings = "AuthorizedKeysFile /etc/ssh/keys/%u";
        let text = account(settings).instructions("web", KEY);
        assert!(text.contains("/etc/ssh/keys/me"), "{text}");
        assert!(text.contains(KEY), "{text}");
        let text = Account::new(settings, "/home/me", "me", "", true).instructions("web", KEY);
        let expected = "users.users.\"me\".openssh.authorizedKeys.keys = [\n    \
                        \"ssh-ed25519 AAAA me@\\${x}\"\n  ];";
        assert!(text.contains(expected), "{text}");
    }

    #[cfg(unix)]
    #[test]
    fn output_of_the_script_is_read_after_greetings() {
        let output = std::process::Command::new("sh")
            .args(["-c", &format!("echo Welcome; {EXAMINE}")])
            .env("HOME", "/no/such/home")
            .output()
            .unwrap();
        let found = parse(&String::from_utf8(output.stdout).unwrap()).unwrap();
        assert_ne!(found.user, "");
        assert_eq!(found.is_nixos, Path::new("/etc/NIXOS").exists());
        assert_eq!(parse("Welcome\n"), None);
    }
}
