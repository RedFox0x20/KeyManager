//! Lets the account on a host log in to this computer.
//!
//! The private key stays on the host. Only its public part comes here, and since
//! the host could send anything, it is taken apart and checked before use.

use crate::authorized_keys::{end_of_options, is_authority};
use crate::login::Login;
use crate::session::{SessionError, is_complete};
use crate::store::{KeyEntry, check_new_name, strength};
use km_core::algorithm::SshAlgorithm;
use km_platform::fs::{Existing, WriteError, create_private_dir, write_private};
use secrecy::{ExposeSecret, SecretString};
use ssh_key::{HashAlg, PublicKey};
use std::io;
use std::path::Path;
use zeroize::Zeroizing;

/// Prints the public key of the account, and creates a key if that is wanted.
///
/// Reads these lines from standard input:
/// 1. `find`, or `make` to create a key if there is none
/// 2. the file name for a new key
/// 3. the options for `ssh-keygen`
/// 4. `usual`, or `exact` if the user chose the name: then no other file counts
/// 5. the keys of this computer, in Base64 and with spaces between them
/// 6. the passphrase for a new key, which is empty for none
///
/// A copy of a key of this computer does not count, so that each direction has a key of
/// its own. Without a name from the user, only those that OpenSSH tries by itself count,
/// so that the host needs no configuration.
///
/// The passphrase must not be an argument of `ssh-keygen`, because other users of the
/// host could see it. So `ssh-keygen` asks a program for it, which takes it from a
/// variable that only processes of this account can read. Before version 8.4, OpenSSH
/// does so only if there seems to be a display. Whether the key really got a passphrase
/// is checked afterwards.
///
/// OpenSSH 10.4 and 10.5 create post-quantum keys in an experimental format, which
/// nobody else reads. Such a key is neither created nor offered.
///
/// Contains no single quotes, because the remote shell gets it as `sh -c '…'`.
const OFFER_KEY: &str = "umask 077; read -r mode && read -r name && read -r options && \
    read -r names && read -r ours && IFS= read -r pass || exit 4; \
    d=~/.ssh; mkdir -p \"$d\" || exit 5; \
    is_own() { for o in $ours; do \
    if grep -qF -- \"$o\" \"$1\"; then return 1; fi; done; return 0; }; \
    usable() { [ -f \"$d/$1\" ] && [ -f \"$d/$1.pub\" ] && \
    ! grep -q \"^ssh-mldsa44-ed25519@\" \"$d/$1.pub\" && is_own \"$d/$1.pub\"; }; \
    search() { if [ \"$names\" = exact ]; then k=$name; usable \"$k\"; return; fi; \
    for k in \"$name\" id_mldsa44_ed25519 id_ed25519 id_ecdsa id_rsa; do \
    if usable \"$k\"; then return 0; fi; done; return 1; }; \
    knows() { case \"$1\" in \
    *mldsa44*) ssh -Q key 2> /dev/null | grep -qx ssh-mldsa44-ed25519;; esac; }; \
    generate() { if [ -z \"$pass\" ]; then \
    ssh-keygen -q -N \"\" -f \"$d/$1\" $2 < /dev/null >&2; return; fi; \
    KM_PASS=$pass DISPLAY=none:0 SSH_ASKPASS=$t/ask SSH_ASKPASS_REQUIRE=force \
    ssh-keygen -q -f \"$d/$1\" $2 < /dev/null >&2 || return 1; \
    if ssh-keygen -y -P \"\" -f \"$d/$1\" < /dev/null > /dev/null 2>&1; then \
    rm -f \"$d/$1\" \"$d/$1.pub\"; echo \"the key got no passphrase\" >&2; exit 5; fi; }; \
    make() { [ ! -e \"$d/$1\" ] && [ ! -e \"$d/$1.pub\" ] && knows \"$2\" && \
    generate \"$1\" \"$2\"; }; \
    other() { if [ \"$names\" = exact ]; then echo \"$name\"; else echo \"$1\"; fi; }; \
    state=found; if ! search; then \
    if [ \"$names\" = exact ] && { [ -e \"$d/$name\" ] || [ -e \"$d/$name.pub\" ]; }; then \
    exit 6; fi; \
    if [ \"$mode\" = find ]; then echo keymanager-none; echo keymanager-end; exit 0; fi; \
    if [ -n \"$pass\" ]; then t=$(mktemp -d \"$d/.km-XXXXXX\") || exit 5; \
    trap \"rm -rf \\\"$t\\\"\" EXIT; trap \"exit 5\" HUP INT TERM; \
    echo \"printf %s \\\"\\$KM_PASS\\\"\" > \"$t/ask\" && chmod 700 \"$t/ask\" || exit 5; fi; \
    state=created; \
    make \"$name\" \"$options\" || make \"$(other id_ed25519)\" \"-t ed25519\" || \
    make \"$(other id_ecdsa)\" \"-t ecdsa\" || exit 5; \
    search || exit 5; fi; \
    echo keymanager-$state; echo \"$k\"; cat \"$d/$k.pub\" || exit 5; echo; echo keymanager-end";
/// The exit code if another file has the name that the user chose.
const TAKEN: i32 = 6;

/// The usual file name of a key, and the options with which `ssh-keygen` makes it.
const fn recipe(algorithm: SshAlgorithm) -> (&'static str, &'static str) {
    match algorithm {
        SshAlgorithm::MlDsa44Ed25519 => ("id_mldsa44_ed25519", "-t mldsa44-ed25519"),
        SshAlgorithm::Ed25519 => ("id_ed25519", "-t ed25519"),
        SshAlgorithm::EcdsaP256 => ("id_ecdsa", "-t ecdsa -b 256"),
        SshAlgorithm::EcdsaP384 => ("id_ecdsa", "-t ecdsa -b 384"),
        SshAlgorithm::Rsa4096 => ("id_rsa", "-t rsa -b 4096"),
    }
}

/// Name of the file that a new key on a host gets, unless the user chooses one.
#[must_use]
pub const fn usual_name(algorithm: SshAlgorithm) -> &'static str {
    recipe(algorithm).0
}

/// What kind of key the host shall have.
#[derive(Debug, Clone, Copy)]
pub struct Wanted<'a> {
    /// The file name in `~/.ssh` that the user chose. Without one, any key counts
    /// that OpenSSH tries by itself.
    pub name: Option<&'a str>,
    /// How a new key is made. If the host does not know that, Ed25519 is used.
    pub algorithm: SshAlgorithm,
    /// The keys of this computer. A copy of one of them is not a key of the host.
    pub our_keys: &'a [KeyEntry],
}

/// What [`OFFER_KEY`] does if there is no key.
#[derive(Clone, Copy)]
enum Mode<'a> {
    Find,
    Make(Option<&'a SecretString>),
}

/// What [`OFFER_KEY`] reads.
fn request(wanted: &Wanted<'_>, mode: Mode<'_>) -> Result<Zeroizing<String>, SessionError> {
    let (usual, options) = recipe(wanted.algorithm);
    if let Some(name) = wanted.name {
        check_new_name(name).map_err(|error| SessionError::HostKey(error.to_string()))?;
    }
    let (word, passphrase) = match mode {
        Mode::Find => ("find", ""),
        Mode::Make(passphrase) => ("make", passphrase.map_or("", ExposeSecret::expose_secret)),
    };
    if passphrase.contains(['\n', '\r', '\0']) {
        let reason = "the passphrase must be a single line";
        return Err(SessionError::HostKey(reason.to_owned()));
    }
    // The comment can be another one on the host.
    let data = |key: &KeyEntry| key.public_key.split(' ').nth(1).map(str::to_owned);
    let ours: Vec<_> = wanted.our_keys.iter().filter_map(data).collect();
    let name = wanted.name.unwrap_or(usual);
    let names = if wanted.name.is_some() {
        "exact"
    } else {
        "usual"
    };
    let start = format!("{word}\n{name}\n{options}\n{names}\n{}\n", ours.join(" "));
    // Growing the text would leave copies of the passphrase behind.
    let mut text = Zeroizing::new(String::with_capacity(start.len() + passphrase.len() + 1));
    for part in [&start, passphrase, "\n"] {
        text.push_str(part);
    }
    Ok(text)
}

/// The key with which the account on a host logs in elsewhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKey {
    /// Name of its file in `~/.ssh` on the host.
    pub name: String,
    /// The public key as one line, safe to put into a list of keys.
    pub public_key: String,
    /// SHA-256 fingerprint.
    pub fingerprint: String,
}

impl HostKey {
    /// Whether OpenSSH on the host uses the key without being told.
    #[must_use]
    pub fn has_usual_name(&self) -> bool {
        let mut all = SshAlgorithm::ALL.iter();
        all.any(|algorithm| usual_name(*algorithm) == self.name)
    }
}

/// Understands what [`OFFER_KEY`] printed. Greetings of the shell may precede it. The
/// inner `None` means that the host has no key.
// The two cases are an answer that is not understood, and one without a key.
#[expect(clippy::option_option, reason = "both are needed, and only here")]
fn parse(output: &str) -> Option<Option<HostKey>> {
    if !is_complete(output) {
        return None;
    }
    let states = ["keymanager-none", "keymanager-found", "keymanager-created"];
    let mut lines = output.lines().skip_while(|line| !states.contains(line));
    if lines.next()? == "keymanager-none" {
        return Some(None);
    }
    let name = lines.next()?.trim().to_owned();
    check_new_name(&name).ok()?;
    // Fails for a line that starts with options, such as `command=`.
    let mut key = PublicKey::from_openssh(lines.next()?.trim()).ok()?;
    // Leaves out certificates and whatever else we do not know.
    strength(&key.algorithm())?;
    let comment = key.comment().to_string();
    let comment: String = comment.chars().filter(|c| !c.is_control()).collect();
    key.set_comment(comment.trim());
    Some(Some(HostKey {
        name,
        public_key: key.to_openssh().ok()?.trim().to_owned(),
        fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
    }))
}

impl Login {
    /// Finds the key of the account on the host, if it has one. Nothing is created.
    ///
    /// # Errors
    /// Fails when another file has the name, or the host sends something else than a
    /// public key.
    pub fn find_key(&self, wanted: &Wanted<'_>) -> Result<Option<HostKey>, SessionError> {
        self.offer(wanted, Mode::Find)
    }

    /// Creates a key for the account on the host, or finds the one that is there by
    /// now. The private key never leaves the host.
    ///
    /// # Errors
    /// Fails when another file has the name, or the host cannot create a key or sends
    /// something else than a public key.
    pub fn create_key(
        &self,
        wanted: &Wanted<'_>,
        passphrase: Option<&SecretString>,
    ) -> Result<HostKey, SessionError> {
        self.offer(wanted, Mode::Make(passphrase))?
            .ok_or_else(|| SessionError::HostKey("the server created no key".to_owned()))
    }

    fn offer(&self, wanted: &Wanted<'_>, mode: Mode<'_>) -> Result<Option<HostKey>, SessionError> {
        let result = self.run(OFFER_KEY, &request(wanted, mode)?)?;
        match result.code {
            Some(0) => parse(&result.output).ok_or_else(|| {
                SessionError::HostKey("the server did not answer with a public key".to_owned())
            }),
            Some(TAKEN) => Err(SessionError::Taken(
                wanted.name.unwrap_or_default().to_owned(),
            )),
            _ => Err(SessionError::HostKey(result.messages)),
        }
    }
}

/// Whether a line of a list of keys lets this key log in, with or without
/// options. An authority signs certificates, but cannot log in itself.
pub(crate) fn has_key(line: &str, key: &PublicKey) -> bool {
    options_for(line, key).is_some_and(|options| !is_authority(options))
}

/// The options in front of this key, or `None` if the line is about something
/// else. Without options, the text is empty.
///
/// Like OpenSSH, this allows any number of spaces and tabs between the parts.
pub(crate) fn options_for<'a>(line: &'a str, key: &PublicKey) -> Option<&'a str> {
    let line = line.trim();
    if line.starts_with('#') {
        return None;
    }
    let is_key = |text: &str| {
        let mut words = text.split_whitespace();
        let (Some(kind), Some(data)) = (words.next(), words.next()) else {
            return false;
        };
        PublicKey::from_openssh(&format!("{kind} {data}"))
            .is_ok_and(|found| found.key_data() == key.key_data())
    };
    if is_key(line) {
        return Some("");
    }
    let (options, rest) = line.split_at(end_of_options(line)?);
    is_key(rest).then_some(options)
}

/// Adds a public key to a list of authorized keys on this computer. Returns
/// whether that was necessary: a line that is there already stays as it is, also
/// if it restricts the key.
///
/// # Errors
/// Fails when the key is not valid, or the list cannot be read or changed.
pub fn authorize(list: &Path, public_key: &str) -> Result<bool, WriteError> {
    let failed = |source| WriteError::Io {
        path: list.to_owned(),
        source,
    };
    let public_key = public_key.trim();
    let invalid = || failed(io::ErrorKind::InvalidInput.into());
    if public_key.contains(['\n', '\r']) {
        return Err(invalid());
    }
    let key = PublicKey::from_openssh(public_key).map_err(|_| invalid())?;
    // As bytes, so that lines in another encoding survive.
    let mut contents = match std::fs::read(list) {
        Ok(contents) => contents,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(failed(error)),
    };
    let text = String::from_utf8_lossy(&contents);
    if text.lines().any(|line| has_key(line, &key)) {
        return Ok(false);
    }
    if contents.last().is_some_and(|last| *last != b'\n') {
        contents.push(b'\n');
    }
    contents.extend_from_slice(public_key.as_bytes());
    contents.push(b'\n');
    if let Some(folder) = list.parent() {
        create_private_dir(folder).map_err(failed)?;
    }
    write_private(list, &contents, Existing::Replace)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::generate;

    fn public_key(comment: &str) -> String {
        let key = generate(SshAlgorithm::Ed25519, comment, None).unwrap();
        key.public_key().to_openssh().unwrap()
    }

    fn answer(line: &str) -> String {
        format!("Welcome\nkeymanager-found\nid_x\n{line}\n\nkeymanager-end\n")
    }

    #[test]
    fn key_is_found_after_greetings() {
        let line = public_key("me@server");
        let key = parse(&answer(&line)).unwrap().unwrap();
        assert_eq!((key.name.as_str(), &key.public_key), ("id_x", &line));
        assert_eq!(parse("Hi\nkeymanager-none\nkeymanager-end\n"), Some(None));
    }

    #[test]
    fn anything_but_a_plain_key_is_refused() {
        let line = public_key("");
        for text in [
            "",
            "hello",
            &format!("command=\"x\" {line}"),
            &format!("cert-authority {line}"),
            &format!("# {line}"),
        ] {
            assert_eq!(parse(&answer(text)), None, "{text}");
        }
        assert_eq!(parse(&format!("keymanager-found\nid_x\n{line}\n")), None);
    }

    #[test]
    fn control_characters_do_not_get_into_the_list() {
        let key = parse(&answer(&public_key("me\u{1b}[2J\rx")))
            .unwrap()
            .unwrap();
        assert!(!key.public_key.chars().any(char::is_control));
    }

    #[test]
    fn key_is_added_once_and_other_lines_stay() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("ssh/authorized_keys");
        let (first, second) = (public_key("a"), public_key("b"));
        assert!(authorize(&list, &first).unwrap());
        let before = [b"# caf\xe9\n", first.as_bytes()].concat();
        std::fs::write(&list, &before).unwrap();
        assert!(authorize(&list, &second).unwrap());
        assert!(!authorize(&list, &second).unwrap());
        let expected = [&before, b"\n".as_slice(), second.as_bytes(), b"\n"].concat();
        assert_eq!(std::fs::read(&list).unwrap(), expected);
    }

    #[test]
    fn restricted_line_is_not_widened() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("authorized_keys");
        let key = public_key("a");
        let line = format!("command=\"echo a b\",no-pty {key}\n");
        std::fs::write(&list, &line).unwrap();
        assert!(!authorize(&list, &key).unwrap());
        assert_eq!(std::fs::read_to_string(&list).unwrap(), line);
        // A line that is switched off does not count.
        std::fs::write(&list, format!("# {key}\n")).unwrap();
        assert!(authorize(&list, &key).unwrap());
    }

    #[test]
    fn key_is_found_whatever_the_space_between_its_parts() {
        let text = public_key("a");
        let key = PublicKey::from_openssh(&text).unwrap();
        for space in [" ", "  ", "\t", " \t "] {
            let line = text.replace(' ', space);
            for options in ["", "no-pty", "command=\"echo a  b\",no-pty"] {
                let line = format!("{space}{options}{space}{line}{space}");
                assert!(has_key(&line, &key), "{line:?}");
            }
            assert!(!has_key(&format!("cert-authority{space}{line}"), &key));
            assert!(!has_key(&format!("#{space}{line}"), &key));
        }
    }

    #[test]
    fn key_of_an_authority_cannot_log_in_yet() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("authorized_keys");
        let (key, other) = (public_key("a"), public_key("b"));
        for line in [
            format!("cert-authority {key}\n"),
            format!("no-pty,Cert-Authority,principals=\"a b\" {key}\n"),
            format!("command=\"echo {key}\" {other}\n"),
        ] {
            std::fs::write(&list, &line).unwrap();
            assert!(authorize(&list, &key).unwrap());
            assert!(!authorize(&list, &key).unwrap());
            let all = std::fs::read_to_string(&list).unwrap();
            assert_eq!(all, format!("{line}{key}\n"));
        }
        // Only the name of an option counts.
        let line = format!("command=\"cert-authority a,cert-authority\" {key}\n");
        std::fs::write(&list, line).unwrap();
        assert!(!authorize(&list, &key).unwrap());
    }

    #[test]
    fn several_lines_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("authorized_keys");
        let two = format!("{}\n{}", public_key("a"), public_key("b"));
        assert!(authorize(&list, &two).is_err());
        assert!(!list.exists());
    }

    #[cfg(unix)]
    fn usual(algorithm: SshAlgorithm, our_keys: &[KeyEntry]) -> Wanted<'_> {
        Wanted {
            name: None,
            algorithm,
            our_keys,
        }
    }

    #[cfg(unix)]
    fn exact(name: &str) -> Wanted<'_> {
        Wanted {
            name: Some(name),
            ..usual(SshAlgorithm::Ed25519, &[])
        }
    }

    /// Runs the script in this home. Returns the exit code and the key.
    #[cfg(unix)]
    fn script(
        path: Option<&std::ffi::OsStr>,
        home: &Path,
        wanted: &Wanted<'_>,
        mode: Mode<'_>,
    ) -> (Option<i32>, Option<HostKey>) {
        use std::{io::Write as _, process::Stdio};
        assert!(!OFFER_KEY.contains('\''));
        let usual = std::env::var_os("PATH").unwrap();
        let mut child = std::process::Command::new("sh")
            .args(["-c", OFFER_KEY])
            .env("HOME", home)
            .env("PATH", path.unwrap_or(&usual))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let input = request(wanted, mode).unwrap();
        stdin.write_all(input.as_bytes()).unwrap();
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        // Whatever it needed for the passphrase is gone.
        let mut left = std::fs::read_dir(home.join(".ssh")).unwrap();
        assert!(left.all(|file| {
            let name = file.unwrap().file_name();
            !name.to_string_lossy().starts_with(".km-")
        }));
        let text = String::from_utf8(output.stdout).unwrap();
        (output.status.code(), parse(&text).flatten())
    }

    #[cfg(unix)]
    fn find(home: &Path, wanted: &Wanted<'_>) -> Option<HostKey> {
        script(None, home, wanted, Mode::Find).1
    }

    #[cfg(unix)]
    fn make(home: &Path, wanted: &Wanted<'_>) -> Option<HostKey> {
        script(None, home, wanted, Mode::Make(None)).1
    }

    #[cfg(unix)]
    #[test]
    fn script_creates_a_key_only_if_there_is_none() {
        if !km_testkit::have_recent_tools(&["ssh-keygen"]) {
            return;
        }
        for algorithm in SshAlgorithm::ALL {
            let home = tempfile::tempdir().unwrap();
            let wanted = usual(*algorithm, &[]);
            assert_eq!(find(home.path(), &wanted), None);
            assert!(
                !home
                    .path()
                    .join(".ssh")
                    .join(usual_name(*algorithm))
                    .exists()
            );
            let first = make(home.path(), &wanted).unwrap();
            assert_eq!(first.name, usual_name(*algorithm));
            assert!(home.path().join(".ssh").join(&first.name).exists());
            // Another choice does not lead to a second key.
            let other = usual(SshAlgorithm::Ed25519, &[]);
            assert_eq!(find(home.path(), &other).as_ref(), Some(&first));
            assert_eq!(make(home.path(), &other), Some(first));
        }
    }

    #[cfg(unix)]
    #[test]
    fn key_gets_the_name_that_the_user_chose() {
        if !km_testkit::have_tools(&["ssh-keygen"]) {
            return;
        }
        let home = tempfile::tempdir().unwrap();
        let first = make(home.path(), &usual(SshAlgorithm::Ed25519, &[])).unwrap();
        // The key with a usual name does not count, and stays.
        assert_eq!(find(home.path(), &exact("my key")), None);
        let key = make(home.path(), &exact("my key")).unwrap();
        assert_eq!(key.name, "my key");
        assert_ne!(key.fingerprint, first.fingerprint);
        assert_eq!(find(home.path(), &exact("my key")), Some(key));
        // The algorithm can be unknown there, but the name stays.
        let future = Wanted {
            algorithm: SshAlgorithm::MlDsa44Ed25519,
            ..exact("future")
        };
        let programs = tempfile::tempdir().unwrap();
        km_testkit::write_fake_tool(&programs.path().join("ssh"), "ssh-ed25519");
        let path = before_others(programs.path());
        let (_, key) = script(Some(&path), home.path(), &future, Mode::Make(None));
        let key = key.unwrap();
        assert_eq!(key.name, "future");
        assert!(key.public_key.starts_with("ssh-ed25519 "));
    }

    #[cfg(unix)]
    #[test]
    fn other_files_are_never_replaced() {
        if !km_testkit::have_tools(&["ssh-keygen"]) {
            return;
        }
        let home = tempfile::tempdir().unwrap();
        let folder = home.path().join(".ssh");
        std::fs::create_dir(&folder).unwrap();
        for (name, file) in [("notes", "notes"), ("half", "half.pub")] {
            std::fs::write(folder.join(file), "mine").unwrap();
            for mode in [Mode::Find, Mode::Make(None)] {
                let result = script(None, home.path(), &exact(name), mode);
                assert_eq!(result, (Some(TAKEN), None), "{name}");
            }
            assert_eq!(std::fs::read_to_string(folder.join(file)).unwrap(), "mine");
        }
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn new_key_gets_the_passphrase() {
        if !km_testkit::have_tools(&["ssh-keygen"]) {
            return;
        }
        // All of them mean something to a shell or to `printf`.
        for text in ["correct horse", " a\\n%s\"b'$HOME`id` ", "-x-é-x-"] {
            let home = tempfile::tempdir().unwrap();
            let passphrase = SecretString::from(text);
            let mode = Mode::Make(Some(&passphrase));
            let (_, key) = script(None, home.path(), &exact("own"), mode);
            let key = key.unwrap();
            let private = std::fs::read(home.path().join(".ssh/own")).unwrap();
            assert!(crate::key::unlock(&private, None).is_err(), "{text}");
            let opened = crate::key::unlock(&private, Some(&passphrase)).unwrap();
            let fingerprint = opened.fingerprint(HashAlg::Sha256).to_string();
            assert_eq!(fingerprint, key.fingerprint, "{text}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn key_without_the_wanted_passphrase_does_not_stay() {
        if !km_testkit::have_tools(&["ssh-keygen"]) {
            return;
        }
        // An ssh-keygen that asks nobody.
        let real = km_testkit::find_tool("ssh-keygen").unwrap();
        let programs = tempfile::tempdir().unwrap();
        let fake = programs.path().join("ssh-keygen");
        let text = format!(
            "#!/bin/sh\ncase \"$*\" in *-y*) exec \"{0}\" \"$@\";; esac\nexec \"{0}\" -N '' \"$@\"\n",
            real.display()
        );
        std::fs::write(&fake, text).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(&fake, mode).unwrap();
        let home = tempfile::tempdir().unwrap();
        let passphrase = SecretString::from("correct horse");
        let path = before_others(programs.path());
        let mode = Mode::Make(Some(&passphrase));
        let result = script(Some(&path), home.path(), &exact("own"), mode);
        assert_eq!(result, (Some(5), None));
        assert!(!home.path().join(".ssh/own").exists());
    }

    #[test]
    fn nothing_but_one_line_gets_into_the_request() {
        let wanted = |name| Wanted {
            name,
            algorithm: SshAlgorithm::Ed25519,
            our_keys: &[],
        };
        for name in ["../x", "a\nb", "", "a\"b", "$x"] {
            assert!(request(&wanted(Some(name)), Mode::Find).is_err(), "{name}");
        }
        let passphrase = SecretString::from("a\nb");
        assert!(request(&wanted(None), Mode::Make(Some(&passphrase))).is_err());
    }

    /// A search path that starts with this folder.
    #[cfg(unix)]
    fn before_others(folder: &Path) -> std::ffi::OsString {
        let usual = std::env::var_os("PATH").unwrap();
        let path = std::iter::once(folder.to_owned()).chain(std::env::split_paths(&usual));
        std::env::join_paths(path).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn experimental_post_quantum_key_is_neither_created_nor_offered() {
        if !km_testkit::have_tools(&["ssh-keygen"]) {
            return;
        }
        // OpenSSH 10.5, whose ssh-keygen would succeed.
        let programs = tempfile::tempdir().unwrap();
        let list = "ssh-ed25519\nssh-mldsa44-ed25519@openssh.com";
        km_testkit::write_fake_tool(&programs.path().join("ssh"), list);
        let path = before_others(programs.path());
        let wanted = usual(SshAlgorithm::MlDsa44Ed25519, &[]);
        let name = usual_name(wanted.algorithm);
        let make = |home: &Path| script(Some(&path), home, &wanted, Mode::Make(None)).1;

        let home = tempfile::tempdir().unwrap();
        let key = make(home.path()).unwrap();
        assert!(key.public_key.starts_with("ssh-ed25519 "));
        assert!(!home.path().join(".ssh").join(name).exists());

        // One that is there already stays as it is.
        let home = tempfile::tempdir().unwrap();
        let folder = home.path().join(".ssh");
        std::fs::create_dir(&folder).unwrap();
        let experiment = "ssh-mldsa44-ed25519@openssh.com AAAA me\n";
        std::fs::write(folder.join(name), "secret").unwrap();
        std::fs::write(folder.join(format!("{name}.pub")), experiment).unwrap();
        let key = make(home.path()).unwrap();
        assert!(key.public_key.starts_with("ssh-ed25519 "));
        assert_eq!(
            std::fs::read_to_string(folder.join(name)).unwrap(),
            "secret"
        );
    }

    #[cfg(unix)]
    #[test]
    fn copy_of_our_key_is_not_a_key_of_the_host() {
        if !km_testkit::have_tools(&["ssh-keygen"]) {
            return;
        }
        let home = tempfile::tempdir().unwrap();
        let store = crate::store::KeyStore::new(home.path().join(".ssh"));
        let create = |name: &str| {
            let created = store.generate(name, SshAlgorithm::Ed25519, "", None);
            created.unwrap();
            store.get(name).unwrap()
        };
        let ours = [create("id_ed25519"), create("another")];
        let wanted = usual(SshAlgorithm::Ed25519, &ours);
        assert_eq!(find(home.path(), &wanted), None);
        let first = make(home.path(), &wanted).unwrap();
        assert!(ours.iter().all(|key| key.fingerprint != first.fingerprint));
        // The copy is still there, and the new key is found the next time.
        assert_eq!(
            store.get("id_ed25519").unwrap().fingerprint,
            ours[0].fingerprint
        );
        assert_eq!(find(home.path(), &wanted), Some(first));
        // Nor is it one under the name that the user chose.
        let wanted = Wanted {
            name: Some("another"),
            ..wanted
        };
        let result = script(None, home.path(), &wanted, Mode::Make(None));
        assert_eq!(result, (Some(TAKEN), None));
    }
}
