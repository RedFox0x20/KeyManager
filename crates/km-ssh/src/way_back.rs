//! Lets the account on a host log in to this computer.
//!
//! The private key stays on the host. Only its public part comes here, and since
//! the host could send anything, it is taken apart and checked before use.

use crate::authorized_keys::{end_of_options, is_authority};
use crate::login::Login;
use crate::session::{SessionError, is_complete};
use crate::store::{KeyEntry, strength};
use km_core::algorithm::SshAlgorithm;
use km_platform::fs::{Existing, WriteError, create_private_dir, write_private};
use ssh_key::{HashAlg, PublicKey};
use std::io;
use std::path::Path;

/// Prints the public key of the account, and creates a key if there is none.
///
/// The first line of standard input is the file name for a new key, and the
/// second one has the options for `ssh-keygen`. The third one has the keys of this
/// computer, in Base64 and with spaces between them. A copy of one of them on the
/// host does not count, so that each direction has a key of its own. Only names that OpenSSH tries by
/// itself count, so that the host needs no configuration.
///
/// OpenSSH 10.4 and 10.5 create post-quantum keys in an experimental format, which
/// nobody else reads. Such a key is neither created nor offered.
///
/// Contains no single quotes, because the remote shell gets it as `sh -c '…'`.
const OFFER_KEY: &str = "umask 077; read -r name && read -r options && read -r ours || exit 4; \
    d=~/.ssh; mkdir -p \"$d\" || exit 5; \
    is_own() { for o in $ours; do \
    if grep -qF -- \"$o\" \"$1\"; then return 1; fi; done; return 0; }; \
    search() { for k in \"$name\" id_mldsa44_ed25519 id_ed25519 id_ecdsa id_rsa; do \
    if [ -f \"$d/$k\" ] && [ -f \"$d/$k.pub\" ] && \
    ! grep -q \"^ssh-mldsa44-ed25519@\" \"$d/$k.pub\" && \
    is_own \"$d/$k.pub\"; then f=\"$d/$k.pub\"; return 0; fi; \
    done; return 1; }; \
    knows() { case \"$1\" in \
    *mldsa44*) ssh -Q key 2> /dev/null | grep -qx ssh-mldsa44-ed25519;; esac; }; \
    make() { knows \"$2\" && ssh-keygen -q -N \"\" -f \"$d/$1\" $2 < /dev/null >&2; }; \
    state=found; if ! search; then state=created; \
    make \"$name\" \"$options\" || make id_ed25519 \"-t ed25519\" || \
    make id_ecdsa \"-t ecdsa\" || exit 5; \
    search || exit 5; fi; \
    echo keymanager-$state; cat \"$f\" || exit 5; echo; echo keymanager-end";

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

/// What [`OFFER_KEY`] reads.
fn request(name: &str, options: &str, our_keys: &[KeyEntry]) -> String {
    // The comment can be another one on the host.
    let data = |key: &KeyEntry| key.public_key.split(' ').nth(1).map(str::to_owned);
    let ours: Vec<_> = our_keys.iter().filter_map(data).collect();
    format!("{name}\n{options}\n{}\n", ours.join(" "))
}

/// The key with which the account on a host logs in elsewhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKey {
    /// The public key as one line, safe to put into a list of keys.
    pub public_key: String,
    /// SHA-256 fingerprint.
    pub fingerprint: String,
    /// Whether it was created just now, without a passphrase.
    pub is_new: bool,
}

/// Understands what [`OFFER_KEY`] printed. Greetings of the shell may precede it.
fn parse(output: &str) -> Option<HostKey> {
    if !is_complete(output) {
        return None;
    }
    let mut lines = output
        .lines()
        .skip_while(|line| !matches!(*line, "keymanager-found" | "keymanager-created"));
    let is_new = lines.next()? == "keymanager-created";
    // Fails for a line that starts with options, such as `command=`.
    let mut key = PublicKey::from_openssh(lines.next()?.trim()).ok()?;
    // Leaves out certificates and whatever else we do not know.
    strength(&key.algorithm())?;
    let comment = key.comment().to_string();
    let comment: String = comment.chars().filter(|c| !c.is_control()).collect();
    key.set_comment(comment.trim());
    Some(HostKey {
        public_key: key.to_openssh().ok()?.trim().to_owned(),
        fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
        is_new,
    })
}

impl Login {
    /// Finds the key of the account on the host. If it has none, one is created
    /// there, with Ed25519 if the host does not know the algorithm. A copy of one
    /// of `our_keys`, those of this computer, is not a key of the host.
    ///
    /// # Errors
    /// Fails when the host has no key and cannot create one, or sends something
    /// else than a public key.
    pub fn offered_key(
        &self,
        algorithm: SshAlgorithm,
        our_keys: &[KeyEntry],
    ) -> Result<HostKey, SessionError> {
        let (name, options) = recipe(algorithm);
        let result = self.run(OFFER_KEY, &request(name, options, our_keys))?;
        if result.code != Some(0) {
            return Err(SessionError::HostKey(result.messages));
        }
        parse(&result.output).ok_or_else(|| {
            SessionError::HostKey("the server did not answer with a public key".to_owned())
        })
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
        format!("Welcome\nkeymanager-found\n{line}\n\nkeymanager-end\n")
    }

    #[test]
    fn key_is_found_after_greetings() {
        let line = public_key("me@server");
        let key = parse(&answer(&line)).unwrap();
        assert_eq!(key.public_key, line);
        assert!(!key.is_new);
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
        assert_eq!(parse(&format!("keymanager-found\n{line}\n")), None);
    }

    #[test]
    fn control_characters_do_not_get_into_the_list() {
        let key = parse(&answer(&public_key("me\u{1b}[2J\rx"))).unwrap();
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
    fn run(home: &Path, input: &str) -> Option<HostKey> {
        run_with(&std::env::var_os("PATH").unwrap(), home, input)
    }

    #[cfg(unix)]
    fn run_with(path: &std::ffi::OsStr, home: &Path, input: &str) -> Option<HostKey> {
        use std::{io::Write as _, process::Stdio};
        assert!(!OFFER_KEY.contains('\''));
        let mut child = std::process::Command::new("sh")
            .args(["-c", OFFER_KEY])
            .env("HOME", home)
            .env("PATH", path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).unwrap();
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        parse(&String::from_utf8(output.stdout).unwrap())
    }

    #[cfg(unix)]
    #[test]
    fn script_creates_a_key_only_if_there_is_none() {
        if !km_testkit::have_recent_tools(&["ssh-keygen"]) {
            return;
        }
        for algorithm in SshAlgorithm::ALL {
            let home = tempfile::tempdir().unwrap();
            let (name, options) = recipe(*algorithm);
            let input = request(name, options, &[]);
            let first = run(home.path(), &input).unwrap();
            assert!(first.is_new);
            assert!(home.path().join(".ssh").join(name).exists());
            // Another choice does not lead to a second key.
            let again = run(home.path(), "id_new\n-t ed25519\n\n").unwrap();
            assert!(!again.is_new);
            assert_eq!(again.public_key, first.public_key);
        }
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
        let usual = std::env::var_os("PATH").unwrap();
        let path = std::iter::once(programs.path().to_owned()).chain(std::env::split_paths(&usual));
        let path = std::env::join_paths(path).unwrap();
        let (name, options) = recipe(SshAlgorithm::MlDsa44Ed25519);
        let input = request(name, options, &[]);

        let home = tempfile::tempdir().unwrap();
        let key = run_with(&path, home.path(), &input).unwrap();
        assert!(key.public_key.starts_with("ssh-ed25519 "));
        assert!(!home.path().join(".ssh").join(name).exists());

        // One that is there already stays as it is.
        let home = tempfile::tempdir().unwrap();
        let folder = home.path().join(".ssh");
        std::fs::create_dir(&folder).unwrap();
        let experiment = "ssh-mldsa44-ed25519@openssh.com AAAA me\n";
        std::fs::write(folder.join(name), "secret").unwrap();
        std::fs::write(folder.join(format!("{name}.pub")), experiment).unwrap();
        let key = run_with(&path, home.path(), &input).unwrap();
        assert!(key.is_new && key.public_key.starts_with("ssh-ed25519 "));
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
        let input = request("id_ed25519", "-t ed25519", &ours);
        let first = run(home.path(), &input).unwrap();
        assert!(first.is_new);
        assert!(ours.iter().all(|key| key.fingerprint != first.fingerprint));
        // The copy is still there, and the new key is found the next time.
        assert_eq!(
            store.get("id_ed25519").unwrap().fingerprint,
            ours[0].fingerprint
        );
        let again = run(home.path(), &input).unwrap();
        assert!(!again.is_new);
        assert_eq!(again.fingerprint, first.fingerprint);
    }

    #[cfg(unix)]
    #[test]
    fn script_uses_ed25519_where_the_algorithm_is_unknown() {
        if !km_testkit::have_tools(&["ssh-keygen"]) {
            return;
        }
        let home = tempfile::tempdir().unwrap();
        let key = run(home.path(), "id_future\n-t future\n\n").unwrap();
        assert!(key.public_key.starts_with("ssh-ed25519 "));
    }
}
