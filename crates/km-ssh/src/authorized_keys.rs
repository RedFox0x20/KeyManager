//! The lines of a key in the authorized keys on a server.
//!
//! A line can restrict what a key may do. Its successor must get the same
//! restrictions, so they are read there and carried over without a change.

use crate::login::Login;
use crate::rotation::{Rotation, RotationError};
use crate::session::is_complete;

/// Printed by our scripts. Without it, the server ran something else.
const MARK: &str = "keymanager-";

/// Prints the lines of the keys whose encoded forms are on standard input:
/// those of the first, those of the second, and those of the first in the other
/// file that servers read by default.
///
/// Like all scripts here, it contains no single quotes, because the remote
/// shell gets it as `sh -c '…'`.
const READ_LINES: &str = "LC_ALL=C; export LC_ALL; f=~/.ssh/authorized_keys; \
    read -r old && read -r new && [ -n \"$old\" ] && [ -n \"$new\" ] || exit 4; \
    find() { [ ! -e \"$2\" ] || grep -F -- \"$1\" \"$2\" || [ $? -eq 1 ] || exit 5; }; \
    echo keymanager-old; find \"$old\" \"$f\"; \
    echo keymanager-new; find \"$new\" \"$f\"; \
    echo keymanager-more; find \"$old\" \"${f}2\"; \
    echo keymanager-end";

/// Adds each line on standard input to the list, unless it is there already.
const ADD_LINES: &str = "echo keymanager-start; umask 077; f=~/.ssh/authorized_keys; [ -f \"$f\" ] || exit 5; \
    while IFS= read -r line; do \
    if ! grep -qxF -- \"$line\" \"$f\"; then \
    if [ -n \"$(tail -c1 \"$f\")\" ]; then echo >> \"$f\" || exit 5; fi; \
    printf \"%s\\n\" \"$line\" >> \"$f\" || exit 5; fi; done; \
    echo keymanager-end";

/// Exit code of the scripts when they cannot use the list.
const UNUSABLE_LIST: i32 = 5;

/// The part of a public key that identifies it.
pub(crate) fn blob(public_key: &str) -> &str {
    public_key.split_whitespace().nth(1).unwrap_or_default()
}

/// Where the options at the start of a line end. Follows
/// `sshkey_advance_past_options` of OpenSSH.
pub(crate) fn end_of_options(line: &str) -> Option<usize> {
    let mut quoted = false;
    let mut letters = line.char_indices().peekable();
    while let Some((position, letter)) = letters.next() {
        match letter {
            '\\' if letters.peek().is_some_and(|(_, next)| *next == '"') => {
                letters.next();
            }
            '"' => quoted = !quoted,
            ' ' | '\t' if !quoted => return Some(position),
            _ => {}
        }
    }
    None
}

/// Returns the options of a line, exactly as they are written there, or `None`
/// when the line does not hold this key in a way that we understand.
fn options<'a>(line: &'a str, public_key: &str) -> Option<&'a str> {
    let line = line.trim_matches([' ', '\t', '\r']);
    if line.chars().any(|c| c.is_control() && c != '\t') {
        return None;
    }
    let is_key = |text: &str| {
        let words = |text: &'_ str| -> Vec<String> {
            text.split([' ', '\t'])
                .filter(|word| !word.is_empty())
                .take(2)
                .map(str::to_owned)
                .collect()
        };
        words(text) == words(public_key)
    };
    if is_key(line) {
        return Some("");
    }
    let (options, key) = line.split_at(end_of_options(line)?);
    // Letters that are not UTF-8 got lost on the way.
    let is_complete = !options.contains(char::REPLACEMENT_CHARACTER);
    (is_key(key) && !is_authority(options) && is_complete).then_some(options)
}

/// Whether the options let the key sign certificates instead of logging in.
pub(crate) fn is_authority(options: &str) -> bool {
    names(options).any(|name| name == "cert-authority")
}

/// The names of options, in small letters.
fn names(options: &str) -> impl Iterator<Item = String> {
    let mut quoted = false;
    let mut escaped = false;
    let parts = options.split(move |letter| {
        let is_escaped = std::mem::replace(&mut escaped, letter == '\\');
        if letter == '"' && !is_escaped {
            quoted = !quoted;
        }
        letter == ',' && !quoted
    });
    parts.map(|part| {
        let name = part.split('=').next().unwrap_or_default();
        name.trim().to_ascii_lowercase()
    })
}

/// The restrictions of both keys in the list of a server. A key has one entry
/// for each of its lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restrictions {
    /// Those of the old key.
    pub old: Vec<String>,
    /// Those of its successor. Empty when it is not in the list yet.
    pub new: Vec<String>,
}

impl Restrictions {
    /// The lines that give the successor the same rights.
    #[must_use]
    pub fn lines_for(&self, public_key: &str) -> Vec<String> {
        let line = |options: &String| format!("{options} {}", public_key.trim());
        let lines = self.old.iter().map(line);
        lines.map(|line| line.trim_start().to_owned()).collect()
    }
}

/// Understands what [`READ_LINES`] printed. Greetings of the shell may precede
/// it.
fn parse(output: &str, rotation: &Rotation) -> Result<Restrictions, RotationError> {
    let mut parts: [Vec<&str>; 3] = Default::default();
    let mut current = None;
    let mut complete = false;
    for line in output.lines() {
        match line.strip_prefix(MARK) {
            Some("old") => current = Some(0),
            Some("new") => current = Some(1),
            Some("more") => current = Some(2),
            Some("end") => complete = true,
            _ => {
                let text = line.trim_start_matches([' ', '\t']);
                if let Some(part) = current.and_then(|number: usize| parts.get_mut(number))
                    && !text.starts_with('#')
                {
                    part.push(text);
                }
            }
        }
    }
    if !complete {
        return Err(RotationError::NoCommand);
    }
    let [old, new, more] = parts;
    if !more.is_empty() {
        return Err(RotationError::SecondList);
    }
    if old.is_empty() {
        return Err(RotationError::OldKeyMissing);
    }
    let read = |lines: Vec<&str>, key: &str| -> Result<Vec<String>, RotationError> {
        let one = |line: &str| {
            let options = options(line, key).map(str::to_owned);
            options.ok_or_else(|| RotationError::LineNotUnderstood(line.to_owned()))
        };
        lines.into_iter().map(one).collect()
    };
    Ok(Restrictions {
        old: read(old, &rotation.old_public_key)?,
        new: read(new, &rotation.new_public_key)?,
    })
}

fn check_run(code: Option<i32>, output: &str) -> Result<(), RotationError> {
    match code {
        Some(0) if is_complete(output) => Ok(()),
        Some(UNUSABLE_LIST) if output.contains(MARK) => Err(RotationError::ListUnusable),
        _ => Err(RotationError::NoCommand),
    }
}

/// Reads what the keys of a rotation may do on a host.
///
/// # Errors
/// Fails when the lines there cannot be read or understood.
pub fn read(login: &Login, rotation: &Rotation) -> Result<Restrictions, RotationError> {
    let (old, new) = (&rotation.old_public_key, &rotation.new_public_key);
    let input = format!("{}\n{}\n", blob(old), blob(new));
    let result = login.run(READ_LINES, &input)?;
    check_run(result.code, &result.output)?;
    parse(&result.output, rotation)
}

/// Adds the successor on a host, with the restrictions of the old key.
///
/// # Errors
/// Fails when the list there cannot be changed.
pub fn install(
    login: &Login,
    restrictions: &Restrictions,
    public_key: &str,
) -> Result<(), RotationError> {
    let mut lines = restrictions.lines_for(public_key).join("\n");
    lines.push('\n');
    let result = login.run(ADD_LINES, &lines)?;
    check_run(result.code, &result.output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rotation::Rotations;
    use crate::store::KeyStore;
    use km_core::algorithm::SshAlgorithm;
    #[cfg(unix)]
    use std::{
        io::Write as _,
        process::{Command, Stdio},
    };

    const KEY: &str = "ssh-ed25519 AAAA me";

    fn rotation() -> Rotation {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::new(dir.path().join("ssh"));
        let make = |name| {
            let algorithm = SshAlgorithm::Ed25519;
            store.generate(name, algorithm, "", None).unwrap()
        };
        let rotations = Rotations::new(dir.path().join("rotations"));
        let mut rotation = rotations.start(&make("old"), &make("new")).unwrap();
        rotation.old_public_key = KEY.to_owned();
        rotation.new_public_key = "ssh-x BBBB next".to_owned();
        rotation
    }

    #[test]
    fn options_are_returned_as_they_are_written() {
        for text in [
            "",
            "restrict",
            "no-pty,from=\"192.0.2.0/24,!192.0.2.1\"",
            r#"command="echo \"a, b\" c\\n",no-pty"#,
            "FROM=\"a b\"",
        ] {
            for space in [" ", "\t ", "  "] {
                let line = format!("{text}{space}ssh-ed25519  AAAA someone else\r");
                assert_eq!(options(&line, KEY), Some(text), "{line}");
            }
        }
    }

    #[test]
    fn lines_that_are_not_understood_are_refused() {
        for line in [
            "ssh-ed25519 OTHER replaces AAAA",
            "command=\"unclosed ssh-ed25519 AAAA",
            "command=\"x AAAA\" ssh-ed25519 OTHER",
            "cert-authority ssh-ed25519 AAAA",
            "no-pty,Cert-Authority ssh-ed25519 AAAA",
            "no-pty, from=\"x\" ssh-ed25519 AAAA",
            "ssh-rsa AAAA",
            "command=\"\u{1b}[2J\" ssh-ed25519 AAAA",
            "command=\"/home/caf\u{fffd}\" ssh-ed25519 AAAA",
        ] {
            assert_eq!(options(line, KEY), None, "{line}");
        }
    }

    #[test]
    fn output_of_the_script_is_read_after_greetings() {
        let rotation = rotation();
        let read = |old: &str, new: &str, more: &str| {
            let text = format!(
                "Welcome AAAA\nkeymanager-old\n{old}keymanager-new\n{new}keymanager-more\n\
                 {more}keymanager-end\n"
            );
            parse(&text, &rotation)
        };
        let old = "#ssh-ed25519 AAAA\nno-pty ssh-ed25519 AAAA\nssh-ed25519 AAAA x\n";
        let found = read(old, "", "").unwrap();
        assert_eq!(found.old, ["no-pty", ""]);
        assert_eq!(found.new, Vec::<String>::new());
        assert_eq!(
            found.lines_for("ssh-x BBBB next\n"),
            ["no-pty ssh-x BBBB next", "ssh-x BBBB next"]
        );
        assert_eq!(read(old, "ssh-x BBBB\n", "").unwrap().new, [""]);
        assert!(matches!(
            read("", "", ""),
            Err(RotationError::OldKeyMissing)
        ));
        assert!(matches!(
            read(old, "", "ssh-ed25519 AAAA\n"),
            Err(RotationError::SecondList)
        ));
        assert!(matches!(
            parse("AAAA\n", &rotation),
            Err(RotationError::NoCommand)
        ));
    }

    #[cfg(unix)]
    fn run(home: &std::path::Path, script: &str, input: &str) -> (Option<i32>, String) {
        assert!(!script.contains('\''));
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

    #[cfg(unix)]
    #[test]
    fn scripts_carry_unusual_options_over_unchanged() {
        let home = tempfile::tempdir().unwrap();
        let list = home.path().join(".ssh/authorized_keys");
        std::fs::create_dir(list.parent().unwrap()).unwrap();
        let options = r#"command="printf \"%s\n\" '$HOME' `id` \\ \c",no-pty"#;
        let before = format!("ssh-x OTHER\n{options} ssh-ed25519 AAAA me");
        std::fs::write(&list, &before).unwrap();

        let (code, output) = run(home.path(), READ_LINES, "AAAA\nBBBB\n");
        check_run(code, &output).unwrap();
        let found = parse(&output, &rotation()).unwrap();
        assert_eq!(found.old, [options]);
        let lines = found.lines_for("ssh-x BBBB next");
        for _ in 0..2 {
            let (code, output) = run(home.path(), ADD_LINES, &format!("{}\n", lines[0]));
            check_run(code, &output).unwrap();
            let after = std::fs::read_to_string(&list).unwrap();
            assert_eq!(after, format!("{before}\n{options} ssh-x BBBB next\n"));
        }
        // A line that was cut off on the way is not used.
        run(home.path(), ADD_LINES, "command=\"x");
        let after = std::fs::read_to_string(&list).unwrap();
        assert!(!after.contains("command=\"x"));
    }
}
