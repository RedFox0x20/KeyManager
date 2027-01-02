//! The arguments of `gpg` and `gpgsm`, as far as they are understood.

use anyhow::{Context as _, Result, bail};
use std::ffi::OsString;
use std::path::PathBuf;

/// What to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::cli) enum Action {
    Version,
    /// Make a signature apart from the data.
    SignDetached,
    /// Put a signature around the data.
    Sign,
    /// Put a signature below readable text.
    SignText,
    Verify,
    Encrypt,
    SignAndEncrypt,
    Decrypt,
    List {
        secret: bool,
    },
}

/// Arguments in the manner of `gpg` and `gpgsm`.
// Each stands for an argument of its own and is read by its name, so no two can
// be mixed up.
#[expect(clippy::struct_excessive_bools, reason = "independent arguments")]
#[derive(Debug, Default, PartialEq, Eq)]
pub(in crate::cli) struct Options {
    commands: Vec<Word>,
    pub(in crate::cli) status: Option<u32>,
    pub(in crate::cli) armor: bool,
    pub(in crate::cli) key: Option<String>,
    /// Never ask questions.
    pub(in crate::cli) batch: bool,
    pub(in crate::cli) files: Vec<PathBuf>,
    pub(super) recipients: Vec<String>,
    /// `-` stands for standard output.
    pub(super) output: Option<PathBuf>,
    /// Replace the output file.
    pub(super) replace: bool,
    /// List in the format for programs.
    pub(super) colons: bool,
    /// Say for whom a message is, and do not decrypt it.
    pub(super) list_only: bool,
    /// Encrypt for keys that nobody confirmed.
    pub(super) trust_all: bool,
}

/// An argument that names something to do. Some can be combined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Word {
    Version,
    Detach,
    Sign,
    ClearSign,
    Verify,
    Encrypt,
    Decrypt,
    ListKeys,
    ListSecretKeys,
}

impl Options {
    pub(in crate::cli) fn parse(arguments: &[OsString]) -> Result<Self> {
        let mut options = Self::default();
        let mut rest = arguments.iter();
        while let Some(argument) = rest.next() {
            let text = argument.to_str().unwrap_or_default();
            if !text.starts_with('-') || text == "-" {
                options.files.push(argument.into());
                continue;
            }
            if text == "--" {
                options.files.extend(rest.by_ref().map(PathBuf::from));
                break;
            }
            if !text.starts_with("--") {
                let mut letters = text[1..].chars();
                while let Some(letter) = letters.next() {
                    let name = format!("-{letter}");
                    if !takes_value(&name) {
                        options.flag(&name)?;
                        continue;
                    }
                    // The rest of the word, or the next one, is the value.
                    let attached = letters.as_str();
                    let value = if attached.is_empty() {
                        next(&mut rest, &name)?
                    } else {
                        attached.to_owned()
                    };
                    options.set(&name, value)?;
                    break;
                }
                continue;
            }
            match text.split_once('=') {
                Some((name, value)) if takes_value(name) => options.set(name, value.to_owned())?,
                Some((name, _)) => bail!("the option {name} is not supported"),
                None if takes_value(text) => {
                    let value = next(&mut rest, text)?;
                    options.set(text, value)?;
                }
                None => options.flag(text)?,
            }
        }
        Ok(options)
    }

    fn flag(&mut self, name: &str) -> Result<()> {
        let word = match name {
            "--version" => Word::Version,
            "-b" | "--detach-sign" | "--detach-sig" => Word::Detach,
            "-s" | "--sign" => Word::Sign,
            "--clearsign" | "--clear-sign" => Word::ClearSign,
            "--verify" => Word::Verify,
            "-e" | "--encrypt" => Word::Encrypt,
            "-d" | "--decrypt" => Word::Decrypt,
            "-k" | "--list-keys" | "--list-public-keys" => Word::ListKeys,
            "-K" | "--list-secret-keys" => Word::ListSecretKeys,
            _ => return self.setting(name),
        };
        if !self.commands.contains(&word) {
            self.commands.push(word);
        }
        Ok(())
    }

    fn setting(&mut self, name: &str) -> Result<()> {
        match name {
            "-a" | "--armor" => self.armor = true,
            "--batch" | "--no-tty" => self.batch = true,
            "--yes" => self.replace = true,
            "--with-colons" => self.colons = true,
            "--list-only" => self.list_only = true,
            "--always-trust" => self.trust_all = true,
            // They change only messages for people, or what is never done here:
            // no other recipient is added, and dates are always numbers.
            "-q"
            | "--quiet"
            | "-v"
            | "--verbose"
            | "--no-verbose"
            | "--no-greeting"
            | "--no-secmem-warning"
            | "--no-permission-warning"
            | "--no-encrypt-to"
            | "--use-agent"
            | "--fixed-list-mode" => {}
            _ => bail!("the option {name} is not supported"),
        }
        Ok(())
    }

    fn set(&mut self, name: &str, value: String) -> Result<()> {
        match name {
            "--status-fd" => self.status = Some(value.parse().context("wrong --status-fd")?),
            "-u" | "--local-user" => {
                if self.key.replace(value).is_some() {
                    bail!("only one key can sign");
                }
            }
            "-r" | "--recipient" => self.recipients.push(value),
            "-o" | "--output" => self.output = Some(value.into()),
            "--trust-model" if value == "always" => self.trust_all = true,
            // The output for people always shows whole fingerprints, and nothing
            // is compressed.
            "--keyid-format" | "--compress-algo" => {}
            _ => bail!("the option {name} {value} is not supported"),
        }
        Ok(())
    }

    /// What the arguments ask for.
    ///
    /// # Errors
    /// Fails when that is not done here. An option without a meaning for the
    /// action is an error too, since ignoring it could surprise the caller.
    pub(super) fn action(&self) -> Result<Action> {
        let has = |word| self.commands.contains(&word);
        let action = match self.commands[..] {
            [Word::Version] => Action::Version,
            [Word::Sign] => Action::Sign,
            [Word::ClearSign] => Action::SignText,
            [Word::Verify] => Action::Verify,
            [Word::Encrypt] => Action::Encrypt,
            [Word::Decrypt] => Action::Decrypt,
            [Word::ListKeys] => Action::List { secret: false },
            [Word::ListSecretKeys] => Action::List { secret: true },
            [Word::Detach] => Action::SignDetached,
            [_, _] if has(Word::Detach) && has(Word::Sign) => Action::SignDetached,
            [_, _] if has(Word::Encrypt) && has(Word::Sign) => Action::SignAndEncrypt,
            [] => bail!("say what to do, for example with --decrypt"),
            _ => bail!("this combination of commands is not supported"),
        };
        let encrypts = matches!(action, Action::Encrypt | Action::SignAndEncrypt);
        let lists = matches!(action, Action::List { .. });
        // It would be for data in the same file.
        let checks_two = action == Action::Verify && self.files.len() == 2;
        let no_output = lists || (action == Action::Verify && !checks_two);
        let unfit = [
            ("--recipient", !self.recipients.is_empty() && !encrypts),
            ("--trust-model", self.trust_all && !encrypts),
            ("--output", self.output.is_some() && no_output),
            ("--list-only", self.list_only && action != Action::Decrypt),
            ("--with-colons", self.colons && !lists),
        ];
        match unfit.iter().find(|(_, unfit)| *unfit) {
            Some((name, _)) => bail!("the option {name} is not supported here"),
            None => Ok(action),
        }
    }

    /// What `gpgsm` does here, which is less.
    pub(in crate::cli) fn basic_action(&self) -> Result<Action> {
        match self.action()? {
            action @ (Action::Version | Action::Verify | Action::SignDetached)
                if self.output.is_none() =>
            {
                Ok(action)
            }
            _ => bail!("only --detach-sign and --verify are supported"),
        }
    }
}

fn takes_value(name: &str) -> bool {
    matches!(
        name,
        "-u" | "--local-user"
            | "-r"
            | "--recipient"
            | "-o"
            | "--output"
            | "--status-fd"
            | "--keyid-format"
            | "--trust-model"
            | "--compress-algo"
    )
}

fn next<'a>(rest: &mut impl Iterator<Item = &'a OsString>, name: &str) -> Result<String> {
    rest.next()
        .and_then(|value| value.to_str())
        .map(str::to_owned)
        .with_context(|| format!("the option {name} needs a value"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn parse(text: &str) -> Result<Options> {
        let arguments: Vec<_> = text.split_whitespace().map(OsString::from).collect();
        Options::parse(&arguments)
    }

    fn action(text: &str) -> Result<Action> {
        parse(text)?.action()
    }

    #[test]
    fn arguments_of_git_are_understood() {
        let sign = parse("--status-fd=2 -bsau KEY").unwrap();
        assert_eq!(sign.action().unwrap(), Action::SignDetached);
        assert!(sign.armor);
        assert_eq!((sign.status, sign.key.as_deref()), (Some(2), Some("KEY")));
        let verify = parse("--keyid-format=long --status-fd=1 --verify /tmp/sig -").unwrap();
        assert_eq!(verify.action().unwrap(), Action::Verify);
        assert_eq!(verify.files, [Path::new("/tmp/sig"), Path::new("-")]);
        assert_eq!(parse("-abuKEY").unwrap().key.as_deref(), Some("KEY"));
    }

    #[test]
    fn arguments_of_pass_are_understood() {
        let common = "--quiet --yes --compress-algo=none --no-encrypt-to --batch --use-agent";
        let encrypt = parse(&format!("-e -r A -r B -o x.gpg {common}")).unwrap();
        assert_eq!(encrypt.action().unwrap(), Action::Encrypt);
        assert_eq!(encrypt.recipients, ["A", "B"]);
        assert_eq!(encrypt.output.as_deref(), Some(Path::new("x.gpg")));
        assert!(encrypt.replace);
        assert_eq!(action(&format!("-d {common} x")).unwrap(), Action::Decrypt);
        let look = "-v --no-secmem-warning --no-permission-warning --decrypt --list-only \
                    --keyid-format long x.gpg";
        assert!(parse(look).unwrap().list_only);
        let list = action(&format!("{common} --list-keys --with-colons A")).unwrap();
        assert_eq!(list, Action::List { secret: false });
    }

    #[test]
    fn arguments_of_mutt_are_understood() {
        let verify = "--status-fd=2 --no-verbose --quiet --batch --output - --verify sig text";
        assert_eq!(action(verify).unwrap(), Action::Verify);
    }

    #[test]
    fn unknown_arguments_are_refused() {
        for text in [
            "--trust-model=always -b",
            "--trust-model=tofu -e -r A",
            "-bx",
            "-bu",
            "-b -u A -u B",
            "--armor=1 -b",
            "--clearsign -b",
            "-d -e",
            "-d -r A",
            "--verify -o x sig",
            "-e --hidden-recipient A",
            "file",
        ] {
            assert!(action(text).is_err(), "{text}");
        }
    }

    #[test]
    fn gpgsm_leaves_what_only_gpg_does_here() {
        assert!(parse("-bsau KEY").unwrap().basic_action().is_ok());
        for text in ["-d x", "-e -r A", "-b -o x", "--list-keys --with-colons"] {
            assert!(parse(text).unwrap().basic_action().is_err(), "{text}");
        }
    }
}
