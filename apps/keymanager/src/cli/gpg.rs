//! Stands in for `gpg` when git signs or checks a commit.
//!
//! Only what git and similar programs use is done here. Everything else, and all
//! keys that are not here, are left to the real `gpg`, so that programs which
//! expect `gpg` keep working. Nothing is guessed, since a wrong guess could look
//! like a valid signature.

use crate::agent_process;
use crate::contacts::open_book;
use crate::messages::printable;
use crate::prompt;
use anyhow::{Context as _, Result, anyhow, bail};
use km_agent::client::{Client, ClientError};
use km_agent::policy::Policy;
use km_core::settings::Settings;
use km_discovery::contacts::{Kind, Trust};
use km_pgp::PublicKey;
use km_pgp::info::{KeyInfo, Status, now};
use km_pgp::message::{self, Checked, Details, Signer, Verdict};
use km_pgp::store::{KeyEntry, KeyStore, SecretPart, StoreError};
use km_platform::paths::Paths;
use secrecy::SecretString;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

/// First argument that selects this mode.
pub const COMMAND: &str = "gpg-program";
/// Set for the real `gpg`, in case that name leads back here.
const GUARD: &str = "KEYMANAGER_GPG";

pub(super) const BAD_SIGNATURE: u8 = 1;
pub(super) const FAILURE: u8 = 2;

/// Arguments in the manner of `gpg` and `gpgsm`.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Options {
    pub(super) status: Option<u32>,
    pub(super) detach: bool,
    pub(super) armor: bool,
    pub(super) verify: bool,
    pub(super) version: bool,
    pub(super) key: Option<String>,
    /// Never ask questions.
    pub(super) batch: bool,
    pub(super) files: Vec<PathBuf>,
}

impl Options {
    pub(super) fn parse(arguments: &[OsString]) -> Result<Self> {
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
            let (name, given) = match text.split_once('=') {
                Some((name, value)) if name.starts_with("--") => (name, Some(value.to_owned())),
                _ => (text, None),
            };
            if !name.starts_with("--") {
                let mut letters = name[1..].chars();
                while let Some(letter) = letters.next() {
                    let attached = letters.as_str();
                    if letter == 'u' {
                        // The rest of the word, or the next one, is the key.
                        options.key = Some(if attached.is_empty() {
                            value(&mut rest, "-u")?
                        } else {
                            attached.to_owned()
                        });
                        break;
                    }
                    options.flag(&format!("-{letter}"))?;
                }
                continue;
            }
            let mut value = || match &given {
                Some(value) => Ok(value.clone()),
                None => value(&mut rest, name),
            };
            match name {
                "--status-fd" => {
                    options.status = Some(value()?.parse().context("wrong --status-fd")?);
                }
                "--local-user" => options.key = Some(value()?),
                "--keyid-format" => {
                    // The output for people always shows whole fingerprints.
                    value()?;
                }
                _ if given.is_some() => bail!("the option {name} is not supported"),
                _ => options.flag(name)?,
            }
        }
        Ok(options)
    }

    fn flag(&mut self, name: &str) -> Result<()> {
        match name {
            "-b" | "--detach-sign" | "--detach-sig" => self.detach = true,
            // Together with -b, which says more.
            "-s" | "--sign" | "-q" | "--quiet" => {}
            "-a" | "--armor" => self.armor = true,
            "--batch" | "--no-tty" => self.batch = true,
            "--verify" => self.verify = true,
            "--version" => self.version = true,
            _ => bail!("the option {name} is not supported"),
        }
        Ok(())
    }
}

fn value<'a>(rest: &mut impl Iterator<Item = &'a OsString>, name: &str) -> Result<String> {
    rest.next()
        .and_then(|value| value.to_str())
        .map(str::to_owned)
        .with_context(|| format!("the option {name} needs a value"))
}

/// Writes lines for the calling program.
pub(super) fn report(status: Option<u32>, lines: &str) -> Result<()> {
    let text: String = lines
        .lines()
        .map(|line| format!("[GNUPG:] {line}\n"))
        .collect();
    match status {
        None => Ok(()),
        Some(1) => io::stdout().write_all(text.as_bytes()),
        Some(2) => io::stderr().write_all(text.as_bytes()),
        Some(fd) => File::options()
            .write(true)
            .open(format!("/dev/fd/{fd}"))
            .and_then(|mut file| file.write_all(text.as_bytes())),
    }
    .context("cannot write to --status-fd")
}

/// Whether the real program is there and would not lead back to us.
fn has_real(program: &str) -> bool {
    std::env::var_os(GUARD).is_none() && km_platform::tools::find_program(program).is_some()
}

/// Lets the real `gpg` or `gpgsm` do what we do not. If it is missing, the
/// answer is the reason why we do not.
pub(super) fn leave_to(
    program: &str,
    arguments: &[OsString],
    paths: &Paths,
    reason: anyhow::Error,
) -> Result<ExitCode> {
    if has_real(program) {
        real(program, arguments, None, paths)
    } else {
        Err(reason)
    }
}

/// Runs the real `gpg` or `gpgsm`. `input` is what was read already.
fn real(
    program: &str,
    arguments: &[OsString],
    input: Option<&[u8]>,
    paths: &Paths,
) -> Result<ExitCode> {
    if std::env::var_os(GUARD).is_some() {
        bail!("`{program}` leads back to this program");
    }
    let mut command = Command::new(program);
    command.args(arguments).env(GUARD, "1");
    if let Some(home) = paths.gnupg() {
        command.env("GNUPGHOME", home);
    }
    if input.is_some() {
        command.stdin(Stdio::piped());
    }
    let mut child = command.spawn().with_context(|| {
        format!("the key is not in Key Manager, and {program} cannot be started")
    })?;
    if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
        // When gpg stops early, its exit code says why.
        let _ = stdin.write_all(input);
    }
    let code = child.wait()?.code().and_then(|code| code.try_into().ok());
    Ok(ExitCode::from(code.unwrap_or(FAILURE)))
}

/// Where a key can stay after the user unlocked it.
enum Holder {
    Running(Client),
    /// No agent runs, for example since the computer started.
    NotStarted,
    /// The agent is locked or does not answer.
    Unavailable,
}

fn sign_here(key: &KeyEntry, data: &[u8], batch: bool, paths: &Paths) -> Result<String> {
    let id = &key.info.fingerprint;
    // Those of a key that the agent waits for.
    let mut limits = None;
    // The agent first, which may know the passphrase.
    let holder = match Client::connect(&paths.agent_socket()) {
        Ok(mut client) => match client.status() {
            Ok(status) => {
                let held = status.keys.into_iter().find(|held| held.fingerprint == *id);
                if held.as_ref().is_some_and(|held| !held.waiting) {
                    return Ok(client.sign_pgp(id, data)?);
                }
                // Asked for here, where the user is, and not by the agent.
                limits = held.map(|held| held.policy);
                if status.locked {
                    Holder::Unavailable
                } else {
                    Holder::Running(client)
                }
            }
            // An agent of another version, for example after an update. Without
            // it, the user would be asked for every signature.
            Err(ClientError::Unexpected) => {
                if let Ok(signature) = client.sign_pgp(id, data) {
                    return Ok(signature);
                }
                Holder::Running(client)
            }
            Err(_) => Holder::Unavailable,
        },
        Err(ClientError::NotRunning) => Holder::NotStarted,
        Err(_) => Holder::Unavailable,
    };
    let secret = KeyStore::new(paths.openpgp()).secret_key(id)?;
    let passphrase = match key.secret {
        SecretPart::Encrypted if batch => bail!("the key needs a passphrase"),
        SecretPart::Encrypted => Some(prompt::passphrase(key.info.name())?),
        SecretPart::Missing | SecretPart::Unencrypted => None,
    };
    let signer = Signer::new(secret, passphrase.as_ref())?;
    let signature = message::sign(&signer, data)?;
    if let Some(passphrase) = passphrase {
        keep(holder, key, &passphrase, limits, paths);
    }
    Ok(signature)
}

/// Lets the agent keep a key that the user just unlocked, if the settings say
/// so. Starts the agent if there is none, since the user would otherwise be
/// asked for every signature. The signature is there already, so a failure only
/// means that the user is asked again next time.
fn keep(
    holder: Holder,
    key: &KeyEntry,
    passphrase: &SecretString,
    limits: Option<Policy>,
    paths: &Paths,
) {
    let Ok(settings) = Settings::load(paths) else {
        return;
    };
    if limits.is_none() && !settings.agent.keep_openpgp {
        return;
    }
    let mut agent = match holder {
        Holder::Running(client) => client,
        Holder::NotStarted => match start_agent(paths) {
            Ok(client) => client,
            Err(error) => {
                // Git hides what we print when the signature succeeds.
                let reason = format!("{error:#}");
                crate::activity::record(paths, "Could not start the agent", &reason);
                return;
            }
        },
        Holder::Unavailable => return,
    };
    let policy = limits.unwrap_or_else(|| Policy {
        lifetime: settings.agent.lifetime(),
        ..Policy::default()
    });
    let added = agent.add_pgp(&key.info.fingerprint, Some(passphrase), policy);
    if added.is_ok() {
        crate::activity::record(paths, "Added a key to the agent", key.info.name());
    }
}

fn start_agent(paths: &Paths) -> Result<Client> {
    agent_process::start(paths)?;
    Ok(Client::connect(&paths.agent_socket())?)
}

fn sign(options: &Options, arguments: &[OsString], paths: &Paths) -> Result<ExitCode> {
    let Some(query) = options.key.as_deref() else {
        // The real one has a default key.
        let reason = "name the key with --local-user; git takes it from user.signingkey";
        return leave_to("gpg", arguments, paths, anyhow!(reason));
    };
    let key = match KeyStore::new(paths.openpgp()).find(query) {
        Ok(key) if key.secret != SecretPart::Missing => key,
        Ok(_) | Err(StoreError::NotFound(_)) => return real("gpg", arguments, None, paths),
        Err(error) => return Err(error.into()),
    };
    if !options.armor {
        bail!("only signatures as text are supported; add --armor");
    }
    if options.files.len() > 1 {
        bail!("only one file can be signed");
    }
    let data = match options.files.first() {
        Some(file) if file != Path::new("-") => bail!("only standard input can be signed"),
        _ => read_input()?,
    };
    let signature = sign_here(&key, &data, options.batch, paths)?;
    let details = message::details(signature.as_bytes())?;
    let details = details.first().context("the signature is empty")?;
    crate::activity::record(paths, "Signed for git", key.info.name());
    io::stdout().write_all(signature.as_bytes())?;
    io::stdout().flush()?;
    let lines = format!(
        "BEGIN_SIGNING H{hash}\nSIG_CREATED D {} {hash} 00 {} {}",
        details.key_algorithm,
        details.created,
        details.issuer.as_deref().unwrap_or(&key.info.fingerprint),
        hash = details.hash_algorithm,
    );
    report(options.status, &lines)?;
    Ok(ExitCode::SUCCESS)
}

pub(super) fn read_input() -> Result<Vec<u8>> {
    let mut data = Vec::new();
    io::stdin()
        .read_to_end(&mut data)
        .context("cannot read standard input")?;
    Ok(data)
}

/// Key ID of a fingerprint: its end for version 4, its start for version 6.
fn key_id(fingerprint: &str) -> &str {
    let part = match fingerprint.len() {
        40 => fingerprint.get(24..),
        64 => fingerprint.get(..16),
        _ => None,
    };
    part.unwrap_or(fingerprint)
}

/// The result of one signature, in the words of `gpg`.
fn status_lines(checked: &Checked, details: &Details, trust: &str) -> String {
    let signing_key = details.issuer.as_deref().unwrap_or_default();
    let id = key_id(signing_key);
    let mut lines = String::from("NEWSIG\n");
    // Writing to a string cannot fail.
    let Some(signer) = &checked.signer else {
        let _ = write!(
            lines,
            "ERRSIG {id} {} {} 00 {} 9 {signing_key}\nNO_PUBKEY {id}",
            details.key_algorithm, details.hash_algorithm, details.created
        );
        return lines;
    };
    let expired = signer.status(now()) == Status::Expired;
    let word = match checked.verdict {
        Verdict::Valid if expired => "EXPKEYSIG",
        Verdict::Valid => "GOODSIG",
        Verdict::Revoked => "REVKEYSIG",
        Verdict::Expired if expired => "EXPKEYSIG",
        Verdict::Expired => "EXPSIG",
        Verdict::Invalid | Verdict::UnknownKey => "BADSIG",
    };
    let _ = writeln!(lines, "{word} {id} {}", printable(signer.name()));
    if word == "BADSIG" {
        return lines;
    }
    let _ = writeln!(
        lines,
        "VALIDSIG {signing_key} {} {} {} {} 0 {} {} 00 {}",
        crate::dates::format(details.created),
        details.created,
        details.expires.unwrap_or(0),
        details.version,
        details.key_algorithm,
        details.hash_algorithm,
        signer.fingerprint
    );
    if word == "GOODSIG" {
        let _ = writeln!(lines, "TRUST_{trust} 0 pgp");
    }
    lines
}

fn verify(options: &Options, arguments: &[OsString], paths: &Paths) -> Result<ExitCode> {
    let [signature_file, data_file] = &options.files[..] else {
        // A signature around its text, or next to a file of the same name.
        let reason = anyhow!("--verify needs the signature and the signed file");
        return leave_to("gpg", arguments, paths, reason);
    };
    let signature = std::fs::read(signature_file)
        .with_context(|| format!("cannot read {}", signature_file.display()))?;
    let input = if data_file == Path::new("-") {
        Some(read_input()?)
    } else {
        None
    };
    let store = KeyStore::new(paths.openpgp());
    let entries = store.list()?.keys;
    let keys = entries
        .iter()
        .map(|key| store.public_key(&key.info.fingerprint))
        .collect::<Result<Vec<PublicKey>, _>>()?;
    let open = || -> io::Result<Box<dyn Read + '_>> {
        Ok(match &input {
            Some(data) => Box::new(&data[..]),
            None => Box::new(BufReader::new(File::open(data_file)?)),
        })
    };
    let checked = message::verify(&signature, open, &keys);
    let unknown = match &checked {
        Ok(checked) => checked.iter().all(|c| c.verdict == Verdict::UnknownKey),
        // Perhaps in a form that only gpg reads.
        Err(_) => true,
    };
    if unknown && has_real("gpg") {
        return real("gpg", arguments, input.as_deref(), paths);
    }
    let checked = checked?;
    let details = message::details(&signature)?;
    let contacts = open_book(paths)?;
    let trust = |signer: &KeyInfo| {
        let id = &signer.fingerprint;
        let contact = contacts.owner(Kind::OpenPgp, id);
        let is_own = |key: &KeyEntry| key.info.fingerprint == *id && key.own;
        match contact.map(|(_, key)| key.trust) {
            Some(Trust::Rejected) => "NEVER",
            _ if entries.iter().any(is_own) => "ULTIMATE",
            Some(Trust::Verified) => "FULLY",
            // Nobody has confirmed that the key belongs to the person.
            _ => "UNDEFINED",
        }
    };
    let mut code = 0;
    for (checked, details) in checked.iter().zip(&details) {
        let trust = checked.signer.as_ref().map_or("UNDEFINED", trust);
        report(options.status, &status_lines(checked, details, trust))?;
        let name = checked
            .signer
            .as_ref()
            .map_or_else(|| "unknown".to_owned(), |signer| printable(signer.name()));
        let (text, result) = match checked.verdict {
            Verdict::Valid if trust == "NEVER" => ("You REJECTED the key of", BAD_SIGNATURE),
            Verdict::Valid => ("Good signature from", 0),
            Verdict::Revoked => ("The key was revoked:", BAD_SIGNATURE),
            Verdict::Expired => ("The signature or key had expired:", BAD_SIGNATURE),
            Verdict::Invalid => ("BAD signature from", BAD_SIGNATURE),
            Verdict::UnknownKey => ("Cannot check the signature, key:", FAILURE),
        };
        let key = details.issuer.as_deref().unwrap_or("unknown");
        eprintln!("km-gpg: {text} \"{name}\"\nkm-gpg: key {key}");
        code = code.max(result);
    }
    Ok(ExitCode::from(code))
}

pub fn run(arguments: impl Iterator<Item = OsString>) -> ExitCode {
    let arguments: Vec<_> = arguments.collect();
    let run = || -> Result<ExitCode> {
        let paths = Paths::for_user()?;
        let options = match Options::parse(&arguments) {
            Ok(options) => options,
            Err(error) => return leave_to("gpg", &arguments, &paths, error),
        };
        if options.version {
            println!("km-gpg {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        } else if options.verify {
            verify(&options, &arguments, &paths)
        } else if options.detach {
            sign(&options, &arguments, &paths)
        } else {
            let reason = anyhow!("only --detach-sign and --verify are supported");
            leave_to("gpg", &arguments, &paths, reason)
        }
    };
    run().unwrap_or_else(|error| {
        super::print_error("km-gpg", &error);
        ExitCode::from(FAILURE)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Options> {
        let arguments: Vec<_> = text.split_whitespace().map(OsString::from).collect();
        Options::parse(&arguments)
    }

    #[test]
    fn arguments_of_git_are_understood() {
        let sign = parse("--status-fd=2 -bsau KEY").unwrap();
        assert!(sign.detach && sign.armor && !sign.verify);
        assert_eq!((sign.status, sign.key.as_deref()), (Some(2), Some("KEY")));
        let verify = parse("--keyid-format=long --status-fd=1 --verify /tmp/sig -").unwrap();
        assert!(verify.verify && !verify.detach);
        assert_eq!(verify.files, [Path::new("/tmp/sig"), Path::new("-")]);
        assert_eq!(parse("-abuKEY").unwrap().key.as_deref(), Some("KEY"));
    }

    #[test]
    fn unknown_arguments_are_refused() {
        for text in [
            "--trust-model=always -b",
            "-bx",
            "--clearsign",
            "-bu",
            "--armor=1",
        ] {
            assert!(parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn key_id_depends_on_the_key_version() {
        let old = format!("{}0123456789ABCDEF", "0".repeat(24));
        let new = format!("0123456789ABCDEF{}", "0".repeat(48));
        assert_eq!(key_id(&old), "0123456789ABCDEF");
        assert_eq!(key_id(&new), "0123456789ABCDEF");
    }
}
