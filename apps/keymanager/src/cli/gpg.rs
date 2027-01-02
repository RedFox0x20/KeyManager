//! Stands in for `gpg` when git signs or checks a commit, and for programs that
//! encrypt and decrypt.
//!
//! Only what such programs use is done here. Everything else, and all keys that
//! are not here, are left to the real `gpg`, so that programs which expect `gpg`
//! keep working. Nothing is guessed, since a wrong guess could look like a valid
//! signature.

mod listing;
mod message;
mod options;
mod unlock;

pub(super) use options::{Action, Options};

use super::output;
use crate::contacts::open_book;
use crate::messages::{other_revocation, printable, tell, write_stdout};
use anyhow::{Context as _, Result, bail};
use km_discovery::contacts::{Book, Contact, Kind, Trust};
use km_pgp::PublicKey;
use km_pgp::certificate::address;
use km_pgp::info::{KeyInfo, Status, key_id, now};
use km_pgp::message::{Checked, Details, Verdict, broken_hash};
use km_pgp::store::{KeyEntry, KeyStore};
use km_platform::command::{Input, Logged as _};
use km_platform::paths::Paths;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, ExitCode, ExitStatus};

/// First argument that selects this mode.
pub const COMMAND: &str = "gpg-program";
/// Set for the real `gpg`, in case that name leads back here.
const GUARD: &str = "KEYMANAGER_GPG";

pub(super) const BAD_SIGNATURE: u8 = 1;
pub(super) const FAILURE: u8 = 2;

/// Writes lines for the calling program.
pub(super) fn report(status: Option<u32>, lines: &str) -> Result<()> {
    let text = output::lines(lines.lines(), |text, line| {
        writeln!(text, "[GNUPG:] {line}")
    });
    match status {
        None => Ok(()),
        Some(1) => io::stdout().write_all(text.as_bytes()),
        Some(2) => io::stderr().write_all(text.as_bytes()),
        Some(fd) => write_to(fd, &text),
    }
    .context("cannot write to --status-fd")
}

#[cfg(unix)]
fn write_to(descriptor: u32, text: &str) -> io::Result<()> {
    km_platform::descriptor::writer(descriptor)?.write_all(text.as_bytes())
}

/// Programs cannot pass on other open files by their number here. Git uses 1 and 2.
#[cfg(windows)]
fn write_to(_: u32, _: &str) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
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

/// Prepares the start of the real `gpg` or `gpgsm`.
fn real_command(program: &str, arguments: &[OsString], paths: &Paths) -> Result<Command> {
    if std::env::var_os(GUARD).is_some() {
        bail!("`{program}` leads back to this program");
    }
    let mut command = Command::new(program);
    command.args(arguments).env(GUARD, "1");
    if let Some(home) = paths.gnupg() {
        command.env("GNUPGHOME", home);
    }
    Ok(command)
}

fn exit_code(status: ExitStatus) -> ExitCode {
    let code = status.code().and_then(|code| code.try_into().ok());
    ExitCode::from(code.unwrap_or(FAILURE))
}

/// Runs the real `gpg` or `gpgsm`. `input` is what was read already.
fn real(
    program: &str,
    arguments: &[OsString],
    input: Option<&[u8]>,
    paths: &Paths,
) -> Result<ExitCode> {
    let mut command = real_command(program, arguments, paths)?;
    let mut launch = command.logged().foreign();
    if let Some(input) = input {
        launch = launch.input(Input::of(input));
    }
    let mut child = launch.spawn().with_context(|| {
        format!("the key is not in Key Manager, and {program} cannot be started")
    })?;
    if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
        // When gpg stops early, its exit code says why.
        let _ = stdin.write_all(input);
    }
    Ok(exit_code(child.wait()?))
}

/// The one file that a command works on, or `None` for standard input.
fn input_file(options: &Options) -> Result<Option<&Path>> {
    match &options.files[..] {
        [] => Ok(None),
        [file] => Ok((file != Path::new("-")).then_some(file)),
        _ => bail!("only one file is supported"),
    }
}

pub(super) fn read_input() -> Result<Vec<u8>> {
    let mut data = Vec::new();
    io::stdin()
        .read_to_end(&mut data)
        .context("cannot read standard input")?;
    Ok(data)
}

pub(super) fn read_file(file: &Path) -> Result<Vec<u8>> {
    std::fs::read(file).with_context(|| format!("cannot read {}", file.display()))
}

/// Whose key it is according to the user, in the words of `gpg`.
fn trust_of(contacts: &Book, key: &KeyEntry) -> &'static str {
    let contact = contacts.owner(Kind::OpenPgp, &key.info.fingerprint);
    match contact.map(|(_, key)| key.trust) {
        Some(Trust::Rejected) => "NEVER",
        _ if key.own => "ULTIMATE",
        Some(Trust::Verified) => "FULLY",
        // Nobody has confirmed that the key belongs to the person.
        _ => "UNDEFINED",
    }
}

/// Whether a name on a key is that of the contact who has it. Owners choose the
/// names on their keys, and one of them can be that of somebody else.
fn is_name_of(contact: &Contact, name: &str) -> bool {
    match address(name) {
        Some(address) => {
            let mut own = contact.addresses.iter();
            own.any(|own| own.eq_ignore_ascii_case(address))
        }
        None => name.trim().to_lowercase() == contact.name.to_lowercase(),
    }
}

/// Like [`trust_of`], for one name on the key. The user confirmed only that the key
/// belongs to the contact.
fn trust_in_name(contacts: &Book, key: &KeyEntry, name: &str) -> &'static str {
    let trust = trust_of(contacts, key);
    let contact = contacts.owner(Kind::OpenPgp, &key.info.fingerprint);
    if trust == "FULLY" && !contact.is_some_and(|(contact, _)| is_name_of(contact, name)) {
        return "UNDEFINED";
    }
    trust
}

/// Whether the user confirmed that a key belongs to whom the caller named.
fn trust_for(contacts: &Book, key: &KeyEntry, query: &str) -> &'static str {
    let trust = trust_of(contacts, key);
    let Some(names) = KeyStore::names_for(&key.info, query) else {
        return trust;
    };
    let is_same = |name: &&str| trust_in_name(contacts, key, name) == trust;
    if names.iter().any(is_same) {
        trust
    } else {
        "UNDEFINED"
    }
}

/// Whose signature it is, for programs that look for a name or an address. Those of
/// the contact come first, since the ones on the key can be anything.
fn signer_name(contacts: &Book, info: &KeyInfo) -> String {
    let Some((contact, _)) = contacts.owner(Kind::OpenPgp, &info.fingerprint) else {
        return printable(info.name());
    };
    let is_on_key = |own: &&String| {
        let mut names = info.user_ids.iter().filter(|user| !user.revoked);
        names.any(|user| address(&user.name).is_some_and(|a| a.eq_ignore_ascii_case(own)))
    };
    let mut addresses = contact.addresses.iter();
    let address = addresses.find(is_on_key).or(contact.addresses.first());
    printable(&match address {
        Some(address) => format!("{} <{address}>", contact.name),
        None => contact.name.clone(),
    })
}

/// The result of one signature, in the words of `gpg`. `name` is that of the signer.
fn status_lines(checked: &Checked, name: &str, trust: &str) -> String {
    let details = &checked.details;
    let created = details.created.unwrap_or(0);
    let signing_key = details.issuer.as_deref().unwrap_or_default();
    let id = key_id(signing_key);
    let mut lines = String::from("NEWSIG\n");
    // Writing to a string cannot fail.
    let Some(signer) = &checked.signer else {
        let _ = write!(
            lines,
            "ERRSIG {id} {} {} 00 {} 9 {signing_key}\nNO_PUBKEY {id}",
            details.key_algorithm, details.hash_algorithm, created
        );
        return lines;
    };
    if checked.verdict == Verdict::Weak {
        // With code 5, `gpg` refuses a hash algorithm.
        let _ = writeln!(
            lines,
            "ERRSIG {id} {} {} 00 {created} 5 {signing_key}",
            details.key_algorithm, details.hash_algorithm
        );
        return lines;
    }
    if checked.verdict == Verdict::UnknownCondition {
        let _ = writeln!(
            lines,
            "ERRSIG {id} {} {} 00 {created} 1 {signing_key}",
            details.key_algorithm, details.hash_algorithm
        );
        return lines;
    }
    let expired = signer.status(now()) == Status::Expired;
    let word = match checked.verdict {
        Verdict::Valid | Verdict::Expired if expired => "EXPKEYSIG",
        Verdict::Valid => "GOODSIG",
        Verdict::Revoked => "REVKEYSIG",
        Verdict::Expired => "EXPSIG",
        Verdict::Invalid | Verdict::Weak | Verdict::UnknownKey | Verdict::UnknownCondition => {
            "BADSIG"
        }
    };
    let _ = writeln!(lines, "{word} {id} {name}");
    if word == "BADSIG" {
        return lines;
    }
    let _ = writeln!(
        lines,
        "VALIDSIG {signing_key} {} {} {} {} 0 {} {} 00 {}",
        crate::dates::format(created),
        created,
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

/// The keys that signatures are compared with.
struct Known {
    entries: Vec<KeyEntry>,
    keys: Vec<PublicKey>,
    contacts: Book,
}

impl Known {
    fn load(paths: &Paths) -> Result<Self> {
        let store = KeyStore::new(paths.openpgp());
        let entries = store.list()?.keys;
        let keys = entries
            .iter()
            .map(|key| store.public_key(&key.info.fingerprint))
            .collect::<Result<_, _>>()?;
        let contacts = open_book(paths)?;
        Ok(Self {
            entries,
            keys,
            contacts,
        })
    }

    /// Tells the calling program and the user about signatures. Returns the
    /// code to exit with.
    fn report(&self, status: Option<u32>, signatures: &[Checked]) -> Result<u8> {
        let mut code = 0;
        for checked in signatures {
            let signer = checked.signer.as_ref();
            let entry = signer.and_then(|signer| {
                let mut entries = self.entries.iter();
                entries.find(|key| key.info.fingerprint == signer.fingerprint)
            });
            let trust = entry.map_or("UNDEFINED", |key| trust_of(&self.contacts, key));
            let name = signer.map_or_else(
                || "unknown".to_owned(),
                |signer| signer_name(&self.contacts, signer),
            );
            report(status, &status_lines(checked, &name, trust))?;
            let (text, result) = match checked.verdict {
                Verdict::Valid if trust == "NEVER" => ("You REJECTED the key of", BAD_SIGNATURE),
                Verdict::Valid => ("Good signature from", 0),
                Verdict::Revoked => ("The key was revoked:", BAD_SIGNATURE),
                Verdict::Expired => ("The signature or key had expired:", BAD_SIGNATURE),
                Verdict::Invalid => ("BAD signature from", BAD_SIGNATURE),
                Verdict::Weak => ("Refused, since others can forge it. Signed by", FAILURE),
                Verdict::UnknownKey => ("Cannot check the signature, key:", FAILURE),
                Verdict::UnknownCondition => (
                    "Cannot check the signature, since it has an unknown condition. Key:",
                    FAILURE,
                ),
            };
            let key = checked.details.issuer.as_deref().unwrap_or("unknown");
            tell(&format!("km-gpg: {text} \"{name}\"\nkm-gpg: key {key}"));
            if checked.verdict == Verdict::Valid && trust == "UNDEFINED" {
                tell("km-gpg: WARNING: you have not verified that the key is theirs");
            }
            if let Some(note) = signer.and_then(other_revocation) {
                tell(&format!("km-gpg: WARNING: {note}"));
            }
            if let Some(hash) = broken_hash(checked.details.hash_algorithm) {
                tell(&format!(
                    "km-gpg: the signature uses the hash algorithm {hash}, which is broken"
                ));
            }
            code = code.max(result);
        }
        Ok(code)
    }
}

/// Whether nothing can be said about signatures here.
fn all_unknown(signatures: &[Checked]) -> bool {
    let mut signatures = signatures.iter();
    signatures.all(|checked| checked.verdict == Verdict::UnknownKey)
}

/// What a caller learns about a new signature. `kind` is `D` for a separate
/// one, `S` for one around the data and `C` for one below text.
fn created_line(kind: char, details: &Details) -> String {
    format!(
        "SIG_CREATED {kind} {} {} {:02} {} {}",
        details.key_algorithm,
        details.hash_algorithm,
        u8::from(kind == 'C'),
        details.created.unwrap_or(0),
        details.issuer.as_deref().unwrap_or_default(),
    )
}

pub fn run(arguments: impl Iterator<Item = OsString>) -> ExitCode {
    let arguments: Vec<_> = arguments.collect();
    let run = || -> Result<ExitCode> {
        let paths = Paths::for_user()?;
        let understood = Options::parse(&arguments)
            .and_then(|options| Ok((options.action()?, options)))
            .and_then(|(action, options)| {
                if action != Action::Verify && !matches!(action, Action::List { .. }) {
                    input_file(&options)?;
                }
                Ok((action, options))
            });
        let (action, options) = match understood {
            Ok(understood) => understood,
            Err(error) => return leave_to("gpg", &arguments, &paths, error),
        };
        let call = message::Call {
            options: &options,
            arguments: &arguments,
            paths: &paths,
        };
        match action {
            Action::Version => {
                write_stdout(concat!("km-gpg ", env!("CARGO_PKG_VERSION"), "\n").as_bytes())?;
                Ok(ExitCode::SUCCESS)
            }
            Action::SignDetached | Action::Sign | Action::SignText => call.sign(action),
            Action::Verify => call.verify(),
            Action::Encrypt => call.encrypt(false),
            Action::SignAndEncrypt => call.encrypt(true),
            Action::Decrypt => call.decrypt(),
            Action::List { secret } => listing::list(&options, secret, &arguments, &paths),
        }
    };
    run().unwrap_or_else(|error| {
        super::print_error("km-gpg", &error);
        ExitCode::from(FAILURE)
    })
}
