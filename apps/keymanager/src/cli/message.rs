//! `keymanager sign`, `verify`, `encrypt` and `decrypt`.

use super::hardware::{pin_for, touch_now};
use super::passphrase::{self, PassphraseError, Source};
use super::pgp::current_passphrase;
use super::{Context, Exit};
use crate::activity::record;
use crate::agent_keys::{self, Asking};
use crate::cards;
use crate::contacts::{Advice, open_book};
use crate::messages::{
    DEFAULT_NAMESPACE, KnownKeys, Outcome, Report, can_sign_somehow, forged, keys_for, overall,
    printable, quantum_warning, with_extension, without_extension, write_file,
};
use anyhow::{Context as _, Result, bail};
use clap::Args;
use km_agent::policy::Purpose;
use km_core::outdated::Outdated;
use km_hardware::fido::Prompts;
use km_pgp::key::KeyError;
use km_pgp::message::{
    self, Kind, MessageError, Opener, Options, Recipient, Sealed, Signer, detect,
};
use km_pgp::store::{KeyEntry, KeyStore};
use km_platform::fs::Access;
use km_ssh::signature as ssh_signature;
use km_ssh::store::{KeyStore as SshKeyStore, PrivatePart};
use secrecy::SecretString;
use serde::Serialize;
use std::fmt::{Debug, Write as _};
use std::fs::File;
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// The contents were withheld because a signature is wrong.
#[derive(Debug, thiserror::Error)]
#[error("{0} Nothing was written.")]
pub struct BadSignature(pub(super) String);

/// Where the result goes.
#[derive(Debug, Args)]
pub struct Target {
    /// Write the result to this file, or `-` for standard output
    #[arg(short, long, value_name = "FILE")]
    pub(super) output: Option<PathBuf>,
    /// Replace the file if it exists
    #[arg(long)]
    pub(super) force: bool,
}

#[derive(Debug, Args)]
pub struct Sign {
    /// The file, or `-` for standard input
    file: PathBuf,
    /// OpenPGP key: fingerprint, key ID or a part of the name
    #[arg(long, value_name = "KEY")]
    key: Option<String>,
    /// Sign with this SSH key instead
    #[arg(long, value_name = "NAME", conflicts_with_all = ["key", "clear_text"])]
    ssh_key: Option<String>,
    /// Keep the text readable, with the signature below it
    #[arg(long)]
    clear_text: bool,
    /// Purpose of the SSH signature
    #[arg(long, value_name = "NAME", default_value = DEFAULT_NAMESPACE, requires = "ssh_key")]
    namespace: String,
    #[command(flatten)]
    target: Target,
    #[command(flatten)]
    source: Source,
}

#[derive(Debug, Args)]
pub struct Verify {
    /// The signature, or a file that contains both data and signature
    signature: PathBuf,
    /// The signed file, or `-` for standard input. Default: the name of the
    /// signature without its extension
    file: Option<PathBuf>,
    /// People whose SSH signatures are accepted, in the format of `ssh-keygen`
    #[arg(long, value_name = "FILE")]
    allowed_signers: Option<PathBuf>,
    /// Purpose that an SSH signature must have been made for
    #[arg(long, value_name = "NAME", default_value = DEFAULT_NAMESPACE)]
    namespace: String,
    /// Also write the signed contents, if they are in the same file
    #[command(flatten)]
    target: Target,
}

#[derive(Debug, Args)]
pub struct Encrypt {
    /// The file, or `-` for standard input
    file: PathBuf,
    /// Key of someone who can read the result; can be repeated
    #[arg(short, long = "recipient", value_name = "KEY")]
    recipients: Vec<String>,
    /// Ask for a password that opens the result
    #[arg(long, conflicts_with = "password_file")]
    password: bool,
    /// Read such a password from the first line of a file
    #[arg(long, value_name = "FILE")]
    password_file: Option<PathBuf>,
    /// Also sign with this OpenPGP key
    #[arg(long, value_name = "KEY")]
    sign: Option<String>,
    /// Produce text instead of binary data
    #[arg(long)]
    armor: bool,
    /// Use a format that GnuPG 2.4 reads, even for a password only
    #[arg(long)]
    for_gnupg: bool,
    #[command(flatten)]
    target: Target,
    /// Passphrase of the signing key
    #[command(flatten)]
    source: Source,
}

#[derive(Debug, Args)]
pub struct Decrypt {
    /// The file, or `-` for standard input
    file: PathBuf,
    /// Use this OpenPGP key instead of looking for the right one
    #[arg(long, value_name = "KEY")]
    key: Option<String>,
    /// Read the password of the message from the first line of a file
    #[arg(long, value_name = "FILE", conflicts_with = "key")]
    password_file: Option<PathBuf>,
    #[command(flatten)]
    target: Target,
    /// Passphrase of the key, or PIN of the card that holds it
    #[command(flatten)]
    source: Source,
}

#[derive(Serialize)]
struct Written<'a> {
    output: &'a Path,
    #[serde(skip_serializing_if = "Option::is_none")]
    signatures: Option<&'a [Report]>,
}

#[derive(Serialize)]
struct Verified<'a> {
    outcome: Outcome,
    signatures: &'a [Report],
}

pub(super) fn is_stream(path: &Path) -> bool {
    path == Path::new("-")
}

/// A file or standard input.
pub(super) trait Input: BufRead + Debug + Send {}
impl<T: BufRead + Debug + Send> Input for T {}

pub(super) fn open(path: &Path) -> Result<Box<dyn Input>> {
    if is_stream(path) {
        return Ok(Box::new(BufReader::new(io::stdin())));
    }
    let file = File::open(path).with_context(|| format!("cannot read {}", path.display()))?;
    Ok(Box::new(BufReader::new(file)))
}

pub(super) fn read(path: &Path) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    open(path)?
        .read_to_end(&mut data)
        .with_context(|| format!("cannot read {}", path.display()))?;
    Ok(data)
}

impl Target {
    /// The output file, or `None` for standard output.
    pub(super) fn file(
        &self,
        input: &Path,
        usual: Option<PathBuf>,
        cx: &Context,
    ) -> Result<Option<PathBuf>> {
        let file = match &self.output {
            Some(path) if is_stream(path) => None,
            Some(path) => Some(path.clone()),
            None if is_stream(input) => None,
            None => match usual {
                Some(path) => Some(path),
                None => bail!("choose a name for the result with --output"),
            },
        };
        if file.is_none() && cx.out.is_json() {
            bail!("--json needs a file for the result; choose one with --output");
        }
        Ok(file)
    }

    /// Writes the result of `write` once it is complete.
    pub(super) fn write<T>(
        &self,
        file: Option<&Path>,
        access: Access,
        cx: &Context,
        write: impl FnOnce(&mut dyn Write) -> Result<T>,
    ) -> Result<T> {
        if let Some(path) = file {
            return write_file(path, self.force, access, |output| write(output));
        }
        // Held back in memory, because it may turn out to be wrong.
        let mut output = Zeroizing::new(Vec::new());
        let result = write(&mut *output)?;
        cx.out.raw(&output)?;
        Ok(result)
    }
}

pub(super) fn say_where(
    file: Option<&Path>,
    signatures: Option<&[Report]>,
    cx: &Context,
) -> Result<()> {
    let Some(output) = file else { return Ok(()) };
    let text = format!("{}\n", output.display());
    cx.out.print(Written { output, signatures }, &text)
}

/// Shows warnings about old algorithms.
pub(super) fn warn(list: &[Outdated], cx: &Context) {
    for outdated in list {
        cx.message(&printable(&outdated.to_string()));
    }
}

/// The key to sign with: the one asked for, or the only one there is.
fn signing_key(keys: &KeyStore, query: Option<&str>) -> Result<KeyEntry> {
    if let Some(query) = query {
        return Ok(keys.find(query)?);
    }
    let mut own = keys.list()?.keys.into_iter().filter(can_sign_somehow);
    match (own.next(), own.next()) {
        (Some(key), None) => Ok(key),
        (None, _) => {
            bail!("there is no key to sign with; create one with `keymanager pgp generate`")
        }
        (Some(_), Some(_)) => bail!("you have several keys; choose one with --key or --ssh-key"),
    }
}

fn signer(keys: &KeyStore, key: &KeyEntry, source: &Source, cx: &Context) -> Result<Signer> {
    if !source.is_named()
        && let Some(signer) = agent_keys::signer(&cx.paths, keys, key, Asking::Here)?
    {
        return Ok(signer);
    }
    if let Some(place) = cards::signing_card(keys, key)? {
        let pin = pin_for(&place, cx, |text| source.existing(text, cx.batch))?;
        let signer = cards::signer(keys, key, &place, &pin, touch_now())?;
        agent_keys::give_back_pin(&cx.paths, key, &place, &pin, Purpose::OpenPgp);
        return Ok(signer);
    }
    let secret = keys.secret_key(&key.info.fingerprint)?;
    let passphrase = current_passphrase(key, source, cx)?;
    let signer = Signer::new(secret, passphrase.as_ref())?;
    agent_keys::give_back(&cx.paths, key, passphrase.as_ref(), Purpose::OpenPgp);
    Ok(signer)
}

pub fn sign(args: &Sign, cx: &Context) -> Result<Exit> {
    let usual = if args.ssh_key.is_some() { "sig" } else { "asc" };
    let usual = with_extension(&args.file, usual);
    let target = args.target.file(&args.file, Some(usual), cx)?;
    let signature = if let Some(name) = &args.ssh_key {
        let keys = SshKeyStore::new(cx.paths.ssh());
        let passphrase = match keys.get(name)?.private {
            PrivatePart::Encrypted => {
                let text = format!("Passphrase of {name}: ");
                Some(args.source.existing(&text, cx.batch)?)
            }
            _ => None,
        };
        let key = keys.load(name, passphrase.as_ref())?;
        let prompts = || Ok(Prompts::Terminal);
        cards::sign_ssh(&key, &args.namespace, open(&args.file)?, prompts)?
    } else {
        let keys = KeyStore::new(cx.paths.openpgp());
        let key = signing_key(&keys, args.key.as_deref())?;
        let signer = signer(&keys, &key, &args.source, cx)?;
        if args.clear_text {
            let text = String::from_utf8(read(&args.file)?)
                .context("only text can be signed with --clear-text")?;
            message::sign_text(&signer, &text)?
        } else {
            message::sign(&signer, open(&args.file)?)?
        }
    };
    let file = target.as_deref();
    args.target.write(file, Access::Default, cx, |output| {
        Ok(output.write_all(signature.as_bytes())?)
    })?;
    record(&cx.paths, "Signed", &args.file.display().to_string());
    say_where(file, None, cx)?;
    Ok(Exit::Success)
}

pub(super) fn describe(reports: &[Report]) -> String {
    let mut text = String::new();
    for report in reports {
        // Writing to a string cannot fail.
        let _ = writeln!(text, "{}\n  {}", report.summary, report.details());
    }
    text
}

pub fn verify(args: &Verify, cx: &Context) -> Result<Exit> {
    let known = KnownKeys::load(&cx.paths, args.allowed_signers.as_deref())?;
    let mut input = open(&args.signature)?;
    let start = input.fill_buf()?;
    let is_ssh = ssh_signature::is_signature(start);
    let reports = match detect(start) {
        kind @ Some(Kind::SignedText | Kind::Message) => {
            if args.file.is_some() {
                bail!("this file already contains the signed data");
            }
            let mut contents = Zeroizing::new(Vec::new());
            let reports = if kind == Some(Kind::SignedText) {
                let mut text = String::new();
                input
                    .read_to_string(&mut text)
                    .context("cannot read the signed text")?;
                let (reports, text) = known.verify_text(&text)?;
                contents.extend_from_slice(text.as_bytes());
                reports
            } else {
                let sealed = Sealed::read(input)?;
                if sealed.is_encrypted() {
                    bail!("this message is encrypted; use `keymanager decrypt`");
                }
                known.open(sealed, &[], &[], &mut *contents)?
            };
            if let Some(output) = &args.target.output {
                if overall(&reports) == Outcome::Invalid {
                    return Err(bad_signature(&reports).into());
                }
                let file = (!is_stream(output)).then_some(output.as_path());
                args.target.write(file, Access::Default, cx, |output| {
                    Ok(output.write_all(&contents)?)
                })?;
            }
            reports
        }
        Some(Kind::Signature) => detached(args, input, &known)?,
        None if is_ssh => detached(args, input, &known)?,
        Some(Kind::Key) | None => bail!("{} is not a signature", args.signature.display()),
    };
    let outcome = overall(&reports);
    let data = Verified {
        outcome,
        signatures: &reports,
    };
    let mut text = describe(&reports);
    if reports.is_empty() {
        "There is no signature.\n".clone_into(&mut text);
    }
    let to_stream = args.target.output.as_deref().is_some_and(is_stream);
    if to_stream {
        cx.message(text.trim_end());
    } else {
        cx.out.print(data, &text)?;
    }
    Ok(match outcome {
        Outcome::Valid => Exit::Success,
        Outcome::UnknownKey => Exit::UnknownSigner,
        Outcome::Invalid => Exit::BadSignature,
    })
}

fn detached(args: &Verify, mut input: impl Read, known: &KnownKeys) -> Result<Vec<Report>> {
    if args.target.output.is_some() {
        bail!("--output needs a file that contains both the data and the signature");
    }
    let mut signature = Vec::new();
    input.read_to_end(&mut signature)?;
    let file = match &args.file {
        Some(file) => file.clone(),
        None => without_extension(&args.signature)
            .context("name the signed file after the signature")?,
    };
    if is_stream(&file) {
        if is_stream(&args.signature) {
            bail!("only one of the two files can come from standard input");
        }
        let data = read(&file)?;
        return known.verify(&signature, &args.namespace, || Ok(&data[..]));
    }
    known
        .verify(&signature, &args.namespace, || {
            File::open(&file).map(BufReader::new)
        })
        .with_context(|| format!("cannot check {}", file.display()))
}

fn bad_signature(reports: &[Report]) -> BadSignature {
    let wrong = reports
        .iter()
        .find(|report| report.outcome == Outcome::Invalid);
    BadSignature(wrong.map_or_else(
        || "There is no signature.".to_owned(),
        |report| report.summary.clone(),
    ))
}

pub fn encrypt(args: &Encrypt, cx: &Context) -> Result<Exit> {
    let keys = KeyStore::new(cx.paths.openpgp());
    let target = args
        .target
        .file(&args.file, Some(with_extension(&args.file, "pgp")), cx)?;
    let file = target.as_deref();
    let mut recipients = Vec::new();
    let contacts = open_book(&cx.paths)?;
    for query in &args.recipients {
        let key = keys.find(query)?;
        if let Some(note) = Advice::for_pgp(&contacts, &key).note()? {
            cx.message(&format!("note: {note}"));
        }
        recipients.push(Recipient::new(&keys.public_key(&key.info.fingerprint)?)?);
    }
    if recipients.is_empty() && !args.password && args.password_file.is_none() {
        // Before asking for the passphrase of the signing key.
        return Err(MessageError::NoRecipient.into());
    }
    if let Some(warning) = quantum_warning(&recipients) {
        cx.message(&format!("warning: {warning}"));
    }
    let mut passwords = Vec::new();
    if let Some(file) = &args.password_file {
        passwords.push(passphrase::read_file(file)?);
    } else if args.password {
        passwords.push(passphrase::ask_new(cx.batch)?);
    }
    let signer = match &args.sign {
        Some(query) => Some(signer(&keys, &keys.find(query)?, &args.source, cx)?),
        None => None,
    };
    let options = Options {
        recipients,
        passwords,
        signer,
        // Binary data would garble a terminal.
        armor: args.armor || (file.is_none() && io::stdout().is_terminal()),
        for_gnupg: args.for_gnupg,
    };
    let input = open(&args.file)?;
    args.target.write(file, Access::Default, cx, |output| {
        Ok(message::encrypt(&options, input, output)?)
    })?;
    record(&cx.paths, "Encrypted", &args.file.display().to_string());
    say_where(file, None, cx)?;
    Ok(Exit::Success)
}

/// Tries one key after the other on a message that hides who receives it.
fn find_hidden_opener(
    candidates: &[KeyEntry],
    args: &Decrypt,
    sealed: &Sealed<'_>,
    keys: &KeyStore,
    cx: &Context,
) -> Result<Opener> {
    cx.message("The message does not say which key opens it, so each one is tried.");
    // A pipe can be read only once.
    let given = args.source.given()?;
    let mut any_unlocked = false;
    for entry in candidates {
        if cards::opening_card(sealed, keys, entry)?.is_some() {
            // The passphrase of another key must not use up a try of the PIN.
            let name = printable(entry.info.name());
            cx.message(&format!(
                "Skipping the card of {name}; choose it with --key."
            ));
            continue;
        }
        let passphrase = match &given {
            Some(passphrase) => Some(passphrase.clone()),
            None => current_passphrase(entry, &args.source, cx)?,
        };
        let key = keys.secret_key(&entry.info.fingerprint)?;
        match Opener::new(key, passphrase.as_ref()) {
            Ok(opener) if sealed.opens_with(&opener) => return Ok(opener),
            Ok(_) => any_unlocked = true,
            Err(MessageError::Key(KeyError::WrongPassphrase)) if given.is_none() => {
                let name = printable(entry.info.name());
                cx.message(&format!("Wrong passphrase; skipping the key of {name}."));
            }
            Err(MessageError::Key(KeyError::WrongPassphrase)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Err(if any_unlocked {
        MessageError::CannotOpen
    } else {
        MessageError::Key(KeyError::WrongPassphrase)
    }
    .into())
}

/// Finds a key that opens the message, or asks for its password.
fn find_opener(
    args: &Decrypt,
    sealed: &Sealed<'_>,
    keys: &KeyStore,
    cx: &Context,
) -> Result<(Vec<Opener>, Vec<SecretString>)> {
    if let Some(file) = &args.password_file {
        return Ok((Vec::new(), vec![passphrase::read_file(file)?]));
    }
    let candidates = match &args.key {
        Some(query) => vec![keys.find(query)?],
        None => keys_for(sealed, keys)?,
    };
    if let [entry] = &candidates[..] {
        let place = cards::opening_card(sealed, keys, entry)?;
        let key = match place {
            Some(_) => None,
            None => Some(keys.secret_key(&entry.info.fingerprint)?),
        };
        if key.as_ref().is_some_and(|key| !sealed.is_for(key)) {
            return Err(MessageError::CannotOpen.into());
        }
        if !args.source.is_named()
            && let Some(opener) = agent_keys::opener(&cx.paths, keys, entry, sealed, Asking::Here)?
        {
            return Ok((vec![opener], Vec::new()));
        }
        let opener = match (place, key) {
            (Some(place), _) => {
                let pin = pin_for(&place, cx, |text| args.source.existing(text, cx.batch))?;
                let opener = cards::opener(keys, entry, &place, &pin, touch_now())?;
                agent_keys::give_back_pin(&cx.paths, entry, &place, &pin, Purpose::OpenPgpDecrypt);
                opener
            }
            (None, Some(key)) => {
                let passphrase = current_passphrase(entry, &args.source, cx)?;
                let opener = Opener::new(key, passphrase.as_ref())?;
                agent_keys::give_back(
                    &cx.paths,
                    entry,
                    passphrase.as_ref(),
                    Purpose::OpenPgpDecrypt,
                );
                opener
            }
            (None, None) => return Err(MessageError::CannotOpen.into()),
        };
        return Ok((vec![opener], Vec::new()));
    }
    if !candidates.is_empty() {
        let opener = find_hidden_opener(&candidates, args, sealed, keys, cx)?;
        return Ok((vec![opener], Vec::new()));
    }
    if sealed.accepts_password() {
        let password = args
            .source
            .existing("Password of the message: ", cx.batch)?;
        return Ok((Vec::new(), vec![password]));
    }
    bail!("you do not have a key that opens this message")
}

pub fn decrypt(args: &Decrypt, cx: &Context) -> Result<Exit> {
    let target = args
        .target
        .file(&args.file, without_extension(&args.file), cx)?;
    let file = target.as_deref();
    let known = KnownKeys::load(&cx.paths, None)?;
    let sealed = Sealed::read(open(&args.file)?)?;
    if !sealed.is_encrypted() {
        bail!("this message is only signed; use `keymanager verify --output FILE`");
    }
    let keys = KeyStore::new(cx.paths.openpgp());
    let (openers, passwords) = find_opener(args, &sealed, &keys, cx)?;
    let reports = args.target.write(file, Access::Private, cx, |mut output| {
        let reports = known
            .open(sealed, &openers, &passwords, &mut output)
            .map_err(|error| match error.downcast_ref() {
                Some(MessageError::CannotOpen) if !passwords.is_empty() => {
                    PassphraseError::Wrong.into()
                }
                _ => error,
            })?;
        if let Some(report) = forged(&reports) {
            return Err(BadSignature(report.summary.clone()).into());
        }
        Ok(reports)
    })?;
    record(&cx.paths, "Decrypted", &args.file.display().to_string());
    if reports.is_empty() {
        cx.message("The message is not signed, so anyone could have written it.");
    } else {
        cx.message(describe(&reports).trim_end());
    }
    say_where(file, Some(&reports), cx)?;
    let is_invalid = |report: &Report| report.outcome == Outcome::Invalid;
    Ok(if reports.iter().any(is_invalid) {
        Exit::BadSignature
    } else {
        Exit::Success
    })
}
