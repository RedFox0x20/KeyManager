//! `keymanager sign`, `verify`, `encrypt` and `decrypt`.

use super::hardware::{pin_for, touch_now};
use super::passphrase::{self, PassphraseError, Source};
use super::pgp::current_passphrase;
use super::rows::{OldRow, SignatureRow, outdated, signatures};
use super::{Context, Demand, Exit, Proof};
use crate::activity::record;
use crate::agent_keys::{self, Asking};
use crate::cards;
use crate::contacts::{Advice, open_book};
use crate::messages::{
    DEFAULT_NAMESPACE, KnownKeys, Outcome, Report, can_sign_somehow, for_terminal, forged,
    keys_for, other_revocation, overall, printable, quantum_warning, read_secret, with_extension,
    without_extension, write_file,
};
use crate::{outdated_pgp, through_gnupg};
use anyhow::{Context as _, Result, anyhow, bail};
use clap::Args;
use km_agent::policy::Purpose;
use km_core::outdated::Outdated;
use km_hardware::fido::Prompts;
use km_pgp::gnupg::{Form, GnupgKey};
use km_pgp::key::KeyError;
use km_pgp::message::{
    self, Kind, MessageError, Opener, Options, Recipient, Sealed, Signer, detect,
};
use km_pgp::store::{KeyEntry, KeyStore, StoreError};
use km_platform::fs::Access;
use km_ssh::signature as ssh_signature;
use km_ssh::store::KeyStore as SshKeyStore;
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

/// Lets the user accept what is refused otherwise.
#[derive(Debug, Clone, Copy, Args)]
struct AllowSha1 {
    /// Accept OpenPGP signatures with SHA-1 this time. Others can forge them, so
    /// use this only if you know in another way that they are genuine
    #[arg(long)]
    allow_sha1: bool,
}

/// Shows what the results rely on, and how to accept a signature that was refused
/// because of SHA-1.
fn explain(reports: &[Report], cx: &Context) {
    for report in reports {
        warn(&report.warnings, cx);
    }
    if reports.iter().any(|report| report.needs_sha1) {
        cx.message("To accept SHA-1 for this check only, add --allow-sha1.");
    }
}

#[derive(Debug, Args)]
pub struct Sign {
    /// The file, or `-` for standard input
    file: PathBuf,
    /// OpenPGP key: fingerprint, key ID or a part of the name. GnuPG signs if only
    /// GnuPG has the key
    #[arg(short = 'u', long, value_name = "KEY")]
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
    #[command(flatten)]
    demand: Demand,
    #[command(flatten)]
    old: AllowSha1,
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
    /// Also sign with this OpenPGP key. GnuPG does the work if only GnuPG has the key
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
    /// Use this OpenPGP key instead of looking for the right one. GnuPG decrypts if
    /// only GnuPG has the key
    #[arg(long, value_name = "KEY")]
    key: Option<String>,
    /// Read the password of the message from the first line of a file
    #[arg(long, value_name = "FILE", conflicts_with = "key")]
    password_file: Option<PathBuf>,
    #[command(flatten)]
    old: AllowSha1,
    #[command(flatten)]
    target: Target,
    /// Passphrase of the key, or PIN of the card that holds it
    #[command(flatten)]
    source: Source,
}

#[derive(Serialize)]
struct Written<'a> {
    file: &'a Path,
    /// Those of a decrypted message.
    signatures: Option<Vec<SignatureRow<'a>>>,
    /// What is outdated about the key that was used.
    outdated: Vec<OldRow<'a>>,
    /// Whether GnuPG did the work, and not this program.
    by_gnupg: bool,
}

/// A file, or standard input, which can be read only once.
enum Again<'a> {
    File(&'a Path),
    Read(Zeroizing<Vec<u8>>),
}

impl<'a> Again<'a> {
    fn new(path: &'a Path) -> Result<Self> {
        Ok(if is_stream(path) {
            Self::Read(read_secret(open(path)?)?)
        } else {
            Self::File(path)
        })
    }

    fn open(&self) -> Result<Box<dyn Input + '_>> {
        match self {
            Self::File(path) => open(path),
            Self::Read(data) => Ok(Box::new(&data[..])),
        }
    }
}

#[derive(Serialize)]
struct Verified<'a> {
    outcome: Outcome,
    #[serde(flatten)]
    proof: Proof,
    signatures: Vec<SignatureRow<'a>>,
    /// Where the signed contents were written.
    file: Option<&'a Path>,
}

/// Prints what the signatures prove.
pub(super) fn print_verified(
    outcome: Outcome,
    reports: &[Report],
    file: Option<&Path>,
    cx: &Context,
) -> Result<()> {
    let data = Verified {
        outcome,
        proof: outcome.into(),
        signatures: signatures(reports),
        file,
    };
    cx.out.print(data, &describe(reports))
}

pub(super) fn is_stream(path: &Path) -> bool {
    path == Path::new("-")
}

/// A file or standard input.
pub(super) trait Input: BufRead + Debug + Send {}
impl<T: BufRead + Debug + Send> Input for T {}

#[allow(
    unknown_lints,
    clippy::bufreader_stdin,
    reason = "the lock that new versions of Clippy suggest cannot go to another thread"
)]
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

    /// Refuses to print contents in the place of the JSON output.
    pub(super) fn check_contents(&self, cx: &Context) -> Result<()> {
        if cx.out.is_json() && self.output.as_deref().is_some_and(is_stream) {
            bail!("--json needs a file for the contents; choose one with --output");
        }
        Ok(())
    }

    /// Writes something that is printed unless the user chose a file.
    pub(super) fn export(
        &self,
        data: &[u8],
        access: Access,
        cx: &Context,
        print: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        match self.output.as_deref().filter(|path| !is_stream(path)) {
            None => print(),
            Some(path) => {
                write_file(path, self.force, access, |output| {
                    Ok(output.write_all(data)?)
                })?;
                cx.out.file(path)
            }
        }
    }

    /// Writes the result of `write` once it is complete.
    pub(super) fn write<T>(
        &self,
        file: Option<&Path>,
        access: Access,
        cx: &Context,
        write: impl FnOnce(&mut dyn Write) -> Result<T>,
    ) -> Result<T> {
        self.write_with(file, access, write, |output| cx.out.raw(output))
    }

    /// Like [`Self::write`], for contents that somebody else wrote. In a terminal,
    /// they could imitate what this program says about them.
    pub(super) fn write_contents<T>(
        &self,
        file: Option<&Path>,
        access: Access,
        cx: &Context,
        write: impl FnOnce(&mut dyn Write) -> Result<T>,
    ) -> Result<T> {
        self.write_with(file, access, write, |output| {
            if !io::stdout().is_terminal() {
                return cx.out.raw(output);
            }
            let text = for_terminal(output).context(
                "the contents are not text, so they are not shown here. Choose a file for them \
                 with --output",
            )?;
            cx.out.raw(text.as_bytes())
        })
    }

    fn write_with<T>(
        &self,
        file: Option<&Path>,
        access: Access,
        write: impl FnOnce(&mut dyn Write) -> Result<T>,
        show: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<T> {
        if let Some(path) = file {
            return write_file(path, self.force, access, |output| write(output));
        }
        // Held back in memory, because it may turn out to be wrong.
        let mut output = Zeroizing::new(Vec::new());
        let result = write(&mut *output)?;
        show(&output)?;
        Ok(result)
    }
}

/// Says where the result is, tells about the key and who did the work.
fn finish(
    file: Option<&Path>,
    reports: Option<&[Report]>,
    used: &Used,
    cx: &Context,
) -> Result<()> {
    if let Some(note) = used.by_gnupg {
        cx.message(note);
    }
    warn(&used.warnings, cx);
    let Some(file) = file else { return Ok(()) };
    let text = format!("{}\n", file.display());
    let written = Written {
        file,
        signatures: reports.map(signatures),
        outdated: outdated(&used.warnings),
        by_gnupg: used.by_gnupg.is_some(),
    };
    cx.out.print(written, &text)
}

/// What there is to say about a key after its use.
#[derive(Default)]
struct Used {
    warnings: Vec<Outdated>,
    /// How to say that GnuPG did the work, if it did.
    by_gnupg: Option<&'static str>,
}

impl Used {
    fn in_gnupg(key: &GnupgKey, note: &'static str) -> Self {
        Self {
            warnings: through_gnupg::outdated(key),
            by_gnupg: Some(note),
        }
    }
}

/// Shows warnings about old algorithms.
pub(super) fn warn(list: &[Outdated], cx: &Context) {
    for outdated in list {
        cx.message(&printable(&outdated.to_string()));
    }
}

/// Asks for the passphrase of a key in GnuPG, unless GnuPG remembers it.
fn unlock_gnupg<T>(
    key: &GnupgKey,
    source: &Source,
    cx: &Context,
    work: impl FnMut(Option<&SecretString>) -> Result<T>,
) -> Result<T> {
    let text = format!("Passphrase of {} in GnuPG: ", printable(key.name()));
    let ask = || source.existing(&text, cx.batch);
    through_gnupg::unlock(source.given()?.as_ref(), ask, work)
}

/// Finds a key that the user named. GnuPG is asked if we lack its secret.
fn find_somewhere(
    keys: &KeyStore,
    query: &str,
    cx: &Context,
) -> Result<Result<KeyEntry, GnupgKey>> {
    let found = keys.find(query);
    match found {
        Ok(key) if key.has_secret() => return Ok(Ok(key)),
        Ok(_) | Err(StoreError::NotFound(_)) => {}
        Err(error) => return Err(error.into()),
    }
    if let Some(key) = through_gnupg::find(&cx.paths, query)? {
        return Ok(Err(key));
    }
    let missing = |error: StoreError| through_gnupg::explain_missing(error.into());
    found.map(Ok).map_err(missing)
}

/// The key to sign with: the one asked for, or the only one there is.
fn signing_key(
    keys: &KeyStore,
    query: Option<&str>,
    cx: &Context,
) -> Result<Result<KeyEntry, GnupgKey>> {
    if let Some(query) = query {
        return find_somewhere(keys, query, cx);
    }
    let mut own = keys.list()?.keys.into_iter().filter(can_sign_somehow);
    match (own.next(), own.next()) {
        (Some(key), None) => Ok(Ok(key)),
        (None, _) => {
            bail!("there is no key to sign with; create one with `keymanager pgp generate`")
        }
        (Some(_), Some(_)) => bail!("you have several keys; choose one with --key or --ssh-key"),
    }
}

/// Prepares an OpenPGP key for signing. Unless `source` is only for this key, it is
/// never tried as the PIN of a card, since each mistake costs one of the few tries.
pub(super) fn signer(
    keys: &KeyStore,
    key: &KeyEntry,
    source: &Source,
    is_only_key: bool,
    cx: &Context,
) -> Result<Signer> {
    if !source.is_named()
        && let Some(signer) = agent_keys::signer(&cx.paths, keys, key, Asking::Here)?
    {
        return Ok(signer);
    }
    if let Some(place) = cards::signing_card(keys, key)? {
        let pin = pin_for(&place, cx, |text| {
            if is_only_key {
                source.pin(text, cx.batch)
            } else {
                passphrase::ask_pin(text, "sign with this key alone", cx.batch)
            }
        })?;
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

/// Signs with an OpenPGP key.
fn sign_pgp(args: &Sign, cx: &Context) -> Result<(String, Used)> {
    let read_text = || {
        String::from_utf8(read(&args.file)?).context("only text can be signed with --clear-text")
    };
    let keys = KeyStore::new(cx.paths.openpgp());
    let key = match signing_key(&keys, args.key.as_deref(), cx)? {
        Ok(key) => key,
        Err(key) => {
            let gnupg = through_gnupg::required(&cx.paths)?;
            let (form, data) = if args.clear_text {
                let text = Zeroizing::new(read_text()?.into_bytes());
                (Form::ClearText, Again::Read(text))
            } else {
                (Form::Separate, Again::new(&args.file)?)
            };
            let signature = unlock_gnupg(&key, &args.source, cx, |passphrase| {
                Ok(gnupg.sign(&key.fingerprint, form, passphrase, data.open()?)?)
            })?;
            return Ok((signature, Used::in_gnupg(&key, through_gnupg::SIGNED)));
        }
    };
    let signer = signer(&keys, &key, &args.source, true, cx)?;
    let used = Used {
        warnings: outdated_pgp::of_parts(&key, &[signer.part()]),
        by_gnupg: None,
    };
    let signature = if args.clear_text {
        message::sign_text(&signer, &read_text()?)?
    } else {
        message::sign(&signer, open(&args.file)?)?
    };
    Ok((signature, used))
}

pub fn sign(args: &Sign, cx: &Context) -> Result<Exit> {
    let usual = if args.ssh_key.is_some() { "sig" } else { "asc" };
    let usual = with_extension(&args.file, usual);
    let target = args.target.file(&args.file, Some(usual), cx)?;
    let (signature, used) = if let Some(name) = &args.ssh_key {
        let keys = SshKeyStore::new(cx.paths.ssh());
        let passphrase = super::ssh::key_passphrase(name, &args.source, cx)?;
        let key = keys.load(name, passphrase.as_ref())?;
        let prompts = || Ok(Prompts::Terminal);
        let signature = cards::sign_ssh(&key, &args.namespace, open(&args.file)?, prompts)?;
        (signature, Used::default())
    } else {
        sign_pgp(args, cx)?
    };
    let file = target.as_deref();
    args.target.write(file, Access::Default, cx, |output| {
        Ok(output.write_all(signature.as_bytes())?)
    })?;
    record(&cx.paths, "Signed", &args.file.display().to_string());
    finish(file, None, &used, cx)?;
    Ok(Exit::Success)
}

pub(super) fn describe(reports: &[Report]) -> String {
    let mut text = String::new();
    for report in reports {
        // Writing to a string cannot fail.
        let _ = writeln!(text, "{}\n  {}", report.summary, report.details());
    }
    if reports.is_empty() {
        text.push_str("There is no signature.\n");
    }
    text
}

pub fn verify(args: &Verify, cx: &Context) -> Result<Exit> {
    args.target.check_contents(cx)?;
    let known = KnownKeys::load(&cx.paths, args.allowed_signers.as_deref())?
        .accept_sha1(args.old.allow_sha1);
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
                let data = read_secret(input)?;
                if Sealed::read(&data[..])?.is_encrypted() {
                    bail!("this message is encrypted; use `keymanager decrypt`");
                }
                known.open_signed(&data, &mut contents)?
            };
            if let Some(output) = &args.target.output {
                if overall(&reports) == Outcome::Invalid {
                    explain(&reports, cx);
                    return Err(bad_signature(&reports).into());
                }
                let file = (!is_stream(output)).then_some(output.as_path());
                args.target
                    .write_contents(file, Access::Default, cx, |output| {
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
    let output = args.target.output.as_deref();
    if output.is_some_and(is_stream) {
        cx.message(describe(&reports).trim_end());
    } else {
        print_verified(outcome, &reports, output, cx)?;
    }
    explain(&reports, cx);
    Ok(args.demand.exit(outcome, cx))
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
    let (mut recipients, mut public_keys, mut warnings) = (Vec::new(), Vec::new(), Vec::new());
    let contacts = open_book(&cx.paths)?;
    for query in &args.recipients {
        let key = keys.find(query)?;
        if let Some(note) = Advice::for_pgp(&contacts, &key).note()? {
            cx.message(&format!("note: {note}"));
        }
        if let Some(note) = other_revocation(&key.info) {
            cx.message(&format!("warning: {}: {note}", printable(key.info.name())));
        }
        let public = keys.public_key(&key.info.fingerprint)?;
        recipients.push(Recipient::new(&public)?);
        public_keys.push(public);
        for mut outdated in outdated_pgp::of_key(&key) {
            let name = printable(key.info.name());
            outdated.what = format!("Key of {name}: {}", outdated.what);
            warnings.push(outdated);
        }
    }
    if recipients.is_empty() && !args.password && args.password_file.is_none() {
        // Before asking for the passphrase of the signing key.
        return Err(MessageError::NoRecipient.into());
    }
    if let Some(warning) = quantum_warning(&recipients) {
        cx.message(&format!("warning: {warning}"));
    }
    let mut used = Used {
        warnings,
        by_gnupg: None,
    };
    let signing_key = match &args.sign {
        Some(query) => Some(find_somewhere(&keys, query, cx)?),
        None => None,
    };
    // Binary data would garble a terminal.
    let armor = args.armor || (file.is_none() && io::stdout().is_terminal());
    if let Some(Err(key)) = &signing_key {
        let password = args.password || args.password_file.is_some();
        through_gnupg::check_encryption(key.name(), &recipients, password)?;
        used.warnings.extend(through_gnupg::outdated(key));
        used.by_gnupg = Some(through_gnupg::ENCRYPTED);
        let gnupg = through_gnupg::required(&cx.paths)?;
        let data = Again::new(&args.file)?;
        // Each try has a file of its own, so nothing of a failed one can stay.
        unlock_gnupg(key, &args.source, cx, |passphrase| {
            args.target.write(file, Access::Default, cx, |mut output| {
                let (id, input) = (&key.fingerprint, data.open()?);
                Ok(
                    gnupg.encrypt_signed(
                        id,
                        &public_keys,
                        armor,
                        passphrase,
                        input,
                        &mut output,
                    )?,
                )
            })
        })?;
        record(&cx.paths, "Encrypted", &args.file.display().to_string());
        finish(file, None, &used, cx)?;
        return Ok(Exit::Success);
    }
    let mut passwords = Vec::new();
    if let Some(file) = &args.password_file {
        passwords.push(passphrase::read_file(file)?);
    } else if args.password {
        passwords.push(passphrase::ask_new("--password-file", cx.batch)?);
    }
    let signer = match signing_key {
        Some(Ok(key)) => {
            let signer = signer(&keys, &key, &args.source, true, cx)?;
            used.warnings
                .extend(outdated_pgp::of_parts(&key, &[signer.part()]));
            Some(signer)
        }
        Some(Err(_)) | None => None,
    };
    let options = Options {
        recipients,
        passwords,
        signer,
        armor,
        for_gnupg: args.for_gnupg,
    };
    let input = open(&args.file)?;
    args.target.write(file, Access::Default, cx, |output| {
        Ok(message::encrypt(&options, input, output)?)
    })?;
    record(&cx.paths, "Encrypted", &args.file.display().to_string());
    finish(file, None, &used, cx)?;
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

/// Finds the key in GnuPG that has to open the message, because we lack it.
fn find_in_gnupg(
    args: &Decrypt,
    sealed: &Sealed<'_>,
    keys: &KeyStore,
    cx: &Context,
) -> Result<Option<GnupgKey>> {
    if args.password_file.is_some() {
        return Ok(None);
    }
    if let Some(query) = &args.key {
        return Ok(find_somewhere(keys, query, cx)?.err());
    }
    if keys_for(sealed, keys)?.is_empty() {
        return through_gnupg::opener(&cx.paths, sealed);
    }
    Ok(None)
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
                let pin = pin_for(&place, cx, |text| args.source.pin(text, cx.batch))?;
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
    Err(through_gnupg::explain_missing(anyhow!(
        "you do not have a key that opens this message"
    )))
}

/// What is outdated about the user's keys that the message is encrypted for.
fn outdated_openers(
    sealed: &Sealed<'_>,
    keys: &KeyStore,
    openers: &[Opener],
) -> Result<Vec<Outdated>> {
    let mut warnings = Vec::new();
    if openers.is_empty() {
        return Ok(warnings);
    }
    for key in keys.list()?.keys.iter().filter(|key| key.has_secret()) {
        let parts = sealed.named_parts(&keys.public_key(&key.info.fingerprint)?);
        warnings.extend(outdated_pgp::of_parts(key, &parts));
    }
    Ok(warnings)
}

pub fn decrypt(args: &Decrypt, cx: &Context) -> Result<Exit> {
    let target = args
        .target
        .file(&args.file, without_extension(&args.file), cx)?;
    let file = target.as_deref();
    let known = KnownKeys::load(&cx.paths, None)?.accept_sha1(args.old.allow_sha1);
    let input = if through_gnupg::gnupg(&cx.paths).is_some() {
        // It may have to read the message as well.
        Again::new(&args.file)?
    } else {
        Again::File(&args.file)
    };
    let sealed = Sealed::read(input.open()?)?;
    if !sealed.is_encrypted() {
        bail!("this message is only signed; use `keymanager verify --output FILE`");
    }
    let keys = KeyStore::new(cx.paths.openpgp());
    let write = |open: &mut dyn FnMut(&mut dyn Write) -> Result<Vec<Report>>| {
        args.target
            .write_contents(file, Access::Private, cx, |output| {
                let reports = open(output)?;
                if let Some(report) = forged(&reports) {
                    return Err(BadSignature(report.summary.clone()).into());
                }
                Ok(reports)
            })
    };
    let (reports, used) = if let Some(key) = find_in_gnupg(args, &sealed, &keys, cx)? {
        // Each try has a file of its own, so nothing of a failed one can stay.
        let reports = unlock_gnupg(&key, &args.source, cx, |passphrase| {
            write(&mut |mut output| known.open_with_gnupg(passphrase, input.open()?, &mut output))
        })?;
        (reports, Used::in_gnupg(&key, through_gnupg::DECRYPTED))
    } else {
        let (openers, passwords) = find_opener(args, &sealed, &keys, cx)?;
        let used = Used {
            warnings: outdated_openers(&sealed, &keys, &openers)?,
            by_gnupg: None,
        };
        let mut sealed = Some(sealed);
        let reports = write(&mut |mut output| {
            let sealed = sealed.take().context("the message was already read")?;
            known
                .open(sealed, &openers, &passwords, &mut output)
                .map_err(|error| match error.downcast_ref() {
                    Some(MessageError::CannotOpen) if !passwords.is_empty() => {
                        PassphraseError::Wrong.into()
                    }
                    _ => error,
                })
        })?;
        (reports, used)
    };
    record(&cx.paths, "Decrypted", &args.file.display().to_string());
    if reports.is_empty() {
        cx.message("The message is not signed, so anyone could have written it.");
    } else {
        cx.message(describe(&reports).trim_end());
        explain(&reports, cx);
    }
    finish(file, Some(&reports), &used, cx)?;
    let is_invalid = |report: &Report| report.outcome == Outcome::Invalid;
    Ok(if reports.iter().any(is_invalid) {
        Exit::Wrong
    } else {
        Exit::Success
    })
}
