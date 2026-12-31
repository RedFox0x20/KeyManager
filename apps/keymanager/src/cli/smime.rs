//! `keymanager smime`: signing and encrypting with certificates.

use super::message::{BadSignature, Target, is_stream, read};
use super::passphrase::{self, Source};
use super::{Context, Exit};
use crate::activity;
use crate::messages::{printable, with_extension};
use crate::smime::{
    self as shared, NO_PROTECTION, Outcome, Report, Sealed, Stored, authorities, extension, forged,
    overall, trusted, validity, without_extension,
};
use anyhow::{Context as _, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use km_core::outdated::Outdated;
use km_core::settings::Settings;
use km_platform::fs::Access;
use km_x509::chain::Certificate;
use km_x509::cms::{Cipher, Placement, Signer, mail::Format};
use km_x509::inspect;
use km_x509::pkcs12;
use km_x509::store::PrivatePart;
use km_x509::trust::Trusted;
use km_x509::weak::Weak;
use secrecy::SecretString;
use serde::Serialize;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Sign a file with a certificate
    Sign(Sign),
    /// Check a signature that was made with a certificate
    Verify(Verify),
    /// Encrypt a file for the owners of certificates
    Encrypt(Encrypt),
    /// Decrypt a file with a certificate
    ///
    /// If the message is signed too, the exit code is 3 when a signature is not
    /// valid. If the contents are as they were signed, but for example the
    /// certificate was revoked, they are written nevertheless. An unknown signer
    /// or no signature is only mentioned.
    Decrypt(Decrypt),
    /// List the authorities that you trust to vouch for signers
    Trusted(Which),
    /// Trust the authority whose certificate is in a file
    Trust {
        /// The certificate in PEM or DER format, or the name or fingerprint of
        /// an authority that you stopped trusting
        file: PathBuf,
    },
    /// Stop trusting an authority
    Distrust {
        /// Its name, or the fingerprint of its certificate. The first 8 digits
        /// are enough
        #[arg(value_name = "NAME|FINGERPRINT")]
        authority: String,
    },
    /// Store a certificate and its private key from a PKCS#12 file (.p12, .pfx)
    Import(Import),
    /// Write a stored certificate and its private key to a PKCS#12 file
    Export(Export),
}

/// Which authorities to list.
#[derive(Debug, Clone, Copy, Args)]
pub struct Which {
    /// Those that this system trusts, unless you turned them off or stopped
    /// trusting them
    #[arg(long)]
    system: bool,
    /// Those that you do not trust, although this system may
    #[arg(long, conflicts_with = "system")]
    distrusted: bool,
}

/// Form of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Form {
    /// Binary, the usual form of files
    Der,
    /// Text, for places that allow no binary data
    Pem,
    /// A mail, complete except for sender, recipient and subject
    Mail,
}

impl Form {
    /// Text suits standard output, and binary data a file.
    fn choose(chosen: Option<Self>, target: &Target, input: &Path) -> Format {
        let is_file = match &target.output {
            Some(output) => !is_stream(output),
            None => !is_stream(input),
        };
        let usual = if is_file { Self::Der } else { Self::Pem };
        match chosen.unwrap_or(usual) {
            Self::Mail => Format::Mail,
            Self::Pem => Format::Pem,
            Self::Der => Format::Der,
        }
    }
}

#[derive(Debug, Args)]
pub struct Sign {
    /// The file, or `-` for standard input
    file: PathBuf,
    /// Your certificate: its name, fingerprint or mail address
    #[arg(long, value_name = "NAME")]
    certificate: Option<String>,
    /// Put the signed contents inside of the signature
    #[arg(long)]
    attached: bool,
    /// Default: der for files, pem for standard output
    #[arg(long, value_enum)]
    format: Option<Form>,
    #[command(flatten)]
    target: Target,
    #[command(flatten)]
    source: Source,
}

/// Lets the user accept what is refused otherwise.
#[derive(Debug, Clone, Copy, Args)]
pub struct AllowWeak {
    /// Accept signatures with SHA-1 this time. Others can forge them, so use
    /// this only if you know in another way that they are genuine
    #[arg(long)]
    allow_sha1: bool,
    /// Accept signatures by RSA keys of 1024 to 2047 bits this time. Such keys
    /// can be broken, so use this only if you know in another way that the
    /// signatures are genuine
    #[arg(long)]
    allow_short_rsa: bool,
}

impl AllowWeak {
    pub const fn choice(self) -> Weak {
        Weak::new(self.allow_sha1, self.allow_short_rsa)
    }
}

#[derive(Debug, Args)]
pub struct Verify {
    /// The signature, or a message that contains both data and signature
    signature: PathBuf,
    /// The signed file, or `-` for standard input. Default: the name of the
    /// signature without its extension, if the data is not inside
    file: Option<PathBuf>,
    /// Also trust the authorities in this file; can be repeated
    #[arg(long, value_name = "FILE")]
    ca: Vec<PathBuf>,
    /// Also use the revocation lists in this file; can be repeated
    #[arg(long, value_name = "FILE")]
    crl: Vec<PathBuf>,
    #[command(flatten)]
    old: AllowWeak,
    /// Also write the signed contents, if they are in the message
    #[command(flatten)]
    target: Target,
}

#[derive(Debug, Args)]
pub struct Encrypt {
    /// The file, or `-` for standard input
    file: PathBuf,
    /// Certificate of someone who can read the result: a stored name or a
    /// file; can be repeated
    #[arg(short, long = "recipient", value_name = "NAME|FILE", required = true)]
    recipients: Vec<String>,
    /// Also sign with this certificate
    #[arg(long, value_name = "NAME")]
    sign: Option<String>,
    /// Use AES-CBC for software that knows nothing newer. It does not protect
    /// against changes
    #[arg(long)]
    for_old_software: bool,
    /// Default: der for files, pem for standard output
    #[arg(long, value_enum)]
    format: Option<Form>,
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
    /// Use this certificate instead of looking for the right one
    #[arg(long, value_name = "NAME")]
    certificate: Option<String>,
    /// Write exactly what was encrypted, such as a signed message with its
    /// signature, which is not checked then
    #[arg(long)]
    raw: bool,
    #[command(flatten)]
    old: AllowWeak,
    #[command(flatten)]
    target: Target,
    /// Passphrase of the key
    #[command(flatten)]
    source: Source,
}

#[derive(Debug, Args)]
pub struct Import {
    /// The PKCS#12 file
    file: PathBuf,
    /// Name to store the certificate under
    #[arg(long, value_name = "NAME")]
    name: String,
    /// Read the password of the file from the first line of another file
    #[arg(long, value_name = "FILE")]
    password_file: Option<PathBuf>,
    /// Store the private key unprotected
    #[arg(long, conflicts_with_all = ["passphrase_file", "passphrase_fd"])]
    no_passphrase: bool,
    /// New passphrase of the stored key
    #[command(flatten)]
    source: Source,
}

#[derive(Debug, Args)]
pub struct Export {
    /// Name of the certificate
    name: String,
    /// Read the new password of the file from the first line of another file
    #[arg(long, value_name = "FILE")]
    password_file: Option<PathBuf>,
    #[command(flatten)]
    target: Target,
    /// Passphrase of the stored key
    #[command(flatten)]
    source: Source,
}

#[derive(Serialize)]
struct Written<'a> {
    output: &'a Path,
    #[serde(skip_serializing_if = "Option::is_none")]
    signatures: Option<&'a [Report]>,
    #[serde(skip_serializing_if = "<[Outdated]>::is_empty")]
    outdated: &'a [Outdated],
}

#[derive(Serialize)]
struct Verified<'a> {
    outcome: Outcome,
    signatures: &'a [Report],
}

#[derive(Serialize)]
struct AuthorityRow<'a> {
    name: &'a str,
    subject: &'a str,
    fingerprint: String,
    algorithm: &'a str,
    not_after: u64,
}

impl<'a> AuthorityRow<'a> {
    fn new(certificate: &'a Certificate) -> Self {
        Self {
            name: &certificate.name,
            subject: &certificate.subject,
            fingerprint: certificate.fingerprint(),
            algorithm: &certificate.algorithm,
            not_after: certificate.not_after,
        }
    }
}

pub(super) fn describe(reports: &[Report]) -> String {
    let mut text = String::new();
    for report in reports {
        let _ = writeln!(text, "{}", report.summary);
        for line in report.details().lines() {
            let _ = writeln!(text, "  {line}");
        }
    }
    if reports.is_empty() {
        text.push_str("There is no signature.\n");
    }
    text
}

pub(super) const fn exit(outcome: Outcome) -> Exit {
    match outcome {
        Outcome::Trusted => Exit::Success,
        Outcome::UnknownSigner => Exit::UnknownSigner,
        Outcome::Expired | Outcome::Invalid => Exit::BadSignature,
    }
}

/// Says what to do about weak signatures that the user did not accept yet.
pub(super) fn explain_weak(refused: Weak, cx: &Context) {
    if refused.sha1 {
        cx.message(&format!(
            "{} To accept SHA-1 for this check only, add --allow-sha1.",
            shared::SHA1_ADVICE
        ));
    }
    if refused.short_rsa {
        cx.message(&format!(
            "{} To accept such keys for this check only, add --allow-short-rsa.",
            shared::SHORT_RSA_ADVICE
        ));
    }
}

/// Warns about what the results rely on, and explains a refusal because of weak
/// signatures.
pub(super) fn warn_outdated(reports: &[Report], accepted: Weak, cx: &Context) {
    for outdated in reports.iter().flat_map(|report| &report.outdated) {
        cx.message(&printable(&outdated.to_string()));
    }
    let needs = reports.iter().map(|report| report.needs);
    let needs = needs.fold(Weak::NONE, Weak::and);
    explain_weak(needs.without(accepted), cx);
}

/// Says why authorities of the system are missing.
pub(super) fn warn_system(problem: Option<&String>, cx: &Context) {
    if let Some(problem) = problem {
        cx.message(&format!("warning: {problem}"));
    }
}

/// Like [`trusted`], and mentions what is missing.
pub(super) fn whom_to_trust(ca: &[PathBuf], crl: &[PathBuf], cx: &Context) -> Result<Trusted> {
    let trusted = trusted(&cx.paths, ca, crl)?;
    warn_system(trusted.system_problem.as_ref(), cx);
    Ok(trusted)
}

/// Writes the result, and says where it is.
fn write(
    target: &Target,
    file: Option<&Path>,
    access: Access,
    data: &[u8],
    cx: &Context,
) -> Result<()> {
    target.write(file, access, cx, |output| Ok(output.write_all(data)?))?;
    let Some(output) = file else { return Ok(()) };
    let written = Written {
        output,
        signatures: None,
        outdated: &[],
    };
    cx.out.print(written, &format!("{}\n", output.display()))
}

/// Asks for the passphrase of a stored key if it has one.
fn unlock(own: &Stored, source: &Source, cx: &Context) -> Result<Option<SecretString>> {
    if own.private != PrivatePart::Encrypted {
        return Ok(None);
    }
    let text = format!("Passphrase of {}: ", own.name);
    source.existing(&text, cx.batch).map(Some)
}

fn signer(query: Option<&str>, source: &Source, cx: &Context) -> Result<(Stored, Signer)> {
    let own = shared::signing_certificate(&cx.paths, query)?;
    shared::check_signer(&cx.paths, &own.name)?;
    let passphrase = unlock(&own, source, cx)?;
    let signer = shared::signer(&cx.paths, &own.name, passphrase.as_ref())?;
    Ok((own, signer))
}

fn sign(args: &Sign, cx: &Context) -> Result<Exit> {
    let format = Form::choose(args.format, &args.target, &args.file);
    let usual = with_extension(&args.file, extension(format, !args.attached));
    let target = args.target.file(&args.file, Some(usual), cx)?;
    let (own, signer) = signer(args.certificate.as_deref(), &args.source, cx)?;
    let placement = if args.attached {
        Placement::Attached
    } else {
        Placement::Detached
    };
    let message = shared::sign(&signer, &read(&args.file)?, placement, format)?;
    write(
        &args.target,
        target.as_deref(),
        Access::Default,
        &message,
        cx,
    )?;
    shared::record_protected(&cx.paths, Some(&own.name), &[]);
    Ok(Exit::Success)
}

/// Checks a signature. A separate file is looked for only if it is needed.
fn check(args: &Verify, cx: &Context) -> Result<shared::Checked> {
    let trusted = whom_to_trust(&args.ca, &args.crl, cx)?;
    let signature = read(&args.signature)?;
    let Some(file) = &args.file else {
        let read_signed = || {
            let file = without_extension(&args.signature)
                .filter(|file| file.is_file())
                .context("name the signed file after the signature")?;
            read(&file)
        };
        return shared::verify_or_read(&signature, read_signed, &trusted, args.old.choice());
    };
    if is_stream(file) && is_stream(&args.signature) {
        bail!("only one of the two files can come from standard input");
    }
    shared::verify(&signature, Some(&read(file)?), &trusted, args.old.choice())
}

fn verify(args: &Verify, cx: &Context) -> Result<Exit> {
    let checked = check(args, cx)?;
    warn_outdated(&checked.reports, args.old.choice(), cx);
    let outcome = overall(&checked.reports);
    let text = describe(&checked.reports);
    let mut to_stream = false;
    if let Some(output) = &args.target.output {
        if outcome == Outcome::Invalid {
            return Err(BadSignature(text.lines().next().unwrap_or_default().to_owned()).into());
        }
        let contents = checked
            .contents
            .as_ref()
            .filter(|_| args.file.is_none())
            .context("--output needs a message that contains what was signed")?;
        to_stream = is_stream(output);
        let file = (!to_stream).then_some(output.as_path());
        args.target
            .write_contents(file, Access::Default, cx, |output| {
                Ok(output.write_all(contents)?)
            })?;
    }
    if to_stream {
        cx.message(text.trim_end());
    } else {
        let row = Verified {
            outcome,
            signatures: &checked.reports,
        };
        cx.out.print(row, &text)?;
    }
    Ok(exit(outcome))
}

fn encrypt(args: &Encrypt, cx: &Context) -> Result<Exit> {
    let format = Form::choose(args.format, &args.target, &args.file);
    let usual = with_extension(&args.file, extension(format, false));
    let target = args.target.file(&args.file, Some(usual), cx)?;
    let mut recipients = Vec::new();
    for name in &args.recipients {
        let (recipient, warnings) = shared::recipient(&cx.paths, name)?;
        for warning in warnings {
            cx.message(&format!("warning: {warning}"));
        }
        recipients.push(recipient);
    }
    let cipher = if args.for_old_software {
        cx.message(&format!("warning: {NO_PROTECTION}"));
        Cipher::Older
    } else {
        Cipher::Authenticated
    };
    let signer = args
        .sign
        .as_deref()
        .map(|name| signer(Some(name), &args.source, cx))
        .transpose()?;
    let (own, signer) = signer.unzip();
    let data = zeroize::Zeroizing::new(read(&args.file)?);
    let message = shared::encrypt(&recipients, signer.as_ref(), &data, cipher, format)?;
    write(
        &args.target,
        target.as_deref(),
        Access::Default,
        &message,
        cx,
    )?;
    let own = own.as_ref().map(|own| own.name.as_str());
    shared::record_protected(&cx.paths, own, &recipients);
    Ok(Exit::Success)
}

fn decrypt(args: &Decrypt, cx: &Context) -> Result<Exit> {
    let target = args
        .target
        .file(&args.file, without_extension(&args.file), cx)?;
    let sealed = Sealed::read(&read(&args.file)?)?;
    let own = sealed.find_own(&cx.paths, args.certificate.as_deref())?;
    let passphrase = unlock(&own, &args.source, cx)?;
    let opened = sealed.open(
        &own,
        passphrase.as_ref(),
        !args.raw,
        args.old.choice(),
        &cx.paths,
    )?;
    warn_system(opened.system_problem.as_ref(), cx);
    let outdated = sealed.outdated(&own);
    for outdated in &outdated {
        cx.message(&printable(&outdated.to_string()));
    }
    let reports = opened.reports.as_deref().unwrap_or_default();
    warn_outdated(reports, args.old.choice(), cx);
    if let Some(report) = opened.reports.as_deref().and_then(forged) {
        return Err(BadSignature(report.summary.clone()).into());
    }
    // What we say about the contents comes after them, so that they cannot have the
    // last word.
    let file = target.as_deref();
    args.target
        .write_contents(file, Access::Private, cx, |output| {
            Ok(output.write_all(&opened.contents)?)
        })?;
    if !sealed.is_authenticated() {
        cx.message(&format!("warning: {NO_PROTECTION}"));
    }
    match &opened.reports {
        Some(reports) => cx.message(describe(reports).trim_end()),
        None if args.raw => {}
        None => cx.message("The message is not signed, so anyone could have written it."),
    }
    if let Some(output) = file {
        let written = Written {
            output,
            signatures: opened.reports.as_deref(),
            outdated: &outdated,
        };
        cx.out.print(written, &format!("{}\n", output.display()))?;
    }
    activity::record(&cx.paths, "Decrypted with a certificate", &own.name);
    let outcome = opened.reports.as_deref().map(overall);
    Ok(match outcome.map(exit) {
        Some(Exit::BadSignature) => Exit::BadSignature,
        _ => Exit::Success,
    })
}

pub(super) fn list_trusted(which: Which, cx: &Context) -> Result<()> {
    let store = authorities(&cx.paths);
    let list = if which.system {
        let mut system = shared::system_authorities(&cx.paths);
        warn_system(system.problem.as_ref(), cx);
        let distrusted = store.distrusted()?;
        let is_kept = |own: &Certificate| !distrusted.iter().any(|other| own.is_same_owner(other));
        system.certificates.retain(is_kept);
        system.certificates
    } else if which.distrusted {
        store.distrusted()?
    } else {
        store.list()?
    };
    let mut text = String::new();
    for certificate in &list {
        let _ = writeln!(
            text,
            "{}  {}, {}\n  {}",
            printable(&certificate.name),
            certificate.algorithm,
            validity(certificate),
            certificate.fingerprint()
        );
    }
    let rows: Vec<_> = list.iter().map(AuthorityRow::new).collect();
    cx.out.print(rows, &text)?;
    if which.system || which.distrusted {
        if list.is_empty() {
            cx.message("There are none.");
        }
        return Ok(());
    }
    if list.is_empty() {
        cx.message("You trust no authority yet. Add one with `keymanager cert trust FILE`.");
    }
    if Settings::load(&cx.paths).is_ok_and(|settings| settings.certificates.trust_system) {
        cx.message(
            "The authorities of this system count too. List them with `keymanager cert trusted \
             --system`.",
        );
    }
    Ok(())
}

/// Trusts a certificate after the user confirmed it.
pub(super) fn trust(certificate: &Certificate, cx: &Context) -> Result<()> {
    cx.confirm(&format!(
        "{}\n{}, {}\nFingerprint: {}\nTrust it?",
        shared::trust_warning(certificate),
        certificate.algorithm,
        validity(certificate),
        certificate.fingerprint()
    ))?;
    shared::trust(&cx.paths, certificate)?;
    let text = format!("{}\n", certificate.fingerprint());
    cx.out.print(AuthorityRow::new(certificate), &text)
}

pub(super) fn distrust(authority: &str, cx: &Context) -> Result<()> {
    let name = shared::distrust(&cx.paths, authority)?;
    cx.message(&format!("{name} is not trusted any more."));
    Ok(())
}

fn import(args: &Import, cx: &Context) -> Result<()> {
    // Checked before asking for passwords.
    let store = shared::store(&cx.paths);
    store.check_free(&args.name)?;
    let data = zeroize::Zeroizing::new(read(&args.file)?);
    let password = match &args.password_file {
        Some(file) => passphrase::read_file(file)?,
        None => passphrase::ask("Password of the file: ", cx.batch)?,
    };
    let contents = pkcs12::read(&data, &password)?;
    let passphrase = if args.no_passphrase {
        None
    } else {
        Some(args.source.new_one(cx.batch)?)
    };
    contents.store(&store, &args.name, passphrase.as_ref())?;
    activity::record(&cx.paths, "Imported a certificate and its key", &args.name);
    let certificate = contents
        .chain
        .first()
        .context("the file has no certificate")?;
    for outdated in &inspect::certificate(certificate.der())?.outdated {
        cx.message(&printable(&outdated.to_string()));
    }
    let text = format!(
        "{}  {}, {}\n",
        args.name,
        printable(&certificate.name),
        validity(certificate)
    );
    cx.out.print(AuthorityRow::new(certificate), &text)
}

fn export(args: &Export, cx: &Context) -> Result<()> {
    let own = shared::find_own(&cx.paths, &args.name)?;
    let usual = PathBuf::from(format!("{}.p12", own.name));
    let target = args.target.file(Path::new(&own.name), Some(usual), cx)?;
    let passphrase = unlock(&own, &args.source, cx)?;
    let password = if let Some(file) = &args.password_file {
        passphrase::read_file(file)?
    } else {
        cx.message("Choose a password for the file.");
        passphrase::ask_new(cx.batch)?
    };
    let store = shared::store(&cx.paths);
    let data = pkcs12::export(&store, &own.name, passphrase.as_ref(), &password)?;
    write(&args.target, target.as_deref(), Access::Private, &data, cx)?;
    activity::record(&cx.paths, "Exported a certificate and its key", &own.name);
    Ok(())
}

pub fn run(command: &Command, cx: &Context) -> Result<Exit> {
    match command {
        Command::Sign(args) => return sign(args, cx),
        Command::Verify(args) => return verify(args, cx),
        Command::Encrypt(args) => return encrypt(args, cx),
        Command::Decrypt(args) => return decrypt(args, cx),
        Command::Trusted(which) => list_trusted(*which, cx)?,
        Command::Trust { file } => {
            trust(&shared::find_trustable(&cx.paths, file)?, cx)?;
        }
        Command::Distrust { authority } => distrust(authority, cx)?,
        Command::Import(args) => import(args, cx)?,
        Command::Export(args) => export(args, cx)?,
    }
    Ok(Exit::Success)
}
