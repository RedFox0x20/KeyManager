//! `keymanager smime`: signing and encrypting with certificates.

use super::message::{BadSignature, Target, is_stream, read};
use super::passphrase::{self, Source};
use super::{Context, Exit};
use crate::activity;
use crate::messages::{printable, with_extension};
use crate::smime::{
    self as shared, NO_PROTECTION, Outcome, Report, Sealed, Stored, authorities, extension, forged,
    now, overall, read_file, trusted, validity, without_extension,
};
use anyhow::{Context as _, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use km_platform::fs::Access;
use km_x509::chain::Certificate;
use km_x509::cms::{Cipher, Placement, Signer, mail::Format};
use km_x509::pkcs12;
use km_x509::store::PrivatePart;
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
    Trusted,
    /// Trust the authority whose certificate is in a file
    Trust {
        /// The certificate in PEM or DER format
        file: PathBuf,
    },
    /// Stop trusting an authority
    Distrust {
        /// Fingerprint of its certificate, or the first 8 digits or more
        fingerprint: String,
    },
    /// Store a certificate and its private key from a PKCS#12 file (.p12, .pfx)
    Import(Import),
    /// Write a stored certificate and its private key to a PKCS#12 file
    Export(Export),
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
        match chosen {
            Some(Self::Mail) => Format::Mail,
            Some(Self::Pem) => Format::Pem,
            Some(Self::Der) => Format::Der,
            None if is_file => Format::Der,
            None => Format::Pem,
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

/// Writes the result, and says where it is.
fn write(
    target: &Target,
    file: Option<&Path>,
    access: Access,
    data: &[u8],
    signatures: Option<&[Report]>,
    cx: &Context,
) -> Result<()> {
    target.write(file, access, cx, |output| Ok(output.write_all(data)?))?;
    let Some(output) = file else { return Ok(()) };
    let text = format!("{}\n", output.display());
    cx.out.print(Written { output, signatures }, &text)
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
    if !own.certificate.is_valid_at(now()) {
        bail!("the certificate `{}` is not valid now", own.name);
    }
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
        None,
        cx,
    )?;
    activity::record(&cx.paths, "Signed with a certificate", &own.name);
    Ok(Exit::Success)
}

/// Checks a signature. A separate file is looked for only if it is needed.
fn check(args: &Verify, cx: &Context) -> Result<shared::Checked> {
    let trusted = trusted(&cx.paths, &args.ca, &args.crl)?;
    let signature = read(&args.signature)?;
    let Some(file) = &args.file else {
        let result = shared::verify(&signature, None, &trusted);
        let is_detached = result.as_ref().is_err_and(|error| {
            matches!(
                error.downcast_ref(),
                Some(km_x509::cms::CmsError::ContentNeeded)
            )
        });
        if !is_detached {
            return result;
        }
        let file = without_extension(&args.signature)
            .filter(|file| file.is_file())
            .context("name the signed file after the signature")?;
        return shared::verify(&signature, Some(&read(&file)?), &trusted);
    };
    if is_stream(file) && is_stream(&args.signature) {
        bail!("only one of the two files can come from standard input");
    }
    shared::verify(&signature, Some(&read(file)?), &trusted)
}

fn verify(args: &Verify, cx: &Context) -> Result<Exit> {
    let checked = check(args, cx)?;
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
        args.target.write(file, Access::Default, cx, |output| {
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
    let signer = match &args.sign {
        Some(name) => Some(signer(Some(name), &args.source, cx)?.1),
        None => None,
    };
    let data = zeroize::Zeroizing::new(read(&args.file)?);
    let message = shared::encrypt(&recipients, signer.as_ref(), &data, cipher, format)?;
    write(
        &args.target,
        target.as_deref(),
        Access::Default,
        &message,
        None,
        cx,
    )?;
    let names: Vec<_> = recipients
        .iter()
        .map(|recipient| printable(&recipient.certificate().name))
        .collect();
    activity::record(
        &cx.paths,
        "Encrypted for the owner of a certificate",
        &names.join(", "),
    );
    Ok(Exit::Success)
}

fn decrypt(args: &Decrypt, cx: &Context) -> Result<Exit> {
    let target = args
        .target
        .file(&args.file, without_extension(&args.file), cx)?;
    let sealed = Sealed::read(&read(&args.file)?)?;
    let own = sealed.find_own(&cx.paths, args.certificate.as_deref())?;
    let passphrase = unlock(&own, &args.source, cx)?;
    let opened = sealed.open(&own, passphrase.as_ref(), !args.raw, &cx.paths)?;
    if let Some(report) = opened.reports.as_deref().and_then(forged) {
        return Err(BadSignature(report.summary.clone()).into());
    }
    if !sealed.is_authenticated() {
        cx.message(&format!("warning: {NO_PROTECTION}"));
    }
    match &opened.reports {
        Some(reports) => cx.message(describe(reports).trim_end()),
        None if args.raw => {}
        None => cx.message("The message is not signed, so anyone could have written it."),
    }
    write(
        &args.target,
        target.as_deref(),
        Access::Private,
        &opened.contents,
        opened.reports.as_deref(),
        cx,
    )?;
    activity::record(&cx.paths, "Decrypted with a certificate", &own.name);
    let outcome = opened.reports.as_deref().map(overall);
    Ok(match outcome.map(exit) {
        Some(Exit::BadSignature) => Exit::BadSignature,
        _ => Exit::Success,
    })
}

fn list_trusted(cx: &Context) -> Result<()> {
    let list = authorities(&cx.paths).list()?;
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
    if list.is_empty() {
        cx.message("You trust no authority yet. Add one with `keymanager smime trust FILE`.");
    }
    Ok(())
}

fn trust(file: &Path, cx: &Context) -> Result<()> {
    let list = read_file(file)?;
    let [certificate] = &list[..] else {
        bail!("the file contains several certificates; trust them one by one");
    };
    let name = printable(&certificate.name);
    cx.confirm(&format!(
        "{name} will be able to vouch for any signer.\nFingerprint: {}\nTrust it?",
        certificate.fingerprint()
    ))?;
    authorities(&cx.paths).add(certificate.clone())?;
    activity::record(&cx.paths, "Trusted an authority", &name);
    let text = format!("{}\n", certificate.fingerprint());
    cx.out.print(AuthorityRow::new(certificate), &text)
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
    activity::record(&cx.paths, "Imported a certificate", &args.name);
    let certificate = contents
        .chain
        .first()
        .context("the file has no certificate")?;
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
    let password = match &args.password_file {
        Some(file) => passphrase::read_file(file)?,
        None => {
            cx.message("Choose a password for the file.");
            passphrase::ask_new(cx.batch)?
        }
    };
    let store = shared::store(&cx.paths);
    let data = pkcs12::export(&store, &own.name, passphrase.as_ref(), &password)?;
    write(
        &args.target,
        target.as_deref(),
        Access::Private,
        &data,
        None,
        cx,
    )?;
    activity::record(&cx.paths, "Exported a certificate and its key", &own.name);
    Ok(())
}

pub fn run(command: &Command, cx: &Context) -> Result<Exit> {
    match command {
        Command::Sign(args) => return sign(args, cx),
        Command::Verify(args) => return verify(args, cx),
        Command::Encrypt(args) => return encrypt(args, cx),
        Command::Decrypt(args) => return decrypt(args, cx),
        Command::Trusted => list_trusted(cx)?,
        Command::Trust { file } => trust(file, cx)?,
        Command::Distrust { fingerprint } => {
            let removed = authorities(&cx.paths).remove(fingerprint)?;
            let name = printable(&removed.name);
            activity::record(&cx.paths, "Stopped trusting an authority", &name);
            cx.message(&format!("{name} is not trusted any more."));
        }
        Command::Import(args) => import(args, cx)?,
        Command::Export(args) => export(args, cx)?,
    }
    Ok(Exit::Success)
}
