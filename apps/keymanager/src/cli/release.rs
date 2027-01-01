//! `keymanager release`: signs and checks the files of a release.

use super::message::{describe, signer, warn};
use super::minisign::signing_key;
use super::passphrase::Source;
use super::rows::{SignatureRow, signatures};
use super::{Context, Demand, Exit, Proof};
use crate::files::{
    MinisignKeys, ReleaseOutcome, ReleaseSigner, Tolerance, minisign_keys, sign_release,
    verify_release,
};
use crate::messages::{KnownKeys, printable};
use anyhow::Result;
use clap::{Args, Subcommand};
use km_files::PrivatePart;
use km_files::minisign::PublicKey;
use km_files::progress::Progress;
use km_files::release::State;
use km_hardware::fido::Prompts;
use km_pgp::store::KeyStore;
use serde::Serialize;
use std::fmt::Write as _;
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Write the hashes of all files to SHA256SUMS, and sign that list
    Sign(Sign),
    /// Check the signatures and all files
    Verify(Verify),
}

/// Several keys can sign at once. The list stays the same if it still fits, so
/// more signatures can be added later.
#[derive(Debug, Args)]
#[group(id = "signers", required = true, multiple = true, args = ["key", "ssh_key", "minisign_key"])]
pub struct Sign {
    /// The folder of the release, or files in one folder
    #[arg(required = true)]
    files: Vec<PathBuf>,
    /// OpenPGP key: fingerprint, key ID or a part of the name
    #[arg(long, value_name = "KEY")]
    key: Option<String>,
    /// SSH key
    #[arg(long, value_name = "NAME")]
    ssh_key: Option<String>,
    /// minisign key. Only the SLH-DSA kind is post-quantum
    #[arg(long, value_name = "NAME")]
    minisign_key: Option<String>,
    /// Replace an existing list and its signatures
    #[arg(long)]
    force: bool,
    /// Passphrase of every key that has one, or PIN of the card if only a key
    /// on a card signs. Sign with one key after the other
    /// if they differ
    #[command(flatten)]
    source: Source,
}

#[derive(Debug, Args)]
pub struct Verify {
    /// The folder of the release, or its list of files
    #[arg(default_value = ".")]
    path: PathBuf,
    /// People whose SSH signatures are accepted, in the format of `ssh-keygen`
    #[arg(long, value_name = "FILE")]
    allowed_signers: Option<PathBuf>,
    /// Accept this minisign key instead of your stored ones
    #[arg(long, value_name = "KEY")]
    minisign_public_key: Option<String>,
    /// Accept that listed files are missing
    #[arg(long)]
    ignore_missing: bool,
    /// Accept other files in the folder
    #[arg(long)]
    ignore_additional: bool,
    #[command(flatten)]
    demand: Demand,
}

#[derive(Serialize)]
struct FileRow<'a> {
    file: &'a str,
    state: &'static str,
}

#[derive(Serialize)]
struct Verified<'a> {
    outcome: ReleaseOutcome,
    #[serde(flatten)]
    proof: Proof,
    signatures: Vec<SignatureRow<'a>>,
    files: Vec<FileRow<'a>>,
}

/// A genuine signature proves nothing about files that do not fit the list.
impl From<ReleaseOutcome> for Proof {
    fn from(outcome: ReleaseOutcome) -> Self {
        let trusted = outcome == ReleaseOutcome::Valid;
        Self {
            verified: trusted || outcome == ReleaseOutcome::Unconfirmed,
            trusted,
        }
    }
}

pub fn run(command: &Command, cx: &Context) -> Result<Exit> {
    match command {
        Command::Sign(args) => sign(args, cx),
        Command::Verify(args) => verify(args, cx),
    }
}

fn sign(args: &Sign, cx: &Context) -> Result<Exit> {
    let passphrase = |name: &str| {
        let text = format!("Passphrase of {}: ", printable(name));
        args.source.existing(&text, cx.batch).map(Some)
    };
    let mut signers = Vec::new();
    if let Some(query) = &args.key {
        let keys = KeyStore::new(cx.paths.openpgp());
        let key = keys.find(query)?;
        let is_only_key = args.ssh_key.is_none() && args.minisign_key.is_none();
        let signer = signer(&keys, &key, &args.source, is_only_key, cx)?;
        signers.push(ReleaseSigner::pgp(signer));
    }
    if let Some(name) = &args.ssh_key {
        let keys = km_ssh::store::KeyStore::new(cx.paths.ssh());
        super::ssh::warn(&keys, name, cx);
        let secret = if keys.private_part(name)?.is_encrypted() {
            passphrase(&format!("the SSH key {name}"))?
        } else {
            None
        };
        signers.push(ReleaseSigner::ssh(
            keys.load(name, secret.as_ref())?,
            || Ok(Prompts::Terminal),
        ));
    }
    if let Some(name) = &args.minisign_key {
        let key = signing_key(&minisign_keys(&cx.paths), Some(name))?;
        let secret = match key.private {
            PrivatePart::Encrypted => passphrase(name)?,
            _ => None,
        };
        signers.push(ReleaseSigner::minisign(&cx.paths, name, secret.as_ref())?);
    }
    let progress = Progress::default();
    let written = sign_release(&cx.paths, &args.files, &signers, args.force, &progress)?;
    cx.out.files(&written)?;
    Ok(Exit::Success)
}

fn verify(args: &Verify, cx: &Context) -> Result<Exit> {
    let known = KnownKeys::load(&cx.paths, args.allowed_signers.as_deref())?;
    let minisign = match &args.minisign_public_key {
        Some(line) => {
            let key = PublicKey::parse(line)?;
            MinisignKeys::only(key.id(), key)
        }
        None => MinisignKeys::load(&cx.paths)?,
    };
    let tolerance = Tolerance {
        missing: args.ignore_missing,
        additional: args.ignore_additional,
    };
    let progress = Progress::default();
    let report = cx.wait_with("Checking the files", &progress, || {
        verify_release(&args.path, &known, &minisign, tolerance, &progress)
    })?;
    let files = report.files.iter().map(|file| FileRow {
        file: &file.path,
        state: file.state.id(),
    });
    let data = Verified {
        outcome: report.outcome,
        proof: report.outcome.into(),
        signatures: signatures(&report.signatures),
        files: files.collect(),
    };
    let mut text = describe(&report.signatures);
    for file in &report.files {
        // Writing to a string cannot fail.
        let _ = writeln!(text, "{:<10} {}", file.state.id(), printable(&file.path));
    }
    let intact = report.files.iter().filter(|f| f.state == State::Intact);
    let _ = writeln!(
        text,
        "{} {} of {} files are intact.",
        report.summary(),
        intact.count(),
        report.files.len()
    );
    cx.out.print(data, &text)?;
    for signature in &report.signatures {
        warn(&signature.warnings, cx);
    }
    Ok(match report.outcome {
        ReleaseOutcome::Valid => Exit::Success,
        ReleaseOutcome::Unconfirmed => args.demand.unconfirmed(cx),
        ReleaseOutcome::UnknownKey => Exit::Unknown,
        _ => Exit::Wrong,
    })
}
