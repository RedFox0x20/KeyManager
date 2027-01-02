//! `keymanager timestamp`: proof of when a file existed.

use super::message::{Target, is_stream, read};
use super::rows::CertifiedRow;
use super::smime::{AllowWeak, describe, exit, warn_outdated, whom_to_trust};
use super::{Context, Exit};
use crate::activity;
use crate::messages::with_extension;
use crate::smime::{
    Obtained, check_vacant, describe_timestamp, now, obtain_timestamp, without_extension,
};
use anyhow::{Context as _, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use km_platform::fs::Access;
use km_x509::timestamp::{self, Request, SERVERS};
use km_x509::trust::Trusted;
use km_x509::weak::Weak;
use serde::Serialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Get a timestamp for a file from a server. It receives only a hash
    #[command(after_help = suggestions())]
    Get(Get),
    /// Write a request to send to a server in another way
    Request {
        /// The file, or `-` for standard input
        file: PathBuf,
        /// Hash that represents the file
        #[arg(long, value_enum, default_value_t)]
        hash: Hash,
        #[command(flatten)]
        target: Target,
    },
    /// Check a timestamp
    Verify {
        /// The timestamp, or the answer of a server that contains it
        timestamp: PathBuf,
        /// The file, or `-` for standard input. Default: the name of the
        /// timestamp without its extension
        file: Option<PathBuf>,
        /// The request that it must answer
        #[arg(long, value_name = "FILE")]
        request: Option<PathBuf>,
        /// Also trust the authorities in this file; can be repeated
        #[arg(long, value_name = "FILE")]
        ca: Vec<PathBuf>,
        /// Also use the revocation lists in this file; can be repeated
        #[arg(long, value_name = "FILE")]
        crl: Vec<PathBuf>,
        #[command(flatten)]
        old: AllowWeak,
    },
}

#[derive(Debug, Args)]
pub struct Get {
    /// The file, or `-` for standard input
    file: PathBuf,
    /// Address of the time server
    #[arg(long, value_name = "URL")]
    server: String,
    /// Hash that represents the file
    #[arg(long, value_enum, default_value_t)]
    hash: Hash,
    /// Also trust the authorities in this file; can be repeated
    #[arg(long, value_name = "FILE")]
    ca: Vec<PathBuf>,
    /// Also use the revocation lists in this file; can be repeated
    #[arg(long, value_name = "FILE")]
    crl: Vec<PathBuf>,
    #[command(flatten)]
    target: Target,
}

#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub enum Hash {
    #[default]
    Sha256,
    Sha512,
}

impl From<Hash> for timestamp::Hash {
    fn from(hash: Hash) -> Self {
        match hash {
            Hash::Sha256 => Self::Sha256,
            Hash::Sha512 => Self::Sha512,
        }
    }
}

#[derive(Serialize)]
struct Row<'a> {
    /// Where the answer of the server was written.
    file: Option<&'a Path>,
    #[serde(flatten)]
    report: CertifiedRow<'a>,
    serial: &'a str,
    policy: &'a str,
}

fn suggestions() -> String {
    let list = SERVERS
        .iter()
        .map(|(name, url)| format!("  {url}  ({name})\n"));
    format!(
        "Public servers, for example:\n{}Timestamps are not post-quantum yet, because no public \
         server signs that way.",
        list.collect::<String>()
    )
}

fn get(args: &Get, cx: &Context) -> Result<Exit> {
    let usual = with_extension(&args.file, "tsr");
    let target = args.target.file(&args.file, Some(usual), cx)?;
    if let Some(file) = target.as_deref().filter(|_| !args.target.force) {
        check_vacant(file)?;
    }
    let trusted = whom_to_trust(&args.ca, &args.crl, cx)?;
    let data = read(&args.file)?;
    cx.message(&format!(
        "Sending a hash of the file to {} ...",
        args.server
    ));
    let Obtained {
        answer,
        timestamp,
        report,
    } = cx.wait("Waiting for an answer", || {
        obtain_timestamp(&args.server, &data, args.hash.into(), &trusted)
    })?;
    let file = target.as_deref();
    args.target.write(file, Access::Default, cx, |output| {
        Ok(output.write_all(&answer)?)
    })?;
    activity::record(&cx.paths, "Obtained a timestamp", &args.server);
    warn_outdated(std::slice::from_ref(&report), Weak::NONE, cx);
    let text = describe(std::slice::from_ref(&report));
    cx.message(text.trim_end());
    if let Some(file) = file {
        let row = Row {
            file: Some(file),
            report: CertifiedRow::from(&report),
            serial: &timestamp.serial,
            policy: &timestamp.policy,
        };
        cx.out.print(row, &format!("{}\n", file.display()))?;
    }
    Ok(Exit::Success)
}

fn verify(
    timestamp: &Path,
    file: Option<&Path>,
    request: Option<&Path>,
    trusted: &Trusted,
    accepted: Weak,
    cx: &Context,
) -> Result<Exit> {
    let usual = without_extension(timestamp);
    let file = file
        .or(usual.as_deref())
        .context("name the file after the timestamp")?;
    if is_stream(timestamp) && is_stream(file) {
        bail!("only one of the two files can come from standard input");
    }
    let request = match request {
        Some(request) => Some(Request::read(&read(request)?).context("cannot use the request")?),
        None => None,
    };
    let checked = timestamp::verify(
        &read(timestamp)?,
        &read(file)?,
        request.as_ref(),
        trusted,
        now(),
        accepted,
    )?;
    let report = describe_timestamp(&checked);
    warn_outdated(std::slice::from_ref(&report), accepted, cx);
    let row = Row {
        file: None,
        report: CertifiedRow::from(&report),
        serial: &checked.serial,
        policy: &checked.policy,
    };
    cx.out
        .print(row, &describe(std::slice::from_ref(&report)))?;
    Ok(exit(report.outcome))
}

pub fn run(command: &Command, cx: &Context) -> Result<Exit> {
    match command {
        Command::Get(args) => get(args, cx),
        Command::Request { file, hash, target } => {
            let output = target.file(file, Some(with_extension(file, "tsq")), cx)?;
            let request = Request::new(&read(file)?, (*hash).into())?.to_der()?;
            target.write(output.as_deref(), Access::Default, cx, |output| {
                Ok(output.write_all(&request)?)
            })?;
            if let Some(output) = output {
                cx.out.file(&output)?;
            }
            Ok(Exit::Success)
        }
        Command::Verify {
            timestamp,
            file,
            request,
            ca,
            crl,
            old,
        } => {
            let trusted = whom_to_trust(ca, crl, cx)?;
            verify(
                timestamp,
                file.as_deref(),
                request.as_deref(),
                &trusted,
                old.choice(),
                cx,
            )
        }
    }
}
