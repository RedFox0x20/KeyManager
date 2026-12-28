//! `keymanager tls`: the certificate and encryption of a server.

use super::{Context, Exit};
use crate::messages::printable;
use crate::smime::{describe_revocation, find, now, revocations, validity};
use anyhow::Result;
use clap::{Args, Subcommand, ValueEnum};
use km_x509::chain::Certificate;
use km_x509::tls::{self, Options, Start, Target};
use serde::Serialize;
use std::fmt::Write as _;
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Connect to a server, and show its certificate and encryption
    Check(Check),
}

#[derive(Debug, Args)]
pub struct Check {
    /// Host name or network address, and the port if it is not the usual one
    #[arg(value_name = "HOST[:PORT]")]
    server: Target,
    /// Trust only the authorities in this file or stored certificate, and not
    /// those of the system
    #[arg(long, value_name = "FILE|NAME")]
    ca: Option<String>,
    /// Also use the revocation lists in this file; can be repeated
    #[arg(long, value_name = "FILE")]
    crl: Vec<PathBuf>,
    /// Switch to encryption after a greeting, as mail servers do
    #[arg(long, value_enum, value_name = "PROTOCOL")]
    starttls: Option<StartTls>,
    /// Report a certificate that expires in fewer days than this
    #[arg(long, value_name = "DAYS", default_value_t = tls::WARN_DAYS)]
    warn_days: u32,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum StartTls {
    /// Servers that receive mail, usually at port 587
    Smtp,
    /// Servers where people read mail, usually at port 143
    Imap,
}

#[derive(Serialize)]
struct CertificateRow<'a> {
    subject: &'a str,
    issuer: &'a str,
    hosts: &'a [String],
    algorithm: &'a str,
    not_before: u64,
    not_after: u64,
    fingerprint: String,
    pem: String,
}

impl<'a> CertificateRow<'a> {
    fn new(certificate: &'a Certificate) -> Self {
        Self {
            subject: &certificate.subject,
            issuer: &certificate.issuer,
            hosts: &certificate.hosts,
            algorithm: &certificate.algorithm,
            not_before: certificate.not_before,
            not_after: certificate.not_after,
            fingerprint: certificate.fingerprint(),
            pem: certificate.to_pem(),
        }
    }
}

#[derive(Serialize)]
struct Row<'a> {
    address: &'a str,
    protocol: &'a str,
    cipher: &'a str,
    key_exchange: &'a str,
    post_quantum: bool,
    trusted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    revocation: Option<String>,
    days_left: i64,
    problems: &'a [String],
    notes: &'a [String],
    chain: Vec<CertificateRow<'a>>,
}

fn describe(report: &tls::Report) -> String {
    let mut text = format!(
        "{}\nProtocol:     {}\nCipher:       {}\nKey exchange: {} ({})\n",
        report.address,
        report.protocol,
        report.cipher,
        report.key_exchange,
        if report.strength.is_quantum_safe() {
            "post-quantum"
        } else {
            "not post-quantum"
        }
    );
    for (index, certificate) in report.chain.iter().enumerate() {
        let _ = write!(
            text,
            "\nCertificate {}: {}\n  Issued by:   {}\n  Key:         {}\n  Valid:       {}\n",
            index + 1,
            printable(&certificate.subject),
            printable(&certificate.issuer),
            certificate.algorithm,
            validity(certificate),
        );
        if !certificate.hosts.is_empty() {
            let hosts = printable(&certificate.hosts.join(", "));
            let _ = writeln!(text, "  Names:       {hosts}");
        }
        let _ = writeln!(text, "  Fingerprint: {}", certificate.fingerprint());
    }
    if let Some(revocation) = describe_revocation(&report.revocation) {
        let _ = writeln!(text, "\nRevocation: {revocation}");
    }
    text.push('\n');
    for problem in &report.problems {
        let _ = writeln!(text, "PROBLEM: {}", printable(problem));
    }
    if report.problems.is_empty() {
        text.push_str("No problems found.\n");
    }
    for note in &report.notes {
        let _ = writeln!(text, "Note: {note}");
    }
    text
}

fn check(args: &Check, cx: &Context) -> Result<Exit> {
    let mut target = args.server.clone();
    target.start = match args.starttls {
        None => Start::Direct,
        Some(StartTls::Smtp) => Start::Smtp,
        Some(StartTls::Imap) => Start::Imap,
    };
    let mut trusted = revocations(&cx.paths, &args.crl)?;
    if let Some(name) = &args.ca {
        trusted.authorities = find(&cx.paths, name)?;
    }
    cx.message(&format!("Connecting to {target} ..."));
    let report = tls::check(
        &target,
        &Options {
            trusted: &trusted,
            system: args.ca.is_none(),
            warn_days: args.warn_days,
            now: now(),
        },
    )?;
    let row = Row {
        address: &report.address,
        protocol: &report.protocol,
        cipher: &report.cipher,
        key_exchange: &report.key_exchange,
        post_quantum: report.strength.is_quantum_safe(),
        trusted: report.is_trusted,
        revocation: describe_revocation(&report.revocation),
        days_left: report.days_left,
        problems: &report.problems,
        notes: &report.notes,
        chain: report.chain.iter().map(CertificateRow::new).collect(),
    };
    cx.out.print(row, &describe(&report))?;
    Ok(if report.problems.is_empty() {
        Exit::Success
    } else {
        Exit::BadSignature
    })
}

pub fn run(command: &Command, cx: &Context) -> Result<Exit> {
    match command {
        Command::Check(args) => check(args, cx),
    }
}
