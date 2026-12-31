//! `keymanager cert`: certificate authorities, certificates and requests.

use super::message::open;
use super::output::lines;
use super::passphrase::{self, Source};
use super::{Context, Exit};
use crate::certificates::{
    BELOW_ROOT_LIFETIME, LIFETIME, ROOT_LIFETIME, deletion, is_due, last_second, outdated_key_file,
    state,
};
use crate::messages::{printable, read_secret_text};
use crate::{activity, dates, smime};
use anyhow::{Context as _, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use km_core::algorithm::CertAlgorithm;
use km_core::outdated::Outdated;
use km_core::settings::Settings;
use km_x509::acme::{self, AcmeError, Client, DnsRecord, Method, Observer, Server};
use km_x509::ca::CertError;
use km_x509::chain::Certificate;
use km_x509::inspect::{self, CertificateInfo, Item, RequestInfo, RevocationListInfo};
use km_x509::issue::{self, Issued, Issuer, Subject, Template};
use km_x509::kem;
use km_x509::manage::{self, Kind, NewKey, Stored};
use km_x509::name::Name;
use km_x509::revocation::{self, DEFAULT_LIST_DAYS, MAX_LIST_DAYS, Revoked};
use km_x509::store::{KEY, PrivatePart, Store, StoreError, describe_key};
use km_x509::trust::TrustedBy;
use km_x509::verify::{Outcome, Report, Revocation};
use secrecy::SecretString;
use serde::Serialize;
use std::fmt::Write as _;
use std::io::{IsTerminal, Read, Write as _};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// NAME is what a certificate is called here, which is also the name of its
/// folder.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// List authorities, certificates and requests
    List,
    /// Show everything about a stored certificate
    Show { name: String },
    /// Manage certificate authorities
    #[command(subcommand)]
    Authority(AuthorityCommand),
    /// Create a certificate, signed by an authority of yours
    ///
    /// With --replace, everything that you leave out comes from the old
    /// certificate, except for its end. If the old key may be known to others,
    /// revoke the old certificate first. A key that opens email is kept under
    /// another name, because old messages need it.
    Issue {
        /// New name for the certificate here
        name: String,
        /// Name of the authority that signs
        #[arg(long, value_name = "NAME", required_unless_present = "replace")]
        issuer: Option<String>,
        /// Renew the certificate with this name: a new key and a new certificate
        /// take its place
        #[arg(long)]
        replace: bool,
        #[command(flatten)]
        contents: Contents,
        #[command(flatten)]
        lifetime: Lifetime,
        #[command(flatten)]
        key: KeyOptions,
        #[command(flatten)]
        unlock: Unlock,
    },
    /// Create a certificate that nobody vouches for
    SelfSigned {
        /// New name for the certificate here
        name: String,
        #[command(flatten)]
        contents: Contents,
        /// A lifetime such as 90d, 6m or 3y, or the last day of use
        #[arg(long, default_value = LIFETIME, value_parser = last_second)]
        expires: u64,
        #[command(flatten)]
        key: KeyOptions,
    },
    /// Create a key, and print a request that another authority can sign
    Request {
        /// New name for the request here
        name: String,
        #[command(flatten)]
        contents: Contents,
        #[command(flatten)]
        key: KeyOptions,
    },
    /// Sign the request of someone else, and print the certificate
    ///
    /// Only the key and the names come from the request. You decide about the
    /// use and the lifetime.
    SignRequest {
        /// The request, or `-` for standard input
        file: PathBuf,
        /// What to call the copy of the certificate that is kept here
        #[arg(long)]
        name: String,
        /// Name of the authority that signs
        #[arg(long, value_name = "NAME")]
        issuer: String,
        #[command(flatten)]
        contents: Contents,
        #[command(flatten)]
        lifetime: Lifetime,
        #[command(flatten)]
        unlock: Unlock,
    },
    /// Withdraw a certificate that an authority of yours issued
    Revoke {
        /// A stored certificate
        #[arg(required_unless_present = "file")]
        name: Option<String>,
        /// A certificate that is not stored here
        #[arg(long, conflicts_with = "name")]
        file: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = Reason::Unspecified)]
        reason: Reason,
        #[command(flatten)]
        list: ListOptions,
        #[command(flatten)]
        unlock: Unlock,
    },
    /// Print a new list of the certificates that an authority revoked
    Crl {
        /// Name of the authority
        authority: String,
        /// Print the latest list instead of signing a new one
        #[arg(long)]
        latest: bool,
        #[command(flatten)]
        list: ListOptions,
        #[command(flatten)]
        unlock: Unlock,
    },
    /// Show what is in a certificate, request or revocation list
    Inspect {
        /// A PEM or DER file, or `-` for standard input
        file: PathBuf,
    },
    /// Check a certificate and the authorities above it
    ///
    /// Ends with 0 if it is trusted, 3 if something is wrong, and 4 if nothing
    /// is wrong but its authority is not known or not trusted. Trusted are
    /// roots whose private key is here, those of `cert trust`, and those of this system.
    Verify(Verify),
    /// Store a certificate from elsewhere, or the answer to a request
    Import {
        /// New name, or the name of the request that is answered
        name: String,
        /// The certificate, if possible with those of its issuers
        file: PathBuf,
        /// Its private key in PEM format, as OpenSSL writes it
        #[arg(long, value_name = "FILE")]
        key: Option<PathBuf>,
        #[command(flatten)]
        source: Source,
        /// Store the key without protection
        #[arg(long)]
        no_passphrase: bool,
    },
    /// List the certificates that you chose to trust
    Trusted(super::smime::Which),
    /// Trust a certificate that signed itself, or another authority
    ///
    /// It can vouch for certificates, for the signers of files and messages, and
    /// for time servers.
    Trust {
        /// A stored certificate, a file in PEM or DER format, or the name or
        /// fingerprint of an authority that you stopped trusting
        #[arg(value_name = "NAME|FILE")]
        certificate: String,
    },
    /// Stop trusting a certificate
    ///
    /// This also works for the authorities that this system trusts. Only Key
    /// Manager stops trusting them. `keymanager cert trust` takes it back.
    Distrust {
        /// A stored certificate, the name of an authority, or a fingerprint of
        /// which the first 8 digits are enough
        #[arg(value_name = "NAME|FINGERPRINT")]
        certificate: String,
    },
    /// Print a certificate with those of its issuers
    Export {
        /// Name of the certificate
        name: String,
        /// Print the private key, still protected by its passphrase
        #[arg(long, conflicts_with_all = ["single", "der"])]
        key: bool,
        /// Leave out the certificates of the issuers
        #[arg(long)]
        single: bool,
        /// Print only the certificate, in binary form
        #[arg(long)]
        der: bool,
    },
    /// Change, add or remove the passphrase of a private key
    Passwd {
        name: String,
        /// Current passphrase
        #[command(flatten)]
        source: Source,
        /// Read the new passphrase from the first line of a file
        #[arg(long, value_name = "FILE", conflicts_with = "no_passphrase")]
        new_passphrase_file: Option<PathBuf>,
        /// Store the key without protection
        #[arg(long)]
        no_passphrase: bool,
    },
    /// Delete a certificate and its private key
    Delete { name: String },
    /// Get certificates from Let's Encrypt and other public authorities
    #[command(subcommand)]
    Acme(AcmeCommand),
}

#[derive(Debug, Subcommand)]
pub enum AuthorityCommand {
    /// Create a root authority, or one below another authority
    Create {
        /// New name for the authority here
        name: String,
        /// Name in the certificate; the same as NAME if left out
        #[arg(long)]
        subject: Option<String>,
        #[arg(long, default_value = "", hide_default_value = true)]
        organization: String,
        /// Two letters, such as DE
        #[arg(long, default_value = "", hide_default_value = true)]
        country: String,
        /// Authority above this one; without it, this is a root
        #[arg(long, value_name = "NAME")]
        issuer: Option<String>,
        /// How many levels of authorities may follow below this one
        ///
        /// Without it, a root has no limit and other authorities allow none.
        #[arg(long, value_name = "NUMBER")]
        path_length: Option<u8>,
        /// A lifetime such as 6m or 10y, or the last day of use [default: 10y
        /// for a root, 5y for others]
        #[arg(long, value_parser = last_second)]
        expires: Option<u64>,
        #[command(flatten)]
        key: KeyOptions,
        #[command(flatten)]
        unlock: Unlock,
    },
}

#[derive(Debug, Subcommand)]
pub enum AcmeCommand {
    /// Order a certificate
    ///
    /// Without --production or --server, it comes from the test server of Let's
    /// Encrypt, and browsers do not trust it.
    Issue(Box<Order>),
    /// Order certificates again when less than a third of their lifetime is left
    ///
    /// With --batch, this can run from a timer. Only certificates with a key
    /// that has no passphrase can be renewed that way.
    Renew {
        /// Only these certificates
        names: Vec<String>,
        /// Renew them even if they are not due yet
        #[arg(long)]
        early: bool,
        #[command(flatten)]
        source: Source,
    },
    /// List the ordered certificates and when they end
    List,
}

#[derive(Debug, Args)]
pub struct Order {
    /// New name for the certificate here
    name: String,
    /// Host name or IP address; can be repeated
    #[arg(long = "for", value_name = "NAME", required = true)]
    names: Vec<Name>,
    /// Use the real server of Let's Encrypt, which browsers trust
    #[arg(long, conflicts_with_all = ["server", "server_root"])]
    production: bool,
    /// Use another ACME server, given by the address of its directory
    #[arg(long, value_name = "URL")]
    server: Option<String>,
    /// Root certificate of a private ACME server
    #[arg(long, value_name = "FILE", requires = "server")]
    server_root: Option<PathBuf>,
    #[command(flatten)]
    proof: Proof,
    /// Accept the terms of service of the server
    #[arg(long)]
    agree_terms: bool,
    /// Email address for the account at the server
    #[arg(
        long,
        value_name = "ADDRESS",
        default_value = "",
        hide_default_value = true
    )]
    contact: String,
    /// ecdsa-p256 or ecdsa-p384; there is no post-quantum choice yet
    #[arg(long, default_value_t = CertAlgorithm::EcdsaP256)]
    algorithm: CertAlgorithm,
    #[command(flatten)]
    source: Source,
    /// Store the key without protection, which renewal from a timer needs
    #[arg(long, conflicts_with_all = ["passphrase_file", "passphrase_fd"])]
    no_passphrase: bool,
}

/// How to prove that the names are yours. The default is to answer at port 80.
#[derive(Debug, Args)]
struct Proof {
    /// Answer the server at this port; port 80 must lead to it
    #[arg(long, value_name = "PORT", default_value_t = 80,
        value_parser = clap::value_parser!(u16).range(1..))]
    http_port: u16,
    /// Listen only at this address
    #[arg(long, value_name = "ADDRESS")]
    http_address: Option<IpAddr>,
    /// Put the answer into the directory of a running web server
    #[arg(long, value_name = "DIRECTORY", conflicts_with_all = ["dns", "dns_hook"])]
    webroot: Option<PathBuf>,
    /// Show DNS records, and wait until you have added them
    #[arg(long, conflicts_with = "dns_hook")]
    dns: bool,
    /// Program that changes DNS records: `PROGRAM add|remove NAME VALUE`
    #[arg(long, value_name = "PROGRAM")]
    dns_hook: Option<String>,
    /// Argument for the program before `add`; can be repeated
    #[arg(
        long,
        value_name = "ARGUMENT",
        requires = "dns_hook",
        allow_hyphen_values = true
    )]
    dns_hook_arg: Vec<String>,
    /// Seconds until all name servers know the new records
    #[arg(long, value_name = "SECONDS", default_value_t = 30)]
    dns_wait: u64,
}

#[derive(Debug, Args)]
pub struct Contents {
    /// Host name, IP address or email address that the certificate is valid
    /// for; can be repeated
    #[arg(long = "for", value_name = "NAME")]
    names: Vec<Name>,
    /// Main name of the owner; the first other name if left out
    #[arg(long, default_value = "", hide_default_value = true)]
    subject: String,
    #[arg(long, default_value = "", hide_default_value = true)]
    organization: String,
    /// Two letters, such as DE
    #[arg(long, default_value = "", hide_default_value = true)]
    country: String,
    /// What it is used for; can be repeated [default: server]
    #[arg(long, value_enum)]
    usage: Vec<Usage>,
}

#[derive(Debug, Args)]
pub struct Lifetime {
    /// A lifetime such as 90d, 6m or 3y, or the last day of use
    #[arg(long, default_value = LIFETIME, value_parser = last_second)]
    expires: u64,
    /// Address where you publish the revocation list of the authority
    #[arg(long, value_name = "URL")]
    crl_url: Option<String>,
}

#[derive(Debug, Args)]
pub struct KeyOptions {
    /// Kind of the key; see `keymanager algorithms`
    #[arg(long)]
    algorithm: Option<CertAlgorithm>,
    /// Passphrase of the new key
    #[command(flatten)]
    source: Source,
    /// Store the key without protection
    #[arg(long, conflicts_with_all = ["passphrase_file", "passphrase_fd"])]
    no_passphrase: bool,
}

#[derive(Debug, Args)]
pub struct Unlock {
    /// Read the passphrase of the authority from the first line of a file
    #[arg(long, value_name = "FILE")]
    issuer_passphrase_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct ListOptions {
    /// Days until others need a newer revocation list
    #[arg(long, value_name = "DAYS", default_value_t = DEFAULT_LIST_DAYS,
        value_parser = clap::value_parser!(u32).range(1..=i64::from(MAX_LIST_DAYS)))]
    list_days: u32,
}

#[derive(Debug, Args)]
pub struct Verify {
    /// A PEM or DER file, or `-` for standard input. Other certificates in it
    /// may lead to an authority, but are not trusted
    #[arg(required_unless_present = "stored")]
    file: Option<PathBuf>,
    /// Check a stored certificate
    #[arg(long, value_name = "NAME", conflicts_with = "file")]
    stored: Option<String>,
    /// Trust the certificates in this file too; can be repeated
    #[arg(long, value_name = "FILE")]
    ca: Vec<PathBuf>,
    /// Use this revocation list; can be repeated
    #[arg(long, value_name = "FILE")]
    crl: Vec<PathBuf>,
    /// Host name, IP address or email address that it has to be valid for
    #[arg(long = "for", value_name = "NAME")]
    name: Option<Name>,
    /// What it has to be good for
    #[arg(long, value_enum)]
    usage: Option<Usage>,
    #[command(flatten)]
    old: super::smime::AllowWeak,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Usage {
    Server,
    Client,
    Email,
    CodeSigning,
}

impl From<Usage> for issue::Usage {
    fn from(usage: Usage) -> Self {
        match usage {
            Usage::Server => Self::Server,
            Usage::Client => Self::Client,
            Usage::Email => Self::Email,
            Usage::CodeSigning => Self::CodeSigning,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Reason {
    Unspecified,
    /// Someone else may have the key
    KeyCompromise,
    /// Someone else may have the key of the authority
    AuthorityCompromise,
    /// The name or organisation of the owner changed
    AffiliationChanged,
    /// Another certificate takes its place
    Superseded,
    /// It is no longer needed
    CessationOfOperation,
    /// The owner may no longer use it
    PrivilegeWithdrawn,
}

impl From<Reason> for revocation::Reason {
    fn from(reason: Reason) -> Self {
        match reason {
            Reason::Unspecified => Self::Unspecified,
            Reason::KeyCompromise => Self::KeyCompromise,
            Reason::AuthorityCompromise => Self::AuthorityCompromise,
            Reason::AffiliationChanged => Self::AffiliationChanged,
            Reason::Superseded => Self::Superseded,
            Reason::CessationOfOperation => Self::CessationOfOperation,
            Reason::PrivilegeWithdrawn => Self::PrivilegeWithdrawn,
        }
    }
}

/// Whether the passphrase of a certificate key is missing or wrong.
pub fn is_passphrase_problem(error: &anyhow::Error) -> bool {
    let store = error.downcast_ref::<StoreError>();
    let cert = error.downcast_ref::<CertError>();
    let cert = cert.or(match error.downcast_ref() {
        Some(AcmeError::Cert(error)) => Some(error),
        _ => None,
    });
    let store = store.or(match cert {
        Some(CertError::Store(error)) => Some(error),
        _ => None,
    });
    matches!(
        store,
        Some(
            StoreError::EmptyPassphrase
                | StoreError::PassphraseNeeded
                | StoreError::WrongPassphrase
        )
    )
}

/// Dates are in seconds since 1970.
#[derive(Serialize)]
struct Row<'a> {
    name: &'a str,
    kind: &'static str,
    private_key: &'static str,
    certificate: Option<&'a CertificateInfo>,
    request: Option<&'a RequestInfo>,
    revoked: Option<&'a Revoked>,
    acme: Option<&'a acme::Settings>,
    #[serde(skip_serializing_if = "Option::is_none")]
    acme_problem: Option<&'a str>,
    renewal_due: bool,
}

const fn private_state(private: PrivatePart) -> &'static str {
    match private {
        PrivatePart::Missing => "missing",
        PrivatePart::Encrypted => "encrypted",
        PrivatePart::Unencrypted => "unencrypted",
    }
}

const fn kind(kind: Kind) -> &'static str {
    match kind {
        Kind::Authority => "authority",
        Kind::Certificate => "certificate",
        Kind::Request => "request",
        Kind::Unreadable => "unreadable",
    }
}

impl<'a> From<&'a Stored> for Row<'a> {
    fn from(stored: &'a Stored) -> Self {
        Self {
            name: &stored.entry.name,
            kind: kind(stored.kind),
            private_key: private_state(stored.entry.private),
            certificate: stored.certificate.as_ref(),
            request: stored.request.as_ref(),
            revoked: stored.revoked.as_ref(),
            acme: stored.order.as_ref(),
            acme_problem: stored.order_problem.as_deref(),
            renewal_due: is_due(stored),
        }
    }
}

fn line(stored: &Stored, all: &[Stored]) -> String {
    let (algorithm, end) = match (&stored.certificate, &stored.request) {
        (Some(info), _) => (&*info.key.name, dates::format(info.not_after)),
        (None, Some(info)) => (&*info.key.name, "waiting".to_owned()),
        _ => ("", String::new()),
    };
    let state = state(stored, all).text;
    format!(
        "{:<24} {:<12} {algorithm:<12} {end:<11} {:<12} {state}\n",
        stored.entry.name,
        kind(stored.kind),
        private_state(stored.entry.private),
    )
}

/// Adds a line for each part of a description.
fn describe(text: &mut String, parts: &[(&str, String)]) {
    for (label, value) in parts.iter().filter(|(_, value)| !value.is_empty()) {
        // Writing to a string cannot fail.
        let _ = writeln!(text, "{label:<13}{}", printable(value));
    }
}

fn details(stored: &Stored, all: &[Stored]) -> String {
    let mut text = String::new();
    describe(&mut text, &[("Name", stored.entry.name.clone())]);
    if let Some(info) = &stored.certificate {
        describe(&mut text, &crate::certificates::certificate_parts(info));
    }
    if let Some(info) = &stored.request {
        describe(&mut text, &crate::certificates::request_parts(info));
    }
    describe(
        &mut text,
        &[
            (
                "Private key",
                private_state(stored.entry.private).to_owned(),
            ),
            ("Status", state(stored, all).text),
        ],
    );
    if let Some(order) = &stored.order {
        describe(&mut text, &[("Ordered from", order.server.description())]);
    }
    if let Some(problem) = &stored.order_problem {
        describe(&mut text, &[("Renewal", problem.clone())]);
    }
    text
}

fn item_text(item: &Item) -> String {
    let mut text = String::new();
    match item {
        Item::Certificate(info) => {
            text += "Certificate\n";
            describe(&mut text, &crate::certificates::certificate_parts(info));
        }
        Item::Request(info) => {
            text += "Certificate request\n";
            describe(&mut text, &crate::certificates::request_parts(info));
        }
        Item::RevocationList(info) => {
            text += "Revocation list\n";
            describe(&mut text, &crate::certificates::list_parts(info));
            text += &revoked_lines(info);
        }
        Item::PrivateKey => text += "Private key, not shown\n",
    }
    text
}

fn revoked_lines(info: &RevocationListInfo) -> String {
    lines(&info.revoked, |text, entry| {
        let day = dates::format(entry.time);
        writeln!(text, "  {} {day} {}", entry.serial, entry.reason)
    })
}

fn read(file: &Path) -> Result<Vec<u8>> {
    if file == Path::new("-") {
        let mut data = Vec::new();
        std::io::stdin().read_to_end(&mut data)?;
        return Ok(data);
    }
    std::fs::read(file).with_context(|| format!("cannot read {}", file.display()))
}

fn read_text(file: &Path) -> Result<zeroize::Zeroizing<String>> {
    read_secret_text(open(file)?).with_context(|| format!("cannot read {}", file.display()))
}

/// Everything that the commands need.
struct Session<'a> {
    store: Store,
    cx: &'a Context,
}

impl KeyOptions {
    /// Refuses a key that cannot do what is asked, before anything else needs
    /// an answer. `issued_for` is `None` if the key has to sign by itself.
    fn check(&self, issued_for: Option<&[issue::Usage]>, cx: &Context) -> Result<()> {
        Ok(kem::check(self.algorithm(cx)?, issued_for)?)
    }

    fn algorithm(&self, cx: &Context) -> Result<CertAlgorithm> {
        Ok(match self.algorithm {
            Some(algorithm) => algorithm,
            None => Settings::load(&cx.paths)?.defaults.certificate,
        })
    }

    fn passphrase(&self, cx: &Context) -> Result<Option<SecretString>> {
        if self.no_passphrase {
            return Ok(None);
        }
        self.source.new_one(cx.batch).map(Some)
    }
}

impl Contents {
    /// For a certificate that an authority signs.
    fn template_for(&self, lifetime: &Lifetime) -> Template {
        self.template(lifetime.expires, lifetime.crl_url.clone())
    }

    /// For a certificate that takes the place of another one (DER).
    fn template_after(&self, old: &[u8], lifetime: &Lifetime) -> Result<Template> {
        let mut new = self.template_for(lifetime);
        let old = Template::from_certificate(old, lifetime.expires);
        let old = old.context("say what the new certificate is for, with --for and --usage");
        let old = match old {
            Ok(old) => old,
            Err(_) if !self.names.is_empty() && !self.usage.is_empty() => return Ok(new),
            Err(error) => return Err(error),
        };
        let or = |new: &mut String, old: String| {
            if new.trim().is_empty() {
                *new = old;
            }
        };
        // A name that is only one of the hosts goes with them.
        let mut names = old.names.iter().map(ToString::to_string);
        let is_host = names.any(|name| name == old.subject.common_name);
        if self.names.is_empty() || !is_host {
            or(&mut new.subject.common_name, old.subject.common_name);
        }
        or(&mut new.subject.organization, old.subject.organization);
        or(&mut new.subject.country, old.subject.country);
        if self.names.is_empty() {
            new.names = old.names;
        }
        if self.usage.is_empty() {
            new.usages = old.usages;
        }
        new.revocation_list = new.revocation_list.or(old.revocation_list);
        Ok(new)
    }

    /// `not_after` does not matter for a request.
    fn template(&self, not_after: u64, revocation_list: Option<String>) -> Template {
        let mut usages = Vec::new();
        for usage in &self.usage {
            let usage = (*usage).into();
            if !usages.contains(&usage) {
                usages.push(usage);
            }
        }
        if usages.is_empty() {
            usages.push(issue::Usage::Server);
        }
        Template {
            subject: Subject {
                common_name: self.subject.clone(),
                organization: self.organization.clone(),
                country: self.country.clone(),
            },
            names: self.names.clone(),
            usages,
            not_after,
            revocation_list,
        }
    }
}

impl Session<'_> {
    fn show(&self, name: &str) -> Result<()> {
        let stored = manage::find(&self.store, name)?;
        let all = manage::list(&self.store)?;
        if let Some(info) = &stored.certificate {
            self.warn(&info.outdated);
        }
        self.cx
            .out
            .print(Row::from(&stored), &details(&stored, &all))
    }

    fn warn(&self, found: &[Outdated]) {
        for outdated in found {
            self.cx.message(&printable(&outdated.to_string()));
        }
    }

    fn record(&self, action: &str, name: &str) {
        activity::record(&self.cx.paths, action, name);
    }

    /// Unlocks an authority to issue something.
    fn open(&self, name: &str, unlock: &Unlock) -> Result<Issuer> {
        // Checked before asking for a passphrase.
        manage::check_not_revoked(&self.store, name)?;
        self.open_to_revoke(name, unlock)
    }

    /// Unlocks an authority to sign a list, even if it was revoked itself.
    fn open_to_revoke(&self, name: &str, unlock: &Unlock) -> Result<Issuer> {
        let passphrase = match (
            self.store.get(name)?.private,
            &unlock.issuer_passphrase_file,
        ) {
            (PrivatePart::Encrypted, Some(file)) => Some(passphrase::read_file(file)?),
            (PrivatePart::Encrypted, None) => {
                let text = format!("Passphrase of the authority {name}: ");
                Some(passphrase::ask(&text, self.cx.batch)?)
            }
            _ => None,
        };
        Ok(manage::open_to_revoke(
            &self.store,
            name,
            passphrase.as_ref(),
        )?)
    }

    /// Creates something with a new key, and shows it.
    fn create(
        &self,
        name: &str,
        options: &KeyOptions,
        action: &str,
        create: impl FnOnce(&NewKey) -> Result<Issued, CertError>,
    ) -> Result<()> {
        // Checked before asking for a passphrase twice.
        self.store.check_free(name)?;
        let passphrase = options.passphrase(self.cx)?;
        let key = NewKey {
            name,
            algorithm: options.algorithm(self.cx)?,
            passphrase: passphrase.as_ref(),
        };
        self.mention(&create(&key)?);
        self.record(action, name);
        self.show(name)
    }

    /// Renews a certificate with one of our authorities.
    fn replace(
        &self,
        name: &str,
        issuer: Option<&str>,
        contents: &Contents,
        lifetime: &Lifetime,
        options: &KeyOptions,
        unlock: &Unlock,
    ) -> Result<()> {
        let old = manage::replaceable(&self.store, name)?;
        let template = contents.template_after(&old, lifetime)?;
        template.check()?;
        let kind = inspect::certificate(&old)?.key.name;
        let same = CertAlgorithm::ALL
            .iter()
            .find(|known| known.label() == kind);
        let algorithm = match options.algorithm.or(same.copied()) {
            Some(algorithm) => algorithm,
            // The old kind is not possible for new keys, such as RSA.
            None => options.algorithm(self.cx)?,
        };
        kem::check(algorithm, Some(&template.usages))?;
        let issuer = match issuer {
            Some(issuer) => issuer.to_owned(),
            None => manage::issuer_of(&self.store, &old)
                .context("choose one of your authorities with --issuer")?,
        };
        let issuer = self.open(&issuer, unlock)?;
        let passphrase = options.passphrase(self.cx)?;
        let key = NewKey {
            name,
            algorithm,
            passphrase: passphrase.as_ref(),
        };
        let (signed, kept) = manage::replace_certificate(&self.store, &key, &issuer, &template)?;
        self.mention(&signed);
        self.record("Renewed a certificate", name);
        if let Some(kept) = kept {
            self.cx.message(&format!(
                "The old key is stored as {kept}, because messages that were encrypted for it \
                 need it."
            ));
        }
        self.show(name)
    }

    /// Issues a certificate with a new key.
    fn issue(
        &self,
        name: &str,
        issuer: &str,
        contents: &Contents,
        lifetime: &Lifetime,
        options: &KeyOptions,
        unlock: &Unlock,
    ) -> Result<()> {
        let template = contents.template_for(lifetime);
        template.check()?;
        options.check(Some(&template.usages), self.cx)?;
        self.store.check_free(name)?;
        let issuer = self.open(issuer, unlock)?;
        self.create(name, options, "Issued a certificate", |key| {
            manage::create_certificate(&self.store, key, Some(&issuer), &template)
        })
    }

    fn inspect(&self, file: &Path) -> Result<()> {
        let items = inspect::inspect(&read(file)?)?;
        let text: Vec<_> = items.iter().map(item_text).collect();
        for item in &items {
            if let Item::Certificate(info) = item {
                self.warn(&info.outdated);
            }
        }
        self.cx.out.print(&items, &text.join("\n"))
    }

    fn mention(&self, issued: &Issued) {
        if issued.shortened {
            self.cx.message(&format!(
                "The certificate ends on {}, because its authority does.",
                dates::format(issued.not_after)
            ));
        }
    }
}

pub fn run(command: &Command, cx: &Context) -> Result<Exit> {
    let session = Session {
        store: Store::new(cx.paths.certificates()),
        cx,
    };
    match command {
        Command::List => {
            let all = manage::list(&session.store)?;
            let rows: Vec<_> = all.iter().map(Row::from).collect();
            let text: String = all.iter().map(|stored| line(stored, &all)).collect();
            cx.out.print(&rows, &text)?;
        }
        Command::Show { name } => session.show(name)?,
        Command::Authority(command) => session.create_authority(command)?,
        Command::Issue {
            name,
            issuer,
            replace,
            contents,
            lifetime,
            key,
            unlock,
        } => match issuer.as_deref() {
            Some(issuer) if !replace => {
                session.issue(name, issuer, contents, lifetime, key, unlock)?;
            }
            issuer => session.replace(name, issuer, contents, lifetime, key, unlock)?,
        },
        Command::SelfSigned {
            name,
            contents,
            expires,
            key,
        } => session.create_self_signed(name, contents, *expires, key)?,
        Command::Request {
            name,
            contents,
            key,
        } => session.request(name, contents, key)?,
        Command::SignRequest {
            file,
            name,
            issuer,
            contents,
            lifetime,
            unlock,
        } => session.sign_request(file, name, issuer, contents, lifetime, unlock)?,
        Command::Revoke {
            name,
            file,
            reason,
            list,
            unlock,
        } => session.revoke(name.as_deref(), file.as_deref(), *reason, list, unlock)?,
        Command::Crl {
            authority,
            latest,
            list,
            unlock,
        } => session.print_list(authority, *latest, list, unlock)?,
        Command::Inspect { file } => session.inspect(file)?,
        Command::Verify(arguments) => return session.verify(arguments),
        Command::Trusted(which) => super::smime::list_trusted(*which, cx)?,
        Command::Trust { certificate } => session.trust(certificate)?,
        Command::Distrust { certificate } => session.distrust(certificate)?,
        Command::Import {
            name,
            file,
            key,
            source,
            no_passphrase,
        } => session.import(name, file, key.as_deref(), source, *no_passphrase)?,
        Command::Export {
            name,
            key,
            single,
            der,
        } => session.export(name, *key, *single, *der)?,
        Command::Passwd {
            name,
            source,
            new_passphrase_file,
            no_passphrase,
        } => {
            session.change_passphrase(
                name,
                source,
                new_passphrase_file.as_deref(),
                *no_passphrase,
            )?;
        }
        Command::Delete { name } => session.delete(name)?,
        Command::Acme(AcmeCommand::Issue(order)) => session.order(order)?,
        Command::Acme(AcmeCommand::Renew {
            names,
            early,
            source,
        }) => return session.renew(names, *early, source),
        Command::Acme(AcmeCommand::List) => session.list_orders()?,
    }
    Ok(Exit::Success)
}

#[derive(Serialize)]
struct LinkRow<'a> {
    subject: &'a str,
    fingerprint: &'a str,
    problems: Vec<String>,
    revocation: &'static str,
}

#[derive(Serialize)]
struct ReportRow<'a> {
    result: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    trusted_by: Option<TrustedBy>,
    missing_issuer: Option<&'a str>,
    #[serde(skip_serializing_if = "<[Outdated]>::is_empty")]
    outdated: &'a [Outdated],
    certificates: Vec<LinkRow<'a>>,
}

const fn revocation_id(state: Revocation) -> &'static str {
    match state {
        Revocation::NotApplicable => "not-applicable",
        Revocation::Unknown => "unknown",
        Revocation::NotListed => "not-revoked",
        Revocation::Problem => "problem",
    }
}

fn report_row(report: &Report) -> ReportRow<'_> {
    ReportRow {
        result: match report.outcome() {
            Outcome::Trusted => "trusted",
            Outcome::UnknownAuthority => "unknown-authority",
            Outcome::Invalid => "invalid",
        },
        trusted_by: report
            .trusted_by
            .filter(|_| report.outcome() == Outcome::Trusted),
        missing_issuer: report.missing_issuer.as_deref(),
        outdated: &report.outdated,
        certificates: report
            .links
            .iter()
            .map(|link| LinkRow {
                subject: &link.subject,
                fingerprint: &link.fingerprint,
                problems: link.problems.iter().map(ToString::to_string).collect(),
                revocation: revocation_id(link.revocation),
            })
            .collect(),
    }
}

impl Session<'_> {
    fn create_authority(&self, command: &AuthorityCommand) -> Result<()> {
        let AuthorityCommand::Create {
            name,
            subject,
            organization,
            country,
            issuer,
            path_length,
            expires,
            key,
            unlock,
        } = command;
        key.check(None, self.cx)?;
        let subject = Subject {
            common_name: subject.clone().unwrap_or_else(|| name.clone()),
            organization: organization.clone(),
            country: country.clone(),
        };
        self.store.check_free(name)?;
        let default = if issuer.is_some() {
            BELOW_ROOT_LIFETIME
        } else {
            ROOT_LIFETIME
        };
        let end = expires.map_or_else(|| last_second(default), Ok);
        let end = end.map_err(anyhow::Error::msg)?;
        let issuer = issuer
            .as_ref()
            .map(|issuer| self.open(issuer, unlock))
            .transpose()?;
        self.create(name, key, "Created a certificate authority", |key| {
            manage::create_authority(
                &self.store,
                key,
                issuer.as_ref(),
                &subject,
                end,
                *path_length,
            )
        })
    }

    fn create_self_signed(
        &self,
        name: &str,
        contents: &Contents,
        expires: u64,
        key: &KeyOptions,
    ) -> Result<()> {
        let template = contents.template(expires, None);
        template.check()?;
        key.check(None, self.cx)?;
        self.create(name, key, "Created a self-signed certificate", |key| {
            manage::create_certificate(&self.store, key, None, &template)
        })
    }

    /// Creates a key, and prints a request for a certificate.
    fn request(&self, name: &str, contents: &Contents, key: &KeyOptions) -> Result<()> {
        let template = contents.template(0, None);
        template.check()?;
        key.check(None, self.cx)?;
        self.store.check_free(name)?;
        let passphrase = key.passphrase(self.cx)?;
        let key = NewKey {
            name,
            algorithm: key.algorithm(self.cx)?,
            passphrase: passphrase.as_ref(),
        };
        let request = manage::create_request(&self.store, &key, &template)?;
        self.record("Created a certificate request", name);
        self.cx.message(&format!(
            "Send this request to an authority. Store its answer with `keymanager cert import \
             {name} FILE`."
        ));
        self.cx.out.print(&request, &request)
    }

    fn sign_request(
        &self,
        file: &Path,
        name: &str,
        issuer: &str,
        contents: &Contents,
        lifetime: &Lifetime,
        unlock: &Unlock,
    ) -> Result<()> {
        let request = inspect::read_request(&read(file)?)?;
        let mut template = contents.template_for(lifetime);
        manage::fill_from_request(&mut template, &request)?;
        template.check()?;
        self.store.check_free(name)?;
        let issuer = self.open(issuer, unlock)?;
        let signed = manage::sign_request(&self.store, name, &issuer, &template, &request)?;
        self.mention(&signed);
        self.record("Signed a certificate request", name);
        let names: Vec<_> = template.names.iter().map(ToString::to_string).collect();
        self.cx.message(&format!(
            "Signed for {}.\nSubject: {}",
            printable(&names.join(", ")),
            printable(&manage::subject_of(&signed)?)
        ));
        self.cx.out.print(&signed.chain, &signed.chain)
    }

    fn revoke(
        &self,
        name: Option<&str>,
        file: Option<&Path>,
        reason: Reason,
        list: &ListOptions,
        unlock: &Unlock,
    ) -> Result<()> {
        let data = match (name, file) {
            (Some(name), _) => self.store.get(name)?.chain.into_bytes(),
            (_, Some(file)) => read(file)?,
            _ => bail!("name a certificate"),
        };
        let der = inspect::read_certificates(&data)?.swap_remove(0);
        let info = inspect::certificate(&der)?;
        let authority = manage::issuer_of(&self.store, &der)?;
        self.cx.confirm(&format!(
            "Revoke {} ({}) permanently?",
            printable(&info.subject),
            info.serial
        ))?;
        let issuer = self.open_to_revoke(&authority, unlock)?;
        let text = manage::revoke(&self.store, &issuer, &der, reason.into(), list.list_days)?;
        self.record("Revoked a certificate", name.unwrap_or(&info.serial));
        self.cx.message(&format!(
            "Revoked. Publish this new list of {authority}, so that others notice."
        ));
        self.cx.out.print(&text, &text)
    }

    /// Prints the revocation list of an authority, a new one unless the `latest`
    /// is wanted.
    fn print_list(
        &self,
        authority: &str,
        latest: bool,
        list: &ListOptions,
        unlock: &Unlock,
    ) -> Result<()> {
        let text = if latest {
            revocation::latest(&self.store, authority)?
                .with_context(|| format!("{authority} has no revocation list yet"))?
        } else {
            let issuer = self.open_to_revoke(authority, unlock)?;
            let text = manage::renew_list(&self.store, &issuer, list.list_days)?;
            self.record("Signed a revocation list", authority);
            text
        };
        self.cx.out.print(&text, &text)
    }

    fn verify(&self, arguments: &Verify) -> Result<Exit> {
        let data = match (&arguments.file, &arguments.stored) {
            (Some(file), _) => read(file)?,
            (None, Some(name)) => self.store.get(name)?.chain.into_bytes(),
            (None, None) => bail!("name a certificate"),
        };
        let certificates = inspect::read_certificates(&data)?;
        // Only such a file can be trusted as it is.
        let alone = arguments
            .file
            .as_deref()
            .filter(|_| certificates.len() == 1);
        let (mut check, problem) =
            smime::certificate_check(&self.cx.paths, certificates, &arguments.ca)?;
        super::smime::warn_system(problem.as_ref(), self.cx);
        for file in &arguments.crl {
            check
                .lists
                .extend(inspect::read_revocation_lists(&read(file)?)?);
        }
        check.name.clone_from(&arguments.name);
        check.usage = arguments.usage.map(Into::into);
        check.accepted = arguments.old.choice();
        let report = check.run()?;
        self.warn(&report.outdated);
        super::smime::explain_weak(report.needs.without(check.accepted), self.cx);
        let text = crate::certificates::report_lines(&report).join("\n") + "\n";
        self.cx.out.print(report_row(&report), &text)?;
        if let Some(authority) = report.distrusted.as_ref() {
            self.cx.message(&format!(
                "To trust it again, use `keymanager cert trust {}`.",
                authority.fingerprint()
            ));
        }
        if let Some(root) = report.root_to_trust() {
            let is_checked = check.chain.first().is_some_and(|first| first == root);
            self.explain_trust(root, alone.filter(|_| is_checked))?;
        }
        Ok(match report.outcome() {
            Outcome::Trusted => Exit::Success,
            Outcome::UnknownAuthority => Exit::UnknownSigner,
            Outcome::Invalid => Exit::BadSignature,
        })
    }

    fn trust(&self, name: &str) -> Result<()> {
        super::smime::trust(&smime::find_authority(&self.cx.paths, name)?, self.cx)
    }

    /// Takes the name of a stored certificate, or a fingerprint.
    fn distrust(&self, certificate: &str) -> Result<()> {
        let fingerprint = if self.store.get(certificate).is_ok() {
            smime::find_authority(&self.cx.paths, certificate)?.fingerprint()
        } else {
            certificate.to_owned()
        };
        super::smime::distrust(&fingerprint, self.cx)
    }

    /// Says how to trust the root of a certificate. `file` holds nothing else.
    fn explain_trust(&self, root: &[u8], file: Option<&Path>) -> Result<()> {
        let root = Certificate::from_der(root)?;
        let is_root = |stored: &smime::Stored| stored.certificate == root;
        let stored = smime::stored(&self.cx.paths)?.into_iter().find(is_root);
        let file = file.filter(|file| *file != Path::new("-"));
        let (place, name) = match (stored, file) {
            (Some(stored), _) => ("", stored.name),
            (None, Some(file)) => ("", file.display().to_string()),
            _ => ("save it in a file of its own, and ", "FILE".to_owned()),
        };
        self.cx.message(&format!(
            "The root is {}, with the fingerprint {}.\nIf you know that it is genuine, {place}\
             trust it with `keymanager cert trust {name}`.",
            printable(&root.name),
            root.fingerprint()
        ));
        Ok(())
    }

    /// Shows what was imported, and says so if it is not trusted.
    fn show_imported(&self, name: &str) -> Result<()> {
        self.show(name)?;
        if smime::is_untrusted_import(&self.cx.paths, name)? {
            self.cx.message(&format!(
                "{name} signed itself, so it is not trusted yet. If you know that it is genuine, \
                 trust it with `keymanager cert trust {name}`."
            ));
        }
        Ok(())
    }

    fn import(
        &self,
        name: &str,
        file: &Path,
        key: Option<&Path>,
        source: &Source,
        no_passphrase: bool,
    ) -> Result<()> {
        let certificates = inspect::read_certificates(&read(file)?)?;
        let Some(key) = key else {
            if manage::find(&self.store, name).is_ok_and(|found| found.kind == Kind::Request) {
                manage::complete_request(&self.store, name, certificates)?;
            } else {
                manage::import(&self.store, name, certificates, None, None)?;
            }
            self.record("Imported a certificate", name);
            return self.show_imported(name);
        };
        self.store.check_free(name)?;
        let text = read_text(key)?;
        let encrypted = describe_key(&text).is_some_and(|key| key.encrypted);
        let old = encrypted
            .then(|| source.existing("Passphrase of the key file: ", self.cx.batch))
            .transpose()?;
        let der = manage::read_key(&text, old.as_ref())?;
        let new = match old {
            _ if no_passphrase => None,
            Some(old) => Some(old),
            None => Some(source.new_one(self.cx.batch)?),
        };
        manage::import(&self.store, name, certificates, Some(&der), new.as_ref())?;
        self.record("Imported a certificate and its key", name);
        if let Some(outdated) = outdated_key_file(&text, key) {
            self.cx.message(&outdated.to_string());
        }
        self.show(name)
    }

    fn export(&self, name: &str, key: bool, single: bool, der: bool) -> Result<()> {
        let entry = self.store.get(name)?;
        if key {
            let text = self.store.read(name, KEY)?;
            let text = text.ok_or_else(|| StoreError::NoPrivateKey(name.to_owned()))?;
            let text = zeroize::Zeroizing::new(text);
            if entry.private == PrivatePart::Unencrypted {
                self.cx
                    .message("Anyone who reads this key can use it. It has no passphrase.");
            }
            self.record("Exported a private key", name);
            return self.cx.out.print(&*text, &text);
        }
        if entry.chain.is_empty() {
            let request = manage::request_of(&self.store, name)?
                .with_context(|| format!("{name} has neither a certificate nor a request"))?;
            self.cx
                .message("There is no certificate yet, so this is the request.");
            if der {
                return self.cx.out.raw(&inspect::read_request(request.as_bytes())?);
            }
            return self.cx.out.print(&request, &request);
        }
        let first = inspect::read_certificates(entry.chain.as_bytes())?.swap_remove(0);
        if der {
            return self.cx.out.raw(&first);
        }
        let text = if single {
            issue::certificate_pem(&first)
        } else {
            entry.chain
        };
        self.cx.out.print(&text, &text)
    }

    fn change_passphrase(
        &self,
        name: &str,
        source: &Source,
        new_file: Option<&Path>,
        no_passphrase: bool,
    ) -> Result<()> {
        let old = match self.store.get(name)?.private {
            PrivatePart::Missing => return Err(StoreError::NoPrivateKey(name.to_owned()).into()),
            PrivatePart::Encrypted => {
                let question = format!("Current passphrase of {name}: ");
                Some(source.existing(&question, self.cx.batch)?)
            }
            PrivatePart::Unencrypted => None,
        };
        let new = match new_file {
            _ if no_passphrase => None,
            Some(file) => Some(passphrase::read_file(file)?),
            None => Some(passphrase::ask_new(self.cx.batch)?),
        };
        self.store
            .change_passphrase(name, old.as_ref(), new.as_ref())?;
        self.record("Changed a passphrase", name);
        self.cx.message(&match new {
            Some(_) => format!("Changed the passphrase of {name}."),
            None => format!("The private key of {name} has no passphrase now."),
        });
        Ok(())
    }

    fn delete(&self, name: &str) -> Result<()> {
        let stored = manage::find(&self.store, name)?;
        let has_key = stored.entry.private != PrivatePart::Missing;
        let note = deletion(stored.kind, has_key);
        self.cx.confirm(&format!("Delete {name}? {note}"))?;
        self.store.delete(name)?;
        self.record("Deleted a certificate", name);
        self.cx.message(&format!("Deleted {name}."));
        Ok(())
    }
}

/// Follows an order in the terminal.
struct Terminal<'a>(&'a Context);

impl Observer for Terminal<'_> {
    fn note(&mut self, text: &str) {
        self.0.message(&printable(text));
    }

    fn add_records(&mut self, records: &[DnsRecord]) -> bool {
        self.0.message("Add these TXT records to your DNS zone:");
        for record in records {
            let text = format!("  {}  TXT  {}", record.name, record.value);
            self.0.message(&printable(&text));
        }
        if self.0.batch || !std::io::stdin().is_terminal() {
            self.0
                .message("Nobody can confirm them here. Use --dns-hook for that.");
            return false;
        }
        eprint!("Press Enter when they are in place, or type `q` to stop. ");
        let mut answer = String::new();
        let asked = std::io::stderr()
            .flush()
            .and_then(|()| std::io::stdin().read_line(&mut answer));
        asked.is_ok_and(|length| length > 0) && answer.trim().is_empty()
    }
}

impl Order {
    fn server(&self) -> Result<Server> {
        let Some(url) = &self.server else {
            return Ok(if self.production {
                Server::production()
            } else {
                Server::staging()
            });
        };
        let root = self.server_root.as_deref().map(read_text).transpose()?;
        Ok(Server::custom(url, root.map(|root| root.to_string()))?)
    }
}

impl Proof {
    fn method(&self) -> Result<Method> {
        Ok(if let Some(directory) = &self.webroot {
            // Renewal can start in another place.
            let directory = std::path::absolute(directory)?;
            Method::Webroot { directory }
        } else if self.dns {
            Method::DnsManual
        } else if let Some(program) = &self.dns_hook {
            let program = if acme::depends_on_place(program) {
                let program = std::path::absolute(program)?;
                program.into_os_string().into_string().map_err(|_| {
                    anyhow::anyhow!("the path of the program has unusual characters")
                })?
            } else {
                program.clone()
            };
            let mut command = vec![program];
            command.extend(self.dns_hook_arg.iter().cloned());
            Method::DnsHook {
                command,
                wait: self.dns_wait,
            }
        } else {
            Method::Listen {
                port: self.http_port,
                address: self.http_address,
            }
        })
    }
}

#[derive(Serialize)]
struct RenewalRow<'a> {
    name: &'a str,
    result: &'static str,
    error: Option<String>,
}

/// Whether a certificate came from an ACME server, even if nobody can read how.
const fn was_ordered(stored: &Stored) -> bool {
    stored.order.is_some() || stored.order_problem.is_some()
}

impl Session<'_> {
    fn client(&self) -> Client {
        crate::certificates::client(&self.cx.paths)
    }

    fn list_orders(&self) -> Result<()> {
        let mut all = manage::list(&self.store)?;
        all.retain(was_ordered);
        let rows: Vec<_> = all.iter().map(Row::from).collect();
        let text = lines(&all, |text, stored| {
            let end = stored
                .certificate
                .as_ref()
                .map(|info| dates::format(info.not_after));
            let host = stored.order.as_ref().map(|order| order.server.host());
            let host = host.or(stored.order_problem.as_deref());
            writeln!(
                text,
                "{:<24} {:<11} {:<8} {}",
                stored.entry.name,
                end.unwrap_or_default(),
                if is_due(stored) { "due" } else { "" },
                printable(host.unwrap_or_default())
            )
        });
        self.cx.out.print(&rows, &text)
    }

    /// Makes sure that the user accepted the terms of service of the server.
    fn accept_terms(&self, client: &Client, order: &Order, server: &Server) -> Result<()> {
        if client.has_account(server) {
            return Ok(());
        }
        let cx = self.cx;
        cx.message(&format!("Contacting {}.", printable(&server.description())));
        if !order.agree_terms {
            let terms = client.terms(server)?;
            let terms = terms.unwrap_or_else(|| "The server names no terms of service.".to_owned());
            cx.message(&format!("Terms of service: {}", printable(&terms)));
            if cx.batch || !std::io::stdin().is_terminal() {
                bail!("read the terms of service, and add --agree-terms to accept them");
            }
            // Not the usual confirmation, which --yes would answer.
            eprint!("Do you accept them? [y/N] ");
            std::io::stderr().flush()?;
            let mut answer = String::new();
            std::io::stdin().read_line(&mut answer)?;
            if !matches!(answer.trim(), "y" | "Y" | "yes") {
                bail!("cancelled");
            }
        }
        client.accept_terms(server, &order.contact)?;
        Ok(())
    }

    fn order(&self, order: &Order) -> Result<()> {
        let settings = acme::Settings {
            server: order.server()?,
            names: order.names.clone(),
            algorithm: order.algorithm,
            method: order.proof.method()?,
        };
        settings.check()?;
        self.store.check_free(&order.name)?;
        self.cx.message(acme::NOT_POST_QUANTUM);
        let passphrase = if order.no_passphrase {
            None
        } else {
            self.cx.message(
                "A key with a passphrase cannot be renewed by a timer; use --no-passphrase for \
                 that.",
            );
            Some(order.source.new_one(self.cx.batch)?)
        };
        let client = self.client();
        self.accept_terms(&client, order, &settings.server)?;
        let mut terminal = Terminal(self.cx);
        client.obtain(&order.name, &settings, passphrase.as_ref(), &mut terminal)?;
        self.record("Ordered a certificate", &order.name);
        self.show(&order.name)
    }

    fn renew_one(&self, client: &Client, stored: &Stored, source: &Source) -> Result<()> {
        let name = &stored.entry.name;
        let passphrase = match stored.entry.private {
            PrivatePart::Encrypted => {
                let text = format!("Passphrase of {name}: ");
                Some(source.existing(&text, self.cx.batch)?)
            }
            _ => None,
        };
        client.renew(name, passphrase.as_ref(), &mut Terminal(self.cx))?;
        self.record("Renewed a certificate", name);
        Ok(())
    }

    /// Renews what is due. One failure does not stop the others.
    fn renew(&self, names: &[String], early: bool, source: &Source) -> Result<Exit> {
        for name in names {
            if !was_ordered(&manage::find(&self.store, name)?) {
                return Err(AcmeError::NotOrdered(name.clone()).into());
            }
        }
        let mut all = manage::list(&self.store)?;
        all.retain(|stored| {
            was_ordered(stored) && (names.is_empty() || names.contains(&stored.entry.name))
        });
        let client = self.client();
        let mut rows = Vec::new();
        for stored in &all {
            let (result, error) = if let Some(problem) = &stored.order_problem {
                // Whether it is due or not, or else it would end one day without notice.
                ("failed", Some(problem.clone()))
            } else if !early && !is_due(stored) {
                ("not-due", None)
            } else {
                match self.renew_one(&client, stored, source) {
                    Ok(()) => ("renewed", None),
                    Err(error) => ("failed", Some(format!("{error:#}"))),
                }
            };
            rows.push(RenewalRow {
                name: &stored.entry.name,
                result,
                error,
            });
        }
        let text = lines(&rows, |text, row| {
            let error = row.error.as_deref().map(printable).unwrap_or_default();
            writeln!(text, "{:<24} {:<8} {error}", row.name, row.result)
        });
        self.cx.out.print(&rows, &text)?;
        let failed = rows.iter().any(|row| row.error.is_some());
        Ok(if failed { Exit::Failure } else { Exit::Success })
    }
}
