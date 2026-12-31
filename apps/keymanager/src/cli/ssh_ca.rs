//! `keymanager ssh-ca`: certificates for people and hosts.

use super::output::lines;
use super::passphrase::{self, Source};
use super::rows::time;
use super::{Context, Exit, Proof};
use crate::activity::record;
use crate::dates;
use crate::messages::{Outcome, printable, write_file};
use crate::new_keys;
use anyhow::{Context as _, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use km_core::algorithm::{SshAlgorithm, Strength};
use km_platform::fs::Access;
use km_platform::paths::Paths;
use km_ssh::authority::{
    Authorities, Authority, AuthorityError, CLOCK_TOLERANCE, Certificate, HOST_LIFETIME, Kind,
    Request, Status, USER_LIFETIME, certificate_path, parse_lifetime,
};
use km_ssh::store::{KeyEntry, KeyStore, check_name};
use secrecy::SecretString;
use serde::Serialize;
use std::fmt::Write as _;
use std::io::{Read, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// AUTHORITY is the name from `list`.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// List the authorities
    List,
    /// Create an authority. It is post-quantum if your OpenSSH accepts such authorities
    Generate(Generate),
    /// Change, add or remove the passphrase of an authority
    Passwd {
        authority: String,
        /// Current passphrase
        #[command(flatten)]
        source: Source,
        #[command(flatten)]
        new: passphrase::New,
    },
    /// Issue a certificate with which a person can log in
    User(User),
    /// Issue a certificate with which a server proves its identity
    Host(Host),
    /// List the certificates of an authority, newest first
    Issued { authority: String },
    /// Show what a certificate says
    ///
    /// Ends with exit code 3 if it is not valid.
    Inspect {
        /// The certificate, or `-` for standard input
        file: PathBuf,
        /// Also end with exit code 4 if none of your authorities issued it
        #[arg(long)]
        require_trusted: bool,
    },
    /// Withdraw certificates; servers need the new revocation list
    #[command(group = clap::ArgGroup::new("what").required(true))]
    Revoke {
        authority: String,
        /// Serial number from `issued`
        #[arg(group = "what")]
        serial: Option<u64>,
        /// The certificate itself, or `-` for standard input; for those that
        /// another computer issued
        #[arg(long, value_name = "FILE", group = "what")]
        certificate: Option<PathBuf>,
        /// All certificates for this public key: a name in ~/.ssh, a file, or `-`
        #[arg(long, value_name = "KEY", group = "what")]
        key: Option<PathBuf>,
    },
    /// Write the revocation list for `sshd`, and print where it is
    RevocationList { authority: String },
    /// Print the lines that servers and users need
    Setup {
        authority: String,
        /// The hosts that this authority is trusted for
        #[arg(long, value_name = "PATTERN", default_value = "*.example.org")]
        hosts: String,
    },
}

#[derive(Debug, Args)]
pub struct Generate {
    /// Name of the authority
    name: String,
    /// Algorithm; see `keymanager algorithms`. Older servers need `ed25519`
    #[arg(long)]
    algorithm: Option<SshAlgorithm>,
    #[command(flatten)]
    source: Source,
    /// Store the key without protection
    #[arg(long, conflicts_with_all = ["passphrase_file", "passphrase_fd"])]
    no_passphrase: bool,
}

/// What both kinds of certificates have in common.
#[derive(Debug, Args)]
struct Common {
    /// Name of the authority
    authority: String,
    /// Public key to certify: a name in ~/.ssh, a file, or `-`
    #[arg(long, value_name = "KEY")]
    key: PathBuf,
    /// Text for the log of the server; usually says whose key it is
    #[arg(long, value_name = "TEXT")]
    id: Option<String>,
    /// Write the certificate here instead of next to the key; `-` prints it
    #[arg(long, short, value_name = "FILE")]
    output: Option<PathBuf>,
    /// Replace the file if it exists
    #[arg(long)]
    force: bool,
    /// Passphrase of the authority
    #[command(flatten)]
    source: Source,
}

#[derive(Debug, Args)]
pub struct User {
    #[command(flatten)]
    common: Common,
    /// Account that may be used; can be repeated
    #[arg(long = "principal", value_name = "ACCOUNT", required = true)]
    principals: Vec<String>,
    /// A lifetime such as 12h, 7d or 6m, or the last day of use
    #[arg(long, value_name = "WHEN", default_value = USER_LIFETIME, value_parser = parse_end)]
    expires: End,
    /// The only command that may run
    #[arg(long, value_name = "COMMAND")]
    command: Option<String>,
    /// Address or network from which one may log in; can be repeated
    #[arg(long = "from", value_name = "NETWORK")]
    from: Vec<String>,
    /// What to allow besides running commands; can be repeated
    #[arg(long, value_enum, default_values_t = [Permission::Pty])]
    allow: Vec<Permission>,
}

#[derive(Debug, Args)]
pub struct Host {
    #[command(flatten)]
    common: Common,
    /// Name under which people connect to the host; can be repeated
    #[arg(long = "name", value_name = "HOST", required = true)]
    names: Vec<String>,
    /// A lifetime such as 12h, 7d or 6m, or the last day of use
    #[arg(long, value_name = "WHEN", default_value = HOST_LIFETIME, value_parser = parse_end)]
    expires: End,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Permission {
    /// Nothing more
    None,
    /// A terminal
    Pty,
    PortForwarding,
    AgentForwarding,
    X11Forwarding,
    /// The script ~/.ssh/rc
    UserRc,
}

impl Permission {
    const fn extension(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Pty => Some("permit-pty"),
            Self::PortForwarding => Some("permit-port-forwarding"),
            Self::AgentForwarding => Some("permit-agent-forwarding"),
            Self::X11Forwarding => Some("permit-X11-forwarding"),
            Self::UserRc => Some("permit-user-rc"),
        }
    }
}

/// When a certificate ends.
#[derive(Debug, Clone, Copy)]
enum End {
    After(Duration),
    At(u64),
}

impl End {
    fn validity(self) -> (u64, u64) {
        match self {
            Self::After(lifetime) => validity(lifetime),
            Self::At(end) => (validity(Duration::ZERO).0, end),
        }
    }
}

/// Reads a length of time, or the last day.
fn parse_end(text: &str) -> Result<End, String> {
    if let Ok(lifetime) = parse_lifetime(text) {
        return Ok(End::After(lifetime));
    }
    let help = "use a lifetime such as 12h, 7d or 6m, or a date such as 2030-12-31, at most ten \
                years from now";
    // The last day is not over at once, and some years are longer.
    let longest = km_pgp::info::now() + 24 * 60 * 60 * (10 * 366);
    let end = dates::parse_expiry(text).ok().flatten();
    end.filter(|end| *end <= longest)
        .map(End::At)
        .ok_or_else(|| help.to_owned())
}

/// The first and the last moment of a certificate that starts now.
pub fn validity(lifetime: Duration) -> (u64, u64) {
    let now = km_pgp::info::now();
    let start = now.saturating_sub(CLOCK_TOLERANCE.as_secs());
    (start, now.saturating_add(lifetime.as_secs()))
}

#[derive(Serialize)]
struct AuthorityRow<'a> {
    name: &'a str,
    algorithm: &'a str,
    strength: Option<&'static str>,
    fingerprint: &'a str,
    private_key: &'static str,
    public_key: &'a str,
}

impl<'a> From<&'a Authority> for AuthorityRow<'a> {
    fn from(authority: &'a Authority) -> Self {
        let key = &authority.key;
        Self {
            name: &authority.name,
            algorithm: &key.algorithm,
            strength: key.strength.map(Strength::id),
            fingerprint: &key.fingerprint,
            private_key: private_state(key),
            public_key: &key.public_key,
        }
    }
}

/// Words for the private key of an authority.
const fn private_state(key: &KeyEntry) -> &'static str {
    if key.private.is_encrypted() {
        "encrypted"
    } else {
        "unencrypted"
    }
}

fn describe_authority(authority: &Authority) -> String {
    let key = &authority.key;
    let strength = key.strength.map_or("Unknown", Strength::label);
    let state = private_state(key);
    format!(
        "{:<20} {:<21} {strength:<10} {state:<12} {}\n",
        authority.name, key.algorithm, key.fingerprint
    )
}

#[derive(Serialize)]
struct CertificateRow<'a> {
    outcome: Outcome,
    #[serde(flatten)]
    proof: Proof,
    /// Whether it can be used now: `valid`, `not-valid-yet`, `expired`, `revoked`
    /// or `forged`.
    status: String,
    serial: u64,
    kind: &'static str,
    id: &'a str,
    principals: &'a [String],
    starts: Option<u64>,
    expires: Option<u64>,
    critical_options: std::collections::BTreeMap<&'a str, &'a str>,
    extensions: &'a [String],
    algorithm: &'a str,
    strength: Option<&'static str>,
    fingerprint: &'a str,
    authority_fingerprint: &'a str,
    /// Name of the authority, if it is one of ours.
    authority: Option<&'a str>,
    /// Where it was written.
    file: Option<&'a Path>,
}

const fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::User => "user",
        Kind::Host => "host",
    }
}

/// Whether a certificate can be used now, in a word.
pub fn state(certificate: &Certificate, revoked: bool) -> &'static str {
    if !certificate.intact {
        return "forged";
    }
    if revoked {
        return "revoked";
    }
    match certificate.status(km_pgp::info::now()) {
        Status::Valid => "valid",
        Status::NotYetValid => "not valid yet",
        Status::Expired => "expired",
    }
}

fn row<'a>(
    certificate: &'a Certificate,
    authority: Option<&'a str>,
    revoked: bool,
    file: Option<&'a Path>,
) -> CertificateRow<'a> {
    let options = certificate.critical_options.iter();
    let status = state(certificate, revoked);
    let outcome = match (status, authority) {
        ("valid", Some(_)) => Outcome::Valid,
        ("valid", None) => Outcome::Unconfirmed,
        _ => Outcome::Invalid,
    };
    CertificateRow {
        outcome,
        proof: outcome.into(),
        status: status.replace(' ', "-"),
        serial: certificate.serial,
        kind: kind_name(certificate.kind),
        id: &certificate.key_id,
        principals: &certificate.principals,
        starts: time(certificate.valid_after),
        expires: time(certificate.valid_before),
        critical_options: options.map(|(k, v)| (k.as_str(), v.as_str())).collect(),
        extensions: &certificate.extensions,
        algorithm: &certificate.algorithm,
        strength: certificate.strength.map(Strength::id),
        fingerprint: &certificate.fingerprint,
        authority_fingerprint: &certificate.authority,
        authority,
        file,
    }
}

/// When a certificate ends, to the minute.
pub fn end(certificate: &Certificate) -> String {
    match certificate.valid_before {
        u64::MAX => "never".to_owned(),
        end => dates::format_time(end),
    }
}

/// The names and values of what a certificate says, for people.
pub fn details(certificate: &Certificate, authority: Option<&str>) -> Vec<(&'static str, String)> {
    let kind = match certificate.kind {
        Kind::User => "a person who logs in",
        Kind::Host => "a server",
    };
    let list = |items: &[String]| match items {
        [] => "none".to_owned(),
        items => printable(&items.join(", ")),
    };
    let principals = if certificate.principals.is_empty() {
        "ALL: it is not limited to any name".to_owned()
    } else {
        list(&certificate.principals)
    };
    let authority = authority.map_or_else(
        || format!("unknown, {}", certificate.authority),
        |name| format!("{name}, {}", certificate.authority),
    );
    let strength = certificate.strength.map_or("Unknown", Strength::label);
    let mut rows = vec![
        ("For", kind.to_owned()),
        ("Description", printable(&certificate.key_id)),
        ("Names", principals),
        ("Serial number", certificate.serial.to_string()),
        ("Starts", dates::format_time(certificate.valid_after)),
        ("Ends", end(certificate)),
        ("Permissions", list(&certificate.extensions)),
    ];
    for (name, value) in &certificate.critical_options {
        rows.push(("Limit", printable(&format!("{name} {value}"))));
    }
    rows.extend([
        ("Key", format!("{}, {strength}", certificate.algorithm)),
        ("Fingerprint", certificate.fingerprint.clone()),
        ("Authority", authority),
    ]);
    rows
}

fn describe(certificate: &Certificate, authority: Option<&str>, revoked: bool) -> String {
    let mut text = String::new();
    for (name, value) in details(certificate, authority) {
        // Writing to a string cannot fail.
        let _ = writeln!(text, "{name:<14} {value}");
    }
    let _ = writeln!(text, "{:<14} {}", "Status", state(certificate, revoked));
    text
}

/// What our own records say about a certificate: the name of the authority,
/// and whether the certificate was withdrawn.
pub fn look_up(paths: &Paths, certificate: &Certificate) -> Result<(Option<String>, bool)> {
    let authorities = Authorities::new(paths.ssh_authorities());
    let list = authorities.list()?;
    let own = list
        .into_iter()
        .find(|authority| authority.key.fingerprint == certificate.authority);
    let Some(own) = own else {
        return Ok((None, false));
    };
    let revoked = authorities.is_revoked(&own.name, certificate)?;
    Ok((Some(own.name), revoked))
}

fn read(file: &Path) -> Result<String> {
    if file == Path::new("-") {
        let mut text = String::new();
        std::io::stdin().read_to_string(&mut text)?;
        return Ok(text);
    }
    std::fs::read_to_string(file).with_context(|| format!("cannot read {}", file.display()))
}

/// Finds a public key by its name in ~/.ssh or in a file. Returns also where
/// its certificate belongs.
pub fn find_key(paths: &Paths, key: &Path) -> Result<(String, PathBuf)> {
    if let Some(name) = key.to_str()
        && let Ok(own) = KeyStore::new(paths.ssh()).get(name)
    {
        return Ok((own.public_key, certificate_path(&own.path)));
    }
    let mut public = key.to_owned();
    if public.extension().is_none_or(|ending| ending != "pub") {
        // Reads the public file even if the private one was named.
        let mut name = public.clone().into_os_string();
        name.push(".pub");
        if Path::new(&name).is_file() {
            public = name.into();
        }
    }
    Ok((read(&public)?, certificate_path(&public)))
}

fn authority_passphrase(
    authority: &Authority,
    source: &Source,
    cx: &Context,
) -> Result<Option<SecretString>> {
    if !authority.key.private.is_encrypted() {
        return Ok(None);
    }
    let text = format!("Passphrase of the authority {}: ", authority.name);
    source.existing(&text, cx.batch).map(Some)
}

/// A certificate that is wanted, checked as far as possible without the
/// authority. The window and the command line both issue certificates with it.
pub struct Order {
    public_key: String,
    request: Request,
    /// Where the certificate goes, besides the records of the authority.
    file: Option<PathBuf>,
    replace: bool,
}

impl Order {
    /// Without a description, the certificate gets the usual one for the key.
    pub fn new(public_key: String, id: Option<&str>, mut request: Request) -> Result<Self> {
        request.key_id = match id {
            Some(id) => id.to_owned(),
            None => usual_id(&public_key, &request.principals),
        };
        request.check()?;
        Ok(Self {
            public_key,
            request,
            file: None,
            replace: false,
        })
    }

    /// Chooses the file. The hint says how to replace one that is there.
    pub fn save_as(mut self, file: PathBuf, replace: bool, hint: &str) -> Result<Self> {
        // Before the passphrase, and before a serial number is used.
        if !replace && file.symlink_metadata().is_ok() {
            bail!("{} already exists; {hint}", file.display());
        }
        self.file = Some(file);
        self.replace = replace;
        Ok(self)
    }

    pub fn issue(
        &self,
        paths: &Paths,
        authority: &str,
        passphrase: Option<&SecretString>,
    ) -> Result<Certificate> {
        let certificate = Authorities::new(paths.ssh_authorities()).issue(
            authority,
            passphrase,
            &self.public_key,
            &self.request,
        )?;
        let subject = format!("{} by {authority}", self.request.principals.join(", "));
        record(paths, "Issued an SSH certificate", &subject);
        if let Some(file) = &self.file {
            save(&certificate, file, self.replace)?;
        }
        Ok(certificate)
    }
}

fn issue(common: &Common, request: Request, cx: &Context) -> Result<()> {
    let authorities = Authorities::new(cx.paths.ssh_authorities());
    let authority = authorities.get(&common.authority)?;
    let from_stream = common.key == Path::new("-");
    let (public_key, usual) = if from_stream {
        (read(&common.key)?, PathBuf::from("-"))
    } else {
        find_key(&cx.paths, &common.key)?
    };
    let output = common.output.clone().unwrap_or(usual);
    let to_stream = output == Path::new("-");
    let mut order = Order::new(public_key, common.id.as_deref(), request)?;
    if !to_stream {
        order = order.save_as(output.clone(), common.force, "add --force to replace it")?;
    }
    let passphrase = authority_passphrase(&authority, &common.source, cx)?;
    let name = &authority.name;
    let certificate = order.issue(&cx.paths, name, passphrase.as_ref())?;
    if to_stream {
        return cx.out.text(&format!("{}\n", certificate.text));
    }
    let row = row(&certificate, Some(name), false, Some(&output));
    let text = describe(&certificate, Some(name), false);
    cx.out
        .print(row, &format!("{text}{:<14} {}\n", "File", output.display()))
}

/// The comment of the key, or else the names on the certificate.
pub fn usual_id(public_key: &str, principals: &[String]) -> String {
    let comment = public_key.trim().splitn(3, ' ').nth(2).unwrap_or_default();
    if comment.trim().is_empty() {
        principals.join(", ")
    } else {
        printable(comment.trim())
    }
}

/// Writes a certificate to a file that everyone may read.
fn save(certificate: &Certificate, path: &Path, replace: bool) -> Result<()> {
    write_file(path, replace, Access::Default, |output| {
        Ok(writeln!(output, "{}", certificate.text)?)
    })
}

/// What the user wants to revoke.
enum Withdrawal {
    Serial(u64),
    Certificate(Box<Certificate>),
    /// A public key.
    Key(String),
}

impl Withdrawal {
    fn new(
        serial: Option<u64>,
        certificate: Option<&Path>,
        key: Option<&Path>,
        cx: &Context,
    ) -> Result<Self> {
        match (serial, certificate, key) {
            (Some(serial), ..) => Ok(Self::Serial(serial)),
            (_, Some(file), _) => Ok(Self::Certificate(Box::new(Certificate::parse(&read(
                file,
            )?)?))),
            (_, _, Some(key)) if key == Path::new("-") => Ok(Self::Key(read(key)?)),
            (_, _, Some(key)) => Ok(Self::Key(find_key(&cx.paths, key)?.0)),
            (None, None, None) => bail!("name a serial number, --certificate or --key"),
        }
    }

    fn describe(&self) -> String {
        match self {
            Self::Serial(serial) => format!("certificate {serial}"),
            Self::Certificate(certificate) => format!(
                "certificate {} ({})",
                certificate.serial,
                printable(&certificate.key_id)
            ),
            Self::Key(key) => format!("all certificates for the key {}", usual_id(key, &[])),
        }
    }
}

fn inspect(file: &Path, require_trusted: bool, cx: &Context) -> Result<Exit> {
    let certificate = Certificate::parse(&read(file)?)?;
    let (authority, revoked) = look_up(&cx.paths, &certificate)?;
    let authority = authority.as_deref();
    let text = describe(&certificate, authority, revoked);
    cx.out
        .print(row(&certificate, authority, revoked, None), &text)?;
    Ok(if state(&certificate, revoked) != "valid" {
        Exit::Wrong
    } else if authority.is_none() && require_trusted {
        Exit::Unknown
    } else {
        Exit::Success
    })
}

/// Explains what to do with the lines of [`Authority::setup`].
pub fn setup_steps(authority: &Authority, hosts: &str) -> [(String, String); 4] {
    let name = &authority.name;
    let setup = authority.setup(hosts);
    [
        (
            format!(
                "To let people log in with certificates of {name}: copy the public key and the \
                 revocation list to the server, and add to /etc/ssh/sshd_config"
            ),
            setup.accept_users,
        ),
        (
            "To let a server present its certificate: copy the certificate next to its key, and \
             add to /etc/ssh/sshd_config"
                .to_owned(),
            setup.present_host,
        ),
        (
            format!(
                "To trust servers with certificates of {name}: add to ~/.ssh/known_hosts, or to \
                 /etc/ssh/ssh_known_hosts for everyone"
            ),
            setup.trust_hosts,
        ),
        (
            "To refuse servers whose certificate was revoked: copy the revocation list to that \
             place, and add to ~/.ssh/config"
                .to_owned(),
            setup.refuse_hosts,
        ),
    ]
}

fn create(args: &Generate, authorities: &Authorities, cx: &Context) -> Result<()> {
    // Checked before asking for a passphrase twice.
    check_name(&args.name)?;
    let algorithm = super::algorithm(
        args.algorithm,
        new_keys::ssh_authority,
        new_keys::ssh_authority_warning,
        cx,
    )?;
    let secret = if args.no_passphrase {
        None
    } else {
        Some(args.source.new_one(cx.batch)?)
    };
    let authority = authorities.create(&args.name, algorithm, secret.as_ref())?;
    record(&cx.paths, "Created an SSH authority", &args.name);
    cx.out.print(
        AuthorityRow::from(&authority),
        &describe_authority(&authority),
    )?;
    cx.message(&format!(
        "See `keymanager ssh-ca setup {}` for the lines that servers need.",
        args.name
    ));
    Ok(())
}

fn certify_user(args: &User, cx: &Context) -> Result<()> {
    let (valid_after, valid_before) = args.expires.validity();
    let extensions = args.allow.iter().filter_map(|p| p.extension());
    let request = Request {
        kind: Kind::User,
        key_id: String::new(),
        principals: args.principals.clone(),
        valid_after,
        valid_before,
        force_command: args.command.clone(),
        source_addresses: args.from.clone(),
        extensions: extensions.map(str::to_owned).collect(),
    };
    issue(&args.common, request, cx)
}

fn certify_host(args: &Host, cx: &Context) -> Result<()> {
    let (valid_after, valid_before) = args.expires.validity();
    let request = Request {
        kind: Kind::Host,
        key_id: String::new(),
        principals: args.names.clone(),
        valid_after,
        valid_before,
        force_command: None,
        source_addresses: Vec::new(),
        extensions: Vec::new(),
    };
    issue(&args.common, request, cx)
}

/// Withdraws certificates, and returns where the new revocation list is. `what`
/// is for the activity.
pub fn withdraw(
    paths: &Paths,
    authority: &str,
    what: &str,
    run: impl FnOnce(&Authorities) -> Result<PathBuf, AuthorityError>,
) -> Result<PathBuf, AuthorityError> {
    let result = run(&Authorities::new(paths.ssh_authorities()));
    if matches!(result, Ok(_) | Err(AuthorityError::RevokedWithoutList(_))) {
        let subject = format!("{what} of {authority}");
        record(paths, "Revoked an SSH certificate", &subject);
    }
    result
}

/// Names the files of certificates that cannot be read.
pub fn describe_damaged(files: &[PathBuf]) -> Option<String> {
    let names: Vec<_> = files
        .iter()
        .map(|file| file.display().to_string())
        .collect();
    (!names.is_empty()).then(|| format!("no certificate can be read from {}", names.join(", ")))
}

fn list_issued(authority: &str, authorities: &Authorities, cx: &Context) -> Result<()> {
    let issued = authorities.issued(authority)?;
    let list = issued.certificates;
    let rows: Vec<_> = list
        .iter()
        .map(|issued| row(&issued.certificate, Some(authority), issued.revoked, None))
        .collect();
    let text = lines(&list, |text, issued| {
        let certificate = &issued.certificate;
        writeln!(
            text,
            "{:>20}  {}  {:<13} until {}  {} ({})",
            certificate.serial,
            kind_name(certificate.kind),
            state(certificate, issued.revoked),
            end(certificate),
            printable(&certificate.principals.join(", ")),
            printable(&certificate.key_id)
        )
    });
    cx.out.print(&rows, &text)?;
    match describe_damaged(&issued.damaged) {
        Some(problem) => bail!(problem),
        None => Ok(()),
    }
}

fn revoke(authority: &str, wish: &Withdrawal, cx: &Context) -> Result<()> {
    let what = wish.describe();
    cx.confirm(&format!("Revoke {what} of {authority} permanently?"))?;
    let list = withdraw(&cx.paths, authority, &what, |authorities| match wish {
        Withdrawal::Serial(serial) => authorities.revoke(authority, *serial),
        Withdrawal::Certificate(certificate) => {
            authorities.revoke_certificate(authority, &certificate.text)
        }
        Withdrawal::Key(key) => authorities.revoke_key(authority, key),
    })?;
    cx.out.file(&list)?;
    cx.message(
        "Copy this list to your servers, or for the certificate of a server to the people \
         who use it. Until then, the certificate is still accepted.",
    );
    Ok(())
}

/// Prints the lines that servers and users need.
fn print_setup(
    authority: &str,
    hosts: &str,
    authorities: &Authorities,
    cx: &Context,
) -> Result<()> {
    #[derive(Serialize)]
    struct Row<'a> {
        public_key_file: &'a Path,
        revocation_list: &'a Path,
        accept_users: &'a str,
        present_host: &'a str,
        trust_hosts: &'a str,
        refuse_hosts: &'a str,
    }
    let authority = authorities.get(authority)?;
    let steps = setup_steps(&authority, hosts);
    let list = authorities.revocation_list(&authority.name)?;
    let public_key = authority.key.path.with_extension("pub");
    let mut text = format!(
        "# Public key: {}\n# Revocation list: {}\n",
        public_key.display(),
        list.display()
    );
    // Writing to a string cannot fail.
    for (title, lines) in &steps {
        let _ = write!(text, "\n# {title}:\n{lines}");
    }
    let [
        (_, accept_users),
        (_, present_host),
        (_, trust_hosts),
        (_, refuse_hosts),
    ] = &steps;
    let row = Row {
        public_key_file: &public_key,
        revocation_list: &list,
        accept_users,
        present_host,
        trust_hosts,
        refuse_hosts,
    };
    cx.out.print(row, &text)
}

pub fn run(command: &Command, cx: &Context) -> Result<Exit> {
    execute(command, cx).map_err(|error| match error.downcast() {
        // Lets the caller recognise a wrong passphrase.
        Ok(AuthorityError::Store(error)) => error.into(),
        Ok(error) => error.into(),
        Err(error) => error,
    })
}

fn execute(command: &Command, cx: &Context) -> Result<Exit> {
    let authorities = Authorities::new(cx.paths.ssh_authorities());
    let out = &cx.out;
    match command {
        Command::List => {
            let list = authorities.list()?;
            let rows: Vec<_> = list.iter().map(AuthorityRow::from).collect();
            out.print(
                &rows,
                &list.iter().map(describe_authority).collect::<String>(),
            )?;
        }
        Command::Generate(args) => create(args, &authorities, cx)?,
        Command::Passwd {
            authority,
            source,
            new,
        } => {
            let old = authority_passphrase(&authorities.get(authority)?, source, cx)?;
            let new = new.read(cx.batch)?;
            let original = authorities.change_passphrase(authority, old.as_ref(), new.as_ref())?;
            record(&cx.paths, "Changed a passphrase", authority);
            cx.message(&crate::ssh_keys::changed_passphrase(
                authority,
                original.as_deref(),
            ));
        }
        Command::User(args) => certify_user(args, cx)?,
        Command::Host(args) => certify_host(args, cx)?,
        Command::Issued { authority } => list_issued(authority, &authorities, cx)?,
        Command::Inspect {
            file,
            require_trusted,
        } => return inspect(file, *require_trusted, cx),
        Command::Revoke {
            authority,
            serial,
            certificate,
            key,
        } => {
            let wish = Withdrawal::new(*serial, certificate.as_deref(), key.as_deref(), cx)?;
            revoke(authority, &wish, cx)?;
        }
        Command::RevocationList { authority } => {
            out.file(&authorities.revocation_list(authority)?)?;
        }
        Command::Setup { authority, hosts } => print_setup(authority, hosts, &authorities, cx)?,
    }
    Ok(Exit::Success)
}
