//! Looks at the certificate and the encryption of a server.
//!
//! The connection is made even if the certificate is not trusted, so that the
//! user can see what is wrong with it. Nothing else is ever sent over it.

use crate::chain::{Case, Certificate, Purpose, TOO_MANY, Trust, apply};
use crate::path::TooMany;
use crate::text::one_line;
use crate::trust::{Revocation, Trusted};
use crate::weak::Weak;
use km_core::algorithm::Strength;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{self as provider, kx_group};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    AlertDescription, CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct,
    Error as TlsError, PeerIncompatible, SignatureScheme,
};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::str::FromStr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(10);
/// Usual warning time in days before a certificate expires.
pub const WARN_DAYS: u32 = 14;
const DAY: u64 = 24 * 60 * 60;

/// A server could not be checked at all.
#[derive(Debug, thiserror::Error)]
pub enum CheckError {
    /// The name cannot belong to a server.
    #[error("`{0}` is not a host name or network address, optionally with :PORT")]
    Address(String),
    /// There was no connection.
    #[error("cannot connect to {address}: {reason}")]
    Connect {
        /// The server.
        address: String,
        /// The underlying error.
        reason: io::Error,
    },
    /// The mail server does not offer encryption.
    #[error("{address} does not offer encryption: {reason}")]
    NoStartTls {
        /// The server.
        address: String,
        /// What it said or did.
        reason: String,
    },
    /// The server supports nothing that is secure today.
    #[error("{0} offers only versions of TLS before 1.2, which are not secure")]
    TooOld(String),
    /// The server did something wrong or unexpected.
    #[error("no secure connection to {address}: {reason}")]
    Handshake {
        /// The server.
        address: String,
        /// What went wrong.
        reason: String,
    },
}

/// How the encryption begins.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Start {
    /// At once, as for web servers.
    #[default]
    Direct,
    /// After a command, on a server that receives mail.
    Smtp,
    /// After a command, on a server where people read mail.
    Imap,
}

impl Start {
    const fn port(self) -> u16 {
        match self {
            Self::Direct => 443,
            Self::Smtp => 587,
            Self::Imap => 143,
        }
    }
}

/// The server to look at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    host: String,
    port: Option<u16>,
    /// How the encryption begins.
    pub start: Start,
}

impl FromStr for Target {
    type Err = CheckError;

    fn from_str(text: &str) -> Result<Self, CheckError> {
        let wrong = || CheckError::Address(text.to_owned());
        // People paste addresses from the browser.
        let short = text.trim();
        let short = short.strip_prefix("https://").unwrap_or(short);
        let short = short.split('/').next().unwrap_or_default();
        let (host, port) = if let Some(rest) = short.strip_prefix('[') {
            let (host, rest) = rest.split_once(']').ok_or_else(wrong)?;
            (host, rest.strip_prefix(':'))
        } else if short.matches(':').count() == 1 {
            let (host, port) = short.split_once(':').ok_or_else(wrong)?;
            (host, Some(port))
        } else {
            (short, None)
        };
        let port = match port {
            Some(port) => Some(port.parse().ok().filter(|&p| p != 0).ok_or_else(wrong)?),
            None => None,
        };
        ServerName::try_from(host).map_err(|_| wrong())?;
        Ok(Self {
            host: host.to_owned(),
            port,
            start: Start::Direct,
        })
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let port = self.port.unwrap_or_else(|| self.start.port());
        if self.host.contains(':') {
            write!(f, "[{}]:{port}", self.host)
        } else {
            write!(f, "{}:{port}", self.host)
        }
    }
}

/// What was found out about a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Host and port.
    pub address: String,
    /// Version of TLS.
    pub protocol: String,
    /// Cipher of the connection.
    pub cipher: String,
    /// How both sides agreed on a key.
    pub key_exchange: String,
    /// Whether recorded connections stay secret when there are quantum
    /// computers.
    pub strength: Strength,
    /// The certificates that the server sent, its own first.
    pub chain: Vec<Certificate>,
    /// Whether an authority vouches for the certificate and the name.
    pub is_trusted: bool,
    /// What is known about the revocation of the certificate.
    pub revocation: Revocation,
    /// Days until the first certificate expires, negative if it has.
    pub days_left: i64,
    /// What is wrong, in sentences.
    pub problems: Vec<String>,
    /// What could be better but is no fault.
    pub notes: Vec<String>,
}

/// What a certificate is compared with.
#[derive(Debug, Clone, Copy)]
pub struct Options<'a> {
    /// Whom to trust, and what is known about revoked certificates.
    pub trusted: &'a Trusted,
    /// Also trust the authorities of the system, except those that the user does not.
    /// The system itself decides, so [`Trusted::system`] only has to name them if the
    /// user distrusts somebody, or if there are revocation lists.
    pub system: bool,
    /// Report a certificate that expires in fewer days than this.
    pub warn_days: u32,
    /// The current time in seconds since 1970.
    pub now: u64,
}

/// Remembers the certificates instead of judging them. The proof that the
/// server has the private key is still checked.
#[derive(Debug)]
struct Recorder {
    provider: Arc<CryptoProvider>,
    chain: Mutex<Vec<CertificateDer<'static>>>,
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let chain = std::iter::once(end_entity)
            .chain(intermediates)
            .map(|certificate| certificate.clone().into_owned())
            .collect();
        *self.chain.lock().unwrap_or_else(PoisonError::into_inner) = chain;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, certificate, signature, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, certificate, signature, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A connection that ends at a fixed time, however slowly the server answers.
struct Deadline {
    stream: TcpStream,
    end: Instant,
}

impl Deadline {
    fn left(&self) -> io::Result<Duration> {
        self.end
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "the server is too slow"))
    }
}

impl Read for Deadline {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.left()?))?;
        self.stream
            .read(buffer)
            .map_err(|error| match error.kind() {
                io::ErrorKind::WouldBlock => {
                    io::Error::new(io::ErrorKind::TimedOut, "the server does not answer")
                }
                _ => error,
            })
    }
}

impl Write for Deadline {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.left()?))?;
        self.stream.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn connect(target: &Target) -> io::Result<Deadline> {
    let port = target.port.unwrap_or_else(|| target.start.port());
    let end = Instant::now() + TIMEOUT;
    let mut last = io::Error::new(io::ErrorKind::NotFound, "the name is not known");
    let addresses: Vec<_> = (target.host.as_str(), port).to_socket_addrs()?.collect();
    for (address, count) in addresses.iter().zip((1..=addresses.len()).rev()) {
        // One that never answers must leave time for the others, as when only
        // one of the two kinds of addresses works here.
        let left = end.saturating_duration_since(Instant::now());
        let share = left / u32::try_from(count).unwrap_or(u32::MAX);
        if share.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(address, share) {
            Ok(stream) => return Ok(Deadline { stream, end }),
            Err(error) => last = error,
        }
    }
    Err(last)
}

/// Reads a line byte by byte, so that nothing of the encryption is swallowed.
fn read_line(stream: &mut impl Read) -> io::Result<String> {
    let mut line = Vec::new();
    let mut byte = [0];
    while line.len() < 2048 {
        stream.read_exact(&mut byte)?;
        if byte == *b"\n" {
            return Ok(String::from_utf8_lossy(&line).trim_end().to_owned());
        }
        line.push(byte[0]);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "it sends lines that are too long",
    ))
}

fn unexpected(answer: &str) -> io::Error {
    io::Error::other(format!("it said `{}`", one_line(answer)))
}

/// Reads an answer of a mail server, which can have several lines.
fn smtp_answer(stream: &mut impl Read, code: &str) -> io::Result<()> {
    for _ in 0..100 {
        let line = read_line(stream)?;
        if !line.starts_with(code) {
            return Err(unexpected(&line));
        }
        if line.as_bytes().get(3) != Some(&b'-') {
            return Ok(());
        }
    }
    Err(io::Error::other("its answer does not end"))
}

fn start_tls(stream: &mut (impl Read + Write), start: Start) -> io::Result<()> {
    match start {
        Start::Direct => Ok(()),
        Start::Smtp => {
            smtp_answer(stream, "220")?;
            // Says nothing about this computer.
            stream.write_all(b"EHLO localhost\r\n")?;
            smtp_answer(stream, "250")?;
            stream.write_all(b"STARTTLS\r\n")?;
            smtp_answer(stream, "220")
        }
        Start::Imap => {
            let greeting = read_line(stream)?;
            if !greeting.starts_with("* ") {
                return Err(unexpected(&greeting));
            }
            stream.write_all(b"a1 STARTTLS\r\n")?;
            for _ in 0..100 {
                let line = read_line(stream)?;
                if let Some(answer) = line.strip_prefix("a1 ") {
                    return if answer.to_ascii_uppercase().starts_with("OK") {
                        Ok(())
                    } else {
                        Err(unexpected(answer))
                    };
                }
            }
            Err(io::Error::other("its answer does not end"))
        }
    }
}

fn explain(address: String, error: &io::Error) -> CheckError {
    let cause = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<TlsError>());
    let reason = match cause {
        Some(
            TlsError::AlertReceived(AlertDescription::ProtocolVersion)
            | TlsError::PeerIncompatible(
                PeerIncompatible::ServerDoesNotSupportTls12Or13
                | PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig,
            ),
        ) => return CheckError::TooOld(address),
        Some(TlsError::AlertReceived(AlertDescription::HandshakeFailure)) => {
            "the server refused. It may offer only old and insecure methods".to_owned()
        }
        Some(TlsError::InvalidMessage(_)) => {
            "the server does not speak TLS on this port".to_owned()
        }
        Some(error) => one_line(&error.to_string()),
        None if error.kind() == io::ErrorKind::UnexpectedEof => {
            "the server closed the connection".to_owned()
        }
        None => error.to_string(),
    };
    CheckError::Handshake { address, reason }
}

fn new_provider() -> Arc<CryptoProvider> {
    let mut provider = provider::default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::SECP256R1MLKEM768,
        kx_group::SECP384R1MLKEM1024,
        kx_group::MLKEM768,
        kx_group::MLKEM1024,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ];
    Arc::new(provider)
}

/// Says why this system refuses a certificate. The library has only names for the
/// reasons, which are made for programmers.
fn explain_refused(error: &CertificateError) -> String {
    let known = match error {
        CertificateError::BadSignature => "a signature in its chain does not fit",
        CertificateError::BadEncoding => "it is damaged",
        CertificateError::InvalidPurpose | CertificateError::InvalidPurposeContext { .. } => {
            "it is meant for another purpose"
        }
        CertificateError::UnhandledCriticalExtension => {
            "it has a restriction that this system does not know"
        }
        CertificateError::Other(other) => match other.0.downcast_ref() {
            Some(webpki::Error::CaUsedAsEndEntity) => "it belongs to an authority, not to a server",
            Some(webpki::Error::EndEntityUsedAsCa | webpki::Error::PathLenConstraintViolated) => {
                "its issuer may not issue certificates"
            }
            Some(webpki::Error::NameConstraintViolation) => {
                "its issuer may not vouch for this name"
            }
            Some(reason) => return format!("this system refuses it ({reason})"),
            None => {
                return format!(
                    "this system refuses it ({})",
                    one_line(&other.0.to_string())
                );
            }
        },
        other => return format!("this system refuses it ({})", one_line(&other.to_string())),
    };
    known.to_owned()
}

/// Asks the system whether it trusts the certificates.
fn system_trust(
    chain: &[Certificate],
    name: &ServerName<'_>,
    provider: &Arc<CryptoProvider>,
    now: u64,
) -> Result<Trust, String> {
    let list: Vec<_> = chain
        .iter()
        .map(|c| CertificateDer::from(c.der()))
        .collect();
    let [end, others @ ..] = &list[..] else {
        return Ok(Trust::Unknown);
    };
    let verifier = rustls_platform_verifier::Verifier::new(provider.clone())
        .map_err(|_| "The authorities that this system trusts cannot be read.".to_owned())?;
    let now = UnixTime::since_unix_epoch(Duration::from_secs(now));
    Ok(
        match verifier.verify_server_cert(end, others, name, &[], now) {
            Ok(_) => Trust::Trusted,
            Err(TlsError::InvalidCertificate(error)) => match error {
                // The name is compared separately, after everything else.
                CertificateError::NotValidForName
                | CertificateError::NotValidForNameContext { .. } => Trust::Trusted,
                CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
                    Trust::Expired
                }
                CertificateError::UnknownIssuer => Trust::Unknown,
                CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                    Trust::Refused("it is not valid yet".to_owned())
                }
                CertificateError::Revoked => Trust::Revoked("it was revoked".to_owned()),
                // Not a fault of the certificate: macOS does not know these keys yet.
                CertificateError::Other(_)
                    if cfg!(target_os = "macos")
                        && let Some(new) =
                            chain.iter().find(|c| c.algorithm.starts_with("ML-DSA")) =>
                {
                    return Err(format!(
                        "This system cannot check certificates with {} keys, so nobody vouches \
                         for this one. If you know its authority, name it with `--ca`.",
                        new.algorithm
                    ));
                }
                other => Trust::Refused(explain_refused(&other)),
            },
            Err(error) => Trust::Refused(error.to_string()),
        },
    )
}

fn is_for(certificate: &Certificate, name: &ServerName<'_>) -> bool {
    let der = CertificateDer::from(certificate.der());
    webpki::EndEntityCert::try_from(&der)
        .is_ok_and(|end| end.verify_is_valid_for_subject_name(name).is_ok())
}

fn days(count: u64) -> String {
    match count {
        1 => "1 day".to_owned(),
        count => format!("{count} days"),
    }
}

/// Describes why nobody vouches for the certificate.
fn explain_unknown(chain: &[Certificate], end: &Certificate) -> String {
    if end.is_self_issued {
        return "The certificate was signed by the server itself, so anyone could have made it."
            .to_owned();
    }
    let has_issuer = chain.iter().skip(1).any(|c| c.subject == end.issuer);
    if has_issuer {
        "The certificate comes from an authority that is not trusted here.".to_owned()
    } else {
        format!(
            "The certificate comes from {}, which is not trusted here. If that is an \
             intermediate authority, the server forgets to send its certificate.",
            end.issuer
        )
    }
}

/// Finds everything that is wrong with the certificates. Returns also whether
/// they are trusted for this server.
fn judge(
    chain: &[Certificate],
    end: &Certificate,
    name: &ServerName<'_>,
    trust: Result<Trust, String>,
    options: &Options<'_>,
) -> (bool, Vec<String>) {
    let mut problems = Vec::new();
    let now = options.now;
    if now > end.not_after {
        let since = days((now - end.not_after) / DAY);
        problems.push(format!("The certificate expired {since} ago."));
    } else if now < end.not_before {
        problems.push("The certificate is not valid yet.".to_owned());
    } else if (end.not_after - now) / DAY < options.warn_days.into() {
        let left = days((end.not_after - now) / DAY);
        problems.push(format!("The certificate expires in {left}."));
    }
    let is_named = is_for(end, name);
    if !is_named {
        let names = match &end.hosts[..] {
            [] => "It names no server.".to_owned(),
            hosts => format!("It is for {}.", hosts.join(", ")),
        };
        let wanted = name.to_str();
        problems.push(format!("The certificate is not for {wanted}. {names}"));
    }
    let is_trusted = trust == Ok(Trust::Trusted);
    match trust {
        Ok(Trust::Unknown) => problems.push(explain_unknown(chain, end)),
        Ok(Trust::Expired) if end.is_valid_at(now) => {
            problems.push("The certificate of an authority above it has expired.".to_owned());
        }
        // The dates were compared above.
        Ok(Trust::Refused(_)) if now < end.not_before => {}
        Ok(Trust::Trusted | Trust::Expired) => {}
        Ok(Trust::Revoked(reason) | Trust::Refused(reason)) => {
            problems.push(format!("The certificate must not be used: {reason}."));
        }
        Err(reason) => problems.push(reason),
    }
    if let Some(bits) = end.algorithm.strip_prefix("RSA ")
        && bits.parse::<u32>().is_ok_and(|bits| bits < 2048)
    {
        problems.push(format!("The key of the server is too short ({bits} bits)."));
    }
    (is_trusted && is_named && end.is_valid_at(now), problems)
}

/// Connects to a server. Returns the connection, which is closed already, and
/// the certificates that the server sent.
fn shake_hands(
    target: &Target,
    name: &ServerName<'static>,
    provider: &Arc<CryptoProvider>,
) -> Result<(ClientConnection, Vec<Certificate>), CheckError> {
    let address = target.to_string();
    let mut stream = connect(target).map_err(|reason| CheckError::Connect {
        address: address.clone(),
        reason,
    })?;
    start_tls(&mut stream, target.start).map_err(|error| CheckError::NoStartTls {
        address: address.clone(),
        reason: error.to_string(),
    })?;
    let recorder = Arc::new(Recorder {
        provider: provider.clone(),
        chain: Mutex::default(),
    });
    let failed = |error: TlsError| CheckError::Handshake {
        address: address.clone(),
        reason: error.to_string(),
    };
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(failed)?
        .dangerous()
        .with_custom_certificate_verifier(recorder.clone())
        .with_no_client_auth();
    let mut connection = ClientConnection::new(Arc::new(config), name.clone()).map_err(failed)?;
    while connection.is_handshaking() {
        connection
            .complete_io(&mut stream)
            .map_err(|error| explain(address.clone(), &error))?;
    }
    connection.send_close_notify();
    // The answer is complete, so it does not matter whether this arrives.
    let _ = connection.write_tls(&mut stream);

    let chain = recorder
        .chain
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let chain: Result<Vec<_>, _> = chain.iter().map(|der| Certificate::from_der(der)).collect();
    let chain = chain.map_err(|error| CheckError::Handshake {
        address: address.clone(),
        reason: error.to_string(),
    })?;
    Ok((connection, chain))
}

/// Changes the answer of this system, which does not know whom the user does not
/// trust. If that cannot be found out, nobody counts as trusted.
fn without_distrusted(
    answer: Trust,
    end: &Certificate,
    chain: &[Certificate],
    trusted: &Trusted,
    now: u64,
) -> Trust {
    if answer != Trust::Trusted || trusted.distrusted.is_empty() {
        return answer;
    }
    // The chain of a server ends below the root.
    let others = [chain, &trusted.distrusted].concat();
    let mut case = Case::new(end, &others, trusted, Purpose::Server, Weak::NONE);
    match case.relies_on_distrusted(now) {
        // This system may trust others that are not known here.
        Ok(false) => answer,
        Ok(true) => Trust::Unknown,
        Err(TooMany) => Trust::Refused(TOO_MANY.to_owned()),
    }
}

/// Combines the answers for the authorities of the user and for those of the system. One
/// of them is enough to trust a server.
fn either(user: Trust, system: Result<Trust, String>) -> Result<Trust, String> {
    match (user, system) {
        // The system may know of a revocation that we do not.
        (_, Ok(Trust::Revoked(reason))) => Ok(Trust::Revoked(reason)),
        (Trust::Trusted, _) | (_, Ok(Trust::Trusted)) => Ok(Trust::Trusted),
        (Trust::Unknown, system) => system,
        // The user trusts an authority above it that the system does not know.
        (user, Ok(Trust::Unknown) | Err(_)) => Ok(user),
        (_, system) => system,
    }
}

/// Asks whoever the user wants to rely on about the certificates. The last value is
/// the name of an authority that only the user trusts, if the answer depends on it.
fn ask_trust(
    chain: &[Certificate],
    end: &Certificate,
    name: &ServerName<'_>,
    provider: &Arc<CryptoProvider>,
    options: &Options<'_>,
) -> (Result<Trust, String>, Revocation, Option<String>) {
    let (trusted, now) = (options.trusted, options.now);
    let mut own = trusted.clone();
    if options.system {
        // They are known, but the system answers for them.
        own.issuers.append(&mut own.system);
    }
    let mut case = Case::new(end, chain, &own, Purpose::Server, Weak::NONE);
    let revocation = case.judge(now).revocation;
    let user = case.follow(now);
    if !options.system {
        return (Ok(apply(&revocation, user.trust)), revocation, None);
    }
    let system = system_trust(chain, name, provider, now)
        .map(|trust| without_distrusted(trust, end, chain, trusted, now));
    let only_user = match (&user.trust, &system) {
        (Trust::Trusted, Ok(Trust::Trusted | Trust::Revoked(_)) | Err(_)) => None,
        (Trust::Trusted, _) => user.voucher.map(|voucher| voucher.name),
        _ => None,
    };
    let trust = either(user.trust, system);
    // Being revoked counts even if the system could not be asked.
    let trust = match (&revocation, trust) {
        (Revocation::Revoked(reason), Err(_)) => Ok(Trust::Revoked(reason.clone())),
        (revocation, trust) => trust.map(|trust| apply(revocation, trust)),
    };
    (trust, revocation, only_user)
}

/// Connects to a server and describes what it finds.
///
/// # Errors
/// Fails when there is no encrypted connection at all. Everything that is
/// wrong with the certificate is in the report instead.
pub fn check(target: &Target, options: &Options<'_>) -> Result<Report, CheckError> {
    let address = target.to_string();
    let name = ServerName::try_from(target.host.clone())
        .map_err(|_| CheckError::Address(target.host.clone()))?;
    let provider = new_provider();
    let (connection, chain) = shake_hands(target, &name, &provider)?;
    let Some(end) = chain.first() else {
        return Err(CheckError::Handshake {
            address,
            reason: TlsError::NoCertificatesPresented.to_string(),
        });
    };
    let (trust, revocation, only_user) = ask_trust(&chain, end, &name, &provider, options);
    let (is_trusted, problems) = judge(&chain, end, &name, trust, options);

    let version = connection.protocol_version();
    let group = connection.negotiated_key_exchange_group();
    let key_exchange = group.map_or_else(|| "unknown".to_owned(), |g| format!("{:?}", g.name()));
    let strength = match key_exchange.find("MLKEM") {
        Some(0) => Strength::PostQuantum,
        // Together with a classical one.
        Some(_) => Strength::Hybrid,
        None => Strength::Classical,
    };
    let mut notes = Vec::new();
    if let Some(authority) = only_user.filter(|_| is_trusted) {
        let authority = one_line(&authority);
        notes.push(format!(
            "You trust {authority}, but this system does not. Browsers and other programs may \
             refuse the server."
        ));
    }
    if !strength.is_quantum_safe() {
        notes.push(
            "The key exchange is not post-quantum. Someone who records connections now could \
             read them with a future quantum computer."
                .to_owned(),
        );
    }
    if version == Some(rustls::ProtocolVersion::TLSv1_2) {
        notes.push("The server does not offer TLS 1.3.".to_owned());
    }
    let seconds_left = i64::try_from(end.not_after).unwrap_or(i64::MAX)
        - i64::try_from(options.now).unwrap_or(i64::MAX);
    Ok(Report {
        address,
        protocol: match version {
            Some(rustls::ProtocolVersion::TLSv1_3) => "TLS 1.3".to_owned(),
            Some(rustls::ProtocolVersion::TLSv1_2) => "TLS 1.2".to_owned(),
            _ => "unknown".to_owned(),
        },
        cipher: connection.negotiated_cipher_suite().map_or_else(
            || "unknown".to_owned(),
            |suite| format!("{:?}", suite.suite()).replace("TLS13_", "TLS_"),
        ),
        key_exchange,
        strength,
        days_left: seconds_left.div_euclid(i64::try_from(DAY).unwrap_or(1)),
        is_trusted,
        revocation,
        problems,
        notes,
        chain: chain.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, GeneralSubtree, IsCa,
        Issuer, KeyPair, KeyUsagePurpose, NameConstraints, SanType,
    };

    #[test]
    fn addresses_are_understood_as_people_write_them() {
        for (text, expected) in [
            ("example.org", "example.org:443"),
            ("example.org:8443", "example.org:8443"),
            ("https://example.org/path?x=1:2", "example.org:443"),
            ("192.0.2.1:25", "192.0.2.1:25"),
            ("[2001:db8::1]:25", "[2001:db8::1]:25"),
            ("2001:db8::1", "[2001:db8::1]:443"),
        ] {
            assert_eq!(text.parse::<Target>().unwrap().to_string(), expected);
        }
        let mut mail: Target = "example.org".parse().unwrap();
        mail.start = Start::Imap;
        assert_eq!(mail.to_string(), "example.org:143");
        for text in ["", "a b", "example.org:0", "example.org:x", "[::1", "-x y"] {
            assert!(text.parse::<Target>().is_err(), "{text}");
        }
    }

    fn params(name: &str, is_ca: bool) -> CertificateParams {
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, name);
        if is_ca {
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        }
        params
    }

    fn issue(params: &CertificateParams, issuer: (&str, &KeyPair)) -> Certificate {
        let key = KeyPair::generate().unwrap();
        issue_for(params, &key, issuer)
    }

    fn issue_for(
        params: &CertificateParams,
        key: &KeyPair,
        (name, by): (&str, &KeyPair),
    ) -> Certificate {
        let own = self::params(name, true);
        let signed = params.signed_by(key, &Issuer::from_params(&own, by));
        Certificate::from_der(signed.unwrap().der()).unwrap()
    }

    #[test]
    fn revocation_known_to_the_system_counts_for_trusted_authorities_too() {
        let revoked = || Trust::Revoked("it was revoked".to_owned());
        assert_eq!(either(Trust::Trusted, Ok(revoked())), Ok(revoked()));
        // The system need not know a private authority, or accept what it issues.
        for system in [Ok(Trust::Unknown), Ok(Trust::Refused(String::new()))] {
            assert_eq!(either(Trust::Trusted, system), Ok(Trust::Trusted));
        }
        let failed = Err("cannot ask".to_owned());
        assert_eq!(either(Trust::Trusted, failed), Ok(Trust::Trusted));
    }

    #[test]
    fn nothing_hides_that_a_server_relies_on_somebody_distrusted() {
        let [root, middle, stranger] = [(); 3].map(|()| KeyPair::generate().unwrap());
        let top = issue_for(&params("Root", true), &root, ("Root", &root));
        let between = issue_for(&params("Middle", true), &middle, ("Root", &root));
        let mut lists_only = params("Middle", true);
        lists_only.key_usages = vec![KeyUsagePurpose::CrlSign];
        let lists_only = issue_for(&lists_only, &middle, ("Root", &root));
        let mut server = params("Server", false);
        let host = |number| SanType::DnsName(format!("w{number}.example.org").try_into().unwrap());
        server.subject_alt_names = (0..30).map(host).collect();
        let server = issue(&server, ("Middle", &middle));
        // Nobody signed these for the authority whose name they have.
        let namesake = || issue(&params("Middle", true), ("Stranger", &stranger));
        let mut limited = params("Middle", true);
        limited.name_constraints = Some(NameConstraints {
            permitted_subtrees: vec![GeneralSubtree::DnsName("a".to_owned()); 10_000],
            excluded_subtrees: Vec::new(),
        });
        let limited = issue(&limited, ("Stranger", &stranger));
        let answer = |others: &[Certificate], trusted: &Trusted| {
            let chain = [std::slice::from_ref(&server), others].concat();
            let now = crate::issue::now();
            without_distrusted(Trust::Trusted, &server, &chain, trusted, now)
        };

        let mut trusted = Trusted {
            system: vec![top.clone()],
            ..Trusted::default()
        };
        assert_eq!(
            answer(std::slice::from_ref(&between), &trusted),
            Trust::Trusted
        );
        trusted.distrusted = vec![top.clone()];
        // `webpki` accepts the last one, but we do not.
        for others in [
            vec![between.clone()],
            vec![between.clone(), top],
            vec![limited, between.clone()],
            vec![lists_only],
        ] {
            assert_eq!(answer(&others, &trusted), Trust::Unknown);
        }
        for count in [90, 97, 98, 99, 100, 150] {
            let mut others: Vec<_> = (0..count).map(|_| namesake()).collect();
            others.push(between.clone());
            assert_ne!(answer(&others, &trusted), Trust::Trusted, "{count}");
        }
        // Distrusting somebody else changes nothing, whether we know the root or not.
        trusted.distrusted = vec![namesake()];
        assert_eq!(
            answer(std::slice::from_ref(&between), &trusted),
            Trust::Trusted
        );
        trusted.system = Vec::new();
        assert_eq!(answer(&[between], &trusted), Trust::Trusted);
    }
}
