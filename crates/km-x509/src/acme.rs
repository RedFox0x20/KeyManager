//! Certificates from public authorities such as Let's Encrypt, through the ACME
//! protocol (RFC 8555).
//!
//! Nothing here contacts a server unless the user asked for it and knows the
//! name of the server, see [`Server::host`].

mod answer;

use crate::ca::{CertError, generate_key};
use crate::inspect::{self, CertificateInfo};
use crate::issue::{belongs, chain_without_root, plain_request, to_pem};
use crate::name::Name;
use crate::store::{PrivatePart, Store, StoreError};
use crate::text::one_line;
use answer::{Answer, Published};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Error as AcmeProblem,
    Identifier, NewAccount, NewOrder, Order, OrderStatus, RetryPolicy,
};
use km_core::algorithm::{CertAlgorithm, Strength};
use km_core::stored::{self, StoredError};
use km_platform::fs::{Existing, WriteError, create_private_dir, write_private};
use km_platform::http::{self, HttpError, Transport};
use rcgen::KeyPair;
use secrecy::{ExposeSecret, SecretString};
use serde::de::Error as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use zeroize::Zeroizing;

const ORDER: &str = "acme.json";
/// Highest version of that file that this program knows.
const ORDER_VERSION: u32 = 1;
/// Highest version of the file with an account that this program knows.
const ACCOUNT_VERSION: u32 = 1;
/// What a server says that has lost an account.
const LOST_ACCOUNT: &str = "urn:ietf:params:acme:error:accountDoesNotExist";
const DIRECTORY_LIMIT: u64 = 1 << 20;

/// How long to wait for a server. The library waits forever.
#[derive(Clone, Copy)]
struct Limits {
    /// For one answer.
    answer: Duration,
    /// For one step of an order, such as the decision of the authority, or until a
    /// server that was gone is back.
    step: Duration,
    /// Before asking again after a failure.
    pause: Duration,
}

const LIMITS: Limits = Limits {
    answer: Duration::from_mins(1),
    step: Duration::from_mins(3),
    pause: Duration::from_secs(2),
};

/// Why these certificates are not post-quantum.
pub const NOT_POST_QUANTUM: &str =
    "Public authorities do not issue post-quantum certificates yet, so the key is ECDSA.";

/// The algorithms for a key, the usual one first. Authorities such as NIST want curves below
/// 384 bits replaced sooner.
pub const ALGORITHMS: [CertAlgorithm; 2] = [CertAlgorithm::EcdsaP384, CertAlgorithm::EcdsaP256];

/// A certificate could not be ordered.
#[derive(Debug, thiserror::Error)]
pub enum AcmeError {
    /// The server refused.
    #[error("{0}")]
    Server(String),
    /// The server could not be reached, or did not finish in time.
    #[error("{0}")]
    Unreachable(String),
    /// The server's description could not be loaded.
    #[error(transparent)]
    Http(#[from] HttpError),
    /// The address is not usable.
    #[error("the address of an ACME server starts with https://")]
    Address,
    /// The user has no account at this server yet.
    #[error("you have no account at {0}; accept its terms of service first")]
    NoAccount(String),
    /// The authority could not confirm that the names are ours.
    #[error("the authority could not confirm {name}: {reason}")]
    NotConfirmed {
        /// The name.
        name: String,
        /// The answer of the authority.
        reason: String,
    },
    /// The method does not work for this name.
    #[error("{0}")]
    Method(String),
    /// The user stopped the order, or did not change the DNS records.
    #[error("cancelled")]
    Cancelled,
    /// The hook program failed.
    #[error("the DNS program failed: {0}")]
    Hook(String),
    /// The answer cannot be put where the authority looks for it.
    #[error("{0}")]
    Publish(String),
    /// Post-quantum keys are refused.
    #[error("{NOT_POST_QUANTUM} Choose ecdsa-p384 or ecdsa-p256.")]
    Algorithm,
    /// The certificate is here, but the notes about its order are not.
    #[error(
        "the certificate was issued and is stored as `{name}`, but how to renew it could not be \
         stored: {source}. Order it again under another name before it expires"
    )]
    NotRenewable {
        /// Name of the certificate.
        name: String,
        /// The underlying error.
        source: CertError,
    },
    /// The certificate is there, but not under the name that was asked for.
    #[error(
        "the certificate was issued, but could not be stored as `{name}`: {source}. It is stored \
         as `{kept}` instead"
    )]
    KeptElsewhere {
        /// The name that was asked for.
        name: String,
        /// The name that it has now.
        kept: String,
        /// The underlying error.
        source: Box<AcmeError>,
    },
    /// It was not ordered here.
    #[error("`{0}` was not ordered from an ACME server")]
    NotOrdered(String),
    /// The server sent something else than what was ordered.
    #[error("the authority sent a certificate that does not fit the order")]
    WrongCertificate,
    /// The certificate could not be built or stored.
    #[error(transparent)]
    Cert(#[from] CertError),
    /// The account could not be stored.
    #[error(transparent)]
    Write(#[from] WriteError),
    /// A file could not be read, or the system refused something.
    #[error("cannot access {path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        source: std::io::Error,
    },
    /// The account file is damaged.
    #[error(
        "cannot read your account at the authority: {0}. Order a new certificate there to create \
         another account"
    )]
    Account(serde_json::Error),
    /// The account file has contents that this program does not know.
    #[error("your account at {0} was stored by a newer version of this program")]
    NewerAccount(String),
    /// The connections could not be prepared.
    #[error("cannot start the network connections: {0}")]
    Runtime(std::io::Error),
}

impl From<StoreError> for AcmeError {
    fn from(error: StoreError) -> Self {
        Self::Cert(error.into())
    }
}

impl From<AcmeProblem> for AcmeError {
    fn from(error: AcmeProblem) -> Self {
        // The interesting part, such as a refused connection, is often inside.
        let mut text = error.to_string();
        let mut source = std::error::Error::source(&error);
        if let AcmeProblem::Other(inner) = &error {
            text = inner.to_string();
            source = inner.source();
        }
        while let Some(inner) = source {
            let inner_text = inner.to_string();
            if !text.contains(&inner_text) {
                let _ = write!(text, ": {inner_text}");
            }
            source = inner.source();
        }
        let text = one_line(&text);
        match error {
            AcmeProblem::Hyper(_) | AcmeProblem::Other(_) | AcmeProblem::Timeout(_) => {
                Self::Unreachable(text)
            }
            _ => Self::Server(text),
        }
    }
}

/// An authority that speaks ACME.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Server {
    /// Address of its directory.
    pub url: String,
    /// Root certificate (PEM) of a private server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
}

impl Server {
    /// Let's Encrypt for tests. Browsers do not trust its certificates.
    #[must_use]
    pub fn staging() -> Self {
        Self::public("https://acme-staging-v02.api.letsencrypt.org/directory")
    }

    /// Let's Encrypt, with certificates that browsers trust.
    #[must_use]
    pub fn production() -> Self {
        Self::public("https://acme-v02.api.letsencrypt.org/directory")
    }

    fn public(url: &str) -> Self {
        Self {
            url: url.to_owned(),
            root: None,
        }
    }

    /// Uses another server. `root` is its root certificate (PEM), if the system
    /// does not know it.
    ///
    /// # Errors
    /// Fails when the address is not encrypted or the root cannot be read.
    pub fn custom(url: &str, root: Option<String>) -> Result<Self, AcmeError> {
        let server = Self {
            url: url.trim().to_owned(),
            root,
        };
        let plain = server.url.bytes().all(|b| b.is_ascii_graphic());
        if !plain || server.host().is_empty() {
            return Err(AcmeError::Address);
        }
        if let Some(root) = &server.root {
            inspect::read_certificates(root.as_bytes())?;
        }
        Ok(server)
    }

    /// Name of the computer that will be contacted, or nothing if the address is
    /// unusable.
    #[must_use]
    pub fn host(&self) -> &str {
        let rest = self.url.strip_prefix("https://").unwrap_or_default();
        let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
        // An address such as https://known.org@other.org leads to other.org.
        host.rsplit('@').next().unwrap_or_default()
    }

    /// The name of the computer, with a word about well-known ones.
    #[must_use]
    pub fn description(&self) -> String {
        let host = self.host();
        if *self == Self::staging() {
            format!("{host} (Let's Encrypt staging, for tests only)")
        } else if *self == Self::production() {
            format!("{host} (Let's Encrypt)")
        } else {
            host.to_owned()
        }
    }
}

/// How to prove that the names are ours.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Method {
    /// Answer the authority ourselves for a moment (HTTP-01).
    Listen {
        /// The authority always asks at port 80, so another port needs a
        /// forwarding.
        port: u16,
        /// Address to listen at. All of them without it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        address: Option<IpAddr>,
    },
    /// Put the answer into the directory of a web server (HTTP-01).
    Webroot {
        /// The directory that it publishes.
        directory: PathBuf,
    },
    /// Let the user change the DNS records (DNS-01).
    DnsManual,
    /// Let a program change the DNS records (DNS-01). It is started as
    /// `PROGRAM ARGUMENTS add NAME VALUE`, and later with `remove`.
    DnsHook {
        /// The program and its first arguments.
        command: Vec<String>,
        /// Seconds until all name servers know the records.
        wait: u64,
    },
}

impl Method {
    const fn is_dns(&self) -> bool {
        matches!(self, Self::DnsManual | Self::DnsHook { .. })
    }

    const fn challenge(&self) -> ChallengeType {
        if self.is_dns() {
            ChallengeType::Dns01
        } else {
            ChallengeType::Http01
        }
    }
}

/// A DNS record that proves the control over a name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DnsRecord {
    /// Name of the record.
    pub name: String,
    /// Text of the TXT record.
    pub value: String,
}

/// Everything needed to order the same certificate again. Holds no secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// The authority.
    pub server: Server,
    /// Host names and addresses.
    pub names: Vec<Name>,
    /// Kind of the key.
    pub algorithm: CertAlgorithm,
    /// How to prove that the names are ours.
    pub method: Method,
}

impl Settings {
    /// Reads the settings beside a certificate, if it was ordered.
    ///
    /// # Errors
    /// Fails when they are damaged or come from a newer program.
    pub fn load(store: &Store, name: &str) -> Result<Option<Self>, CertError> {
        let Some(text) = store.read(name, ORDER)? else {
            return Ok(None);
        };
        let settings = stored::read(text.as_bytes(), stored::VERSION, ORDER_VERSION);
        settings.map(Some).map_err(|error| {
            let error = match error {
                StoredError::Damaged(error) => error,
                StoredError::TooNew => serde_json::Error::custom(error),
            };
            CertError::Record(ORDER, error)
        })
    }

    fn save(&self, store: &Store, name: &str) -> Result<(), CertError> {
        let text = stored::write(self, ORDER_VERSION).map_err(|e| CertError::Record(ORDER, e))?;
        Ok(store.write(name, ORDER, &text)?)
    }

    /// Finds mistakes before anyone is contacted.
    ///
    /// # Errors
    /// Fails when a name cannot be proven in this way, or the key would be
    /// refused.
    pub fn check(&self) -> Result<(), AcmeError> {
        if self.algorithm.strength() != Strength::Classical {
            return Err(AcmeError::Algorithm);
        }
        if self.names.is_empty() {
            return Err(AcmeError::Method("enter at least one host name".to_owned()));
        }
        for name in &self.names {
            let problem = match name {
                Name::Email(_) => "is an email address, not a host name",
                Name::Ip(_) if self.method.is_dns() => "has no DNS records; use HTTP for it",
                Name::Dns(_) if name.is_wildcard() && !self.method.is_dns() => {
                    "stands for many names, which only DNS records can prove"
                }
                _ => continue,
            };
            return Err(AcmeError::Method(format!("{name} {problem}")));
        }
        match &self.method {
            Method::Webroot { directory } if !directory.is_dir() => {
                let text = format!("the directory {} does not exist", directory.display());
                Err(AcmeError::Method(text))
            }
            Method::DnsHook { command, .. } => check_program(command.first()),
            _ => Ok(()),
        }
    }
}

/// Finds mistakes in the program that changes the DNS records.
fn check_program(program: Option<&String>) -> Result<(), AcmeError> {
    let Some(program) = program.filter(|p| !p.is_empty() && !p.starts_with('-')) else {
        let text = "enter the program that changes the DNS records";
        return Err(AcmeError::Method(text.to_owned()));
    };
    if depends_on_place(program) {
        let text = "enter the full path of the program that changes the DNS records";
        return Err(AcmeError::Method(text.to_owned()));
    }
    let path = Path::new(program);
    if path.is_absolute() && !path.is_file() {
        let text = format!("the program {program} does not exist");
        return Err(AcmeError::Method(text));
    }
    Ok(())
}

/// Whether a program is found only from the current directory, which is another
/// one when a timer renews the certificate. A plain name is searched for in the
/// usual directories.
#[must_use]
pub fn depends_on_place(program: &str) -> bool {
    let path = Path::new(program);
    path.is_relative() && path.components().count() > 1
}

/// Whether a certificate should be renewed: less than a third of its lifetime is
/// left.
#[must_use]
pub const fn is_due(info: &CertificateInfo, now: u64) -> bool {
    let lifetime = info.not_after.saturating_sub(info.not_before);
    info.not_after.saturating_sub(now) < lifetime.div_ceil(3)
}

/// Follows an order, and helps where a person is needed.
pub trait Observer {
    /// Tells what happens now.
    fn note(&mut self, text: &str);

    /// Shows DNS records that the user has to add, and waits until they are
    /// there. Returns `false` to give up.
    fn add_records(&mut self, records: &[DnsRecord]) -> bool;
}

/// What is stored about an account.
#[derive(Serialize)]
struct AccountFile {
    version: u32,
    /// Where the authority can reach the user, as it was told.
    #[serde(skip_serializing_if = "Option::is_none")]
    contact: Option<String>,
    #[serde(flatten)]
    credentials: AccountCredentials,
}

/// Stops an order that runs in another thread.
#[derive(Debug, Clone, Default)]
pub struct Stop(Arc<Notify>);

impl Stop {
    /// Ends the order at the next moment at which it waits for the server.
    pub fn stop(&self) {
        // Remembered if the order does not wait for this yet.
        self.0.notify_one();
    }

    /// Does something unless the user stops it.
    async fn unless_stopped<T>(
        &self,
        work: impl Future<Output = Result<T, AcmeError>>,
    ) -> Result<T, AcmeError> {
        tokio::select! {
            biased;
            () = self.0.notified() => Err(AcmeError::Cancelled),
            result = work => result,
        }
    }
}

/// Orders certificates, and keeps the accounts for that.
pub struct Client {
    accounts: PathBuf,
    store: Store,
    limits: Limits,
    stop: Stop,
}

fn runtime() -> Result<tokio::runtime::Runtime, AcmeError> {
    // The library uses the default, which is missing if several are built in.
    // An error only means that there is one already.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    // One thread keeps the connections going while hooks or the user are busy.
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .map_err(AcmeError::Runtime)
}

impl Client {
    /// Keeps the accounts in the directory `accounts`.
    pub fn new(accounts: impl Into<PathBuf>, store: Store) -> Self {
        Self {
            accounts: accounts.into(),
            store,
            limits: LIMITS,
            stop: Stop::default(),
        }
    }

    /// Lets `stop` end the orders of this client. What was published for one is removed
    /// again, and the order fails with [`AcmeError::Cancelled`].
    #[must_use]
    pub fn stopped_by(mut self, stop: Stop) -> Self {
        self.stop = stop;
        self
    }

    /// Directory of the account at a server.
    fn account_directory(&self, server: &Server) -> PathBuf {
        let digest = Sha256::digest(server.url.as_bytes());
        let mut name = String::new();
        for byte in &digest[..8] {
            let _ = write!(name, "{byte:02x}");
        }
        self.accounts.join(name)
    }

    fn account_file(&self, server: &Server) -> PathBuf {
        self.account_directory(server).join("account.json")
    }

    /// Whether there is an account at this server already. One that is damaged does not
    /// count, so that the user can create another one.
    #[must_use]
    pub fn has_account(&self, server: &Server) -> bool {
        !matches!(
            self.credentials(server),
            Err(AcmeError::NoAccount(_) | AcmeError::Account(_))
        )
    }

    /// Asks a server for the address of its terms of service.
    ///
    /// # Errors
    /// Fails when the server cannot be reached.
    pub fn terms(&self, server: &Server) -> Result<Option<String>, AcmeError> {
        #[derive(Default, Deserialize)]
        #[serde(rename_all = "camelCase", default)]
        struct Meta {
            terms_of_service: Option<String>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Directory {
            #[serde(rename = "newOrder")]
            _new_order: String,
            #[serde(default)]
            meta: Meta,
        }
        let text = match &server.root {
            Some(root) => http::get_with_root(&server.url, root, DIRECTORY_LIMIT)?,
            None => http::get(&server.url, Transport::Encrypted, DIRECTORY_LIMIT)?,
        };
        let directory: Directory = serde_json::from_slice(&text)
            .map_err(|_| AcmeError::Server(format!("{} is not an ACME server", server.host())))?;
        Ok(directory.meta.terms_of_service)
    }

    fn builder(&self, server: &Server) -> Result<instant_acme::AccountBuilder, AcmeError> {
        let Some(root) = &server.root else {
            return Ok(Account::builder()?);
        };
        let directory = self.account_directory(server);
        prepare(&directory)?;
        let file = directory.join("root.pem");
        write_private(&file, root.as_bytes(), Existing::Replace)?;
        Ok(Account::builder_with_root(file)?)
    }

    /// Creates an account at a server. Call it only when the user has accepted
    /// the terms of service. `contact` is an email address, or empty.
    ///
    /// # Errors
    /// Fails when the server refuses or cannot be reached.
    pub fn accept_terms(&self, server: &Server, contact: &str) -> Result<(), AcmeError> {
        let contact = match contact.trim() {
            "" => None,
            address => match address.parse() {
                Ok(Name::Email(address)) => Some(format!("mailto:{address}")),
                _ => {
                    return Err(AcmeError::Method(format!(
                        "`{address}` is no email address"
                    )));
                }
            },
        };
        if let Err(error @ AcmeError::NewerAccount(_)) = self.credentials(server) {
            return Err(error);
        }
        runtime()?.block_on(self.create_account(server, contact))?;
        Ok(())
    }

    /// Creates an account and stores it, instead of an earlier one.
    async fn create_account(
        &self,
        server: &Server,
        contact: Option<String>,
    ) -> Result<Account, AcmeError> {
        let addresses: Vec<_> = contact.as_deref().into_iter().collect();
        let account = NewAccount {
            contact: &addresses,
            terms_of_service_agreed: true,
            only_return_existing: false,
        };
        let create = self
            .builder(server)?
            .create(&account, server.url.clone(), None);
        let (account, credentials) = self.limits.answer(create).await?;
        let file = AccountFile {
            version: ACCOUNT_VERSION,
            contact,
            credentials,
        };
        let text = Zeroizing::new(serde_json::to_vec(&file).map_err(AcmeError::Account)?);
        prepare(&self.account_directory(server))?;
        write_private(&self.account_file(server), &text, Existing::Replace)?;
        Ok(account)
    }

    fn credentials(&self, server: &Server) -> Result<AccountFile, AcmeError> {
        #[derive(Deserialize)]
        struct Header {
            version: Option<u32>,
            contact: Option<String>,
        }
        let file = self.account_file(server);
        let text = match std::fs::read(&file) {
            Ok(text) => Zeroizing::new(text),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(AcmeError::NoAccount(server.host().to_owned()));
            }
            Err(source) => return Err(AcmeError::Io { path: file, source }),
        };
        // Read apart, so that there is no other copy of the key.
        let header: Header = serde_json::from_slice(&text).map_err(AcmeError::Account)?;
        // The first release wrote no number.
        let version = header.version.unwrap_or(1);
        if version > ACCOUNT_VERSION {
            return Err(AcmeError::NewerAccount(server.host().to_owned()));
        }
        Ok(AccountFile {
            version,
            contact: header.contact,
            credentials: serde_json::from_slice(&text).map_err(AcmeError::Account)?,
        })
    }

    /// Starts an order. If the server has lost the account, as test servers do from
    /// time to time, it gets a new one with the same address. The user has accepted
    /// the terms for the old one.
    async fn start_order(
        &self,
        settings: &Settings,
        observer: &mut dyn Observer,
    ) -> Result<Order, AcmeError> {
        let identifiers: Vec<_> = settings
            .names
            .iter()
            .filter_map(|name| match name {
                Name::Dns(name) => Some(Identifier::Dns(name.clone())),
                Name::Ip(address) => Some(Identifier::Ip(*address)),
                Name::Email(_) => None,
            })
            .collect();
        let new_order = NewOrder::new(&identifiers);
        let server = &settings.server;
        let AccountFile {
            contact,
            credentials,
            ..
        } = self.credentials(server)?;
        let account = self.builder(server)?.from_credentials(credentials);
        let account = self.limits.answer(account).await?;
        match self.limits.answer(account.new_order(&new_order)).await {
            Err(AcmeProblem::Api(problem)) if problem.r#type.as_deref() == Some(LOST_ACCOUNT) => {}
            result => return Ok(result?),
        }
        observer.note("The authority does not know your account any more. It gets a new one.");
        let account = self.create_account(server, contact).await?;
        Ok(self.limits.answer(account.new_order(&new_order)).await?)
    }

    /// Orders a new certificate and stores it as `name`.
    ///
    /// # Errors
    /// Fails when the name is taken, there is no account, or the authority does
    /// not accept the proof.
    pub fn obtain(
        &self,
        name: &str,
        settings: &Settings,
        passphrase: Option<&SecretString>,
        observer: &mut dyn Observer,
    ) -> Result<(), AcmeError> {
        self.store.check_free(name)?;
        // Authorities limit how many certificates they issue, so what would
        // keep us from storing one has to show up before the order.
        if passphrase.is_some_and(|passphrase| passphrase.expose_secret().is_empty()) {
            return Err(StoreError::EmptyPassphrase.into());
        }
        drop(self.store.lock()?);
        let (key, chain) = self.order(settings, observer)?;
        self.keep(name, settings, &key, passphrase, &chain)
            .map_err(|error| self.rescue(name, settings, &key, passphrase, &chain, error))
    }

    /// Stores a new certificate under a similar name after `error`, since the
    /// authority issues only a limited number. Returns the error to report.
    fn rescue(
        &self,
        name: &str,
        settings: &Settings,
        key: &KeyPair,
        passphrase: Option<&SecretString>,
        chain: &str,
        error: AcmeError,
    ) -> AcmeError {
        if matches!(error, AcmeError::NotRenewable { .. }) {
            // It is stored.
            return error;
        }
        // Leaves room for the number, as names have a limit.
        let start: String = name.chars().take(90).collect();
        let mut others = (2..100).map(|number| format!("{start}-{number}"));
        let kept = others.find(|other| {
            matches!(
                self.keep(other, settings, key, passphrase, chain),
                Ok(()) | Err(AcmeError::NotRenewable { .. })
            )
        });
        match kept {
            Some(kept) => AcmeError::KeptElsewhere {
                name: name.to_owned(),
                kept,
                source: Box::new(error),
            },
            None => error,
        }
    }

    /// Stores a new certificate and how it was ordered. The certificate stays
    /// even if the rest cannot be written.
    fn keep(
        &self,
        name: &str,
        settings: &Settings,
        key: &KeyPair,
        passphrase: Option<&SecretString>,
        chain: &str,
    ) -> Result<(), AcmeError> {
        let _lock = self.store.lock()?;
        self.store.check_free(name)?;
        // First, so that no certificate is without them if this ends halfway.
        // Alone they do not take the name.
        let saved = settings.save(&self.store, name);
        self.store
            .add_locked(name, chain, Some(key.serialized_der()), passphrase)
            .inspect_err(|_| self.store.discard(name, ORDER))?;
        saved.map_err(|source| AcmeError::NotRenewable {
            name: name.to_owned(),
            source,
        })
    }

    /// Orders a certificate again, with a new key, and replaces the old one. A
    /// protected key keeps its passphrase, which is needed here.
    ///
    /// # Errors
    /// Fails as [`Client::obtain`] does. The old certificate stays then, and a new
    /// one that could not replace it is stored under a similar name.
    pub fn renew(
        &self,
        name: &str,
        passphrase: Option<&SecretString>,
        observer: &mut dyn Observer,
    ) -> Result<(), AcmeError> {
        let settings = Settings::load(&self.store, name)?;
        let settings = settings.ok_or_else(|| AcmeError::NotOrdered(name.to_owned()))?;
        let protected = self.store.get(name)?.private == PrivatePart::Encrypted;
        if protected {
            // A wrong passphrase must not become that of the new key.
            self.store.load_key(name, passphrase)?;
        }
        // Fails now if nothing can be written later.
        drop(self.store.lock()?);
        let (key, chain) = self.order(&settings, observer)?;
        let passphrase = passphrase.filter(|_| protected);
        self.store
            .replace(name, key.serialized_der(), passphrase, &chain)
            .map_err(|error| self.rescue(name, &settings, &key, passphrase, &chain, error.into()))
    }

    fn order(
        &self,
        settings: &Settings,
        observer: &mut dyn Observer,
    ) -> Result<(KeyPair, String), AcmeError> {
        settings.check()?;
        // Known before anything is said about contacting somebody.
        self.credentials(&settings.server)?;
        let key = generate_key(settings.algorithm)?;
        let request = plain_request(&settings.names, &key)?;
        observer.note(&format!("Contacting {}.", settings.server.description()));
        let chain = runtime()?.block_on(async {
            let order = self.start_order(settings, observer);
            let mut order = self.stop.unless_stopped(order).await?;
            self.prove_names(&mut order, settings, observer).await?;
            observer.note("The names are confirmed. Waiting for the certificate.");
            let chain = fetch(&mut order, &request, self.limits);
            self.stop.unless_stopped(chain).await
        })?;
        let chain = check_delivery(&chain, &key, &settings.names)?;
        Ok((key, chain))
    }

    /// Shows the authority that the names are ours.
    async fn prove_names(
        &self,
        order: &mut Order,
        settings: &Settings,
        observer: &mut dyn Observer,
    ) -> Result<(), AcmeError> {
        let limits = self.limits;
        let answers = async {
            limits
                .insist(async || {
                    // The order remembers those that arrived.
                    let mut authorizations = order.authorizations();
                    while limits
                        .answer(async { authorizations.next().await.transpose() })
                        .await?
                        .is_some()
                    {}
                    Ok(())
                })
                .await?;
            collect_answers(order, settings).await
        };
        let answers = self.stop.unless_stopped(answers).await?;
        if answers.is_empty() {
            return Ok(());
        }
        let mut published = Published::default();
        let proof = async {
            let method = &settings.method;
            published.publish(method, &answers, observer).await?;
            observer.note("The authority checks the names now.");
            prove(order, method, limits).await
        };
        let proven = self.stop.unless_stopped(proof).await;
        // Also after a failure, so that nothing stays behind.
        published.withdraw(observer);
        proven
    }
}

fn prepare(directory: &Path) -> Result<(), AcmeError> {
    create_private_dir(directory).map_err(|source| AcmeError::Io {
        path: directory.to_owned(),
        source,
    })
}

/// Whether an error can be over after a moment, such as a lost connection or a server
/// that is being restarted.
fn may_pass(error: &AcmeProblem) -> bool {
    match error {
        AcmeProblem::Other(_) | AcmeProblem::Hyper(_) | AcmeProblem::Json(_) => true,
        AcmeProblem::Api(problem) => problem.status.is_some_and(|status| status >= 500),
        // What the library says if a server has no new number for a request.
        AcmeProblem::Str(text) => text.contains("newNonce"),
        _ => false,
    }
}

impl Limits {
    /// Waits for one answer.
    async fn answer<T>(
        &self,
        request: impl Future<Output = Result<T, AcmeProblem>>,
    ) -> Result<T, AcmeProblem> {
        let late = |_| Err(AcmeProblem::Other("the server does not answer".into()));
        tokio::time::timeout(self.answer, request)
            .await
            .unwrap_or_else(late)
    }

    /// Repeats a step until it works, or fails for a reason that stays.
    async fn insist<T>(
        &self,
        mut step: impl AsyncFnMut() -> Result<T, AcmeProblem>,
    ) -> Result<T, AcmeProblem> {
        let end = Instant::now() + self.step;
        loop {
            match step().await {
                Err(error) if may_pass(&error) && Instant::now() + self.pause < end => {
                    tokio::time::sleep(self.pause).await;
                }
                result => return result,
            }
        }
    }

    /// Waits for a decision of the authority. `poll` asks again and again, as often as
    /// the policy says.
    async fn wait<T>(
        &self,
        mut poll: impl AsyncFnMut(&RetryPolicy) -> Result<T, AcmeProblem>,
    ) -> Result<T, AcmeProblem> {
        let end = Instant::now() + self.step;
        self.insist(async || {
            loop {
                let left = end.saturating_duration_since(Instant::now());
                let policy = RetryPolicy::new().timeout(left);
                match tokio::time::timeout(self.answer, poll(&policy)).await {
                    Ok(result) => return result,
                    // It takes long, or an answer got lost. A new request finds out.
                    Err(_) if Instant::now() < end => {}
                    Err(_) => return Err(AcmeProblem::Timeout(None)),
                }
            }
        })
        .await
    }
}

/// Asks the authority for the certificate, once it has confirmed the names.
async fn fetch(order: &mut Order, request: &[u8], limits: Limits) -> Result<String, AcmeError> {
    let mut is_sent = false;
    let finalize = async || {
        // The first request may have arrived although its answer got lost.
        if is_sent && limits.answer(state(order)).await? != OrderStatus::Ready {
            return Ok(());
        }
        is_sent = true;
        limits.answer(order.finalize_csr(request)).await
    };
    limits.insist(finalize).await?;
    let poll = async |policy: &RetryPolicy| order.poll_certificate(policy).await;
    Ok(limits.wait(poll).await?)
}

/// Asks how far an order is.
async fn state(order: &mut Order) -> Result<OrderStatus, AcmeProblem> {
    Ok(order.refresh().await?.status)
}

/// Whether a name that the authority asks about is one that we ordered. It
/// leaves out the star of names that stand for others.
fn is_ordered(names: &[Name], asked: &str) -> bool {
    let plain = |name: &str| name.strip_prefix("*.").unwrap_or(name).to_owned();
    names
        .iter()
        .any(|name| plain(&name.to_string()).eq_ignore_ascii_case(&plain(asked)))
}

/// Finds out what the authority wants to see for each name.
async fn collect_answers(order: &mut Order, settings: &Settings) -> Result<Vec<Answer>, AcmeError> {
    let method = &settings.method;
    let mut answers = Vec::new();
    let mut authorizations = order.authorizations();
    while let Some(authorization) = authorizations.next().await {
        let mut authorization = authorization?;
        if authorization.status == AuthorizationStatus::Valid {
            // Proven a short time ago.
            continue;
        }
        let name = authorization.identifier().to_string();
        // The answer can become a DNS record, so the server must not choose.
        if !is_ordered(&settings.names, &name) {
            let text = "the authority asks about a name that was not ordered";
            return Err(AcmeError::Server(text.to_owned()));
        }
        let Some(challenge) = authorization.challenge(method.challenge()) else {
            let text = format!("the authority does not offer this kind of proof for {name}");
            return Err(AcmeError::Method(text));
        };
        let key = challenge.key_authorization();
        answers.push(Answer::new(
            &name,
            &challenge.token,
            key.as_str(),
            key.dns_value(),
        )?);
    }
    Ok(answers)
}

/// Lets the authority look, and waits for its decision.
async fn prove(order: &mut Order, method: &Method, limits: Limits) -> Result<(), AcmeError> {
    let mut sent = Vec::new();
    let mut told = Vec::new();
    let tell = async || {
        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization?;
            let url = authorization.url().to_owned();
            if authorization.status == AuthorizationStatus::Valid || told.contains(&url) {
                continue;
            }
            if let Some(mut challenge) = authorization.challenge(method.challenge()) {
                let is_repeated = sent.contains(&url);
                sent.push(url.clone());
                match limits.answer(challenge.set_ready()).await {
                    // The first request arrived, although its answer got lost.
                    Err(AcmeProblem::Api(_)) if is_repeated => {}
                    result => result?,
                }
            }
            told.push(url);
        }
        Ok(())
    };
    limits.insist(tell).await?;
    let poll = async |policy: &RetryPolicy| order.poll_ready(policy).await;
    let result = limits.wait(poll).await;
    if matches!(result, Ok(OrderStatus::Ready)) {
        return Ok(());
    }
    Err(match (failure(order, limits).await, result) {
        (Some(failure), _) => failure,
        (None, Err(error)) => error.into(),
        (None, Ok(_)) => AcmeError::Server("the authority refused the order".to_owned()),
    })
}

/// Asks which name could not be confirmed, and why. Nothing if the server does not
/// say.
async fn failure(order: &mut Order, limits: Limits) -> Option<AcmeError> {
    let mut authorizations = order.authorizations();
    while let Some(authorization) = authorizations.next().await {
        let mut authorization = authorization.ok()?;
        let refresh = async || limits.answer(authorization.refresh()).await.map(drop);
        limits.insist(refresh).await.ok()?;
        let mut problems = authorization.challenges.iter();
        if let Some(problem) = problems.find_map(|c| c.error.as_ref()) {
            return Some(AcmeError::NotConfirmed {
                name: one_line(&authorization.identifier().to_string()),
                reason: one_line(&match &problem.detail {
                    Some(detail) => detail.clone(),
                    None => problem.to_string(),
                }),
            });
        }
    }
    None
}

/// Makes sure that the certificate is for our key and names.
fn check_delivery(chain: &str, key: &KeyPair, names: &[Name]) -> Result<String, AcmeError> {
    let certificates = inspect::read_certificates(chain.as_bytes())?;
    let found = inspect::certificate(&certificates[0])?.names;
    let found: Vec<Name> = found.iter().filter_map(|name| name.parse().ok()).collect();
    if !belongs(key, &certificates[0])? || names.iter().any(|name| !found.contains(name)) {
        return Err(AcmeError::WrongCertificate);
    }
    Ok(to_pem("CERTIFICATE", &certificates[0]) + &chain_without_root(&certificates[1..])?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64ct::Encoding;

    fn settings(names: &[&str], method: Method) -> Settings {
        Settings {
            server: Server::staging(),
            names: names.iter().map(|name| name.parse().unwrap()).collect(),
            algorithm: CertAlgorithm::EcdsaP256,
            method,
        }
    }

    const LISTEN: Method = Method::Listen {
        port: 80,
        address: None,
    };

    #[test]
    fn programs_have_to_be_found_from_everywhere() {
        let check = |program: &str| {
            let command = vec![program.to_owned()];
            settings(&["example.org"], Method::DnsHook { command, wait: 0 }).check()
        };
        let own = std::env::current_exe().unwrap();
        assert!(check(own.to_str().unwrap()).is_ok());
        assert!(check("hook").is_ok());
        for program in [
            "./hook",
            "scripts/hook",
            "../hook",
            "/missing/hook",
            "",
            "-x",
        ] {
            assert!(check(program).is_err(), "{program}");
        }
    }

    #[test]
    fn server_is_named_by_the_computer_that_is_contacted() {
        let server = Server::custom("https://known.org@evil.org:14000/dir", None).unwrap();
        assert_eq!(server.host(), "evil.org:14000");
        for url in ["http://example.org/dir", "example.org", "https:///dir", ""] {
            assert!(Server::custom(url, None).is_err(), "{url}");
        }
    }

    #[test]
    fn reasons_of_a_server_stay_on_one_line() {
        let answer = AcmeProblem::Other("no\u{1b}[2J\nerror: x".into());
        let text = AcmeError::from(answer).to_string();
        assert_eq!(text, "no\u{fffd}[2J\u{fffd}error: x");
    }

    #[test]
    fn only_ordered_names_are_proven() {
        let names = settings(&["*.example.org", "a.example.com", "::1"], LISTEN).names;
        for name in ["example.org", "*.example.org", "A.example.com", "::1"] {
            assert!(is_ordered(&names, name), "{name}");
        }
        for name in ["b.example.org", "example.com", "org", "", "example.org\n"] {
            assert!(!is_ordered(&names, name), "{name}");
        }
    }

    #[test]
    fn impossible_orders_fail_before_anyone_is_contacted() {
        assert!(settings(&["example.org"], LISTEN).check().is_ok());
        assert!(
            settings(&["*.example.org"], Method::DnsManual)
                .check()
                .is_ok()
        );
        assert!(settings(&["*.example.org"], LISTEN).check().is_err());
        assert!(settings(&["127.0.0.1"], Method::DnsManual).check().is_err());
        assert!(settings(&["me@example.org"], LISTEN).check().is_err());
        assert!(settings(&[], LISTEN).check().is_err());
        let mut quantum_safe = settings(&["example.org"], LISTEN);
        quantum_safe.algorithm = CertAlgorithm::MlDsa65;
        assert!(matches!(quantum_safe.check(), Err(AcmeError::Algorithm)));
    }

    #[test]
    fn stored_settings_can_be_read_again() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let method = Method::DnsHook {
            command: vec!["/bin/hook".to_owned(), "zone".to_owned()],
            wait: 5,
        };
        let settings = settings(&["example.org", "::1"], method);
        settings.save(&store, "web").unwrap();
        let load = || Settings::load(&store, "web");
        assert_eq!(load().unwrap(), Some(settings.clone()));
        assert_eq!(Settings::load(&store, "other").unwrap(), None);

        let text = store.read("web", ORDER).unwrap().unwrap();
        let version = "\"version\": 1,";
        assert!(text.contains(version), "{text}");
        // The first release wrote none.
        store
            .write("web", ORDER, &text.replace(version, ""))
            .unwrap();
        assert_eq!(load().unwrap(), Some(settings));
        let newer = text.replace(version, "\"version\": 2,");
        store.write("web", ORDER, &newer).unwrap();
        let error = load().unwrap_err().to_string();
        assert!(error.contains("newer version"), "{error}");
    }

    struct Silent;

    impl Observer for Silent {
        fn note(&mut self, text: &str) {
            panic!("{text}");
        }
        fn add_records(&mut self, _: &[DnsRecord]) -> bool {
            false
        }
    }

    #[test]
    fn an_empty_passphrase_is_refused_before_anyone_is_contacted() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path().join("certs"));
        let client = Client::new(dir.path().join("acme"), store);
        let order = settings(&["example.org"], LISTEN);
        let empty = SecretString::from("");
        let error = client.obtain("web", &order, Some(&empty), &mut Silent);
        let error = error.unwrap_err();
        assert!(
            matches!(
                error,
                AcmeError::Cert(CertError::Store(StoreError::EmptyPassphrase))
            ),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn an_issued_certificate_is_kept_even_without_its_settings() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let client = Client::new(dir.path().join("acme"), store.clone());
        let order = settings(&["example.org"], LISTEN);
        let key = generate_key(CertAlgorithm::EcdsaP256).unwrap();
        // A link that leads nowhere keeps one of the files from being written.
        for (name, blocked) in [("a", ORDER), ("b", "certificate.pem"), ("c", "other")] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
            let link = dir.path().join(name).join(blocked);
            std::os::unix::fs::symlink("missing/file", link).unwrap();
        }
        let keep = |name| client.keep(name, &order, &key, None, "chain");
        let error = keep("a").unwrap_err();
        assert!(matches!(error, AcmeError::NotRenewable { .. }), "{error}");
        assert_eq!(store.get("a").unwrap().chain, "chain");
        assert!(store.load_key("a", None).is_ok());

        assert!(keep("b").is_err());
        assert!(store.check_free("b").is_ok());
        assert_eq!(Settings::load(&store, "b").unwrap(), None);

        keep("c").unwrap();
        assert_eq!(Settings::load(&store, "c").unwrap(), Some(order.clone()));
        let error = keep("c").unwrap_err();
        assert_eq!(store.get("c-2").ok(), None);
        let error = client.rescue("c", &order, &key, None, "chain", error);
        assert!(error.to_string().contains("stored as `c-2`"), "{error}");
        assert_eq!(store.get("c-2").unwrap().chain, "chain");
        assert_eq!(Settings::load(&store, "c-2").unwrap(), Some(order.clone()));
    }

    /// Remembers everything.
    #[derive(Default)]
    struct Notes(Vec<String>);

    impl Observer for Notes {
        fn note(&mut self, text: &str) {
            self.0.push(text.to_owned());
        }
        fn add_records(&mut self, _: &[DnsRecord]) -> bool {
            false
        }
    }

    #[test]
    fn a_damaged_account_can_be_replaced_but_not_one_of_a_newer_program() {
        let dir = tempfile::tempdir().unwrap();
        let client = Client::new(dir.path(), Store::new(dir.path().join("certs")));
        let server = Server::custom("https://127.0.0.1:1/dir", None).unwrap();
        prepare(&client.account_directory(&server)).unwrap();
        let file = client.account_file(&server);
        assert!(!client.has_account(&server));
        std::fs::write(&file, "{\"id\": \"ht").unwrap();
        assert!(!client.has_account(&server));
        let newer = "{\"version\": 2, \"accounts\": []}";
        std::fs::write(&file, newer).unwrap();
        assert!(client.has_account(&server));
        let error = client.accept_terms(&server, "").unwrap_err();
        assert!(matches!(error, AcmeError::NewerAccount(_)), "{error}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), newer);
    }

    #[test]
    fn a_server_that_never_answers_ends_the_order() {
        // The system accepts the connection, but nobody reads from it.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}/dir", listener.local_addr().unwrap());
        let dir = tempfile::tempdir().unwrap();
        let mut client = Client::new(
            dir.path().join("acme"),
            Store::new(dir.path().join("certs")),
        );
        client.limits.answer = Duration::from_millis(100);
        let mut order = settings(&["example.org"], LISTEN);
        order.server = Server::custom(&url, None).unwrap();
        let error = client.accept_terms(&order.server, "").unwrap_err();
        assert!(error.to_string().contains("does not answer"), "{error}");

        let key = generate_key(CertAlgorithm::EcdsaP256).unwrap();
        let key = base64ct::Base64UrlUnpadded::encode_string(key.serialized_der());
        let account = serde_json::json!({"id": url, "key_pkcs8": key, "directory": url});
        prepare(&client.account_directory(&order.server)).unwrap();
        std::fs::write(client.account_file(&order.server), account.to_string()).unwrap();
        let error = client.obtain("web", &order, None, &mut Notes::default());
        let error = error.unwrap_err();
        assert!(error.to_string().contains("does not answer"), "{error}");
    }

    #[test]
    fn an_order_can_be_stopped() {
        // The system accepts the connection, but nobody reads from it.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}/dir", listener.local_addr().unwrap());
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path().join("certs"));
        let stop = Stop::default();
        let client = Client::new(dir.path().join("acme"), store).stopped_by(stop.clone());
        let mut order = settings(&["example.org"], LISTEN);
        order.server = Server::custom(&url, None).unwrap();
        let key = generate_key(CertAlgorithm::EcdsaP256).unwrap();
        let key = base64ct::Base64UrlUnpadded::encode_string(key.serialized_der());
        let account = serde_json::json!({"id": url, "key_pkcs8": key, "directory": url});
        prepare(&client.account_directory(&order.server)).unwrap();
        std::fs::write(client.account_file(&order.server), account.to_string()).unwrap();
        let start = Instant::now();
        let other = std::thread::spawn(move || {
            let connection = listener.accept().unwrap();
            stop.stop();
            // Closing it would end the order for another reason.
            connection
        });
        let error = client.obtain("web", &order, None, &mut Notes::default());
        drop(other.join().unwrap());
        assert!(matches!(error, Err(AcmeError::Cancelled)), "{error:?}");
        assert!(start.elapsed() < LIMITS.answer);
    }

    #[test]
    fn an_order_can_be_stopped_before_it_waits() {
        let stop = Stop::default();
        stop.stop();
        let result = runtime().unwrap().block_on(async {
            let work = async { Ok(()) };
            stop.unless_stopped(work).await
        });
        // Also if it was stopped before it waited.
        assert!(matches!(result, Err(AcmeError::Cancelled)));
    }

    #[test]
    fn only_errors_that_may_pass_are_repeated() {
        let limits = Limits {
            answer: Duration::from_millis(10),
            step: Duration::from_millis(300),
            pause: Duration::from_millis(1),
        };
        let tries = |error: fn() -> AcmeProblem| {
            let mut count = 0;
            let step = async || {
                count += 1;
                if count < 3 { Err(error()) } else { Ok(()) }
            };
            let result = runtime().unwrap().block_on(limits.insist(step));
            (count, result.is_ok())
        };
        let answer = |status| {
            let text = format!("{{\"type\": null, \"detail\": null, \"status\": {status}}}");
            AcmeProblem::Api(serde_json::from_str(&text).unwrap())
        };
        assert_eq!(tries(|| AcmeProblem::Other("reset".into())), (3, true));
        let step = async || Err::<(), _>(answer(503));
        let start = Instant::now();
        let error = runtime()
            .unwrap()
            .block_on(limits.insist(step))
            .unwrap_err();
        assert!(matches!(error, AcmeProblem::Api(_)));
        assert!(start.elapsed() >= Duration::from_millis(200));
        assert!(!may_pass(&answer(403)));
        assert_eq!(tries(|| AcmeProblem::Crypto), (1, false));
        // A poll whose answer got lost is repeated too, but not forever.
        let mut polls = 0;
        let poll = async |_: &RetryPolicy| {
            polls += 1;
            std::future::pending::<Result<(), _>>().await
        };
        let error = runtime().unwrap().block_on(limits.wait(poll)).unwrap_err();
        assert!(matches!(error, AcmeProblem::Timeout(_)), "{error}");
        assert!(polls > 3, "{polls}");
    }

    #[test]
    fn order_without_an_account_contacts_nobody() {
        let dir = tempfile::tempdir().unwrap();
        let client = Client::new(
            dir.path().join("acme"),
            Store::new(dir.path().join("certs")),
        );
        let order = settings(&["example.org"], LISTEN);
        let error = client.obtain("web", &order, None, &mut Silent).unwrap_err();
        assert!(matches!(error, AcmeError::NoAccount(_)), "{error}");
    }
}
