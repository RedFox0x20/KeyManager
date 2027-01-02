//! Certificate authorities for SSH: keys whose signature lets people log in to
//! servers, or proves to people that a server is genuine.
//!
//! Each authority has a directory of its own:
//!
//! ```text
//! authority, authority.pub   the key pair
//! issued/00000001.pub        every certificate, named after its serial number
//! revoked/00000001           an empty file for each one that was withdrawn
//! revoked/key-….pub          each key whose certificates were all withdrawn
//! revoked.krl                the same list for OpenSSH
//! revoked.source             what that list was made from
//! ```
//!
//! Serial numbers are random. Numbers in sequence would be used twice when an old
//! backup is restored, and then revoking one certificate would hit another one
//! too. Only the files in `revoked` count; the list for OpenSSH is made again
//! whenever it does not match them, for example after an old one was restored.

use crate::key::KeyError;
use crate::store::{KeyEntry, KeyStore, StoreError, algorithm_name, check_name, strength};
use km_core::algorithm::{SshAlgorithm, Strength};
use km_platform::command::Logged as _;
use km_platform::fs::{
    Existing, TEMPORARY, WriteError, create_private_dir, private_temp_dir_in, write_private,
};
use km_platform::tools::background_command;
use secrecy::SecretString;
use sha2::{Digest, Sha256};
use ssh_key::certificate::{Builder, CertType};
use ssh_key::{Certificate as SshCertificate, HashAlg, PublicKey};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::File;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Name of the key pair in the directory of an authority.
const KEY: &str = "authority";
const ISSUED: &str = "issued";
const REVOKED: &str = "revoked";
const REVOCATION_LIST: &str = "revoked.krl";
/// Tells whether the list is up to date.
const LIST_SOURCE: &str = "revoked.source";
/// Start of the names of files with revoked keys.
const KEY_PREFIX: &str = "key-";

/// Clocks differ, so a certificate starts to count a little earlier.
pub const CLOCK_TOLERANCE: Duration = Duration::from_mins(5);
/// How long a certificate for a person is valid unless the user decides.
pub const USER_LIFETIME: &str = "1d";
/// How long a certificate for a host is valid unless the user decides.
pub const HOST_LIFETIME: &str = "90d";
/// Longer than anyone should want.
const MAX_LIFETIME_DAYS: u64 = 10 * 366;

/// What people may be allowed to do after logging in, as OpenSSH calls it.
pub const EXTENSIONS: [(&str, &str); 5] = [
    ("permit-pty", "Use a terminal"),
    ("permit-port-forwarding", "Forward ports"),
    ("permit-agent-forwarding", "Forward the SSH agent"),
    ("permit-X11-forwarding", "Forward windows (X11)"),
    ("permit-user-rc", "Run ~/.ssh/rc"),
];

/// An operation with an authority or a certificate failed.
#[derive(Debug, thiserror::Error)]
pub enum AuthorityError {
    /// No authority has this name.
    #[error("there is no SSH authority named `{0}`")]
    NotFound(String),
    /// The name is taken.
    #[error("there is already an SSH authority named `{0}`")]
    Exists(String),
    /// Something about the wanted certificate is not usable.
    #[error("{0}")]
    Request(String),
    /// The input holds no public key.
    #[error("this is not an SSH public key")]
    NotAPublicKey,
    /// The input holds no certificate.
    #[error("this is not an SSH certificate")]
    NotACertificate,
    /// This authority never issued such a certificate.
    #[error("this authority issued no certificate with the serial number {0}")]
    NotIssued(u64),
    /// The certificate is from somebody else.
    #[error("this certificate was not issued by the authority `{0}`, or it was changed")]
    NotFromHere(String),
    /// It could stand for something that was revoked.
    #[error(
        "{0} is no record of a revocation, so it is not certain what is revoked. If it is a copy of \
         another file there, remove it"
    )]
    UnknownRecord(PathBuf),
    /// OpenSSH could not write the list of revoked certificates.
    #[error("cannot write the revocation list with ssh-keygen: {0}")]
    RevocationList(String),
    /// The certificate or key is recorded as revoked, but the list is old.
    #[error("it is revoked, but the revocation list for the servers could not be made: {0}")]
    RevokedWithoutList(Box<AuthorityError>),
    /// The key is at fault.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// A file could not be written.
    #[error(transparent)]
    Write(#[from] WriteError),
    /// A file could not be read.
    #[error("cannot access {path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
}

impl From<ssh_key::Error> for AuthorityError {
    fn from(error: ssh_key::Error) -> Self {
        Self::Store(StoreError::Key(KeyError::Key(error)))
    }
}

fn io_error(path: &Path) -> impl FnOnce(io::Error) -> AuthorityError {
    let path = path.to_owned();
    move |source| AuthorityError::Io { path, source }
}

/// Whom a certificate is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A person who logs in to servers.
    User,
    /// A server that proves its identity.
    Host,
}

/// A wish for a certificate. Times are in seconds since 1970.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Whom it is for.
    pub kind: Kind,
    /// Text that the server writes to its log.
    pub key_id: String,
    /// Accounts, or names of the host.
    pub principals: Vec<String>,
    /// First second at which it is valid.
    pub valid_after: u64,
    /// First second at which it is no longer valid.
    pub valid_before: u64,
    /// The only command that may run.
    pub force_command: Option<String>,
    /// Addresses or networks from which one may log in.
    pub source_addresses: Vec<String>,
    /// Names from [`EXTENSIONS`].
    pub extensions: Vec<String>,
}

fn invalid(text: impl Into<String>) -> AuthorityError {
    AuthorityError::Request(text.into())
}

/// Checks an address such as `192.0.2.7` or a network such as `192.0.2.0/24`.
/// OpenSSH refuses networks with bits set behind the prefix.
fn check_network(text: &str) -> Result<(), AuthorityError> {
    let wrong = || invalid(format!("`{text}` is not an address or network"));
    let (address, prefix) = match text.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (text, None),
    };
    let address: IpAddr = address.parse().map_err(|_| wrong())?;
    let Some(prefix) = prefix else { return Ok(()) };
    let prefix: u32 = prefix.parse().map_err(|_| wrong())?;
    let (bits, size) = match address {
        IpAddr::V4(address) => (u128::from(address.to_bits()) << 96, 32),
        IpAddr::V6(address) => (address.to_bits(), 128),
    };
    if prefix > size {
        return Err(wrong());
    }
    if bits.checked_shl(prefix).unwrap_or(0) != 0 {
        return Err(invalid(format!(
            "`{text}` names a single address; set the bits after the prefix to zero"
        )));
    }
    Ok(())
}

impl Request {
    /// Explains what is wrong with the wish, if anything is.
    ///
    /// # Errors
    /// Fails when a certificate would be useless or allow more than intended.
    pub fn check(&self) -> Result<(), AuthorityError> {
        if self.principals.is_empty() {
            // OpenSSH would accept such a certificate for every account.
            return Err(invalid(match self.kind {
                Kind::User => "name at least one account that the certificate is for",
                Kind::Host => "name at least one host name that the certificate is for",
            }));
        }
        for name in &self.principals {
            let plain = |c: char| !c.is_whitespace() && !c.is_control() && c != ',';
            if name.is_empty() || !name.chars().all(plain) {
                return Err(invalid(format!(
                    "`{}` is not a usable name",
                    name.escape_debug()
                )));
            }
        }
        if self.key_id.trim().is_empty() || self.key_id.chars().any(char::is_control) {
            return Err(invalid("describe whom the certificate is for"));
        }
        if self.valid_before <= self.valid_after {
            return Err(invalid("the certificate would end before it starts"));
        }
        if let Some(command) = &self.force_command
            && (command.trim().is_empty() || command.chars().any(char::is_control))
        {
            return Err(invalid("the command is empty or contains a line break"));
        }
        for network in &self.source_addresses {
            check_network(network)?;
        }
        for name in &self.extensions {
            if !EXTENSIONS.iter().any(|(known, _)| known == name) {
                return Err(invalid(format!("`{name}` is not a known permission")));
            }
        }
        let restricted = self.force_command.is_some()
            || !self.source_addresses.is_empty()
            || !self.extensions.is_empty();
        if self.kind == Kind::Host && restricted {
            return Err(invalid(
                "only certificates for people have permissions and limits",
            ));
        }
        Ok(())
    }
}

/// Reads a length of time such as `12h`, `7d` or `4w`.
///
/// # Errors
/// Fails when the text is something else, or longer than ten years.
pub fn parse_lifetime(text: &str) -> Result<Duration, AuthorityError> {
    let help = || invalid("use a lifetime such as 12h, 7d or 4w, of at most ten years");
    let text = text.trim().to_ascii_lowercase();
    let unit = text.chars().last().ok_or_else(help)?;
    let hours = match unit {
        'h' => 1,
        'd' => 24,
        'w' => 24 * 7,
        _ => return Err(help()),
    };
    let number = text.strip_suffix(unit).unwrap_or_default();
    if !number.bytes().all(|b| b.is_ascii_digit()) {
        return Err(help());
    }
    number
        .parse::<u64>()
        .ok()
        .and_then(|number| number.checked_mul(hours))
        .filter(|hours| (1..=MAX_LIFETIME_DAYS * 24).contains(hours))
        .map(|hours| Duration::from_secs(hours * 60 * 60))
        .ok_or_else(help)
}

/// Where OpenSSH looks for the certificate of a key: `id-cert.pub` for the
/// files `id` and `id.pub`.
#[must_use]
pub fn certificate_path(key_file: &Path) -> PathBuf {
    let mut path = match key_file.extension() {
        Some(ending) if ending == "pub" => key_file.with_extension(""),
        _ => key_file.to_owned(),
    }
    .into_os_string();
    path.push("-cert.pub");
    path.into()
}

/// The certificate that `ssh` and `ssh-add` use together with a key, if there
/// is one that a server could accept now.
#[must_use]
pub fn certificate_for(key: &crate::store::KeyEntry, now: u64) -> Option<Certificate> {
    let text = std::fs::read_to_string(certificate_path(&key.path)).ok()?;
    let certificate = Certificate::parse(&text).ok()?;
    let fits = certificate.fingerprint == key.fingerprint
        && certificate.kind == Kind::User
        && certificate.status(now) != Status::Expired;
    fits.then_some(certificate)
}

/// What a certificate says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    /// Number that the authority gave it.
    pub serial: u64,
    /// Whom it is for.
    pub kind: Kind,
    /// Text that the server writes to its log.
    pub key_id: String,
    /// Accounts, or names of the host. If empty, it is valid for all of them.
    pub principals: Vec<String>,
    /// First second at which it is valid.
    pub valid_after: u64,
    /// First second at which it is no longer valid, `u64::MAX` for never.
    pub valid_before: u64,
    /// Limits that the server must understand and enforce.
    pub critical_options: Vec<(String, String)>,
    /// Permissions.
    pub extensions: Vec<String>,
    /// Algorithm of the certified key.
    pub algorithm: String,
    /// Resistance to quantum computers, or `None` if unknown. It is the weaker
    /// one of the certified key and the key of the authority.
    pub strength: Option<Strength>,
    /// The certified key as one line.
    pub public_key: String,
    /// SHA-256 fingerprint of the certified key.
    pub fingerprint: String,
    /// SHA-256 fingerprint of the key of the authority.
    pub authority: String,
    /// Whether that key signed it. It says nothing about who has the key.
    pub intact: bool,
    /// The certificate as one line.
    pub text: String,
}

/// Whether a certificate can be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Usable.
    Valid,
    /// Its time has not come yet.
    NotYetValid,
    /// Its time is over.
    Expired,
}

impl Certificate {
    /// Reads a certificate, usually from a file that ends with `-cert.pub`.
    ///
    /// # Errors
    /// Fails when the text is something else.
    pub fn parse(text: &str) -> Result<Self, AuthorityError> {
        let certificate = SshCertificate::from_openssh(text.trim())
            .map_err(|_| AuthorityError::NotACertificate)?;
        Self::describe(&certificate)
    }

    fn describe(certificate: &SshCertificate) -> Result<Self, AuthorityError> {
        let algorithm = certificate.public_key().algorithm();
        let strengths = [
            strength(&algorithm),
            strength(&certificate.signature_key().algorithm()),
        ];
        let options = certificate.critical_options();
        Ok(Self {
            serial: certificate.serial(),
            kind: match certificate.cert_type() {
                CertType::User => Kind::User,
                CertType::Host => Kind::Host,
            },
            key_id: certificate.key_id().to_owned(),
            principals: certificate.valid_principals().to_vec(),
            valid_after: certificate.valid_after(),
            valid_before: certificate.valid_before(),
            critical_options: options
                .iter()
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect(),
            extensions: certificate.extensions().keys().cloned().collect(),
            algorithm: algorithm_name(&algorithm),
            strength: match strengths {
                [Some(key), Some(authority)] if key.is_quantum_safe() => Some(authority),
                [Some(key), Some(_)] => Some(key),
                _ => None,
            },
            public_key: PublicKey::from(certificate.public_key().clone()).to_openssh()?,
            fingerprint: certificate
                .public_key()
                .fingerprint(HashAlg::Sha256)
                .to_string(),
            authority: certificate
                .signature_key()
                .fingerprint(HashAlg::Sha256)
                .to_string(),
            intact: certificate.verify_signature().is_ok(),
            text: certificate.to_openssh()?,
        })
    }

    /// Whether it can be used at the given time, unless it was revoked.
    #[must_use]
    pub const fn status(&self, now: u64) -> Status {
        if now < self.valid_after {
            Status::NotYetValid
        } else if now >= self.valid_before {
            Status::Expired
        } else {
            Status::Valid
        }
    }
}

/// A certificate that one of our authorities issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    /// The certificate.
    pub certificate: Certificate,
    /// Whether it was withdrawn.
    pub revoked: bool,
}

/// What an authority issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedList {
    /// The certificates, newest first.
    pub certificates: Vec<Issued>,
    /// Files in which a certificate should be, but cannot be read.
    pub damaged: Vec<PathBuf>,
}

/// An authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authority {
    /// Name of its directory.
    pub name: String,
    /// Its key pair.
    pub key: KeyEntry,
}

/// Lines for the configuration files of servers and users.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setup {
    /// For `sshd_config`, to let people with a certificate log in.
    pub accept_users: String,
    /// For `sshd_config`, to present the certificate of the server.
    pub present_host: String,
    /// For `known_hosts`, to trust the servers with a certificate.
    pub trust_hosts: String,
    /// For `ssh_config`, to refuse servers whose certificate was revoked.
    pub refuse_hosts: String,
}

impl Authority {
    /// The lines that make servers and users rely on this authority. `hosts` is
    /// a pattern such as `*.example.org`.
    #[must_use]
    pub fn setup(&self, hosts: &str) -> Setup {
        let name = &self.name;
        // Files of this name exist for the default algorithms of OpenSSH.
        let host_key = "/etc/ssh/ssh_host_ed25519_key";
        Setup {
            accept_users: format!(
                "TrustedUserCAKeys /etc/ssh/{name}.pub\nRevokedKeys /etc/ssh/{name}.krl\n"
            ),
            present_host: format!("HostKey {host_key}\nHostCertificate {host_key}-cert.pub\n"),
            trust_hosts: format!("@cert-authority {hosts} {}\n", self.key.public_key),
            refuse_hosts: format!("RevokedHostKeys ~/.ssh/{name}.krl\n"),
        }
    }
}

/// All authorities, one directory for each.
#[derive(Debug, Clone)]
pub struct Authorities {
    dir: PathBuf,
}

/// Fixed width, so that names sort like numbers.
fn file_name(serial: u64) -> String {
    format!("{serial:08}")
}

/// The number in the name of a file, if it is one.
fn serial(name: &str) -> Option<u64> {
    let number = name.strip_suffix(".pub").unwrap_or(name);
    let is_number = number.bytes().all(|byte| byte.is_ascii_digit());
    is_number.then(|| number.parse().ok())?
}

/// The numbers of the certificates in a directory, which may be missing.
fn serials(dir: &Path) -> Result<BTreeSet<u64>, AuthorityError> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(error) => return Err(io_error(dir)(error)),
    };
    Ok(entries
        .filter_map(|entry| serial(entry.ok()?.file_name().to_str()?))
        .collect())
}

/// Reads one public key, and refuses certificates and private keys.
fn parse_public_key(text: &str) -> Result<PublicKey, AuthorityError> {
    let key = PublicKey::from_openssh(text.trim()).map_err(|_| AuthorityError::NotAPublicKey)?;
    if key.key_data().is_certificate() {
        return Err(AuthorityError::NotAPublicKey);
    }
    Ok(key)
}

impl Authorities {
    /// Uses the authorities in `dir`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn directory(&self, name: &str) -> Result<PathBuf, AuthorityError> {
        check_name(name)?;
        Ok(self.dir.join(name))
    }

    /// Lists all authorities, sorted by name.
    ///
    /// # Errors
    /// Fails when the directory exists but cannot be read.
    pub fn list(&self) -> Result<Vec<Authority>, AuthorityError> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(io_error(&self.dir)(error)),
        };
        let mut names: Vec<_> = entries
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .collect();
        names.sort_unstable();
        Ok(names
            .iter()
            .filter_map(|name| self.get(name).ok())
            .collect())
    }

    /// Finds an authority by name.
    ///
    /// # Errors
    /// Fails when there is none.
    pub fn get(&self, name: &str) -> Result<Authority, AuthorityError> {
        match KeyStore::new(self.directory(name)?).get(KEY) {
            Ok(key) => Ok(Authority {
                name: name.to_owned(),
                key,
            }),
            Err(StoreError::NotFound(_)) => Err(AuthorityError::NotFound(name.to_owned())),
            Err(error) => Err(error.into()),
        }
    }

    /// Creates an authority with a new key.
    ///
    /// # Errors
    /// Fails when the name is unusable or taken, or the passphrase is empty.
    pub fn create(
        &self,
        name: &str,
        algorithm: SshAlgorithm,
        passphrase: Option<&SecretString>,
    ) -> Result<Authority, AuthorityError> {
        match KeyStore::new(self.directory(name)?).generate(KEY, algorithm, name, passphrase) {
            Err(StoreError::Write(WriteError::Exists(_))) => {
                Err(AuthorityError::Exists(name.to_owned()))
            }
            Err(error) => Err(error.into()),
            Ok(_) => self.get(name),
        }
    }

    /// Changes, adds or removes the passphrase of the key. The result is where the
    /// original is kept, if the key had an older format.
    ///
    /// # Errors
    /// Fails when the old passphrase is wrong; the key stays as it is.
    pub fn change_passphrase(
        &self,
        name: &str,
        old: Option<&SecretString>,
        new: Option<&SecretString>,
    ) -> Result<Option<PathBuf>, AuthorityError> {
        self.get(name)?;
        Ok(KeyStore::new(self.directory(name)?).change_passphrase(KEY, old, new)?)
    }

    /// Keeps other processes from changing the records at the same time. The
    /// lock ends when the file is closed.
    fn lock(&self, name: &str) -> Result<File, AuthorityError> {
        let path = self.directory(name)?.join(".lock");
        km_platform::fs::lock(&path).map_err(io_error(&path))
    }

    /// Issues a certificate for a public key, with a random serial number.
    ///
    /// # Errors
    /// Fails when the request is not usable, or the passphrase of the authority
    /// is missing or wrong.
    pub fn issue(
        &self,
        name: &str,
        passphrase: Option<&SecretString>,
        public_key: &str,
        request: &Request,
    ) -> Result<Certificate, AuthorityError> {
        request.check()?;
        let subject = parse_public_key(public_key)?;
        self.get(name)?;
        let directory = self.directory(name)?;
        let key = KeyStore::new(&directory).load(KEY, passphrase)?;

        let _lock = self.lock(name)?;
        let issued = directory.join(ISSUED);
        create_private_dir(&issued).map_err(io_error(&issued))?;
        let taken = serials(&issued)?;
        let fingerprint = subject.fingerprint(HashAlg::Sha256).to_string();
        if Revoked::read(&directory)?.keys.contains_key(&fingerprint) {
            return Err(invalid("this key was revoked, so use a new one"));
        }
        let serial = loop {
            let serial = rand::random::<u64>();
            // Zero is what certificates without a number have.
            if serial != 0 && !taken.contains(&serial) {
                break serial;
            }
        };

        let mut builder = Builder::new_with_random_nonce(
            &mut rand::rng(),
            subject.key_data().clone(),
            request.valid_after,
            request.valid_before,
        )?;
        builder
            .serial(serial)?
            .key_id(&request.key_id)?
            .comment(subject.comment().to_string())?
            .cert_type(match request.kind {
                Kind::User => CertType::User,
                Kind::Host => CertType::Host,
            })?;
        for principal in &request.principals {
            builder.valid_principal(principal)?;
        }
        if let Some(command) = &request.force_command {
            builder.critical_option("force-command", command)?;
        }
        if !request.source_addresses.is_empty() {
            builder.critical_option("source-address", request.source_addresses.join(","))?;
        }
        // Sorted and only once each, as the format demands.
        let extensions: BTreeSet<_> = request.extensions.iter().collect();
        for extension in extensions {
            builder.extension(extension, "")?;
        }
        let certificate = Certificate::describe(&builder.sign(&key)?)?;
        // Recorded first: what is not on the list cannot be revoked.
        let path = issued.join(format!("{}.pub", file_name(serial)));
        let line = format!("{}\n", certificate.text);
        write_private(&path, line.as_bytes(), Existing::Keep)?;
        Ok(certificate)
    }

    /// All certificates that this computer knows of an authority, newest first.
    /// Those that cannot be read are listed apart.
    ///
    /// # Errors
    /// Fails when there is no such authority, or it is not known what it revoked.
    pub fn issued(&self, name: &str) -> Result<IssuedList, AuthorityError> {
        self.get(name)?;
        let directory = self.directory(name)?;
        let revoked = Revoked::read(&directory)?;
        let (mut list, mut damaged) = (Vec::new(), Vec::new());
        for serial in serials(&directory.join(ISSUED))? {
            let path = directory
                .join(ISSUED)
                .join(format!("{}.pub", file_name(serial)));
            let text = std::fs::read_to_string(&path).ok();
            let Some(certificate) = text.and_then(|text| Certificate::parse(&text).ok()) else {
                damaged.push(path);
                continue;
            };
            list.push(Issued {
                revoked: revoked.contains(&certificate),
                certificate,
            });
        }
        list.sort_by_key(|issued| {
            let certificate = &issued.certificate;
            std::cmp::Reverse((certificate.valid_after, certificate.serial))
        });
        Ok(IssuedList {
            certificates: list,
            damaged,
        })
    }

    /// Whether a certificate of this authority was withdrawn, no matter which
    /// computer issued it.
    ///
    /// # Errors
    /// Fails when the records cannot be read.
    pub fn is_revoked(
        &self,
        name: &str,
        certificate: &Certificate,
    ) -> Result<bool, AuthorityError> {
        Ok(Revoked::read(&self.directory(name)?)?.contains(certificate))
    }

    /// Withdraws a certificate that this computer issued. Servers refuse it once
    /// they have the new list, which is returned.
    ///
    /// # Errors
    /// Fails when no such certificate was issued. The error is
    /// [`AuthorityError::RevokedWithoutList`] if only the list could not be made,
    /// for example without `ssh-keygen`.
    pub fn revoke(&self, name: &str, serial: u64) -> Result<PathBuf, AuthorityError> {
        self.get(name)?;
        let directory = self.directory(name)?;
        let _lock = self.lock(name)?;
        if !serials(&directory.join(ISSUED))?.contains(&serial) {
            return Err(AuthorityError::NotIssued(serial));
        }
        add_record(&directory, &file_name(serial), "")?;
        self.list_after_revoking(name)
    }

    /// Withdraws a certificate from its text, also when another computer issued
    /// it with the key of this authority.
    ///
    /// # Errors
    /// Fails like [`Self::revoke`], or when the certificate is from somebody
    /// else.
    pub fn revoke_certificate(&self, name: &str, text: &str) -> Result<PathBuf, AuthorityError> {
        let authority = self.get(name)?;
        let certificate = Certificate::parse(text)?;
        if !certificate.intact || certificate.authority != authority.key.fingerprint {
            return Err(AuthorityError::NotFromHere(name.to_owned()));
        }
        if certificate.serial == 0 {
            // All certificates without a number share this one, and OpenSSH
            // cannot revoke it.
            return self.revoke_key(name, &certificate.public_key);
        }
        let directory = self.directory(name)?;
        let _lock = self.lock(name)?;
        let file = file_name(certificate.serial);
        // Kept, so that the user sees later what was revoked.
        let issued = directory.join(ISSUED);
        create_private_dir(&issued).map_err(io_error(&issued))?;
        let copy = issued.join(format!("{file}.pub"));
        write_once(&copy, &format!("{}\n", certificate.text))?;
        add_record(&directory, &file, "")?;
        self.list_after_revoking(name)
    }

    /// Withdraws every certificate for a public key, also those that this
    /// computer does not know and those that will be issued later.
    ///
    /// # Errors
    /// Fails like [`Self::revoke`], or when the text is no public key.
    pub fn revoke_key(&self, name: &str, public_key: &str) -> Result<PathBuf, AuthorityError> {
        self.get(name)?;
        let key = parse_public_key(public_key)?;
        let hash = key.fingerprint(HashAlg::Sha256);
        let hash = hash.as_bytes().iter().fold(String::new(), |mut hash, b| {
            // Writing to a string cannot fail.
            let _ = write!(hash, "{b:02x}");
            hash
        });
        let directory = self.directory(name)?;
        let _lock = self.lock(name)?;
        let line = PublicKey::from(key.key_data().clone()).to_openssh()?;
        add_record(&directory, &format!("{KEY_PREFIX}{hash}.pub"), &line)?;
        self.list_after_revoking(name)
    }

    fn list_after_revoking(&self, name: &str) -> Result<PathBuf, AuthorityError> {
        self.refresh_list(name)
            .map_err(|error| AuthorityError::RevokedWithoutList(Box::new(error)))
    }

    /// Returns the path of the list of revoked certificates in the format of
    /// OpenSSH, after bringing it up to date. A server needs the file even if it
    /// is empty.
    ///
    /// # Errors
    /// Fails when there is no such authority or `ssh-keygen` does not work.
    pub fn revocation_list(&self, name: &str) -> Result<PathBuf, AuthorityError> {
        self.get(name)?;
        let _lock = self.lock(name)?;
        self.refresh_list(name)
    }

    /// Brings the lists of all authorities up to date. Call this after files of
    /// authorities were replaced, for example from a backup.
    ///
    /// # Errors
    /// Fails like [`Self::revocation_list`], but only after trying all of them.
    pub fn refresh_lists(&self) -> Result<(), AuthorityError> {
        let results = self
            .list()?
            .into_iter()
            .map(|authority| self.revocation_list(&authority.name).map(drop));
        results.fold(Ok(()), Result::and)
    }

    /// Makes the list again unless it matches the records. Needs the lock.
    fn refresh_list(&self, name: &str) -> Result<PathBuf, AuthorityError> {
        let authority = self.get(name)?;
        let directory = self.directory(name)?;
        let path = directory.join(REVOCATION_LIST);
        let source = directory.join(LIST_SOURCE);
        let records = Revoked::read(&directory)?.for_openssh();
        let describe = |list: &[u8]| {
            let hash = Sha256::digest(list);
            let hash = hash.iter().fold(String::new(), |mut text, byte| {
                // Writing to a string cannot fail.
                let _ = write!(text, "{byte:02x}");
                text
            });
            format!("list {hash}\n{}\n{records}", authority.key.public_key)
        };
        if let (Ok(list), Ok(old)) = (std::fs::read(&path), std::fs::read_to_string(&source))
            && old == describe(&list)
        {
            return Ok(path);
        }
        let list = make_list(&directory, &authority.key.public_key, &records)?;
        write_private(&path, &list, Existing::Replace)?;
        write_private(&source, describe(&list).as_bytes(), Existing::Replace)?;
        Ok(path)
    }
}

/// What was withdrawn, from the records of an authority.
struct Revoked {
    serials: BTreeSet<u64>,
    /// Public keys as text, by fingerprint.
    keys: BTreeMap<String, String>,
}

impl Revoked {
    fn read(directory: &Path) -> Result<Self, AuthorityError> {
        let folder = directory.join(REVOKED);
        let mut revoked = Self {
            serials: BTreeSet::new(),
            keys: BTreeMap::new(),
        };
        let entries = match std::fs::read_dir(&folder) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(revoked),
            Err(error) => return Err(io_error(&folder)(error)),
        };
        for entry in entries {
            // Leaving something out would allow a certificate again.
            let path = entry.map_err(io_error(&folder))?.path();
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if name.starts_with('.') {
                // Never one of our records. We start to write them under such a name,
                // and some systems add files of their own.
                continue;
            }
            if name.starts_with(KEY_PREFIX) {
                let text = std::fs::read_to_string(&path).map_err(io_error(&path))?;
                let key = parse_public_key(&text)?;
                let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
                revoked.keys.insert(fingerprint, text);
            } else if let Some(serial) = serial(&name) {
                revoked.serials.insert(serial);
            } else {
                return Err(AuthorityError::UnknownRecord(path));
            }
        }
        Ok(revoked)
    }

    fn contains(&self, certificate: &Certificate) -> bool {
        self.serials.contains(&certificate.serial)
            || self.keys.contains_key(&certificate.fingerprint)
    }

    /// The input for `ssh-keygen -k`.
    fn for_openssh(&self) -> String {
        let serials = self
            .serials
            .iter()
            .map(|serial| format!("serial: {serial}\n"));
        let keys = self
            .keys
            .values()
            .map(|key| format!("key: {}\n", key.trim()));
        serials.chain(keys).collect()
    }
}

/// Creates a file unless it exists.
fn write_once(path: &Path, text: &str) -> Result<(), AuthorityError> {
    match write_private(path, text.as_bytes(), Existing::Keep) {
        Ok(()) | Err(WriteError::Exists(_)) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn add_record(directory: &Path, name: &str, text: &str) -> Result<(), AuthorityError> {
    let folder = directory.join(REVOKED);
    create_private_dir(&folder).map_err(io_error(&folder))?;
    write_once(&folder.join(name), text)
}

/// Lets OpenSSH write a list of revoked certificates.
fn make_list(directory: &Path, public_key: &str, records: &str) -> Result<Vec<u8>, AuthorityError> {
    let work = private_temp_dir_in(directory, TEMPORARY).map_err(io_error(directory))?;
    let [list, key, output] = ["list", "key.pub", "krl"].map(|file| work.path().join(file));
    write_private(&list, records.as_bytes(), Existing::Keep)?;
    write_private(&key, public_key.as_bytes(), Existing::Keep)?;
    // Later versions of the list should have higher numbers.
    let version = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs());
    let result = background_command("ssh-keygen")
        .args(["-q", "-k", "-z", &version.to_string()])
        .arg("-f")
        .arg(&output)
        .arg("-s")
        .arg(&key)
        .arg(&list)
        .stdin(Stdio::null())
        .logged()
        .output()
        .map_err(|error| AuthorityError::RevocationList(error.to_string()))?;
    if !result.status.success() {
        let message = String::from_utf8_lossy(&result.stderr);
        return Err(AuthorityError::RevocationList(message.trim().to_owned()));
    }
    std::fs::read(&output).map_err(io_error(&output))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::generate;

    fn request(principals: &[&str]) -> Request {
        Request {
            kind: Kind::User,
            key_id: "me".to_owned(),
            principals: principals.iter().map(ToString::to_string).collect(),
            valid_after: 1000,
            valid_before: 2000,
            force_command: None,
            source_addresses: Vec::new(),
            extensions: vec!["permit-pty".to_owned()],
        }
    }

    fn public_key() -> String {
        let key = generate(SshAlgorithm::Ed25519, "me@laptop", None).unwrap();
        key.public_key().to_openssh().unwrap()
    }

    fn authority(algorithm: SshAlgorithm) -> (tempfile::TempDir, Authorities) {
        let dir = tempfile::tempdir().unwrap();
        let authorities = Authorities::new(dir.path().join("ssh-ca"));
        authorities.create("work", algorithm, None).unwrap();
        (dir, authorities)
    }

    #[test]
    fn every_algorithm_can_sign_and_be_certified() {
        for &algorithm in SshAlgorithm::ALL {
            let (_dir, authorities) = authority(algorithm);
            let subject = generate(algorithm, "", None).unwrap();
            let subject = subject.public_key().to_openssh().unwrap();
            let issued = authorities
                .issue("work", None, &subject, &request(&["me"]))
                .unwrap();
            assert!(issued.intact, "{algorithm}");
            assert_eq!(Certificate::parse(&issued.text).unwrap(), issued);
            let authority = authorities.get("work").unwrap();
            assert_eq!(issued.authority, authority.key.fingerprint);
        }
    }

    #[test]
    fn issuing_and_revoking_at_the_same_time_loses_nothing() {
        let (dir, authorities) = authority(SshAlgorithm::Ed25519);
        let key = public_key();
        let issue = || authorities.issue("work", None, &key, &request(&["me"]));
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..3 {
                        issue().unwrap();
                        let withdrawn = issue().unwrap().serial;
                        authorities.revoke("work", withdrawn).unwrap();
                    }
                });
            }
        });
        let issued = authorities.issued("work").unwrap().certificates;
        let serials: BTreeSet<_> = issued.iter().map(|i| i.certificate.serial).collect();
        assert_eq!(serials.len(), 24);
        let revoked: Vec<_> = issued.iter().filter(|i| i.revoked).collect();
        assert_eq!(revoked.len(), 12);
        let source = dir.path().join("ssh-ca/work").join(LIST_SOURCE);
        let source = std::fs::read_to_string(source).unwrap();
        for issued in revoked {
            let line = format!("serial: {}\n", issued.certificate.serial);
            assert!(source.contains(&line));
        }
    }

    #[test]
    fn numbers_do_not_repeat_after_an_old_state_returns() {
        let (_dir, authorities) = authority(SshAlgorithm::Ed25519);
        let folder = authorities.dir.join("work").join(ISSUED);
        let issue = || {
            let request = request(&["me"]);
            let issued = authorities.issue("work", None, &public_key(), &request);
            issued.unwrap()
        };
        let lost = issue();
        std::fs::remove_dir_all(folder).unwrap();
        let known = issue();
        assert_ne!(lost.serial, known.serial);

        // The lost one can still be revoked, and nothing else with it.
        authorities.revoke("work", lost.serial).unwrap_err();
        authorities.revoke_certificate("work", &lost.text).unwrap();
        assert!(authorities.is_revoked("work", &lost).unwrap());
        assert!(!authorities.is_revoked("work", &known).unwrap());
        authorities.revoke_key("work", &known.public_key).unwrap();
        assert!(authorities.is_revoked("work", &known).unwrap());
        let again = authorities.issue("work", None, &known.public_key, &request(&["me"]));
        assert!(matches!(again, Err(AuthorityError::Request(_))));
    }

    #[test]
    fn certificates_of_others_are_not_revoked_here() {
        let (_dir, authorities) = authority(SshAlgorithm::Ed25519);
        let (_other, others) = authority(SshAlgorithm::Ed25519);
        let theirs = others
            .issue("work", None, &public_key(), &request(&["me"]))
            .unwrap();
        let result = authorities.revoke_certificate("work", &theirs.text);
        assert!(matches!(result, Err(AuthorityError::NotFromHere(_))));
        let result = authorities.revoke_key("work", "nonsense");
        assert!(matches!(result, Err(AuthorityError::NotAPublicKey)));
    }

    #[test]
    fn damaged_certificate_does_not_hide_the_others() {
        let (_dir, authorities) = authority(SshAlgorithm::Ed25519);
        let good = authorities
            .issue("work", None, &public_key(), &request(&["me"]))
            .unwrap();
        let damaged = authorities
            .dir
            .join("work")
            .join(ISSUED)
            .join("00000007.pub");
        std::fs::write(&damaged, b"\xff").unwrap();
        let list = authorities.issued("work").unwrap();
        assert_eq!(list.certificates[0].certificate, good);
        assert_eq!((list.certificates.len(), list.damaged), (1, vec![damaged]));
    }

    #[test]
    fn unknown_name_among_the_revoked_is_not_ignored() {
        let (_dir, authorities) = authority(SshAlgorithm::Ed25519);
        let request = request(&["me"]);
        let issued = authorities.issue("work", None, &public_key(), &request);
        let issued = issued.unwrap();
        authorities.revoke("work", issued.serial).unwrap();
        let folder = authorities.dir.join("work").join(REVOKED);
        // Left behind by an interruption, or by macOS.
        for name in [".keymanager-x", ".DS_Store"] {
            std::fs::write(folder.join(name), "").unwrap();
        }
        assert!(authorities.is_revoked("work", &issued).unwrap());

        // As some programs name their copies, and a number that is too large.
        let record = folder.join(file_name(issued.serial));
        for name in ["00000007 (1)", "+7", "99999999999999999999"] {
            let other = folder.join(name);
            std::fs::rename(&record, &other).unwrap();
            let check = |error: AuthorityError| {
                assert!(matches!(error, AuthorityError::UnknownRecord(_)), "{error}");
                assert!(error.to_string().contains(name), "{error}");
            };
            check(authorities.is_revoked("work", &issued).unwrap_err());
            check(authorities.issued("work").unwrap_err());
            check(authorities.revocation_list("work").unwrap_err());
            let again = authorities.issue("work", None, &public_key(), &request);
            check(again.unwrap_err());
            std::fs::rename(&other, &record).unwrap();
        }
    }

    #[test]
    fn revocation_counts_even_if_the_list_cannot_be_made() {
        let (_dir, authorities) = authority(SshAlgorithm::Ed25519);
        let issued = authorities
            .issue("work", None, &public_key(), &request(&["me"]))
            .unwrap();
        // In the way of the list.
        std::fs::create_dir(authorities.dir.join("work").join(REVOCATION_LIST)).unwrap();
        let result = authorities.revoke("work", issued.serial);
        assert!(matches!(result, Err(AuthorityError::RevokedWithoutList(_))));
        assert!(authorities.is_revoked("work", &issued).unwrap());
    }

    #[test]
    fn old_revocation_list_is_replaced() {
        let (_dir, authorities) = authority(SshAlgorithm::Ed25519);
        let list = authorities.revocation_list("work").unwrap();
        let folder = list.parent().unwrap();
        let source = folder.join(LIST_SOURCE);
        let old = [&list, &source].map(|path| std::fs::read(path).unwrap());
        let issued = authorities
            .issue("work", None, &public_key(), &request(&["me"]))
            .unwrap();
        authorities.revoke("work", issued.serial).unwrap();
        let new = std::fs::read(&list).unwrap();
        // With and without the file that describes it.
        for restore_source in [true, false] {
            std::fs::write(&list, &old[0]).unwrap();
            if restore_source {
                std::fs::write(&source, &old[1]).unwrap();
            }
            authorities.refresh_lists().unwrap();
            assert_ne!(std::fs::read(&list).unwrap(), old[0]);
            assert_eq!(std::fs::read(&list).unwrap().len(), new.len());
        }
    }

    #[test]
    fn changed_certificate_is_not_intact() {
        let (_dir, authorities) = authority(SshAlgorithm::Ed25519);
        let issued = authorities
            .issue("work", None, &public_key(), &request(&["alice"]))
            .unwrap();
        let certificate = SshCertificate::from_openssh(&issued.text).unwrap();
        let mut bytes = certificate.to_bytes().unwrap();
        let place = bytes.windows(5).position(|w| w == b"alice").unwrap();
        bytes[place..place + 5].copy_from_slice(b"admin");
        let forged = SshCertificate::from_bytes(&bytes).unwrap();
        let forged = Certificate::describe(&forged).unwrap();
        assert_eq!(forged.principals, ["admin"]);
        assert!(!forged.intact);
    }

    #[test]
    fn wishes_that_allow_too_much_or_nothing_are_refused() {
        let good = request(&["me"]);
        good.check().unwrap();
        let bad = [
            request(&[]),
            request(&[""]),
            request(&["a,b"]),
            request(&["a b"]),
            Request {
                valid_before: 1000,
                ..good.clone()
            },
            Request {
                key_id: " ".to_owned(),
                ..good.clone()
            },
            Request {
                force_command: Some(String::new()),
                ..good.clone()
            },
            Request {
                extensions: vec!["permit-everything".to_owned()],
                ..good.clone()
            },
            Request {
                kind: Kind::Host,
                ..good.clone()
            },
            Request {
                source_addresses: vec!["example.org".to_owned()],
                ..good
            },
        ];
        for request in bad {
            assert!(request.check().is_err(), "{request:?}");
        }
    }

    #[test]
    fn networks_are_checked_like_openssh_does() {
        for good in [
            "192.0.2.7",
            "192.0.2.0/24",
            "0.0.0.0/0",
            "192.0.2.7/32",
            "2001:db8::/32",
            "2001:db8::1/128",
        ] {
            assert!(check_network(good).is_ok(), "{good}");
        }
        for bad in ["", "192.0.2.7/24", "192.0.2.0/33", "2001:db8::1/32", "a/b"] {
            assert!(check_network(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn lifetimes_are_read_with_their_unit() {
        let hours = |text| parse_lifetime(text).map(|time| time.as_secs() / 3600).ok();
        assert_eq!(hours("12h"), Some(12));
        assert_eq!(hours("7D"), Some(168));
        assert_eq!(hours(" 4w "), Some(672));
        assert!(hours(USER_LIFETIME).is_some() && hours(HOST_LIFETIME).is_some());
        for bad in ["", "d", "0d", "+1d", "-1d", "1y", "9999w", "é", "7"] {
            assert_eq!(hours(bad), None, "{bad}");
        }
    }

    #[test]
    fn certificate_is_next_to_its_key() {
        for name in ["/k/id.x", "/k/id.x.pub"] {
            let path = certificate_path(Path::new(name));
            assert_eq!(path, Path::new("/k/id.x-cert.pub"));
        }
    }

    #[test]
    fn private_keys_and_certificates_are_not_certified() {
        let (_dir, authorities) = authority(SshAlgorithm::Ed25519);
        let request = request(&["me"]);
        let issue = |text: &str| authorities.issue("work", None, text, &request);
        let certificate = issue(&public_key()).unwrap().text;
        let private = generate(SshAlgorithm::Ed25519, "", None).unwrap();
        let private = private.to_openssh(ssh_key::LineEnding::LF).unwrap();
        for text in [certificate.as_str(), private.as_str(), ""] {
            let error = issue(text).unwrap_err();
            assert!(matches!(error, AuthorityError::NotAPublicKey), "{error}");
        }
    }

    #[test]
    fn protected_authority_needs_its_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let authorities = Authorities::new(dir.path());
        let [secret, wrong] = ["secret", "wrong"].map(SecretString::from);
        authorities
            .create("a", SshAlgorithm::Ed25519, Some(&secret))
            .unwrap();
        let issue = |secret| authorities.issue("a", secret, &public_key(), &request(&["me"]));
        assert!(issue(None).is_err());
        assert!(issue(Some(&wrong)).is_err());
        assert!(issue(Some(&secret)).is_ok());
        let again = authorities.create("a", SshAlgorithm::Ed25519, None);
        assert!(matches!(again, Err(AuthorityError::Exists(_))));
    }

    #[test]
    fn only_issued_certificates_can_be_revoked() {
        let (_dir, authorities) = authority(SshAlgorithm::Ed25519);
        let error = authorities.revoke("work", 1).unwrap_err();
        assert!(matches!(error, AuthorityError::NotIssued(1)), "{error}");
        assert!(authorities.revoke("../work", 1).is_err());
    }
}
