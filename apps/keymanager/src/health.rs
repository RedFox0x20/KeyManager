//! Looks for keys that are weak, badly protected or about to expire.

use crate::activity::{BACKED_UP, user_actions};
use crate::dates;
use crate::files::{age_keys, minisign_keys};
use crate::messages::printable;
use crate::ssh_keys::{convert_command, word};
use crate::{new_keys, outdated_pgp, through_gnupg};
use anyhow::Result;
use km_core::algorithm::{SshAlgorithm, Strength};
use km_core::outdated::{Outdated, Urgency};
use km_files::minisign::Algorithm;
use km_files::{Damaged, PrivatePart as FileKey};
use km_pgp::info::Status;
use km_pgp::store::{KeyEntry as PgpKey, KeyStore as PgpStore, SecretPart};
use km_platform::fs::{TEMPORARY, is_exposed, make_private};
use km_platform::paths::Paths;
use km_ssh::authority::{Authorities, Certificate as SshCertificate};
use km_ssh::health::{
    Files, PublicFile, examine, old_algorithm, old_file, restore_public_file, unlisted_keys,
};
use km_ssh::store::{KeyEntry as SshKey, KeyStore as SshStore, PrivatePart};
use km_x509::acme;
use km_x509::manage::{Kind, find, issuer_of, replaceable, request_of};
use km_x509::store::{Entry as CertificateEntry, LOCKS, PrivatePart as CertificateKey, Store};
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;
use x509_parser::certificate::X509Certificate;
use x509_parser::pem::Pem;
use x509_parser::public_key::PublicKey;

const DAY: u64 = 24 * 60 * 60;
/// An end within this time is mentioned.
const SOON: u64 = 30 * DAY;
/// Smaller RSA keys are breakable, or will be soon.
const BROKEN_RSA: usize = 2048;
/// Recommended for keys in use after 2030.
const GOOD_RSA: usize = 3072;
/// A file that still waits for its final name after this time was left behind.
const WRITING: Duration = Duration::from_mins(10);
/// Start of the names of ML-DSA, SLH-DSA (2.16.840.1.101.3.4.3.17 and later)
/// and ML-KEM (2.16.840.1.101.3.4.4).
const NIST_SIGNATURES: &str = "2.16.840.1.101.3.4.3.";
const NIST_KEY_EXCHANGE: &str = "2.16.840.1.101.3.4.4.";
const FIRST_PQ_SIGNATURE: u32 = 17;

/// Whether an end is near, but not reached. Something that never lasts long is
/// near its end only in the last quarter of its time.
pub fn ends_soon(start: u64, end: u64, now: u64) -> bool {
    let soon = SOON.min(end.saturating_sub(start) / 4);
    end > now && end - now <= soon
}

/// What to say when there is no finding.
pub const ALL_GOOD: &str = "All keys that were found are in good shape.";

/// How bad something is, worst first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    /// Does not work, or is not secure.
    Serious,
    /// Should be improved.
    Warning,
    /// Good to know.
    Notice,
}

/// Kinds of keys, in the order in which they are checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Area {
    Ssh,
    SshAuthority,
    Openpgp,
    Certificate,
    Age,
    Minisign,
    Backup,
    /// Something that belongs to no kind of key.
    File,
}

impl Area {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ssh => "SSH key",
            Self::SshAuthority => "SSH authority",
            Self::Openpgp => "OpenPGP key",
            Self::Certificate => "Certificate",
            Self::Age => "age key",
            Self::Minisign => "minisign key",
            Self::Backup => "Backup",
            Self::File => "File",
        }
    }
}

/// A problem that can be solved without questions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fix {
    /// Take the access of other users away.
    MakePrivate(PathBuf),
    /// Write the public key of this SSH key next to it.
    RestorePublicFile(String),
}

impl Fix {
    pub const fn label(&self) -> &'static str {
        match self {
            Self::MakePrivate(_) => "Fix permissions",
            Self::RestorePublicFile(_) => "Restore public key",
        }
    }

    pub fn apply(&self, paths: &Paths) -> Result<()> {
        match self {
            Self::MakePrivate(path) => {
                make_private(path)?;
                let subject = path.display().to_string();
                crate::activity::record(paths, "Fixed file permissions", &subject);
            }
            Self::RestorePublicFile(name) => {
                restore_public_file(&SshStore::new(paths.ssh()).get(name)?)?;
                crate::activity::record(paths, "Restored a public key file", name);
            }
        }
        Ok(())
    }
}

/// Something about a key that the user should know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub severity: Severity,
    pub area: Area,
    /// Stable name of the problem for scripts.
    pub check: &'static str,
    /// Name of the key.
    pub subject: String,
    pub problem: String,
    pub solution: String,
    /// The command that solves it, if there is one.
    pub command: Option<String>,
    #[serde(skip)]
    pub fix: Option<Fix>,
}

/// What to do about a problem.
#[derive(Debug, Clone)]
struct Solution {
    text: String,
    command: Option<String>,
}

impl Solution {
    fn command(text: &str, command: impl Into<String>) -> Self {
        Self {
            text: text.to_owned(),
            command: Some(command.into()),
        }
    }
}

impl From<&str> for Solution {
    fn from(text: &str) -> Self {
        Self {
            text: text.to_owned(),
            command: None,
        }
    }
}

/// How to replace an SSH key or an authority.
struct Replace {
    /// Any current algorithm will do.
    weak: Solution,
    /// Names the algorithm, since the usual one can be classical as well.
    classical: Solution,
}

impl Replace {
    fn new(text: &str, needs: &str, command: &str) -> Self {
        let algorithm = SshAlgorithm::default().id();
        Self {
            weak: Solution::command(text, command),
            classical: Solution::command(
                &format!("{text} {needs}"),
                format!("{command} --algorithm {algorithm}"),
            ),
        }
    }
}

/// Restores files from a backup. Only the user knows where that is.
fn restore(text: &str, items: &[String]) -> Solution {
    let mut command = "keymanager backup restore BACKUP --in-place --force".to_owned();
    for item in items {
        command.push_str(" --item ");
        command.push_str(&word(item));
    }
    Solution::command(text, command)
}

/// What a backup calls a file that is directly in this folder of ours.
fn item(folder: &str, path: &Path) -> String {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    format!("data/{folder}/{name}")
}

/// Collects what is found out about one key.
struct Findings<'a> {
    list: &'a mut Vec<Finding>,
    area: Area,
    subject: String,
}

impl Findings<'_> {
    fn add(
        &mut self,
        severity: Severity,
        check: &'static str,
        problem: impl Into<String>,
        solution: impl Into<Solution>,
    ) -> &mut Option<Fix> {
        let solution = solution.into();
        self.list.push(Finding {
            severity,
            area: self.area,
            check,
            subject: self.subject.clone(),
            problem: problem.into(),
            solution: solution.text,
            command: solution.command,
            fix: None,
        });
        let last = self.list.len() - 1;
        &mut self.list[last].fix
    }

    /// Mentions a key that a quantum computer could break, and the `risk`. It is more urgent
    /// if authorities want this kind to be replaced first, as the advisories say.
    fn classical(&mut self, replace_soon: bool, risk: &str, solution: impl Into<Solution>) {
        let (severity, what) = if replace_soon {
            let what = "Not post-quantum, and authorities want this kind of key replaced soon.";
            (Severity::Warning, what)
        } else {
            (Severity::Notice, "Not post-quantum.")
        };
        let problem = format!("{what} {risk}");
        self.add(severity, "not-post-quantum", problem, solution);
    }

    fn exposed(&mut self, path: PathBuf) {
        let problem = format!(
            "Other users of this computer can access {}.",
            path.display()
        );
        let solution = Solution::command("Fix the permissions.", "keymanager keys health --fix");
        *self.add(Severity::Serious, "permissions", problem, solution) =
            Some(Fix::MakePrivate(path));
    }

    /// Mentions a private key that others can access, if the file is here.
    fn exposed_key(&mut self, path: PathBuf) {
        if is_exposed(&path).unwrap_or(false) {
            self.exposed(path);
        }
    }

    fn unreadable_certificate(&mut self) {
        let problem = "The files of this certificate cannot be read.";
        let item = format!("data/certificates/{}", self.subject);
        let solution = restore("Restore them from a backup, or create it again.", &[item]);
        self.add(Severity::Serious, "damaged", problem, solution);
    }

    /// Mentions something old, with its own words.
    fn outdated(&mut self, check: &'static str, old: &Outdated) {
        let solution = Solution {
            text: old.advice.clone(),
            command: old.command.clone(),
        };
        self.add(severity(old), check, &old.what, solution);
    }

    fn rsa(&mut self, bits: usize, solution: impl Into<Solution>) {
        let (severity, text) = if bits < BROKEN_RSA {
            (Severity::Serious, "can be broken")
        } else if bits < GOOD_RSA {
            (Severity::Warning, "is too short for the years after 2030")
        } else {
            return;
        };
        let problem = format!("An RSA key with {bits} bits {text}.");
        self.add(severity, "weak-algorithm", problem, solution);
    }

    /// Mentions an end that has passed or is near.
    fn end(
        &mut self,
        what: &str,
        start: u64,
        end: Option<u64>,
        now: u64,
        solution: impl Into<Solution>,
    ) {
        let Some(end) = end else { return };
        if end <= now {
            let problem = format!("{what} expired; its last day was {}.", last_day(end));
            self.add(Severity::Serious, "expired", problem, solution);
        } else if ends_soon(start, end, now) {
            let problem = format!("{what} expires; its last day is {}.", last_day(end));
            self.add(Severity::Warning, "expires-soon", problem, solution);
        }
    }
}

fn last_day(end: u64) -> String {
    dates::format_expiry(Some(end))
}

/// Checks all keys that belong to the user. Worst problems come first.
pub fn check(paths: &Paths) -> Result<Vec<Finding>> {
    let now = km_pgp::info::now();
    let mut list = Vec::new();
    ssh_keys(paths, now, &mut list)?;
    ssh_authorities(paths, &mut list)?;
    openpgp_keys(paths, now, &mut list)?;
    certificates(paths, now, &mut list)?;
    keys_for_files(paths, &mut list)?;
    backup(paths, &mut list);
    leftovers(paths, &mut list);
    list.sort_by_key(|finding| (finding.severity, finding.area));
    Ok(list)
}

fn ssh_keys(paths: &Paths, now: u64, list: &mut Vec<Finding>) -> Result<()> {
    for key in SshStore::new(paths.ssh()).list()? {
        if key.private == PrivatePart::Missing {
            // The key of someone else, or one on a security key.
            continue;
        }
        let mut findings = Findings {
            list,
            area: Area::Ssh,
            subject: key.name.clone(),
        };
        let replace = Replace::new(
            "Replace it.",
            "This computer and your servers need OpenSSH 10.6 or newer for the new key.",
            &format!("keymanager keys rotate {}", word(&key.name)),
        );
        let files = examine(&key);
        let convert = convert_command(&key.name);
        ssh_key(&key, &files, &replace, convert, &mut findings);
        if key.private.is_usable() && !key.private.is_encrypted() {
            let problem = "It has no password. Anyone who copies the file can use it.";
            let solution = Solution::command(
                "Add a password.",
                format!("keymanager ssh passwd {}", word(&key.name)),
            );
            findings.add(Severity::Warning, "no-passphrase", problem, solution);
        }
        public_file(&key, &files, &mut findings);
        if let Some(certificate) = &files.certificate {
            ssh_certificate(certificate, &key, now, &mut findings);
        }
    }
    for key in unlisted_keys(paths.ssh())? {
        let name = key.name;
        let mut findings = Findings {
            list,
            area: Area::Ssh,
            subject: name.clone(),
        };
        if let Some(problem) = key.problem {
            let problem = format!("It cannot be read: {problem}.");
            let solution = restore(
                "Restore it from a backup. If it is a DSA key, replace it.",
                &[format!("ssh/{name}")],
            );
            findings.add(Severity::Warning, "unreadable", problem, solution);
        } else {
            findings.outdated("old-format", &crate::ssh_keys::locked(&name));
        }
        let path = paths.ssh().join(&name);
        if is_exposed(&path).unwrap_or(false) {
            findings.exposed(path);
        }
    }
    Ok(())
}

/// What concerns user keys and authorities alike.
fn ssh_key(
    key: &SshKey,
    files: &Files,
    replace: &Replace,
    convert: String,
    findings: &mut Findings<'_>,
) {
    if files.exposed {
        findings.exposed(key.path.clone());
    }
    let old = old_algorithm(key);
    if let Some(old) = &old {
        // How to replace it depends on what it is used for.
        let solution = replace.weak.clone();
        findings.add(severity(old), "weak-algorithm", &old.what, solution);
    }
    // Whoever has to replace the key today needs no word about the future.
    let is_broken = old.is_some_and(|old| old.urgency == Urgency::Insecure);
    if !is_broken && key.strength == Some(Strength::Classical) {
        let small = ["Ed25519", "ECDSA P-256"].contains(&key.algorithm.as_str());
        let risk = "A future quantum computer could imitate you, but what you do today stays safe.";
        findings.classical(small, risk, replace.classical.clone());
    }
    if key.private.is_old() {
        findings.outdated("old-format", &old_file(&key.path).with_command(convert));
    }
}

const fn severity(old: &Outdated) -> Severity {
    match old.urgency {
        Urgency::Insecure => Severity::Serious,
        Urgency::Aging => Severity::Warning,
    }
}

fn public_file(key: &SshKey, files: &Files, findings: &mut Findings<'_>) {
    match files.public_file {
        PublicFile::Present => {}
        PublicFile::Missing => {
            let problem = "The file with the public key is missing. Some programs, such as git, \
                           need it.";
            let solution = Solution::command("Restore it.", "keymanager keys health --fix");
            *findings.add(Severity::Warning, "no-public-file", problem, solution) =
                Some(Fix::RestorePublicFile(key.name.clone()));
        }
        PublicFile::Wrong => {
            let problem = format!("{}.pub belongs to another key.", key.name);
            let solution = "Move that file away, then check again.";
            findings.add(Severity::Warning, "wrong-public-file", problem, solution);
        }
    }
}

fn ssh_certificate(
    certificate: &SshCertificate,
    key: &SshKey,
    now: u64,
    findings: &mut Findings<'_>,
) {
    let end = (certificate.valid_before != u64::MAX).then_some(certificate.valid_before);
    let solution = format!(
        "Get a new certificate, or delete {}-cert.pub if you no longer need it.",
        key.name
    );
    let start = certificate.valid_after;
    findings.end("Its SSH certificate", start, end, now, solution.as_str());
}

fn ssh_authorities(paths: &Paths, list: &mut Vec<Finding>) -> Result<()> {
    for authority in Authorities::new(paths.ssh_authorities()).list()? {
        let mut findings = Findings {
            list,
            area: Area::SshAuthority,
            subject: authority.name.clone(),
        };
        let replace = Replace::new(
            "Create a new authority, and let your servers trust both for a while.",
            new_keys::POST_QUANTUM_AUTHORITY,
            &format!("keymanager ssh-ca generate {}-new", word(&authority.name)),
        );
        ssh_key(
            &authority.key,
            &examine(&authority.key),
            &replace,
            format!("keymanager ssh-ca passwd {}", word(&authority.name)),
            &mut findings,
        );
        if authority.key.private.is_usable() && !authority.key.private.is_encrypted() {
            let problem = "It has no password. Anyone who copies the file can log in to every \
                           server that trusts it.";
            let solution = Solution::command(
                "Add a password.",
                format!("keymanager ssh-ca passwd {}", word(&authority.name)),
            );
            findings.add(Severity::Serious, "no-passphrase", problem, solution);
        }
    }
    Ok(())
}

fn openpgp_keys(paths: &Paths, now: u64, list: &mut Vec<Finding>) -> Result<()> {
    let store = PgpStore::new(paths.openpgp());
    let listing = store.list()?;
    let mut general = Findings {
        list,
        area: Area::Openpgp,
        subject: "OpenPGP keys".to_owned(),
    };
    for path in &listing.damaged {
        let problem = format!("{} cannot be read.", path.display());
        let solution = restore("Restore the file from a backup.", &[item("openpgp", path)]);
        general.add(Severity::Serious, "damaged", problem, solution);
    }
    for path in exposed_files(&paths.openpgp()) {
        general.exposed(path);
    }
    for key in &listing.keys {
        // Withdrawn keys are kept on purpose, to read old messages.
        if !key.has_secret() || key.info.status(now) == Status::Revoked {
            continue;
        }
        let mut findings = Findings {
            list,
            area: Area::Openpgp,
            subject: printable(key.info.name()),
        };
        openpgp_key(key, now, &mut findings);
        let id = &key.info.fingerprint;
        let is_on_card = key.on_card.iter().any(|part| part.fingerprint == *id);
        if (key.has_primary() || is_on_card) && !store.revocation_path(id).exists() {
            let problem = "There is no prepared revocation. If you lose the key, you cannot tell \
                           others to stop using it.";
            let solution = if is_on_card {
                // A card gives no copy of its keys, and we do not sign with it here.
                Solution::command(
                    "Make one with GnuPG while you have the card, and keep the file.",
                    format!("gpg --output revocation.asc --gen-revoke {id}"),
                )
            } else {
                Solution::command(
                    "Keep a backup of the key, so that you can still revoke it.",
                    "keymanager backup create",
                )
            };
            findings.add(Severity::Warning, "no-revocation", problem, solution);
        }
    }
    // A problem of GnuPG says nothing about the keys that are here.
    for key in through_gnupg::own_keys(paths).unwrap_or_default() {
        let mut here = listing.keys.iter().filter(|here| here.has_secret());
        if key.unusable || here.any(|here| here.info.fingerprint == key.fingerprint) {
            continue;
        }
        let mut findings = Findings {
            list,
            area: Area::Openpgp,
            subject: format!("{} (in GnuPG)", printable(key.name())),
        };
        for old in through_gnupg::outdated(&key) {
            findings.outdated("weak-algorithm", &old);
        }
    }
    Ok(())
}

fn openpgp_key(key: &PgpKey, now: u64, findings: &mut Findings<'_>) {
    let info = &key.info;
    let id = &info.fingerprint;
    let replace = Solution::command(
        "Create a new key, then revoke this one.",
        outdated_pgp::new_key(info.name()),
    );
    let replace_classical = || {
        Solution::command(
            "Create a new key, then revoke this one. GnuPG and older programs may be unable to use \
             the new key, so keep this one if you need them.",
            outdated_pgp::new_post_quantum_key(info.name()),
        )
    };
    // Only the primary key can extend it or add a subkey.
    let has_primary = key.has_primary();
    let extend = if has_primary {
        Solution::command(
            "Extend it.",
            format!("keymanager pgp expire {id} --expires 3y"),
        )
    } else if key.on_card.iter().any(|part| part.fingerprint == *id) {
        Solution::command(
            "Extend it with GnuPG, which can use the card.",
            format!("gpg --quick-set-expire {id} 3y"),
        )
    } else {
        "Extend it where its primary key is.".into()
    };
    findings.end("The key", info.created, info.expires, now, extend);

    let in_use = |expires: Option<u64>| expires.is_none_or(|end| end > now);
    let subkeys: Vec<_> = info.subkeys.iter().filter(|s| !s.revoked).collect();
    let encrypts = subkeys.iter().any(|s| s.encrypts && in_use(s.expires));
    if !encrypts && subkeys.iter().any(|s| s.encrypts) && info.status(now) == Status::Valid {
        let problem = "Its encryption subkey has expired, so nobody can encrypt for you.";
        let solution = if has_primary {
            Solution::command(
                "Add a new one.",
                format!("keymanager pgp rotate-encryption {id}"),
            )
        } else {
            replace
        };
        findings.add(Severity::Serious, "expired", problem, solution);
    }
    for old in outdated_pgp::of_key(key) {
        findings.outdated("weak-algorithm", &old);
    }
    // Others no longer encrypt for one that has expired. It stays for old messages.
    let used = || {
        let in_use = subkeys.iter().filter(|s| in_use(s.expires));
        in_use.copied()
    };
    let classical = Some(Strength::Classical);
    if used().any(|s| s.encrypts && s.strength == classical) {
        let problem = "Encryption is not post-quantum. Someone who records your messages now could \
                       read them with a future quantum computer.";
        let solution = replace_classical();
        findings.add(Severity::Warning, "not-post-quantum", problem, solution);
    } else if info.strength == classical {
        let signs = used().filter(|s| s.signs).map(|s| s.bits);
        let small = signs.chain([info.bits]).flatten().any(is_small_curve);
        findings.classical(small, FORGED, replace_classical());
    }
    if key.secret == SecretPart::Unencrypted || key.partly_open {
        let problem = if key.partly_open {
            "Only some of its parts have a password. Anyone who copies the file can use the \
             others."
        } else {
            "It has no password. Anyone who copies the file can use it."
        };
        let solution = Solution::command("Add a password.", format!("keymanager pgp passwd {id}"));
        findings.add(Severity::Warning, "no-passphrase", problem, solution);
    }
}

/// Files directly in a directory that other users can access.
fn exposed_files(directory: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(directory).into_iter().flatten();
    entries
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| path.is_file() && is_exposed(path).unwrap_or(false))
        .collect()
}

fn certificates(paths: &Paths, now: u64, list: &mut Vec<Finding>) -> Result<()> {
    let store = Store::new(paths.certificates());
    for entry in store.list()? {
        let mut findings = Findings {
            list,
            area: Area::Certificate,
            subject: entry.name.clone(),
        };
        // Also if the store could not read it.
        findings.exposed_key(store.directory(&entry.name)?.join("key.pem"));
        if entry.chain.is_empty()
            && entry.private == CertificateKey::Missing
            && !matches!(request_of(&store, &entry.name), Ok(Some(_)))
        {
            findings.unreadable_certificate();
        }
        certificate(&entry, now, &renewal(&store, &entry), &mut findings);
    }
    Ok(())
}

/// How to get a new certificate in place of this one.
fn renewal(store: &Store, entry: &CertificateEntry) -> Solution {
    let name = word(&entry.name);
    // An order that a later version wrote still says where it comes from.
    if !matches!(acme::Settings::load(store, &entry.name), Ok(None)) {
        return Solution::command("Renew it.", format!("keymanager cert acme renew {name}"));
    }
    let ours = replaceable(store, &entry.name).and_then(|old| issuer_of(store, &old));
    if ours.is_ok() {
        return Solution::command(
            "Renew it, or delete it if you no longer need it.",
            format!("keymanager cert issue {name} --replace"),
        );
    }
    if find(store, &entry.name).is_ok_and(|stored| stored.kind == Kind::Authority) {
        return Solution::command(
            "Create a new authority, and issue its certificates again.",
            format!("keymanager cert authority generate {name}-new"),
        );
    }
    "Get a new one where it comes from, or delete it if you no longer need it.".into()
}

fn certificate(entry: &CertificateEntry, now: u64, renew: &Solution, findings: &mut Findings<'_>) {
    // A request that still waits for its certificate has none.
    let is_waiting = entry.chain.is_empty();
    let unprotected = entry.private == CertificateKey::Unencrypted;
    let mut is_authority = false;
    if !is_waiting {
        let pem = Pem::iter_from_buffer(entry.chain.as_bytes()).next();
        let pem = pem.and_then(Result::ok);
        if let Some(certificate) = pem.as_ref().and_then(|pem| pem.parse_x509().ok()) {
            is_authority = certificate.is_ca();
            x509(&certificate, now, renew, findings);
        } else {
            findings.unreadable_certificate();
        }
    }
    if unprotected && is_authority {
        let problem = "The key of this authority has no password. Anyone who copies it can issue \
                       certificates that you trust.";
        let solution = Solution::command(
            "Add a password.",
            format!("keymanager cert passwd {}", word(&entry.name)),
        );
        findings.add(Severity::Serious, "no-passphrase", problem, solution);
    } else if unprotected {
        let problem = "The private key has no password, as most servers need it.";
        let solution = Solution::command(
            "If no server needs it, add one. Otherwise make sure that nobody else can read the \
             file or its backups.",
            format!("keymanager cert passwd {}", word(&entry.name)),
        );
        findings.add(Severity::Notice, "no-passphrase", problem, solution);
    }
}

/// What can happen to keys that only sign.
const FORGED: &str = "A future quantum computer could forge your signature.";

/// Ed25519 in certificates.
const ED25519: &str = "1.3.101.112";

/// Whether a key is on one of the curves that authorities want to be replaced first, see
/// `Family::SmallCurve`. No other key has so few bits.
const fn is_small_curve(bits: u32) -> bool {
    bits > 0 && bits < 384
}

fn is_post_quantum(oid: &str) -> bool {
    let signature = oid.strip_prefix(NIST_SIGNATURES);
    let signature = signature.and_then(|number| number.parse().ok());
    signature.is_some_and(|number: u32| number >= FIRST_PQ_SIGNATURE)
        || oid.starts_with(NIST_KEY_EXCHANGE)
}

fn x509(
    certificate: &X509Certificate<'_>,
    now: u64,
    renew: &Solution,
    findings: &mut Findings<'_>,
) {
    let time = |time: &x509_parser::time::ASN1Time| u64::try_from(time.timestamp()).unwrap_or(0);
    let validity = certificate.validity();
    // The last second still counts.
    let (start, end) = (time(&validity.not_before), time(&validity.not_after) + 1);
    findings.end("The certificate", start, Some(end), now, renew.clone());

    let replace = "Create a new one with a current algorithm.";
    // Nobody relies on the signature that a root puts on itself.
    let self_signed = certificate.subject() == certificate.issuer();
    let hash = match certificate
        .signature_algorithm
        .algorithm
        .to_id_string()
        .as_str()
    {
        "1.2.840.113549.1.1.4" => Some("MD5"),
        "1.2.840.113549.1.1.5" | "1.2.840.10045.4.1" | "1.2.840.10040.4.3" => Some("SHA-1"),
        _ => None,
    };
    if let Some(hash) = hash.filter(|_| !self_signed) {
        let problem = format!("It is signed with {hash}, which can be forged.");
        findings.add(Severity::Serious, "weak-algorithm", problem, replace);
    }
    let key = certificate.public_key();
    match key.parsed() {
        Ok(PublicKey::RSA(rsa)) => findings.rsa(rsa.key_size(), replace),
        Ok(PublicKey::DSA(_)) => {
            let problem = "DSA is outdated, and other programs drop it.";
            findings.add(Severity::Serious, "weak-algorithm", problem, replace);
        }
        _ => {}
    }
    if !is_post_quantum(&key.algorithm.algorithm.to_id_string()) {
        let small = match key.parsed() {
            Ok(PublicKey::EC(point)) => u32::try_from(point.key_size()).is_ok_and(is_small_curve),
            _ => key.algorithm.algorithm.to_id_string() == ED25519,
        };
        let risk = "Public web sites cannot use post-quantum keys yet; a private authority can.";
        let replace = if small {
            "Create a new one: with P-384 for public web sites, otherwise with a post-quantum key."
        } else {
            replace
        };
        findings.classical(small, risk, replace);
    }
}

/// The keys for age and minisign.
fn keys_for_files(paths: &Paths, list: &mut Vec<Finding>) -> Result<()> {
    let store = age_keys(paths);
    let keys = store.listing()?;
    damaged(
        &keys.damaged,
        Area::Age,
        |name| store.private_path(name),
        list,
    )?;
    for key in keys.keys {
        if key.private == FileKey::Missing {
            // The key of someone else.
            continue;
        }
        let mut findings = Findings {
            list,
            area: Area::Age,
            subject: key.name.clone(),
        };
        findings.exposed_key(store.private_path(&key.name)?);
        if key.algorithm().strength() == Strength::Classical {
            let problem = "Encryption is not post-quantum. Someone who records your files now \
                           could read them with a future quantum computer.";
            let solution = Solution::command(
                "Create a new key. Keep this one to open older files.",
                format!("keymanager age generate {}-new", word(&key.name)),
            );
            findings.add(Severity::Warning, "not-post-quantum", problem, solution);
        }
        if key.private == FileKey::Unencrypted {
            let problem = "It has no password. Anyone who copies the file can use it.";
            let solution = Solution::command(
                "Add a password.",
                format!("keymanager age passwd {}", word(&key.name)),
            );
            findings.add(Severity::Warning, "no-passphrase", problem, solution);
        }
    }

    let store = minisign_keys(paths);
    let keys = store.listing()?;
    let path = |name: &str| store.private_path(name);
    damaged(&keys.damaged, Area::Minisign, path, list)?;
    for key in keys.keys {
        if key.private == FileKey::Missing {
            continue;
        }
        let mut findings = Findings {
            list,
            area: Area::Minisign,
            subject: key.name.clone(),
        };
        findings.exposed_key(store.private_path(&key.name)?);
        if key.key.algorithm().strength() == Strength::Classical {
            let solution = Solution::command(
                "Create a new key with SLH-DSA, unless others still use minisign 0.12 or older, \
                 which cannot read it.",
                format!(
                    "keymanager minisign generate {}-new --algorithm {}",
                    word(&key.name),
                    Algorithm::SlhDsa.id()
                ),
            );
            findings.classical(true, FORGED, solution);
        }
        if key.private == FileKey::Unencrypted {
            let problem = "It has no password. Anyone who copies the file can use it.";
            let solution = Solution::command(
                "Add a password.",
                format!("keymanager minisign passwd {}", word(&key.name)),
            );
            findings.add(Severity::Warning, "no-passphrase", problem, solution);
        }
    }
    Ok(())
}

/// Mentions keys for files that cannot be used. Others may still read them.
fn damaged(
    keys: &[Damaged],
    area: Area,
    private_path: impl Fn(&str) -> Result<PathBuf, km_files::Error>,
    list: &mut Vec<Finding>,
) -> Result<()> {
    let folder = if area == Area::Age { "age" } else { "minisign" };
    for key in keys {
        let mut findings = Findings {
            list,
            area,
            subject: key.name.clone(),
        };
        let problem = format!("It cannot be used: {}.", key.reason);
        let path = private_path(&key.name)?;
        let items = [&path, &path.with_extension("pub")].map(|path| item(folder, path));
        let solution = restore("Restore it from a backup.", &items);
        findings.add(Severity::Serious, "damaged", problem, solution);
        findings.exposed_key(path);
    }
    Ok(())
}

/// The activity log is the only place that may know about backups.
fn backup(paths: &Paths, list: &mut Vec<Finding>) {
    let entries = user_actions(paths);
    if entries.is_empty() || entries.iter().any(|entry| entry.action == BACKED_UP) {
        return;
    }
    let mut findings = Findings {
        list,
        area: Area::Backup,
        subject: "of all keys".to_owned(),
    };
    let problem = "The activity log mentions no backup.";
    let solution = Solution::command(
        "Create one, unless you back up your files in another way.",
        "keymanager backup create",
    );
    findings.add(Severity::Notice, "no-backup", problem, solution);
}

/// Mentions files that a program left behind when it was stopped halfway. One can be
/// the only copy of a key, so it is up to the user to delete it.
fn leftovers(paths: &Paths, list: &mut Vec<Finding>) {
    let settings = paths.settings_file();
    let config = settings.parent().map(|folder| (folder, 1));
    // Certificates have folders of their own.
    let folders = [(paths.ssh(), 1), (paths.data(), 4)];
    let mut found = BTreeSet::new();
    for (folder, depth) in folders.into_iter().chain(config) {
        find_leftovers(folder, depth, &mut found);
    }
    for path in found {
        let mut findings = Findings {
            list,
            area: Area::File,
            subject: path.display().to_string(),
        };
        let problem = "A program that was stopped left it behind. It can be the only copy of a \
                       key.";
        let solution = "If all your keys are here and work, delete it. Otherwise keep it, and \
                        look into it.";
        findings.add(Severity::Warning, "leftover", problem, solution);
    }
}

fn find_leftovers(folder: &Path, depth: u8, found: &mut BTreeSet<PathBuf>) {
    let Some(depth) = depth.checked_sub(1) else {
        return;
    };
    for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
        let name = entry.file_name();
        // These always stay, and hold nothing.
        if LOCKS.iter().any(|lock| name == *lock) {
            continue;
        }
        // Both do not follow links.
        if name.to_string_lossy().starts_with(TEMPORARY) {
            let changed = entry.metadata().and_then(|data| data.modified());
            let age = changed.ok().and_then(|time| time.elapsed().ok());
            if age.is_none_or(|age| age > WRITING) {
                found.insert(entry.path());
            }
        } else if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            find_leftovers(&entry.path(), depth, found);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use km_core::algorithm::{CertAlgorithm, PgpProfile};
    use km_pgp::info::now;
    use secrecy::SecretString;

    struct Home {
        _dir: tempfile::TempDir,
        paths: Paths,
        secret: SecretString,
    }

    fn home() -> Home {
        let dir = tempfile::tempdir().unwrap();
        Home {
            paths: Paths::below(dir.path()),
            _dir: dir,
            secret: SecretString::from("correct horse"),
        }
    }

    impl Home {
        fn ssh(&self, algorithm: SshAlgorithm, protected: bool) -> SshKey {
            SshStore::new(self.paths.ssh())
                .generate("id", algorithm, "", protected.then_some(&self.secret))
                .unwrap()
        }

        /// Also makes sure that this program understands every command.
        fn found(&self) -> Vec<(Severity, &'static str)> {
            let list = check(&self.paths).unwrap();
            for command in list.iter().filter_map(|finding| finding.command.as_deref()) {
                if let Some(arguments) = command.strip_prefix("keymanager ") {
                    let words: Vec<_> =
                        arguments.split(' ').map(|w| w.trim_matches('\'')).collect();
                    crate::cli::check_arguments(&words).expect(command);
                }
            }
            list.iter().map(|f| (f.severity, f.check)).collect()
        }
    }

    #[test]
    fn protected_post_quantum_keys_are_fine() {
        let home = home();
        home.ssh(SshAlgorithm::default(), true);
        Authorities::new(home.paths.ssh_authorities())
            .create("ca", SshAlgorithm::default(), Some(&home.secret))
            .unwrap();
        PgpStore::new(home.paths.openpgp())
            .generate(
                PgpProfile::default(),
                "Me",
                Some(now() + 365 * DAY),
                Some(&home.secret),
            )
            .unwrap();
        assert_eq!(check(&home.paths).unwrap(), []);
    }

    #[test]
    fn keys_on_cards_are_checked() {
        let home = home();
        let store = PgpStore::new(home.paths.openpgp());
        let end = Some(now() + 400 * DAY);
        let key = store
            .generate(PgpProfile::GnupgCompatible, "Me", end, Some(&home.secret))
            .unwrap();
        let id = &key.info.fingerprint;
        let mut parts = vec![id.clone()];
        parts.extend(key.info.subkeys.iter().map(|s| s.fingerprint.clone()));
        let card = [1; 16];
        let key = store.move_to_card(id, &card, &parts).unwrap();
        assert_eq!(key.secret, SecretPart::Missing);
        assert_eq!(home.found(), [(Severity::Warning, "not-post-quantum")]);
        std::fs::remove_file(store.revocation_path(id)).unwrap();
        let list = check(&home.paths).unwrap();
        let missing = list.iter().find(|f| f.check == "no-revocation").unwrap();
        // This program cannot sign with the primary key on a card.
        assert!(missing.command.as_ref().unwrap().starts_with("gpg "));
        let mut list = Vec::new();
        let mut findings = Findings {
            list: &mut list,
            area: Area::Openpgp,
            subject: String::new(),
        };
        openpgp_key(&key, now() + 500 * DAY, &mut findings);
        assert_eq!(list[0].check, "expired");
        assert!(list[0].command.as_ref().unwrap().starts_with("gpg "));
    }

    #[test]
    fn files_that_were_left_behind_are_mentioned_and_kept() {
        let home = home();
        let store = Store::new(home.paths.certificates());
        store.save_chain("web", "").unwrap();
        store.write("web", "request.pem", "request").unwrap();
        let folders = [
            home.paths.ssh().to_owned(),
            home.paths.openpgp(),
            store.directory("web").unwrap(),
            home.paths.settings_file().parent().unwrap().to_owned(),
        ];
        let old = std::time::SystemTime::now() - Duration::from_hours(1);
        let mut files = Vec::new();
        for folder in &folders {
            std::fs::create_dir_all(folder).unwrap();
            let path = folder.join(".keymanager-abc");
            km_platform::fs::write_private(&path, b"", km_platform::fs::Existing::Keep).unwrap();
            let file = std::fs::File::options().write(true).open(path).unwrap();
            files.push(file);
        }
        // These always stay, also when nobody holds the lock.
        for folder in [home.paths.certificates(), home.paths.data().to_owned()] {
            for name in LOCKS {
                files.push(std::fs::File::create(folder.join(name)).unwrap());
            }
        }
        // Someone may be writing them just now.
        assert_eq!(home.found(), []);
        for file in &files {
            file.set_modified(old).unwrap();
        }
        assert_eq!(home.found(), [(Severity::Warning, "leftover"); 4]);
        let list = check(&home.paths).unwrap();
        assert!(list.iter().all(|finding| finding.fix.is_none()));
        assert!(folders.iter().all(|f| f.join(".keymanager-abc").exists()));
    }

    #[test]
    fn unprotected_classical_ssh_key_is_mentioned() {
        let home = home();
        home.ssh(SshAlgorithm::Ed25519, false);
        let expected = [
            (Severity::Warning, "not-post-quantum"),
            (Severity::Warning, "no-passphrase"),
        ];
        assert_eq!(home.found(), expected);
    }

    #[test]
    fn only_keys_on_small_curves_have_to_be_replaced_soon() {
        for (algorithm, severity) in [
            (SshAlgorithm::Ed25519, Severity::Warning),
            (SshAlgorithm::EcdsaP256, Severity::Warning),
            (SshAlgorithm::EcdsaP384, Severity::Notice),
        ] {
            let home = home();
            home.ssh(algorithm, true);
            assert_eq!(
                home.found(),
                [(severity, "not-post-quantum")],
                "{algorithm}"
            );
        }
        assert!(is_small_curve(255) && is_small_curve(256));
        assert!(!is_small_curve(384) && !is_small_curve(3072));
    }

    /// The usual algorithm can be a classical one, because of the installed programs or
    /// the settings. The new key would have the same problem then.
    #[test]
    fn advice_for_classical_keys_leads_to_post_quantum_ones() {
        let home = home();
        home.ssh(SshAlgorithm::Ed25519, true);
        Authorities::new(home.paths.ssh_authorities())
            .create("ca", SshAlgorithm::Ed25519, Some(&home.secret))
            .unwrap();
        let end = Some(now() + 365 * DAY);
        PgpStore::new(home.paths.openpgp())
            .generate(PgpProfile::GnupgCompatible, "Me", end, Some(&home.secret))
            .unwrap();
        // Also makes sure that the commands are understood.
        assert_eq!(home.found().len(), 3);
        let commands = check(&home.paths).unwrap().into_iter().map(|finding| {
            assert_eq!(finding.check, "not-post-quantum");
            finding.command.unwrap()
        });
        let expected = [
            "keymanager keys rotate id --algorithm mldsa44-ed25519",
            "keymanager ssh-ca generate ca-new --algorithm mldsa44-ed25519",
            "keymanager pgp generate 'Me' --algorithm mldsa65-mlkem768",
        ];
        assert_eq!(commands.collect::<Vec<_>>(), expected);
    }

    #[test]
    fn weak_key_can_be_replaced_by_any_current_one() {
        let home = home();
        let mut key = PgpStore::new(home.paths.openpgp())
            .generate(PgpProfile::default(), "Me", None, Some(&home.secret))
            .unwrap();
        (key.info.algorithm_number, key.info.bits) = (1, Some(1024));
        let mut list = Vec::new();
        let mut findings = Findings {
            list: &mut list,
            area: Area::Openpgp,
            subject: String::new(),
        };
        openpgp_key(&key, now(), &mut findings);
        let weak = list.iter().find(|f| f.check == "weak-algorithm").unwrap();
        assert_eq!(
            weak.command.as_deref(),
            Some("keymanager pgp generate 'Me'")
        );
    }

    #[cfg(unix)]
    #[test]
    fn simple_problems_are_fixed() {
        use std::os::unix::fs::PermissionsExt;
        let home = home();
        let key = home.ssh(SshAlgorithm::default(), true);
        std::fs::set_permissions(&key.path, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::remove_file(home.paths.ssh().join("id.pub")).unwrap();
        let expected = [
            (Severity::Serious, "permissions"),
            (Severity::Warning, "no-public-file"),
        ];
        assert_eq!(home.found(), expected);
        for finding in check(&home.paths).unwrap() {
            finding.fix.unwrap().apply(&home.paths).unwrap();
        }
        // The fixes are in the activity log now, which knows of no backup.
        assert_eq!(home.found(), [(Severity::Notice, "no-backup")]);
        crate::activity::record(&home.paths, BACKED_UP, "x");
        assert_eq!(home.found(), []);
    }

    #[test]
    fn openpgp_keys_are_checked_for_age_and_algorithm() {
        let home = home();
        let store = PgpStore::new(home.paths.openpgp());
        let secret = Some(&home.secret);
        let end = Some(now() + 5 * DAY);
        let mut key = store
            .generate(PgpProfile::default(), "Me", end, secret)
            .unwrap();
        // It was meant to last only five days.
        assert_eq!(home.found(), []);
        let mut list = Vec::new();
        let mut findings = Findings {
            list: &mut list,
            area: Area::Openpgp,
            subject: String::new(),
        };
        openpgp_key(&key, now() + 4 * DAY, &mut findings);
        (key.info.algorithm_number, key.info.bits) = (1, Some(1024));
        openpgp_key(&key, now() + 6 * DAY, &mut findings);
        let checks: Vec<_> = list.iter().map(|f| (f.severity, f.check)).collect();
        let expected = [
            (Severity::Warning, "expires-soon"),
            (Severity::Serious, "expired"),
            (Severity::Serious, "weak-algorithm"),
        ];
        assert_eq!(checks, expected);

        store.delete(&key.info.fingerprint).unwrap();
        let key = store
            .generate(PgpProfile::GnupgCompatible, "Me", None, None)
            .unwrap();
        std::fs::remove_file(store.revocation_path(&key.info.fingerprint)).unwrap();
        let expected = [
            (Severity::Warning, "not-post-quantum"),
            (Severity::Warning, "no-passphrase"),
            (Severity::Warning, "no-revocation"),
        ];
        assert_eq!(home.found(), expected);
    }

    #[test]
    fn expired_subkey_for_old_messages_is_no_problem() {
        let home = home();
        let store = PgpStore::new(home.paths.openpgp());
        let mut key = store
            .generate(PgpProfile::default(), "Me", None, Some(&home.secret))
            .unwrap();
        let mut old = key
            .info
            .subkeys
            .iter()
            .find(|s| s.encrypts)
            .unwrap()
            .clone();
        old.strength = Some(Strength::Classical);
        old.algorithm_number = 16;
        key.info.subkeys.push(old);
        let checks = |key: &PgpKey| {
            let mut list = Vec::new();
            let mut findings = Findings {
                list: &mut list,
                area: Area::Openpgp,
                subject: String::new(),
            };
            openpgp_key(key, now(), &mut findings);
            list.iter().map(|f| f.check).collect::<Vec<_>>()
        };
        assert_eq!(checks(&key), ["weak-algorithm", "not-post-quantum"]);
        key.info.subkeys.last_mut().unwrap().expires = Some(now() - DAY);
        assert_eq!(checks(&key), [] as [&str; 0]);
    }

    #[test]
    fn commands_can_be_copied_into_a_shell() {
        assert_eq!(word("/home/me/.ssh/id_rsa"), "/home/me/.ssh/id_rsa");
        assert_eq!(word("Jo's key; ls"), "'Jo'\\''s key; ls'");
        #[cfg(not(windows))]
        assert_eq!(word("a\\b"), "'a\\b'");
    }

    #[test]
    fn openpgp_key_with_an_open_subkey_is_not_fine() {
        let home = home();
        let store = PgpStore::new(home.paths.openpgp());
        let key = store
            .generate(PgpProfile::default(), "Me", None, Some(&home.secret))
            .unwrap();
        assert_eq!(home.found(), []);
        let id = &key.info.fingerprint;
        let mut secret = store.secret_key(id).unwrap();
        let password = secrecy::ExposeSecret::expose_secret(&home.secret).into();
        secret.secret_subkeys[0]
            .key
            .remove_password(&password)
            .unwrap();
        let path = home.paths.openpgp().join(format!("{id}.key.asc"));
        let text = secret.to_armored_string(None.into()).unwrap();
        km_platform::fs::write_private(&path, text.as_bytes(), km_platform::fs::Existing::Replace)
            .unwrap();
        assert_eq!(home.found(), [(Severity::Warning, "no-passphrase")]);
        store
            .change_passphrase(id, Some(&home.secret), Some(&home.secret))
            .unwrap();
        assert_eq!(home.found(), []);
    }

    #[test]
    fn age_and_minisign_keys_are_checked() {
        use km_files::{age, minisign};
        let home = home();
        let (age_store, mini_store) = (age_keys(&home.paths), minisign_keys(&home.paths));
        let secret = Some(&home.secret);
        age_store
            .generate("good", age::Algorithm::Hybrid, secret)
            .unwrap();
        mini_store
            .generate("good", minisign::Algorithm::SlhDsa, secret)
            .unwrap();
        // Nothing is wrong with the keys of other people.
        let other = tempfile::tempdir().unwrap();
        let other = Paths::below(other.path());
        let key = age_keys(&other)
            .generate("x", age::Algorithm::X25519, None)
            .unwrap();
        age_store
            .import("friend", &key.recipient.to_string(), None)
            .unwrap();
        assert_eq!(check(&home.paths).unwrap(), []);

        age_store
            .generate("old", age::Algorithm::X25519, None)
            .unwrap();
        mini_store
            .generate("old", minisign::Algorithm::Ed25519, None)
            .unwrap();
        let list = check(&home.paths).unwrap();
        assert!(list.iter().all(|finding| finding.subject == "old"));
        let found: Vec<_> = list.iter().map(|f| (f.severity, f.area, f.check)).collect();
        let expected = [
            (Severity::Warning, Area::Age, "not-post-quantum"),
            (Severity::Warning, Area::Age, "no-passphrase"),
            (Severity::Warning, Area::Minisign, "not-post-quantum"),
            (Severity::Warning, Area::Minisign, "no-passphrase"),
        ];
        assert_eq!(found, expected);
    }

    #[test]
    fn damaged_age_and_minisign_keys_are_not_fine() {
        let home = home();
        let secret = Some(&home.secret);
        let (age_store, mini_store) = (age_keys(&home.paths), minisign_keys(&home.paths));
        age_store
            .generate("a", km_files::age::Algorithm::Hybrid, secret)
            .unwrap();
        mini_store
            .generate("m", km_files::minisign::Algorithm::SlhDsa, secret)
            .unwrap();
        let public = |path: PathBuf| path.with_extension("pub");
        std::fs::write(public(age_store.private_path("a").unwrap()), "nonsense").unwrap();
        std::fs::remove_file(public(mini_store.private_path("m").unwrap())).unwrap();
        assert_eq!(home.found(), [(Severity::Serious, "damaged"); 2]);
        // Something else in place of the folder.
        let dir = age_store.private_path("a").unwrap();
        let dir = dir.parent().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        std::fs::write(dir, "").unwrap();
        assert!(check(&home.paths).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn exposed_age_and_minisign_keys_are_fixed() {
        use std::os::unix::fs::PermissionsExt;
        let home = home();
        let secret = Some(&home.secret);
        let (age_store, mini_store) = (age_keys(&home.paths), minisign_keys(&home.paths));
        age_store
            .generate("a", km_files::age::Algorithm::Hybrid, secret)
            .unwrap();
        mini_store
            .generate("m", km_files::minisign::Algorithm::SlhDsa, secret)
            .unwrap();
        for path in [age_store.private_path("a"), mini_store.private_path("m")] {
            let readable = std::fs::Permissions::from_mode(0o644);
            std::fs::set_permissions(path.unwrap(), readable).unwrap();
        }
        assert_eq!(home.found(), [(Severity::Serious, "permissions"); 2]);
        for finding in check(&home.paths).unwrap() {
            finding.fix.unwrap().apply(&home.paths).unwrap();
        }
        crate::activity::record(&home.paths, BACKED_UP, "x");
        assert_eq!(home.found(), []);
    }

    #[test]
    fn certificates_are_checked_for_age_and_algorithm() {
        use km_x509::{ca::generate_key, issue};
        let home = home();
        let store = Store::new(home.paths.certificates());
        let end = issue::now() + 3650 * 24 * 60 * 60;
        let subject = issue::Subject {
            common_name: "Root".to_owned(),
            ..issue::Subject::default()
        };
        let key = generate_key(CertAlgorithm::MlDsa65).unwrap();
        let root = issue::root(&subject, &key, end, None).unwrap().chain;
        store
            .save_key("root", &key.serialize_der(), Some(&home.secret))
            .unwrap();
        store.save_chain("root", &root).unwrap();
        let issuer = issue::Issuer::new("root", &root, &key.serialize_der()).unwrap();
        assert_eq!(home.found(), []);
        let template = issue::Template {
            names: vec!["example.org".parse().unwrap()],
            usages: vec![issue::Usage::Server],
            not_after: end,
            ..issue::Template::default()
        };
        let key = generate_key(CertAlgorithm::EcdsaP256).unwrap();
        let certificate = issuer.issue(&template, &key).unwrap();
        store.save_key("web", &key.serialize_der(), None).unwrap();
        // Until the certificate arrives, there is only a key.
        assert_eq!(home.found(), [(Severity::Notice, "no-passphrase")]);
        store.save_chain("web", &certificate.chain).unwrap();
        let expected = [
            (Severity::Warning, "not-post-quantum"),
            (Severity::Notice, "no-passphrase"),
        ];
        assert_eq!(home.found(), expected);

        let entry = store.get("web").unwrap();
        let mut list = Vec::new();
        let mut findings = Findings {
            list: &mut list,
            area: Area::Certificate,
            subject: String::new(),
        };
        super::certificate(&entry, end + 1, &renewal(&store, &entry), &mut findings);
        assert_eq!(list[0].check, "expired");
        let renew = |list: &[Finding]| list[0].command.clone().unwrap();
        assert_eq!(renew(&list), "keymanager cert issue web --replace");
        store
            .save_chain(
                "web",
                "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            )
            .unwrap();
        assert_eq!(home.found()[0], (Severity::Serious, "damaged"));
    }

    #[test]
    fn unreadable_certificates_are_damaged() {
        let home = home();
        let store = Store::new(home.paths.certificates());
        for text in ["", "nonsense"] {
            store.save_chain("web", text).unwrap();
            assert_eq!(home.found(), [(Severity::Serious, "damaged")], "{text}");
        }
        // One that waits for its certificate is fine.
        store.save_chain("web", "").unwrap();
        store.write("web", "request.pem", "request").unwrap();
        assert_eq!(home.found(), []);
    }

    #[test]
    fn expired_ssh_certificate_is_found() {
        use km_ssh::authority::{Kind, Request};
        let home = home();
        let key = home.ssh(SshAlgorithm::default(), true);
        let authorities = Authorities::new(home.paths.ssh_authorities());
        let secret = Some(&home.secret);
        let algorithm = SshAlgorithm::default();
        authorities.create("ca", algorithm, secret).unwrap();
        let request = Request {
            kind: Kind::User,
            key_id: "me".to_owned(),
            principals: vec!["me".to_owned()],
            valid_after: now() - 2 * DAY,
            valid_before: now() - DAY,
            force_command: None,
            source_addresses: Vec::new(),
            extensions: Vec::new(),
        };
        let certificate = authorities
            .issue("ca", secret, &key.public_key, &request)
            .unwrap();
        std::fs::write(home.paths.ssh().join("id-cert.pub"), certificate.text).unwrap();
        assert_eq!(home.found(), [(Severity::Serious, "expired")]);
    }

    #[test]
    fn post_quantum_algorithms_are_recognised() {
        for name in ["2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.4.2"] {
            assert!(is_post_quantum(name), "{name}");
        }
        // ECDSA with SHA-3, and a key for ECDSA.
        for name in ["2.16.840.1.101.3.4.3.10", "1.2.840.10045.2.1"] {
            assert!(!is_post_quantum(name), "{name}");
        }
    }

    #[test]
    fn end_is_near_in_the_last_quarter_or_month() {
        let year = 365 * DAY;
        assert!(ends_soon(0, year, year - 30 * DAY));
        assert!(!ends_soon(0, year, year - 31 * DAY));
        assert!(ends_soon(0, 8 * DAY, 6 * DAY));
        assert!(!ends_soon(0, 8 * DAY, 5 * DAY));
        // What is over is not near its end.
        assert!(!ends_soon(0, year, year + 1));
    }
}
