//! What the command line, the graphical interface and the program for git have
//! in common when they use certificates.

use crate::messages::printable;
use crate::{activity, dates};
use anyhow::{Context as _, Result, bail};
use km_core::outdated::Outdated;
use km_core::settings::{Settings, SettingsError};
use km_platform::paths::Paths;
use km_x509::chain::{
    Authorities, Certificate, ChainError, Purpose, Trust, check as check_trust, find_certificate,
};
use km_x509::cms::{
    self, Cipher, CmsError, Envelope, Kind, Placement, Recipient, Signer, Verdict, mail,
    mail::Format,
};
use km_x509::inspect::read_revocation_lists;
pub use km_x509::issue::now;
use km_x509::manage;
use km_x509::store::{Entry, PrivatePart, Store};
use km_x509::system::{self, Place, SystemAuthorities};
use km_x509::timestamp::{self, Timestamp};
use km_x509::trust::{Revocation, Trusted, TrustedBy, Voucher, Vouchers};
use km_x509::verify::Check;
use km_x509::weak::Weak;
use secrecy::SecretString;
use serde::Serialize;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// What a signature or timestamp means for the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    /// Genuine, and a trusted authority vouches for the signer.
    Trusted,
    /// Intact, but nobody trusted vouches for the signer.
    UnknownSigner,
    /// Intact, but a certificate has expired.
    Expired,
    /// Not to be relied on.
    Invalid,
}

/// The result of checking a signature or timestamp, in words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub outcome: Outcome,
    pub summary: String,
    /// Name in the certificate of the signer.
    pub signer: Option<String>,
    pub issuer: Option<String>,
    /// The authority that vouches for the signer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority: Option<String>,
    /// Who trusts that authority.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trusted_by: Option<TrustedBy>,
    /// Fingerprint of the certificate.
    pub fingerprint: Option<String>,
    /// Time in seconds since 1970. Only a timestamp proves it; a signature
    /// merely states it.
    pub time: Option<u64>,
    /// What is known about the revocation of the certificate.
    pub revocation: Option<String>,
    /// Mail addresses that the certificate confirms. `None` for timestamps.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub emails: Option<Vec<String>>,
    /// What the user should notice about the sender of a mail.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    /// What the result relies on although it should be replaced.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub outdated: Vec<Outdated>,
    /// What the user would have to accept, if it was refused only because of weak
    /// signatures.
    #[serde(skip)]
    pub needs: Weak,
    /// Whether the signature fits the contents.
    #[serde(skip)]
    pub intact: bool,
}

impl Report {
    fn new(certificate: Option<&Certificate>, outcome: Outcome, summary: String) -> Self {
        Self {
            outcome,
            summary,
            signer: certificate.map(|c| printable(&c.name)),
            issuer: certificate.map(|c| printable(&c.issuer)),
            authority: None,
            trusted_by: None,
            fingerprint: certificate.map(Certificate::fingerprint),
            time: None,
            revocation: None,
            emails: None,
            warning: None,
            outdated: Vec::new(),
            needs: Weak::NONE,
            intact: false,
        }
    }

    /// Notes who vouches for the signer.
    fn by(mut self, voucher: Option<&Voucher>) -> Self {
        self.authority = voucher.map(|voucher| printable(&voucher.name));
        self.trusted_by = voucher.map(|voucher| voucher.by);
        self
    }

    /// Everything below the summary.
    pub fn details(&self) -> String {
        match &self.warning {
            Some(warning) => format!("Warning: {warning}\n{}", self.facts()),
            None => self.facts(),
        }
    }

    /// The certificate and the time.
    pub fn facts(&self) -> String {
        let mut lines = Vec::new();
        if let Some(emails) = &self.emails {
            let list = if emails.is_empty() {
                "none".to_owned()
            } else {
                emails.join(", ")
            };
            lines.push(format!("Certified addresses: {list}"));
        }
        if let Some(time) = self.time {
            lines.push(format!("Time: {}", dates::format_exact(time)));
        }
        if let Some(issuer) = &self.issuer {
            lines.push(format!("Issued by: {issuer}"));
        }
        if let Some((authority, by)) = self.authority.as_ref().zip(self.trusted_by) {
            lines.push(format!("Authority: {authority}, {}", by.label()));
        }
        if let Some(fingerprint) = &self.fingerprint {
            lines.push(format!("Certificate: {fingerprint}"));
        }
        if let Some(revocation) = &self.revocation {
            lines.push(format!("Revocation: {revocation}"));
        }
        lines.join("\n")
    }

    /// Compares the certificate with the sender whom a mail names. Anyone can
    /// write any sender, and most programs show only that one.
    fn check_sender(&mut self, sender: &[String]) {
        let Some(emails) = self.emails.as_ref().filter(|_| self.intact) else {
            return;
        };
        let is_certified = |address: &String| {
            let address = printable(address);
            emails.iter().any(|own| own.eq_ignore_ascii_case(&address))
        };
        if !sender.is_empty() && sender.iter().all(is_certified) {
            return;
        }
        let names: Vec<_> = sender
            .iter()
            .filter(|address| !address.is_empty())
            .map(|address| printable(address))
            .collect();
        self.warning = Some(if names.is_empty() {
            "the sender of the mail cannot be read, so it may be someone else than the signer."
                .to_owned()
        } else {
            format!(
                "the mail claims to come from {}, which the certificate does not confirm.",
                names.join(", ")
            )
        });
        if self.outcome == Outcome::Trusted {
            self.outcome = Outcome::UnknownSigner;
            let name = self.signer.as_deref().unwrap_or("someone unknown");
            self.summary = format!("Signed by {name}, who is not the sender of the mail.");
        }
    }

    /// Notes that the file which the signature seems to belong to is not what was
    /// signed.
    fn belongs_to_other_contents(&mut self, file: &Path) {
        if self.outcome == Outcome::Invalid {
            return;
        }
        self.outcome = Outcome::Invalid;
        let file = file.file_name().unwrap_or_default().to_string_lossy();
        self.summary = format!(
            "NOT VALID: the message contains something else than the file {} next to it.",
            printable(&file)
        );
        self.needs = Weak::NONE;
        self.intact = false;
    }
}

/// Why short RSA keys are refused, and what to do about it.
pub const SHORT_RSA_ADVICE: &str = "RSA keys with fewer than 2048 bits can be broken, so \
                                    signatures by them prove nothing. Ask for a new one by a new \
                                    key.";

/// Why SHA-1 is refused, and what to do about it.
pub const SHA1_ADVICE: &str = "Others can forge signatures with SHA-1, so this proves nothing. \
                               Ask for a new one with SHA-256.";

/// Combines several signatures: one wrong signature spoils the result, and one
/// that is trusted is enough.
pub fn overall(reports: &[Report]) -> Outcome {
    let has = |outcome| reports.iter().any(|report| report.outcome == outcome);
    if reports.is_empty() || has(Outcome::Invalid) {
        Outcome::Invalid
    } else if has(Outcome::Trusted) {
        Outcome::Trusted
    } else if has(Outcome::Expired) {
        Outcome::Expired
    } else {
        Outcome::UnknownSigner
    }
}

/// Says whether there was any information about revocation. A revoked
/// certificate is a result of its own.
pub fn describe_revocation(revocation: &Revocation) -> Option<String> {
    match revocation {
        Revocation::NotRevoked => Some("not revoked".to_owned()),
        Revocation::Unknown => Some("no list to check".to_owned()),
        Revocation::UnknownAuthority(name) => Some(format!(
            "no list to check for the authority {}",
            printable(name)
        )),
        Revocation::Revoked(_) => Some("revoked".to_owned()),
        Revocation::Outdated => Some("the list is out of date".to_owned()),
        Revocation::NotApplicable | Revocation::TooManyIssuers => None,
    }
}

fn name_of(certificate: Option<&Certificate>) -> String {
    certificate.map_or_else(|| "someone unknown".to_owned(), |c| printable(&c.name))
}

fn describe(signature: &cms::Signature) -> Report {
    let certificate = signature.certificate.as_ref();
    let name = name_of(certificate);
    let (outcome, summary) = match &signature.verdict {
        Verdict::Trusted => (Outcome::Trusted, format!("Valid signature by {name}.")),
        Verdict::UnknownSigner => (
            Outcome::UnknownSigner,
            format!("Intact, but no authority that you trust vouches for {name}."),
        ),
        Verdict::Expired { when_signed: true } => (
            Outcome::Expired,
            format!(
                "Intact, but the certificate of {name} has expired since. Only the signer says \
                 that it was made before that."
            ),
        ),
        Verdict::Expired { when_signed: false } => (
            Outcome::Expired,
            if signature
                .time
                .zip(certificate)
                .is_some_and(|(time, own)| time > own.not_after)
            {
                format!("Made with the certificate of {name} after it had expired.")
            } else {
                format!(
                    "Intact, but the certificate of {name} has expired, and nothing says that it \
                     was valid when this was signed."
                )
            },
        ),
        Verdict::Revoked(reason) | Verdict::Invalid(reason) => (
            Outcome::Invalid,
            format!("NOT VALID: {}.", printable(reason)),
        ),
    };
    Report {
        emails: certificate.map(|c| c.emails.iter().map(|email| printable(email)).collect()),
        revocation: certificate.and_then(|_| describe_revocation(&signature.revocation)),
        time: signature.time,
        outdated: signature.outdated.clone(),
        needs: signature.needs,
        intact: signature.intact,
        ..Report::new(certificate, outcome, summary).by(signature.voucher.as_ref())
    }
}

/// Puts the result of checking a timestamp in words.
pub fn describe_timestamp(timestamp: &Timestamp) -> Report {
    let certificate = timestamp.certificate.as_ref();
    let name = name_of(certificate);
    let time = dates::format_exact(timestamp.time);
    let (outcome, summary) = match &timestamp.verdict {
        Verdict::Trusted => (
            Outcome::Trusted,
            format!("The file existed on {time}. {name} confirms it."),
        ),
        Verdict::UnknownSigner => (
            Outcome::UnknownSigner,
            format!(
                "{name} states that the file existed on {time}, but no authority that you trust \
                 vouches for that server."
            ),
        ),
        Verdict::Expired { when_signed } => (
            Outcome::Expired,
            format!(
                "{name} states that the file existed on {time}. Its certificate {}, so this is \
                 no longer proof.",
                if *when_signed {
                    "has expired since"
                } else {
                    "was not valid then"
                }
            ),
        ),
        Verdict::Revoked(reason) | Verdict::Invalid(reason) => (
            Outcome::Invalid,
            format!("NOT VALID: {}.", printable(reason)),
        ),
    };
    Report {
        revocation: certificate.and_then(|_| describe_revocation(&timestamp.revocation)),
        time: Some(timestamp.time),
        outdated: timestamp.outdated.clone(),
        needs: timestamp.needs,
        intact: outcome != Outcome::Invalid,
        ..Report::new(certificate, outcome, summary).by(timestamp.voucher.as_ref())
    }
}

/// The answer of a time server that proves something.
pub struct Obtained {
    pub answer: Vec<u8>,
    pub timestamp: Timestamp,
    pub report: Report,
}

/// Fails if the file for a result is there. An earlier timestamp may prove
/// more, and nothing should be sent when the answer cannot be saved.
pub fn check_vacant(file: &Path) -> Result<()> {
    if file.exists() {
        bail!("{} exists already", file.display());
    }
    Ok(())
}

/// Gets a timestamp for data, and refuses one that proves nothing.
pub fn obtain_timestamp(
    server: &str,
    data: &[u8],
    hash: timestamp::Hash,
    trusted: &Trusted,
) -> Result<Obtained> {
    let request = timestamp::Request::new(data, hash)?;
    let answer = timestamp::fetch(server, &request)?;
    let request = Some(&request);
    let timestamp = timestamp::verify(&answer, data, request, trusted, now(), Weak::NONE)?;
    let report = describe_timestamp(&timestamp);
    if matches!(report.outcome, Outcome::Invalid | Outcome::Expired) {
        bail!("the server sent an unusable timestamp. {}", report.summary);
    }
    Ok(Obtained {
        answer,
        timestamp,
        report,
    })
}

pub fn store(paths: &Paths) -> Store {
    Store::new(paths.certificates())
}

/// The list of authorities that the user chose to trust.
pub fn authorities(paths: &Paths) -> Authorities {
    Authorities::below(paths.data())
}

/// The authorities that the system trusts, no matter what the settings say.
pub fn all_system_authorities(paths: &Paths) -> SystemAuthorities {
    system::load(&if paths.is_relocated() {
        // Tests and portable installations must not depend on this computer.
        Place::Folder(paths.system_root().join("system-authorities"))
    } else {
        Place::System
    })
}

/// Whether the user wants to trust the authorities that the system trusts.
///
/// # Errors
/// Fails if the settings cannot be read. The user may have turned them off.
pub fn trusts_system(paths: &Paths) -> Result<bool, SettingsError> {
    Ok(Settings::load(paths)?.certificates.trust_system)
}

/// Why authorities of the system do not count, as a sentence for the user.
pub fn system_problem(reason: &str) -> String {
    format!(
        "Not all authorities that this system trusts can be used: {}",
        printable(reason)
    )
}

/// The authorities that the system trusts, unless the user turned them off.
/// The problem is a sentence for the user.
pub fn system_authorities(paths: &Paths) -> SystemAuthorities {
    let mut found = match trusts_system(paths) {
        Ok(true) => all_system_authorities(paths),
        Ok(false) => SystemAuthorities::default(),
        // The user may have turned them off.
        Err(error) => SystemAuthorities {
            certificates: Vec::new(),
            problem: Some(error.to_string()),
        },
    };
    found.problem = found.problem.map(|problem| system_problem(&problem));
    found
}

/// Reads the certificates in a file.
pub fn read_file(file: &Path) -> Result<Vec<Certificate>> {
    let data = std::fs::read(file).with_context(|| format!("cannot read {}", file.display()))?;
    Certificate::read_all(&data).with_context(|| format!("cannot use {}", file.display()))
}

/// Reads the certificate of an authority that the user may want to trust.
pub fn read_authority(file: &Path) -> Result<Certificate> {
    let mut list = read_file(file)?;
    if list.len() != 1 {
        bail!("the file contains several certificates; trust them one by one");
    }
    Ok(list.remove(0))
}

/// Like [`read_authority`], for the name of a stored certificate, a file, or the
/// name or fingerprint of an authority that the user stopped trusting.
pub fn find_authority(paths: &Paths, name: &str) -> Result<Certificate> {
    if store(paths).get(name).is_ok() {
        // Those of its issuers come after it.
        return Ok(find(paths, name)?.swap_remove(0));
    }
    if !Path::new(name).is_file() {
        let distrusted = authorities(paths).distrusted()?;
        return find_certificate(&distrusted, name)
            .cloned()
            .with_context(|| {
                format!("there is neither a stored certificate nor a file named `{name}`")
            });
    }
    read_authority(Path::new(name))
}

/// Like [`find_authority`], but without the names of stored certificates.
pub fn find_trustable(paths: &Paths, file: &Path) -> Result<Certificate> {
    let distrusted = authorities(paths).distrusted()?;
    let query = file.to_str().filter(|_| !file.is_file());
    match query.and_then(|query| find_certificate(&distrusted, query)) {
        Some(found) => Ok(found.clone()),
        None => read_authority(file),
    }
}

/// What the user should know before trusting an authority.
pub fn trust_warning(certificate: &Certificate) -> String {
    format!(
        "{} will be able to vouch for any certificate, signer and time server. Compare the \
         fingerprint with one from a source that you trust.",
        printable(&certificate.name)
    )
}

/// Whether a certificate was only imported, and signed itself. Nothing that it
/// signed is accepted until the user trusts it. `trusted` are the certificates
/// that count already.
pub fn needs_trust(entry: &Entry, trusted: &[Certificate]) -> Option<Certificate> {
    let stored = read_entry(entry.clone())?;
    let is_open = stored.private == PrivatePart::Missing
        && stored.certificate.is_self_issued
        && !trusted.contains(&stored.certificate);
    is_open.then_some(stored.certificate)
}

/// Whether the user still has to decide about a certificate that was imported.
pub fn is_untrusted_import(paths: &Paths, name: &str) -> Result<bool> {
    let entry = store(paths).get(name)?;
    let list = authorities(paths);
    let Some(certificate) = needs_trust(&entry, &list.list()?) else {
        return Ok(false);
    };
    // Only now, because reading those of the system takes a moment.
    let is_distrusted = list
        .distrusted()?
        .iter()
        .any(|other| certificate.is_same_owner(other));
    Ok(is_distrusted
        || !system_authorities(paths)
            .certificates
            .contains(&certificate))
}

/// Lets an authority vouch for signers, after the user confirmed it.
pub fn trust(paths: &Paths, certificate: &Certificate) -> Result<()> {
    let name = printable(&certificate.name);
    let list = authorities(paths);
    let is_same = |other: &Certificate| certificate.is_same_owner(other);
    if list.distrusted()?.iter().any(is_same)
        && system_authorities(paths).certificates.contains(certificate)
    {
        // The system vouches for it again, also when it drops the authority one
        // day.
        list.forgive(certificate)?;
    } else {
        list.add(certificate)?;
    }
    activity::record(paths, "Trusted an authority", &name);
    Ok(())
}

/// Stops trusting an authority, given by its name or fingerprint. If the system
/// trusts it too, that is remembered. Returns its name.
pub fn distrust(paths: &Paths, query: &str) -> Result<String> {
    let list = authorities(paths);
    let listed = list.list()?;
    let system = all_system_authorities(paths);
    let found = find_certificate(&listed, query)
        .or_else(|| find_certificate(&system.certificates, query))
        .ok_or_else(|| ChainError::NotFound(printable(query)))?;
    let is_same = |other: &Certificate| found.is_same_owner(other);
    // If the system cannot be asked, it may trust it.
    if system.problem.is_some() || system.certificates.iter().any(is_same) {
        list.distrust(found)?;
    } else {
        list.remove(&found.fingerprint())?;
    }
    let name = printable(&found.name);
    activity::record(paths, "Stopped trusting an authority", &name);
    Ok(name)
}

/// Finds a certificate and those of its issuers by the name under which it is
/// stored, or else in a file.
pub fn find(paths: &Paths, name: &str) -> Result<Vec<Certificate>> {
    match store(paths).get(name) {
        Ok(entry) if !entry.chain.is_empty() => Ok(Certificate::read_all(entry.chain.as_bytes())?),
        Ok(_) => bail!("`{name}` is only a request and has no certificate yet"),
        Err(_) if Path::new(name).is_file() => read_file(Path::new(name)),
        Err(_) => bail!("there is neither a stored certificate nor a file named `{name}`"),
    }
}

/// A stored certificate.
#[derive(Debug, Clone)]
pub struct Stored {
    /// Name in the store.
    pub name: String,
    pub certificate: Certificate,
    pub private: PrivatePart,
}

impl Stored {
    /// Whether signatures can be made with it now.
    pub fn can_sign(&self) -> bool {
        self.private != PrivatePart::Missing
            && !self.certificate.is_authority
            && self.certificate.is_valid_at(now())
            && self.certificate.check_use(Purpose::Message).is_ok()
            && cms::check_strength(&self.certificate).is_ok()
            && ["ML-DSA", "ECDSA", "RSA"]
                .iter()
                .any(|kind| self.certificate.algorithm.starts_with(kind))
    }
}

fn read_entry(entry: Entry) -> Option<Stored> {
    let mut chain = Certificate::read_all(entry.chain.as_bytes()).ok()?;
    Some(Stored {
        name: entry.name,
        certificate: chain.remove(0),
        private: entry.private,
    })
}

/// All stored certificates, without requests that wait for theirs.
pub fn stored(paths: &Paths) -> Result<Vec<Stored>> {
    let entries = store(paths).list()?;
    Ok(entries.into_iter().filter_map(read_entry).collect())
}

/// Finds one's own certificate by its stored name, fingerprint or address.
pub fn find_own(paths: &Paths, query: &str) -> Result<Stored> {
    find_suitable(paths, query, Ok)
}

/// Like [`find_own`], but if several certificates have the address, only those
/// that can sign now count.
pub fn find_signing(paths: &Paths, query: &str) -> Result<Stored> {
    find_suitable(paths, query, |found| keep_signing(paths, found))
}

/// Whether a certificate is a renewal of another one.
fn is_renewal(new: &Certificate, old: &Certificate) -> bool {
    let time = |one: &Certificate| (one.not_before, one.not_after);
    new.subject == old.subject
        && new.issuer == old.issuer
        && new.emails == old.emails
        && time(new) > time(old)
}

/// Drops the certificates that cannot sign now. If there is a choice, also revoked
/// ones, and those that were renewed and are only here for old messages.
fn keep_signing(paths: &Paths, mut own: Vec<Stored>) -> Result<Vec<Stored>> {
    own.retain(Stored::can_sign);
    if own.len() > 1 {
        let known = revocations(paths, &[])?;
        own.retain(|own| {
            let state = known.revocation(&own.certificate, &[], now());
            !matches!(state, Revocation::Revoked(_))
        });
        let all: Vec<_> = own.iter().map(|own| own.certificate.clone()).collect();
        own.retain(|own| !all.iter().any(|new| is_renewal(new, &own.certificate)));
    }
    Ok(own)
}

fn find_suitable(
    paths: &Paths,
    query: &str,
    narrow: impl FnOnce(Vec<Stored>) -> Result<Vec<Stored>>,
) -> Result<Stored> {
    let all = stored(paths)?;
    let own = || all.iter().filter(|c| c.private != PrivatePart::Missing);
    if let Some(found) = own().find(|c| c.name == query) {
        return Ok(found.clone());
    }
    let digits: String = query.chars().filter(|c| *c != ':').collect();
    let digits = digits.to_ascii_uppercase();
    let found = own().filter(|c| {
        let certificate = &c.certificate;
        (digits.len() >= 8 && certificate.fingerprint().starts_with(&digits))
            || certificate
                .emails
                .iter()
                .any(|own| own.eq_ignore_ascii_case(query))
    });
    let mut found: Vec<_> = found.cloned().collect();
    if found.len() > 1 {
        found = narrow(found)?;
    }
    let mut found = found.into_iter();
    match (found.next(), found.next()) {
        (Some(found), None) => Ok(found),
        (None, _) => bail!("there is no certificate of yours named `{query}`"),
        (Some(_), Some(_)) => bail!("several certificates match `{query}`; use the name"),
    }
}

/// The certificate to sign with: the one asked for, or the only one.
pub fn signing_certificate(paths: &Paths, query: Option<&str>) -> Result<Stored> {
    if let Some(query) = query {
        return find_signing(paths, query);
    }
    let mut own = keep_signing(paths, stored(paths)?)?.into_iter();
    match (own.next(), own.next()) {
        (Some(own), None) => Ok(own),
        (None, _) => {
            bail!(
                "you have no certificate to sign with; create one with `keymanager cert issue` or \
                 import one with `keymanager smime import`"
            )
        }
        (Some(_), Some(_)) => bail!("you have several certificates; name one"),
    }
}

/// What our own authorities and the lists in the files revoked, without
/// trusting anyone.
pub fn revocations(paths: &Paths, lists: &[PathBuf]) -> Result<Trusted> {
    let mut trusted = Trusted::from_store(&store(paths))
        .context("cannot find out which certificates were revoked")?;
    for file in lists {
        let data =
            std::fs::read(file).with_context(|| format!("cannot read {}", file.display()))?;
        let found = read_revocation_lists(&data)
            .with_context(|| format!("cannot use {}", file.display()))?;
        trusted.lists.extend(found);
    }
    Ok(trusted)
}

/// Everyone who may vouch for signers: the user's list, the given files,
/// certificates whose private keys are here, and the authorities of the system,
/// except those that the user does not trust. Also what is known about revoked
/// certificates, with the lists in the files.
pub fn trusted(paths: &Paths, files: &[PathBuf], lists: &[PathBuf]) -> Result<Trusted> {
    let mut result = revocations(paths, lists)?;
    result.authorities = Vouchers::read(&store(paths), &authorities(paths))?.all();
    let system = system_authorities(paths);
    result.system = system.certificates;
    result.system_problem = system.problem;
    result.distrusted = authorities(paths).distrusted()?;
    for file in files {
        let given = read_file(file)?;
        excuse(&mut result.distrusted, &given);
        result.authorities.extend(given);
    }
    Ok(result)
}

/// What the user names for one check counts more than an earlier decision.
pub fn excuse(distrusted: &mut Vec<Certificate>, given: &[Certificate]) {
    distrusted.retain(|other| !given.iter().any(|given| given.is_same_owner(other)));
}

/// Prepares the check of certificates in DER format. The files hold further
/// certificates to trust. Also returns why authorities of the system are
/// missing.
pub fn certificate_check(
    paths: &Paths,
    chain: Vec<Vec<u8>>,
    files: &[PathBuf],
) -> Result<(Check, Option<String>)> {
    let list = authorities(paths);
    let mut check = manage::check(&store(paths), &list, chain)?;
    let system = system_authorities(paths);
    let encoded = |list: &[Certificate]| list.iter().map(|c| c.der().to_vec()).collect::<Vec<_>>();
    check.system = encoded(&system.certificates);
    check.distrusted = list.distrusted()?;
    for file in files {
        let given = read_file(file)?;
        excuse(&mut check.distrusted, &given);
        check.trusted.extend(encoded(&given));
    }
    Ok((check, system.problem))
}

/// Fails if a certificate, or an authority above it, was revoked.
pub fn check_revoked(paths: &Paths, chain: &[Certificate]) -> Result<()> {
    let Some(own) = chain.first() else {
        return Ok(());
    };
    let known = revocations(paths, &[])?;
    if let Revocation::Revoked(reason) = known.revocation(own, chain, now()) {
        bail!("{}, so nobody should accept it", printable(&reason));
    }
    Ok(())
}

/// Fails if nobody would accept signatures by a stored certificate now, because
/// it is for something else, not valid or revoked. Needs no passphrase, so it
/// can come before the question for one.
pub fn check_signer(paths: &Paths, name: &str) -> Result<()> {
    let chain = find(paths, name)?;
    if let Some(own) = chain.first() {
        if let Err(reason) = own.check_use(Purpose::Message) {
            bail!("cannot sign with the certificate `{name}`: {reason}");
        }
        if !own.is_valid_at(now()) {
            bail!("the certificate `{name}` is not valid now");
        }
        cms::check_strength(own)?;
    }
    check_revoked(paths, &chain)
}

/// Loads a stored key for signing, if [`check_signer`] allows it.
pub fn signer(paths: &Paths, name: &str, passphrase: Option<&SecretString>) -> Result<Signer> {
    check_signer(paths, name)?;
    let store = store(paths);
    let key = store.load_key(name, passphrase)?;
    Ok(Signer::new(&store.get(name)?.chain, &key)?)
}

/// Makes a signature. In a mail, the data becomes a readable part of it unless
/// it is `Attached`.
pub fn sign(signer: &Signer, data: &[u8], placement: Placement, format: Format) -> Result<Vec<u8>> {
    if format == Format::Mail {
        return sign_mail(signer, &mail::part(data), placement);
    }
    let message = cms::sign(signer, data, placement, now())?;
    encode(message, format)
}

fn sign_mail(signer: &Signer, part: &[u8], placement: Placement) -> Result<Vec<u8>> {
    let message = cms::sign(signer, part, placement, now())?;
    Ok(match placement {
        Placement::Detached => mail::write_signed(part, &message, signer.mail_hash()),
        Placement::Attached => mail::write(&message)?.into_bytes(),
    })
}

fn encode(message: Vec<u8>, format: Format) -> Result<Vec<u8>> {
    Ok(match format {
        Format::Der => message,
        Format::Pem => cms::to_pem(&message).into_bytes(),
        Format::Mail => mail::write(&message)?.into_bytes(),
    })
}

/// A message whose signatures were checked.
pub struct Checked {
    pub reports: Vec<Report>,
    /// What was signed, if it was in the message.
    pub contents: Option<Zeroizing<Vec<u8>>>,
}

/// Checks the signatures of a message. `file` is what was signed if that is
/// separate. `accepted` says which weak signatures the user accepts.
pub fn verify(
    data: &[u8],
    file: Option<&[u8]>,
    trusted: &Trusted,
    accepted: Weak,
) -> Result<Checked> {
    verify_from(data, file, None, trusted, accepted)
}

/// Like [`verify`]. If the signature does not contain what was signed,
/// `read_signed` supplies it.
pub fn verify_or_read(
    data: &[u8],
    read_signed: impl FnOnce() -> Result<Vec<u8>>,
    trusted: &Trusted,
    accepted: Weak,
) -> Result<Checked> {
    match verify(data, None, trusted, accepted) {
        Err(error) if matches!(error.downcast_ref(), Some(CmsError::ContentNeeded)) => {
            verify(data, Some(&read_signed()?), trusted, accepted)
        }
        result => result,
    }
}

/// Like [`verify`], for a message in a file. What it does not contain is read from
/// the file next to it, which has the same name without the extension.
///
/// If `x.p7s` does contain something, that has to be the same as in `x`. Otherwise
/// the result would seem to be about `x`, although nobody signed that.
pub fn verify_beside(
    path: &Path,
    data: &[u8],
    trusted: &Trusted,
    accepted: Weak,
) -> Result<Checked> {
    let beside = without_extension(path).filter(|file| file.is_file());
    let read_file = |file: &Path| {
        std::fs::read(file).with_context(|| format!("cannot read {}", file.display()))
    };
    let read_signed = || {
        let file = beside.as_deref();
        read_file(file.context("name the signed file after the signature")?)
    };
    let mut checked = verify_or_read(data, read_signed, trusted, accepted)?;
    let is_signature = path
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("p7s"));
    if let (Some(contents), Some(file)) = (&checked.contents, beside.filter(|_| is_signature))
        && !is_same_text(contents, &read_file(&file)?)
    {
        for report in &mut checked.reports {
            report.belongs_to_other_contents(&file);
        }
    }
    Ok(checked)
}

/// Whether two files are the same, except that lines of text may end differently.
fn is_same_text(one: &[u8], other: &[u8]) -> bool {
    fn lines(data: &[u8]) -> impl Iterator<Item = &[u8]> {
        data.split(|byte| *byte == b'\n')
            .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
    }
    let is_text = |data: &[u8]| !data.contains(&0);
    one == other || is_text(one) && is_text(other) && lines(one).eq(lines(other))
}

/// Like [`verify`]. `sender` is what the mail around an encrypted message says.
fn verify_from(
    data: &[u8],
    file: Option<&[u8]>,
    sender: Option<&[String]>,
    trusted: &Trusted,
    accepted: Weak,
) -> Result<Checked> {
    let found = mail::read(data)?;
    if cms::kind(&found.message) == Some(Kind::Encrypted) {
        bail!("this message is encrypted, so it has to be decrypted first");
    }
    if file.is_some() && found.content.is_some() {
        bail!("this mail already contains what was signed");
    }
    let detached = found.content.as_deref().or(file);
    let signed = cms::verify(&found.message, detached, trusted, now(), accepted)?;
    let contents = signed.content.or(found.content).map(|contents| {
        let unpacked = match found.format {
            Format::Mail => mail::contents(&contents),
            Format::Der | Format::Pem => None,
        };
        Zeroizing::new(unpacked.unwrap_or(contents))
    });
    let mut reports: Vec<_> = signed.signatures.iter().map(describe).collect();
    let senders: Vec<_> = [sender, found.sender.as_deref()]
        .into_iter()
        .flatten()
        .collect();
    if !senders.is_empty() {
        let sender = senders.concat();
        for report in &mut reports {
            report.check_sender(&sender);
        }
    }
    Ok(Checked { reports, contents })
}

/// Finds the certificate of a recipient, with warnings about its use.
pub fn recipient(paths: &Paths, name: &str) -> Result<(Recipient, Vec<String>)> {
    let mut chain = find(paths, name)?;
    let recipient = match Recipient::new(chain.remove(0)) {
        Err(error @ CmsError::CannotEncrypt { .. }) => bail!(
            "{error}. Your own authority can issue one with `keymanager cert issue NAME --issuer \
             AUTHORITY --for ADDRESS --usage email --algorithm ml-kem-768`, \
             or on the page Certificates of the application"
        ),
        result => result?,
    };
    let certificate = recipient.certificate();
    let owner = printable(&certificate.name);
    let mut warnings = Vec::new();
    let trusted = trusted(paths, &[], &[])?;
    warnings.extend(trusted.system_problem.clone());
    let judgement = check_trust(
        certificate,
        &chain,
        &trusted,
        Purpose::Encryption,
        now(),
        Weak::NONE,
    );
    let outdated = judgement.outdated.iter();
    warnings.extend(outdated.map(|found| format!("{} {}", found.what, found.advice)));
    match judgement.trust {
        Trust::Trusted => {}
        Trust::Unknown => warnings.push(format!(
            "No authority that you trust vouches for the certificate of {owner}. Compare its \
             fingerprint with the owner: {}",
            certificate.fingerprint()
        )),
        Trust::Expired => warnings.push(format!("The certificate of {owner} has expired.")),
        Trust::Revoked(reason) => bail!(
            "cannot encrypt for {owner}: {}. Ask for a new certificate",
            printable(&reason)
        ),
        Trust::Refused(reason) => bail!("the certificate of {owner} cannot be used: {reason}"),
    }
    if !recipient.is_meant_for_encryption() {
        warnings.push(format!(
            "The certificate of {owner} does not allow encryption, so other programs may refuse \
             to open the message."
        ));
    }
    if !recipient.strength().is_quantum_safe() {
        warnings.push(format!(
            "Not post-quantum, because of the {} key of {owner}. Someone who records this \
             message now could read it with a future quantum computer.",
            certificate.algorithm
        ));
    }
    Ok((recipient, warnings))
}

/// What is wrong with encryption for older software.
pub const NO_PROTECTION: &str = "This older encryption does not protect against changes. Someone \
                                 could alter the message without anyone noticing.";

/// Encrypts data, and signs it before if there is a signer.
pub fn encrypt(
    recipients: &[Recipient],
    signer: Option<&Signer>,
    data: &[u8],
    cipher: Cipher,
    format: Format,
) -> Result<Vec<u8>> {
    let inner = Zeroizing::new(match (format, signer) {
        (Format::Mail, None) => mail::part(data),
        (Format::Mail, Some(signer)) => sign_mail(signer, &mail::part(data), Placement::Detached)?,
        (_, None) => data.to_vec(),
        (_, Some(signer)) => cms::sign(signer, data, Placement::Attached, now())?,
    });
    encode(cms::encrypt(recipients, &inner, cipher)?, format)
}

/// Notes who signed, and for whom something was encrypted.
pub fn record_protected(paths: &Paths, signer: Option<&str>, recipients: &[Recipient]) {
    if let Some(signer) = signer {
        activity::record(paths, "Signed with a certificate", signer);
    }
    if !recipients.is_empty() {
        let names: Vec<_> = recipients
            .iter()
            .map(|recipient| printable(&recipient.certificate().name))
            .collect();
        let action = "Encrypted for the owner of a certificate";
        activity::record(paths, action, &names.join(", "));
    }
}

/// An encrypted message.
pub struct Sealed {
    envelope: Envelope,
    format: Format,
    /// Who sent the mail, according to itself.
    sender: Option<Vec<String>>,
}

/// What an encrypted message contained.
pub struct Opened {
    pub contents: Zeroizing<Vec<u8>>,
    /// `None` if it was not signed.
    pub reports: Option<Vec<Report>>,
    /// Why authorities of the system are missing.
    pub system_problem: Option<String>,
}

impl Sealed {
    pub fn read(data: &[u8]) -> Result<Self> {
        let found = mail::read(data)?;
        if cms::kind(&found.message) == Some(Kind::Signed) {
            bail!("this message is only signed and not encrypted");
        }
        Ok(Self {
            envelope: Envelope::read(&found.message)?,
            format: found.format,
            sender: found.sender,
        })
    }

    pub const fn is_authenticated(&self) -> bool {
        self.envelope.is_authenticated()
    }

    /// Warns if the encryption is no longer secure, or the key of the certificate
    /// that opens it.
    pub fn outdated(&self, own: &Stored) -> Vec<Outdated> {
        self.envelope.outdated(&own.certificate)
    }

    /// Finds one's own certificate that opens the message.
    pub fn find_own(&self, paths: &Paths, query: Option<&str>) -> Result<Stored> {
        if let Some(query) = query {
            return find_suitable(paths, query, |mut found| {
                found.retain(|c| self.envelope.is_for(&c.certificate));
                Ok(found)
            });
        }
        stored(paths)?
            .into_iter()
            .find(|c| c.private != PrivatePart::Missing && self.envelope.is_for(&c.certificate))
            .context("you do not have a certificate that opens this message")
    }

    /// Decrypts the message. With `unpack`, a signed message inside is checked
    /// and replaced by its contents. `accepted` says which weak signatures the user
    /// accepts.
    pub fn open(
        &self,
        own: &Stored,
        passphrase: Option<&SecretString>,
        unpack: bool,
        accepted: Weak,
        paths: &Paths,
    ) -> Result<Opened> {
        let key = store(paths).load_key(&own.name, passphrase)?;
        let contents = self.envelope.open(&own.certificate, &key)?;
        if !unpack {
            return Ok(Opened {
                contents,
                reports: None,
                system_problem: None,
            });
        }
        let is_signed = mail::read(&contents)
            .is_ok_and(|found| cms::kind(&found.message) == Some(Kind::Signed));
        if is_signed {
            let trusted = trusted(paths, &[], &[])?;
            match verify_from(&contents, None, self.sender.as_deref(), &trusted, accepted) {
                Ok(Checked {
                    reports,
                    contents: Some(contents),
                }) => {
                    return Ok(Opened {
                        contents,
                        reports: Some(reports),
                        system_problem: trusted.system_problem,
                    });
                }
                // Only a signature was sent, without the file.
                Ok(_) => {}
                Err(error) if matches!(error.downcast_ref(), Some(CmsError::ContentNeeded)) => {}
                Err(error) => {
                    return Err(error.context("the signature in this message cannot be checked"));
                }
            }
        }
        let unpacked = match self.format {
            Format::Mail => mail::contents(&contents).map(Zeroizing::new),
            Format::Der | Format::Pem => None,
        };
        Ok(Opened {
            contents: unpacked.unwrap_or(contents),
            reports: None,
            system_problem: None,
        })
    }
}

/// The signature because of which decrypted contents must be withheld.
pub fn forged(reports: &[Report]) -> Option<&Report> {
    reports.iter().find(|report| !report.intact)
}

/// Removes the extension that signing or encrypting added.
pub fn without_extension(path: &Path) -> Option<PathBuf> {
    let extension = path.extension()?.to_str()?.to_ascii_lowercase();
    matches!(extension.as_str(), "p7s" | "p7m" | "tsr").then(|| path.with_extension(""))
}

/// The usual extension of a message.
pub const fn extension(format: Format, is_detached: bool) -> &'static str {
    match format {
        Format::Mail => "eml",
        Format::Der | Format::Pem if is_detached => "p7s",
        Format::Der | Format::Pem => "p7m",
    }
}

/// One line about how long a certificate is valid.
pub fn validity(certificate: &Certificate) -> String {
    let end = dates::format(certificate.not_after);
    if certificate.is_valid_at(now()) {
        format!("valid until {end}")
    } else if now() > certificate.not_after {
        format!("expired on {end}")
    } else {
        format!("not valid before {}", dates::format(certificate.not_before))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use km_core::algorithm::CertAlgorithm;
    use km_x509::issue::{Template, Usage};
    use km_x509::manage::{NewKey, create_certificate};

    fn paths() -> (tempfile::TempDir, Paths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        (dir, paths)
    }

    fn create(paths: &Paths, name: &str, not_after: u64) {
        let key = NewKey {
            name,
            algorithm: CertAlgorithm::EcdsaP256,
            passphrase: None,
        };
        let template = Template {
            names: vec!["alice@example.org".parse().unwrap()],
            usages: vec![Usage::Email],
            not_after,
            ..Template::default()
        };
        create_certificate(&store(paths), &key, None, &template).unwrap();
    }

    #[test]
    fn nothing_is_signed_after_the_certificate_expired() {
        let (_dir, paths) = paths();
        let end = now() + 2;
        create(&paths, "alice", end);
        // Another one, as a busy computer may need longer than that until here.
        create(&paths, "bob", end + 3600);
        signer(&paths, "bob", None).unwrap();
        while now() <= end {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let error = signer(&paths, "alice", None).err().unwrap();
        assert!(error.to_string().contains("not valid now"), "{error}");
    }
}
