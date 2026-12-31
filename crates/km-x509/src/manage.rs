//! Creates, imports, revokes and checks the stored certificates.

use crate::acme;
use crate::ca::{CertError, generate_key};
use crate::chain::{Authorities, Certificate};
use crate::inspect::{self, CertificateInfo, RequestInfo, parse, parse_request};
use crate::issue::{
    self, Issued, Issuer, Subject, Template, chain_without_root, private_key_belongs, to_pem,
};
use crate::kem;
use crate::revocation::{self, Reason, Record, Revoked};
use crate::store::{Entry, KEY, PrivatePart, Store, decrypt_key};
use crate::trust::{Revocation, Trusted, Vouchers};
use crate::verify::Check;
use km_core::algorithm::CertAlgorithm;
use rcgen::KeyPair;
use secrecy::SecretString;
use zeroize::Zeroizing;

const REQUEST: &str = "request.pem";

/// What a stored entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// It can issue certificates.
    Authority,
    /// A certificate of a server, person or program.
    Certificate,
    /// A request that waits for its certificate.
    Request,
    /// The files are damaged.
    Unreadable,
}

/// A stored certificate and everything known about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    /// The files.
    pub entry: Entry,
    /// What it is.
    pub kind: Kind,
    /// What the certificate says.
    pub certificate: Option<CertificateInfo>,
    /// What the request says, while there is no certificate.
    pub request: Option<RequestInfo>,
    /// Set if one of our authorities revoked it.
    pub revoked: Option<Revoked>,
    /// How it was ordered from a public authority.
    pub order: Option<acme::Settings>,
    /// Why it cannot be renewed, if it was ordered but nobody can read how.
    pub order_problem: Option<String>,
}

impl Stored {
    fn read(store: &Store, entry: Entry) -> Self {
        let certificate = first(&entry).and_then(|der| inspect::certificate(&der));
        let request = match store.read(&entry.name, REQUEST) {
            Ok(Some(text)) if entry.chain.is_empty() => inspect::read_request(text.as_bytes())
                .and_then(|der| inspect::request(&der))
                .ok(),
            _ => None,
        };
        let kind = match (&certificate, &request) {
            (Ok(info), _) if info.authority => Kind::Authority,
            (Ok(_), _) => Kind::Certificate,
            (_, Some(_)) => Kind::Request,
            _ => Kind::Unreadable,
        };
        let (order, order_problem) = match acme::Settings::load(store, &entry.name) {
            Ok(order) => (order, None),
            Err(error) => (None, Some(error.to_string())),
        };
        Self {
            order,
            order_problem,
            entry,
            kind,
            certificate: certificate.ok(),
            request,
            revoked: None,
        }
    }

    /// Whether we can issue certificates with it.
    #[must_use]
    pub fn can_issue(&self) -> bool {
        self.kind == Kind::Authority && self.entry.private != PrivatePart::Missing
    }
}

/// The certificate itself, without its issuers.
pub(crate) fn first(entry: &Entry) -> Result<Vec<u8>, CertError> {
    Ok(inspect::read_certificates(entry.chain.as_bytes())?.swap_remove(0))
}

/// Lists everything that is stored.
///
/// # Errors
/// Fails when the directory or a record of revoked certificates cannot be read.
pub fn list(store: &Store) -> Result<Vec<Stored>, CertError> {
    let mut all: Vec<_> = store
        .list()?
        .into_iter()
        .map(|entry| Stored::read(store, entry))
        .collect();
    let mut records = Vec::new();
    for stored in all.iter().filter(|stored| stored.kind == Kind::Authority) {
        if let Some(info) = &stored.certificate {
            let record = Record::load(store, &stored.entry.name)?;
            records.push((info.subject.clone(), record));
        }
    }
    for stored in &mut all {
        let Some(info) = &stored.certificate else {
            continue;
        };
        let mut own = records
            .iter()
            .filter(|(subject, _)| *subject == info.issuer);
        stored.revoked = own.find_map(|(_, record)| record.find(&info.serial).cloned());
    }
    Ok(all)
}

/// Finds a stored entry by its name.
///
/// # Errors
/// Fails when there is none.
pub fn find(store: &Store, name: &str) -> Result<Stored, CertError> {
    // Reports an unusable or unknown name.
    let entry = store.get(name)?;
    let mut all = list(store)?.into_iter();
    Ok(all
        .find(|stored| stored.entry.name == name)
        .unwrap_or_else(|| Stored::read(store, entry)))
}

/// Unlocks the private key of an authority to issue certificates.
///
/// # Errors
/// Fails when the passphrase is wrong, it is not an authority, or it or one
/// above it was revoked.
pub fn open_authority(
    store: &Store,
    name: &str,
    passphrase: Option<&SecretString>,
) -> Result<Issuer, CertError> {
    check_not_revoked(store, name)?;
    open_to_revoke(store, name, passphrase)
}

/// Fails if new certificates of an authority would be worthless, because its key
/// is too short, or because it or one above it was revoked.
///
/// # Errors
/// Fails also when the certificate or a record cannot be read.
pub fn check_not_revoked(store: &Store, name: &str) -> Result<(), CertError> {
    let unreadable = |_| CertError::Unreadable("certificate".to_owned());
    let chain = Certificate::read_all(store.get(name)?.chain.as_bytes()).map_err(unreadable)?;
    if let Some(bits) = chain[0].short_rsa_bits() {
        return Err(CertError::ShortKey(bits));
    }
    let known = Trusted::from_store(store)?;
    match known.revocation(&chain[0], &chain, issue::now()) {
        Revocation::Revoked(reason) => Err(CertError::AuthorityRevoked(reason)),
        _ => Ok(()),
    }
}

/// Unlocks the private key of an authority to revoke certificates and to sign
/// lists, which has to work even if the authority itself was revoked.
///
/// # Errors
/// Fails when the passphrase is wrong or it is not an authority.
pub fn open_to_revoke(
    store: &Store,
    name: &str,
    passphrase: Option<&SecretString>,
) -> Result<Issuer, CertError> {
    let stored = find(store, name)?;
    if stored.kind != Kind::Authority {
        return Err(CertError::NotAuthority(name.to_owned()));
    }
    let key = store.load_key(name, passphrase)?;
    let issuer = Issuer::new(name, &stored.entry.chain, &key)?;
    Ok(issuer.with_others(authorities(store)?))
}

/// Where and how a new private key is stored.
pub struct NewKey<'a> {
    /// Name of the entry.
    pub name: &'a str,
    /// Kind of the key.
    pub algorithm: CertAlgorithm,
    /// `None` stores the key without protection.
    pub passphrase: Option<&'a SecretString>,
}

impl NewKey<'_> {
    /// Creates a key, lets `sign` use it, and stores both only if that worked.
    fn create(
        &self,
        store: &Store,
        sign: impl FnOnce(&KeyPair) -> Result<Issued, CertError>,
    ) -> Result<Issued, CertError> {
        store.check_free(self.name)?;
        let key = generate_key(self.algorithm)?;
        let issued = sign(&key)?;
        self.save(store, key.serialized_der(), issued)
    }

    fn save(&self, store: &Store, key: &[u8], issued: Issued) -> Result<Issued, CertError> {
        store.add(self.name, &issued.chain, Some(key), self.passphrase)?;
        Ok(issued)
    }
}

/// Creates an authority: a root, or one below `issuer`. `path_length` is how
/// many levels of authorities may follow below it; a root without it has no
/// limit, and other authorities allow none then.
///
/// # Errors
/// Fails when the name is taken or the issuer does not allow it.
pub fn create_authority(
    store: &Store,
    key: &NewKey,
    issuer: Option<&Issuer>,
    subject: &Subject,
    not_after: u64,
    path_length: Option<u8>,
) -> Result<Issued, CertError> {
    key.create(store, |pair| match issuer {
        Some(issuer) => {
            issuer.issue_authority(subject, pair, not_after, path_length.unwrap_or_default())
        }
        None => issue::root(subject, pair, not_after, path_length),
    })
}

/// Creates a certificate with a new key, signed by `issuer` or by itself.
///
/// # Errors
/// Fails when the name is taken, a name in the certificate is missing, or the
/// key cannot be used this way.
pub fn create_certificate(
    store: &Store,
    key: &NewKey,
    issuer: Option<&Issuer>,
    template: &Template,
) -> Result<Issued, CertError> {
    store.check_free(key.name)?;
    let (pair, signed) = sign_new(key.algorithm, issuer, template)?;
    key.save(store, &pair, signed)
}

/// Creates a key (PKCS#8) and its certificate, without storing them.
fn sign_new(
    algorithm: CertAlgorithm,
    issuer: Option<&Issuer>,
    template: &Template,
) -> Result<(Zeroizing<Vec<u8>>, Issued), CertError> {
    kem::check(algorithm, issuer.map(|_| &template.usages[..]))?;
    if let Some(issuer) = issuer.filter(|_| !algorithm.can_sign()) {
        let pair = kem::KeyPair::generate(algorithm)?;
        let signed = issuer.issue_for_encryption(template, &pair)?;
        return Ok((pair.to_pkcs8()?, signed));
    }
    let pair = generate_key(algorithm)?;
    let signed = match issuer {
        Some(issuer) => issuer.issue(template, &pair)?,
        None => issue::self_signed(template, &pair)?,
    };
    Ok((Zeroizing::new(pair.serialize_der()), signed))
}

/// The certificate (DER) of a stored entry that [`replace_certificate`] can replace.
///
/// # Errors
/// Fails when it is something else, or its private key is not here.
pub fn replaceable(store: &Store, name: &str) -> Result<Vec<u8>, CertError> {
    let stored = find(store, name)?;
    let reason = match stored.kind {
        Kind::Authority => "it is an authority, and what it issued relies on its key",
        Kind::Request => "it is a request that still waits for its certificate",
        Kind::Unreadable => "its files are damaged",
        Kind::Certificate if stored.entry.private == PrivatePart::Missing => {
            "its private key is not here, so its owner has to ask for a new one"
        }
        Kind::Certificate if stored.order.is_some() || stored.order_problem.is_some() => {
            "it comes from a public authority; use `keymanager cert acme renew`"
        }
        Kind::Certificate => return first(&stored.entry),
    };
    Err(CertError::NotReplaceable {
        name: name.to_owned(),
        reason,
    })
}

/// Gives a stored certificate a new key and a new certificate by one of our
/// authorities. `key` names the one to replace.
///
/// Unless the old one was for other purposes than email, it stays under another
/// name, which is the second part of the result. Without its key, nobody could
/// open the messages that were encrypted for it.
///
/// # Errors
/// Fails when [`replaceable`] or [`create_certificate`] would. The old one is
/// unchanged then.
pub fn replace_certificate(
    store: &Store,
    key: &NewKey,
    issuer: &Issuer,
    template: &Template,
) -> Result<(Issued, Option<String>), CertError> {
    let old = replaceable(store, key.name)?;
    let is_for_others = parse(&old)?.extended_key_usage().is_ok_and(|usage| {
        usage.is_some_and(|usage| {
            let usage = usage.value;
            !usage.email_protection && !usage.any && usage.other.is_empty()
        })
    });
    let (pair, signed) = sign_new(key.algorithm, Some(issuer), template)?;
    let (name, chain) = (key.name, &signed.chain);
    let kept = if is_for_others {
        store.replace(name, &pair, key.passphrase, chain)?;
        None
    } else {
        Some(store.replace_and_keep(name, &pair, key.passphrase, chain)?)
    };
    Ok((signed, kept))
}

/// Creates a new key and a request for another authority. Returns the request
/// as PEM.
///
/// # Errors
/// Fails when the name is taken or a name in the request is missing.
pub fn create_request(
    store: &Store,
    key: &NewKey,
    template: &Template,
) -> Result<String, CertError> {
    store.check_free(key.name)?;
    let pair = generate_key(key.algorithm)?;
    let request = issue::request(template, &pair)?;
    let _lock = store.lock()?;
    store.check_free(key.name)?;
    store.save_key(key.name, pair.serialized_der(), key.passphrase)?;
    store
        .write(key.name, REQUEST, &request)
        .inspect_err(|_| store.discard(key.name, KEY))?;
    Ok(request)
}

/// The request of an entry as PEM, if it has one.
///
/// # Errors
/// Fails when the file cannot be read.
pub fn request_of(store: &Store, name: &str) -> Result<Option<String>, CertError> {
    Ok(store.read(name, REQUEST)?)
}

/// Issues a certificate for the request of someone else (DER) and keeps a copy,
/// so that it can be revoked.
///
/// # Errors
/// Fails when the name is taken or the signature of the request is wrong.
pub fn sign_request(
    store: &Store,
    name: &str,
    issuer: &Issuer,
    template: &Template,
    request: &[u8],
) -> Result<Issued, CertError> {
    store.check_free(name)?;
    let certificate = issuer.issue_for_request(template, request)?;
    store.add(name, &certificate.chain, None, None)?;
    Ok(certificate)
}

/// The names of a request that a certificate can have, for a template.
///
/// # Errors
/// Fails when the request cannot be read, or has names of other kinds.
pub fn names_of_request(request: &[u8]) -> Result<Vec<crate::name::Name>, CertError> {
    let info = inspect::request(request)?;
    let names = info.names.iter().map(|name| Ok(name.parse()?));
    names.collect()
}

/// The complete subject of an issued certificate.
///
/// # Errors
/// Fails when the certificate cannot be read.
pub fn subject_of(issued: &Issued) -> Result<String, CertError> {
    let first = inspect::read_certificates(issued.chain.as_bytes())?.swap_remove(0);
    Ok(inspect::certificate(&first)?.subject)
}

/// Takes the names from a request (DER) if the template has none. The name of
/// the owner comes along only then, because someone who chooses the names has
/// not agreed to another name in the request.
///
/// # Errors
/// Fails when the request cannot be read, or has names of other kinds.
pub fn fill_from_request(template: &mut Template, request: &[u8]) -> Result<(), CertError> {
    if !template.names.is_empty() {
        return Ok(());
    }
    template.names = names_of_request(request)?;
    if template.subject.common_name.trim().is_empty() {
        let name = inspect::request(request)?.common_name;
        template.subject.common_name = name.unwrap_or_default();
    }
    Ok(())
}

/// Puts the certificate that `is_own` accepts first, and drops roots after it.
fn arrange(
    mut certificates: Vec<Vec<u8>>,
    is_own: impl Fn(&[u8]) -> Result<bool, CertError>,
) -> Result<String, CertError> {
    for index in 0..certificates.len() {
        if is_own(&certificates[index])? {
            let own = certificates.remove(index);
            return Ok(to_pem("CERTIFICATE", &own) + &chain_without_root(&certificates)?);
        }
    }
    Err(CertError::KeyMismatch)
}

/// Stores a certificate from elsewhere (DER, with its issuers after it), and
/// its private key (PKCS#8) if there is one.
///
/// # Errors
/// Fails when the name is taken or the key does not belong to the certificate.
pub fn import(
    store: &Store,
    name: &str,
    certificates: Vec<Vec<u8>>,
    key: Option<&[u8]>,
    passphrase: Option<&SecretString>,
) -> Result<(), CertError> {
    store.check_free(name)?;
    let Some(key) = key else {
        let chain = arrange(certificates, |_| Ok(true))?;
        return Ok(store.add(name, &chain, None, None)?);
    };
    let chain = arrange(certificates, |der| private_key_belongs(key, der))?;
    Ok(store.add(name, &chain, Some(key), passphrase)?)
}

/// Stores the certificate that answers one of our requests.
///
/// # Errors
/// Fails when nothing waits for a certificate, or it is for another key.
pub fn complete_request(
    store: &Store,
    name: &str,
    certificates: Vec<Vec<u8>>,
) -> Result<(), CertError> {
    let _lock = store.lock()?;
    let waiting = store.get(name)?.chain.is_empty();
    let request = store.read(name, REQUEST)?.filter(|_| waiting);
    let request = request.ok_or_else(|| CertError::NotWaiting(name.to_owned()))?;
    let request = inspect::read_request(request.as_bytes())?;
    let request = parse_request(&request)?;
    let key = &request
        .certification_request_info
        .subject_pki
        .subject_public_key
        .data;
    let chain = arrange(certificates, |der| {
        Ok(parse(der)?.public_key().subject_public_key.data == *key)
    })?;
    Ok(store.save_chain(name, &chain)?)
}

/// Reads a private key from the text of a PEM file, which can also have one of
/// the older formats of OpenSSL.
///
/// # Errors
/// Fails when the passphrase is missing or wrong, or the format is another one.
pub fn read_key(
    pem: &str,
    passphrase: Option<&SecretString>,
) -> Result<Zeroizing<Vec<u8>>, CertError> {
    Ok(decrypt_key(pem, passphrase)?)
}

/// Name of our authority that issued a certificate (DER).
///
/// # Errors
/// Fails when none of them did.
pub fn issuer_of(store: &Store, certificate: &[u8]) -> Result<String, CertError> {
    let parsed = parse(certificate)?;
    for stored in list(store)?.iter().filter(|stored| stored.can_issue()) {
        let authority = first(&stored.entry)?;
        if crate::verify::issued_by(&parsed, &parse(&authority)?) {
            return Ok(stored.entry.name.clone());
        }
    }
    Err(CertError::NotIssuedHere)
}

/// Withdraws a certificate (DER) and publishes a new list. Returns the list as
/// PEM.
///
/// # Errors
/// Fails when the authority did not issue it or it is revoked already.
pub fn revoke(
    store: &Store,
    issuer: &Issuer,
    certificate: &[u8],
    reason: Reason,
    list_days: u32,
) -> Result<String, CertError> {
    // Several entries can hold the same authority, so its name does not count.
    if !crate::verify::issued_by(&parse(certificate)?, &parse(issuer.certificate())?) {
        return Err(CertError::NotIssuedHere);
    }
    let info = inspect::certificate(certificate)?;
    // Two revocations at the same time must not forget one of them.
    let _lock = store.lock()?;
    let mut record = Record::load(store, issuer.name())?;
    if record.find(&info.serial).is_some() {
        return Err(CertError::AlreadyRevoked);
    }
    record.revoked.push(Revoked {
        serial: info.serial,
        subject: info.subject,
        time: issue::now(),
        reason,
    });
    revocation::publish(store, issuer, record, list_days)
}

/// Publishes a new list without changes, before the old one is out of date.
/// Returns it as PEM.
///
/// # Errors
/// Fails when the authority may not sign lists.
pub fn renew_list(store: &Store, issuer: &Issuer, days: u32) -> Result<String, CertError> {
    let _lock = store.lock()?;
    revocation::publish(store, issuer, Record::load(store, issuer.name())?, days)
}

/// The certificates (DER) of all stored authorities.
///
/// # Errors
/// Fails when the stored certificates cannot be read.
pub fn authorities(store: &Store) -> Result<Vec<Vec<u8>>, CertError> {
    let all = list(store)?.into_iter();
    all.filter(|stored| stored.kind == Kind::Authority)
        .map(|stored| first(&stored.entry))
        .collect()
}

/// The stored authorities (DER) that know what they revoked. Without the
/// private key, an authority may have revoked certificates elsewhere, so it is
/// only part of this if it has a record.
///
/// # Errors
/// Fails when a record is damaged, or belongs to a damaged certificate.
pub fn records(store: &Store) -> Result<Vec<(Vec<u8>, Record)>, CertError> {
    let mut records = Vec::new();
    for stored in list(store)? {
        let is_authority = stored.kind == Kind::Authority;
        if !is_authority && stored.kind != Kind::Unreadable {
            continue;
        }
        let record = Record::load(store, &stored.entry.name)?;
        if stored.can_issue() || record != Record::default() {
            records.push((first(&stored.entry)?, record));
        }
    }
    Ok(records)
}

/// Prepares a check that trusts the certificates on the list and the roots whose
/// private keys are here, and knows what our authorities revoked. Other stored
/// authorities only fill gaps in the chain.
///
/// # Errors
/// Fails when the stored certificates or the list cannot be read.
pub fn check(
    store: &Store,
    trusted: &Authorities,
    mut chain: Vec<Vec<u8>>,
) -> Result<Check, CertError> {
    let roots = Vouchers::read(store, trusted)?.roots();
    let mut check = Check {
        time: issue::now(),
        trusted: roots.iter().map(|root| root.der().to_vec()).collect(),
        ..Check::default()
    };
    for stored in list(store)? {
        let Some(info) = &stored.certificate else {
            continue;
        };
        if info.authority {
            chain.push(first(&stored.entry)?);
        }
    }
    check.records = records(store)?;
    check.chain = chain;
    Ok(check)
}
