//! What the command line and the graphical interface have in common when they
//! find, store and judge the keys of other people.

use crate::activity;
use crate::dates;
use crate::messages::{allowed_signers_file, printable, shell_quote};
use crate::own::PGP_HINT;
use anyhow::{Context as _, Result, bail};
use km_agent::git::{Plan, Scope};
use km_core::algorithm::Strength;
use km_discovery::contacts::{Added, Book, Contact, ContactKey, Kind, Trust};
use km_discovery::forge;
use km_discovery::keyserver::{self, Query};
use km_discovery::server::Server;
use km_discovery::wkd;
use km_files::{PrivatePart, identities};
use km_pgp::certificate::{self, Certificate};
use km_pgp::info::{Status, now};
use km_pgp::store::{KeyEntry, KeyStore};
use km_platform::fs::{is_same_file, lock};
use km_platform::paths::Paths;
use km_ssh::key::{PublicInfo, describe_public};
use std::path::{Path, PathBuf};

/// The list of people.
pub fn book_file(paths: &Paths) -> PathBuf {
    paths.data().join("contacts.json")
}

pub fn open_book(paths: &Paths) -> Result<Book> {
    Ok(Book::open(&book_file(paths))?)
}

/// Changes the list of people and saves it. Other processes wait meanwhile, so
/// that no change gets lost.
fn change<T>(paths: &Paths, change: impl FnOnce(&mut Book) -> Result<T>) -> Result<T> {
    let lock_file = paths.data().join("contacts.lock");
    let _lock = lock(&lock_file).context("cannot wait for other changes to the contacts")?;
    let mut book = open_book(paths)?;
    let result = change(&mut book)?;
    book.save()?;
    Ok(result)
}

/// A key that was found or read and is not stored yet.
#[derive(Debug, Clone)]
pub struct Candidate {
    /// How it would be stored.
    pub key: ContactKey,
    /// Name on the key, if there is one.
    pub name: Option<String>,
    pub address: Option<String>,
    /// All names on the key. Anyone can put the name of someone else after the first.
    names: Vec<String>,
    pub algorithm: Option<String>,
    pub strength: Option<Strength>,
    /// Why the key cannot be used, if that is so.
    pub problem: Option<String>,
    /// The fingerprint that was searched for, if it is that of a subkey.
    pub subkey: Option<String>,
    /// The OpenPGP key itself.
    certificate: Option<Certificate>,
}

impl Candidate {
    fn open_pgp(certificate: Certificate, source: &str) -> Result<Self> {
        let info = certificate
            .info()
            .context("the key has no valid signature of its own")?;
        let problem = match info.status(now()) {
            Status::Valid => None,
            Status::Expired => Some(format!(
                "Expired on {}.",
                dates::format_expiry(info.expires)
            )),
            Status::Revoked => {
                let reason = info.revoked.as_deref().unwrap_or_default();
                Some(format!("Revoked. {}.", printable(reason)))
            }
        };
        let name = info.user_ids.first().map(|user| user.name.clone());
        let address = name.as_deref().and_then(certificate::address);
        Ok(Self {
            key: ContactKey::open_pgp(&info.fingerprint, source),
            address: address.map(str::to_owned),
            name,
            names: info.user_ids.iter().map(|user| user.name.clone()).collect(),
            algorithm: Some(info.algorithm.clone()),
            strength: info.strength,
            problem,
            subkey: None,
            certificate: Some(certificate),
        })
    }

    fn ssh(info: PublicInfo, source: &str) -> Result<Self> {
        Ok(Self {
            key: ContactKey::ssh(&info.public_key, source)?,
            address: certificate::address(&info.comment).map(str::to_owned),
            names: vec![info.comment.clone()],
            name: (!info.comment.is_empty()).then_some(info.comment),
            algorithm: Some(info.algorithm),
            strength: info.strength,
            problem: None,
            subkey: None,
            certificate: None,
        })
    }

    pub fn age(recipient: &str, source: &str) -> Result<Self> {
        // The library for age decides later whether it can use the recipient.
        let strength = if recipient.starts_with("age1pq1") {
            Some(Strength::Hybrid)
        } else if recipient.starts_with("age1") && !recipient[4..].contains('1') {
            Some(Strength::Classical)
        } else {
            None
        };
        Ok(Self {
            key: ContactKey::age(recipient, source)?,
            name: None,
            address: None,
            names: Vec::new(),
            algorithm: None,
            strength,
            problem: None,
            subkey: None,
            certificate: None,
        })
    }

    /// Name for a new contact with this key.
    pub fn suggested_name(&self) -> String {
        let name = self.name.as_deref().unwrap_or_default();
        let name = name.split('<').next().unwrap_or_default().trim();
        let name = if name.is_empty() {
            self.address.as_deref().unwrap_or_default()
        } else {
            name
        };
        printable(name)
    }
}

/// Reads public keys of all kinds from one text or file.
pub fn read_candidates(data: &[u8], source: &str) -> Result<Vec<Candidate>> {
    let mut found = Vec::new();
    let mut problem = None;
    for certificate in certificate::read(data) {
        match Candidate::open_pgp(certificate, source) {
            Ok(candidate) => found.push(candidate),
            Err(error) => problem = Some(error),
        }
    }
    for line in String::from_utf8_lossy(data).lines().map(str::trim) {
        if let Ok(info) = describe_public(line) {
            found.push(Candidate::ssh(info, source)?);
        } else if line.starts_with("age1") && !line.contains(char::is_whitespace) {
            found.push(Candidate::age(line, source)?);
        }
    }
    if found.is_empty() {
        return Err(problem.unwrap_or_else(|| {
            anyhow::anyhow!("there is no OpenPGP or SSH public key and no age recipient in it")
        }));
    }
    Ok(found)
}

/// Where to look for a key.
#[derive(Debug, Clone)]
pub enum Search {
    /// On the servers of a mail address.
    Directory(String),
    Keyserver(Server, Query),
    /// SSH keys of an account.
    Account(Server, String),
}

impl Search {
    /// Chooses the place for an address or a fingerprint. Without a server, the
    /// directory of the mail domain is asked, or the usual server.
    pub fn new(query: &str, server: Option<Server>) -> Result<Self> {
        let query: Query = query.parse()?;
        Ok(match (query, server) {
            (Query::Address(address), None) => Self::Directory(address),
            (query, Some(server)) => Self::Keyserver(server, query),
            (query, None) => Self::Keyserver(keyserver::DEFAULT.parse()?, query),
        })
    }

    /// The servers that will learn what is searched for.
    pub fn servers(&self) -> Result<String> {
        Ok(match self {
            Self::Directory(address) => {
                let [(first, _), (second, _)] = wkd::servers(address)?;
                format!("{first} and {second}")
            }
            Self::Keyserver(server, _) | Self::Account(server, _) => server.to_string(),
        })
    }

    /// Asks the servers. Stores nothing.
    pub fn run(&self) -> Result<Vec<Candidate>> {
        let found = match self {
            Self::Directory(address) => wkd::find(address)?,
            Self::Keyserver(server, query) => keyserver::find(server, query)?,
            Self::Account(server, user) => {
                let found = forge::find(server, user)?;
                let source = format!("{server}/{user}");
                let keys = found.keys.into_iter();
                return keys.map(|info| Candidate::ssh(info, &source)).collect();
            }
        };
        found
            .into_iter()
            .map(|found| {
                let candidate = Candidate::open_pgp(found.certificate, &found.server)?;
                Ok(Candidate {
                    subkey: found.subkey,
                    ..candidate
                })
            })
            .collect()
    }
}

/// What the user should know before adding a key to a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// The key is there already.
    Known(String),
    /// Something is suspicious.
    Warning(String),
}

/// Compares a key with what is known about the person. `name` is the contact it
/// would be added to; all names and addresses on the key also count.
pub fn compare(book: &Book, name: Option<&str>, candidate: &Candidate) -> Option<Notice> {
    let notice = compare_known(book, name, candidate);
    let Some(subkey) = &candidate.subkey else {
        return notice;
    };
    let mut text = format!(
        "You searched for {}, which is only a SUBKEY. The key itself is another one, {}. Compare \
         that fingerprint with the owner.",
        in_groups(subkey),
        grouped(&candidate.key)
    );
    if let Some(Notice::Known(more) | Notice::Warning(more)) = notice {
        text = format!("{text} {more}");
    }
    Some(Notice::Warning(text))
}

fn compare_known(book: &Book, name: Option<&str>, candidate: &Candidate) -> Option<Notice> {
    let key = &candidate.key;
    if let Some((owner, old)) = book.owner(key.kind, &key.id) {
        let owner = printable(&owner.name);
        return Some(match old.trust {
            Trust::Rejected => Notice::Warning(format!("You rejected this key of {owner}.")),
            Trust::Verified => Notice::Known(format!("{owner} has this key, and you verified it.")),
            Trust::Unknown => Notice::Known(format!("{owner} has this key already.")),
        });
    }
    let named = name.and_then(|name| book.named(name));
    let on_key = candidate.names.iter().flat_map(|text| {
        let address = certificate::address(text);
        let name = text.split('<').next().unwrap_or_default();
        [
            address.and_then(|address| book.with_address(address)),
            book.named(name),
        ]
    });
    let mut people = named.into_iter().chain(on_key.flatten());
    people.find_map(|person| changed(person, key))
}

/// What is suspicious about these keys for the person with this name.
pub fn warnings(book: &Book, name: &str, candidates: &[Candidate]) -> Vec<String> {
    let notices = candidates.iter().map(|c| compare(book, Some(name), c));
    notices
        .filter_map(|notice| match notice {
            Some(Notice::Warning(text)) => Some(text),
            Some(Notice::Known(_)) | None => None,
        })
        .collect()
}

/// Warns when a person already has other keys of this kind.
fn changed(person: &Contact, new: &ContactKey) -> Option<Notice> {
    let others: Vec<_> = person.keys.iter().filter(|k| k.kind == new.kind).collect();
    let old = others
        .iter()
        .find(|key| key.trust == Trust::Verified)
        .or(others.first())?;
    let verified = if old.trust == Trust::Verified {
        ", which you verified"
    } else {
        ""
    };
    Some(Notice::Warning(format!(
        "This is a DIFFERENT key. {} already has the {} key {}{verified}. Ask them in person or by \
         phone whether the new key is theirs.",
        printable(&person.name),
        new.kind.label(),
        grouped(old)
    )))
}

/// Adds keys to a person, who is created if necessary.
///
/// Compares them with the known keys first. `accepted` are the [`warnings`] that
/// the user saw and agreed to. With any other warning, nothing is stored.
pub fn add(
    paths: &Paths,
    name: &str,
    addresses: &[String],
    candidates: &[Candidate],
    accepted: &[String],
) -> Result<Vec<Added>> {
    let mut all = addresses.to_vec();
    all.extend(candidates.iter().filter_map(|c| c.address.clone()));
    let added = change(paths, |book| {
        let mut new = warnings(book, name, candidates);
        new.retain(|warning| !accepted.contains(warning));
        if !new.is_empty() {
            bail!("nothing was stored. {}", new.join(" "));
        }
        book.add(name, &all)?;
        let added = candidates
            .iter()
            .map(|candidate| Ok(book.add_key(name, candidate.key.clone())?))
            .collect::<Result<Vec<_>>>()?;
        let store = KeyStore::new(paths.openpgp());
        for certificate in candidates.iter().filter_map(|c| c.certificate.as_ref()) {
            store.import(certificate.to_text()?.as_bytes())?;
        }
        Ok(added)
    })?;
    activity::record(paths, "Changed a contact", name);
    Ok(added)
}

/// Records what the user thinks of a key.
pub fn set_trust(paths: &Paths, name: &str, id: &str, trust: Trust) -> Result<()> {
    change(paths, |book| Ok(book.set_trust(name, id, trust)?))?;
    let action = match trust {
        Trust::Unknown => "Withdrew the trust in a key",
        Trust::Verified => "Verified a key",
        Trust::Rejected => "Rejected a key",
    };
    activity::record(paths, action, &format!("{name}, {id}"));
    Ok(())
}

pub fn remove(paths: &Paths, name: &str, key: Option<&str>) -> Result<()> {
    change(paths, |book| Ok(book.remove(name, key)?))?;
    activity::record(paths, "Removed from the contacts", key.unwrap_or(name));
    Ok(())
}

/// Whether the list of allowed signers that git reads mentions a key.
pub fn is_allowed_signer(paths: &Paths, key: &ContactKey) -> bool {
    key.kind == Kind::Ssh
        && crate::signing_setup::signers(paths).is_ok_and(|list| is_listed(&list.file, key))
}

fn is_listed(file: &Path, key: &ContactKey) -> bool {
    let data = key
        .public_key
        .as_ref()
        .and_then(|k| k.split_whitespace().nth(1));
    let list = std::fs::read_to_string(file).unwrap_or_default();
    data.is_some_and(|data| {
        list.lines()
            .filter(|line| !line.trim_start().starts_with('#'))
            .any(|line| line.split_whitespace().any(|word| word == data))
    })
}

/// The lists because of which git still accepts one of these keys, whatever the user
/// thinks of it: the usual one, and the one that git is set up to read.
pub fn accepting_lists(paths: &Paths, keys: &[ContactKey]) -> Vec<PathBuf> {
    let is_wanted = |line: &str| {
        let mut data = keys
            .iter()
            .filter_map(|key| key.public_key.as_deref()?.split_whitespace().nth(1));
        !line.trim_start().starts_with('#')
            && data.any(|data| line.split_whitespace().any(|word| word == data))
    };
    if !keys.iter().any(|key| key.kind == Kind::Ssh) {
        return Vec::new();
    }
    let usual = allowed_signers_file(paths);
    let other = crate::signing_setup::signers(paths)
        .ok()
        .map(|list| list.file)
        .filter(|other| !is_same_file(other, &usual));
    let lists = std::iter::once(usual).chain(other);
    lists
        .filter(|list| {
            let text = std::fs::read(list).unwrap_or_default();
            String::from_utf8_lossy(&text).lines().any(is_wanted)
        })
        .collect()
}

/// Lets git and `ssh-keygen` accept signatures by a verified SSH key. Returns what the
/// user still has to do, if git cannot be set up here.
pub fn allow_signing(paths: &Paths, name: &str, id: &str) -> Result<Option<String>> {
    let _lock = crate::signing_setup::lock_signers(paths)?;
    let book = open_book(paths)?;
    let contact = book.find(name)?;
    let key = contact.key(Some(id))?;
    if key.kind != Kind::Ssh {
        bail!("only SSH keys belong into the list of allowed signers");
    }
    if key.trust != Trust::Verified {
        bail!("verify the key first");
    }
    let git = crate::signing_setup::git(paths);
    let list = crate::signing_setup::signers(paths)?;
    let mut plan = Plan::default();
    if !is_listed(&list.file, key) {
        let line = contact.signer_line(key).with_context(|| {
            format!(
                "git finds the key by a mail address; add one with `keymanager contacts add {} \
                 --address ADDRESS`",
                shell_quote(&contact.name)
            )
        })?;
        plan.signer = Some((list.file, line));
    }
    let mut todo = None;
    if let Some(change) = list.change {
        // The list is of use for others, even if git cannot be told about it here.
        if let Some(file) = git.read_only(&Scope::Global)? {
            todo = Some(format!(
                "{} is read-only, so git does not know the list yet. Set {} to {} where that file \
                 is made.",
                file.display(),
                change.name,
                change.new.as_deref().unwrap_or_default()
            ));
        } else {
            plan.changes.push(change);
        }
    }
    if !plan.is_empty() {
        git.apply(&Scope::Global, &plan)?;
        activity::record(paths, "Allowed a signer", &contact.name);
    }
    Ok(todo)
}

/// What the user decided about a key that something is encrypted for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Advice {
    /// The key is the user's own, or verified.
    #[default]
    Fine,
    /// Nobody confirmed whose key it is. Says what that means.
    Unverified(String),
    /// The user decided against the key. Says why nothing is encrypted for it.
    Rejected(String),
}

impl Advice {
    /// What to tell the user before encrypting.
    ///
    /// # Errors
    /// Fails for a rejected key.
    pub fn note(self) -> Result<Option<String>> {
        match self {
            Self::Fine => Ok(None),
            Self::Unverified(note) => Ok(Some(note)),
            Self::Rejected(reason) => bail!(reason),
        }
    }

    pub fn for_pgp(book: &Book, key: &KeyEntry) -> Self {
        let (id, name) = (&key.info.fingerprint, key.info.name());
        let advice = Self::new(book, (Kind::OpenPgp, id), name, key.own);
        match advice {
            Self::Unverified(note) if key.has_secret() => {
                Self::Unverified(format!("{note} {PGP_HINT}"))
            }
            advice => advice,
        }
    }

    /// For a stored key, which has a name that the user chose.
    pub fn for_age(book: &Book, key: &identities::Entry) -> Self {
        let is_own = key.private != PrivatePart::Missing;
        let id = key.recipient.to_string();
        Self::new(book, (Kind::Age, &id), &key.name, is_own)
    }

    /// `name` is the one on the key; the name of a contact is better.
    fn new(book: &Book, (kind, id): (Kind, &str), name: &str, is_own: bool) -> Self {
        let owner = book.owner(kind, id);
        let name = printable(owner.map_or(name, |(owner, _)| &owner.name));
        let how = match owner {
            Some((_, key)) if key.trust == Trust::Rejected => {
                return Self::Rejected(format!(
                    "you rejected the {} key of {name}, so nothing is encrypted for it",
                    kind.label()
                ));
            }
            _ if is_own => return Self::Fine,
            Some((_, key)) if key.trust == Trust::Verified => return Self::Fine,
            Some(_) => format!(
                "confirm it on the page Contacts or with `keymanager contacts trust {}`",
                shell_quote(&name)
            ),
            None => "add it on the page Contacts and confirm it there, or use `keymanager \
                     contacts import` and `keymanager contacts trust`"
                .to_owned(),
        };
        Self::Unverified(format!(
            "You have not verified that the {} key of {name} is theirs. If it is somebody else's, \
             that person can read this. Compare the key with its owner, then {how}.",
            kind.label()
        ))
    }
}

/// All keys of a person that were not rejected, as text for others.
pub fn export(paths: &Paths, contact: &Contact) -> Result<String> {
    let store = KeyStore::new(paths.openpgp());
    let mut text = String::new();
    for key in contact.keys.iter().filter(|k| k.trust != Trust::Rejected) {
        match key.kind {
            Kind::OpenPgp => text += store.export_public(&key.id)?.trim_end(),
            Kind::Ssh => text += key.public_key.as_deref().unwrap_or_default(),
            Kind::Age => text += &key.id,
        }
        text.push('\n');
    }
    if text.is_empty() {
        bail!("{} has no key that can be exported", contact.name);
    }
    Ok(text)
}

/// Sends one of the user's own public keys to a server.
pub fn publish(paths: &Paths, server: &Server, fingerprint: &str) -> Result<()> {
    let store = KeyStore::new(paths.openpgp());
    let key = store.find(fingerprint)?;
    if !key.has_secret() {
        bail!("this is the key of someone else; only its owner should publish it");
    }
    if !key.own {
        bail!("only the owner of a key should publish it. {PGP_HINT}");
    }
    keyserver::publish(server, &store.export_public(&key.info.fingerprint)?)?;
    let subject = format!("{}, {server}", key.info.fingerprint);
    activity::record(paths, "Published an OpenPGP key", &subject);
    Ok(())
}

/// The fingerprint in the form that is easiest to compare.
pub fn grouped(key: &ContactKey) -> String {
    if key.kind != Kind::OpenPgp {
        return printable(&key.id);
    }
    in_groups(&key.id)
}

/// Groups of four digits, which are easier to compare.
pub fn in_groups(fingerprint: &str) -> String {
    let digits: Vec<char> = fingerprint.chars().collect();
    let groups: Vec<String> = digits
        .chunks(4)
        .map(|group| group.iter().collect())
        .collect();
    groups.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use km_core::algorithm::SshAlgorithm;

    fn ssh_line(comment: &str) -> String {
        let key = km_ssh::key::generate(SshAlgorithm::Ed25519, comment, None).unwrap();
        key.public_key().to_openssh().unwrap()
    }

    #[test]
    fn keys_of_several_kinds_are_read_from_one_text() {
        let text = format!("My keys\n{}\n\nage1pq1abc\n", ssh_line("anna@x.org"));
        let found = read_candidates(text.as_bytes(), "file").unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].address.as_deref(), Some("anna@x.org"));
        assert!(found[1].strength.unwrap().is_quantum_safe());
        assert!(read_candidates(b"<html></html>", "file").is_err());
    }

    #[test]
    fn simultaneous_changes_are_all_kept() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let key = read_candidates(ssh_line("anna@x.org").as_bytes(), "file").unwrap();
        add(&paths, "Anna", &[], &key, &[]).unwrap();
        std::thread::scope(|scope| {
            for number in 0..12 {
                let paths = &paths;
                scope
                    .spawn(move || add(paths, &format!("Person {number}"), &[], &[], &[]).unwrap());
            }
            scope.spawn(|| set_trust(&paths, "Anna", &key[0].key.id, Trust::Rejected).unwrap());
        });
        let book = open_book(&paths).unwrap();
        assert_eq!(book.contacts().len(), 13);
        let (_, anna) = book.owner(Kind::Ssh, &key[0].key.id).unwrap();
        assert_eq!(anna.trust, Trust::Rejected);
    }

    #[test]
    fn subkey_that_was_searched_for_is_pointed_out() {
        let dir = tempfile::tempdir().unwrap();
        let book = open_book(&Paths::below(dir.path())).unwrap();
        let mut found = read_candidates(ssh_line("").as_bytes(), "file").unwrap();
        found[0].subkey = Some("A".repeat(40));
        let Some(Notice::Warning(text)) = compare(&book, None, &found[0]) else {
            panic!("no warning")
        };
        assert!(
            text.contains("SUBKEY") && text.contains("AAAA AAAA"),
            "{text}"
        );
    }

    #[test]
    fn changed_key_is_pointed_out_and_the_same_one_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let read = |line: &str| read_candidates(line.as_bytes(), "file").unwrap();
        let (old, new) = (read(&ssh_line("anna@x.org")), read(&ssh_line("anna@x.org")));
        add(&paths, "Anna", &[], &old, &[]).unwrap();
        let book = open_book(&paths).unwrap();
        assert!(matches!(
            compare(&book, None, &old[0]),
            Some(Notice::Known(_))
        ));
        let Some(Notice::Warning(text)) = compare(&book, None, &new[0]) else {
            panic!("no warning")
        };
        assert!(text.contains("DIFFERENT"), "{text}");
        assert!(compare(&book, Some("Ben"), &read(&ssh_line(""))[0]).is_none());
        // Without the consent of the user, nothing of it is stored.
        let error = add(&paths, "Anna", &[], &new, &[]).unwrap_err();
        assert!(error.to_string().contains("DIFFERENT"), "{error}");
        let keys = |paths| open_book(paths).unwrap().named("Anna").unwrap().keys.len();
        assert_eq!(keys(&paths), 1);
        let accepted = warnings(&book, "Anna", &new);
        add(&paths, "Anna", &[], &new, &accepted).unwrap();
        assert_eq!(keys(&paths), 2);
        // Rejecting a key is not forgotten when it turns up again.
        set_trust(&paths, "Anna", &old[0].key.id, Trust::Rejected).unwrap();
        let book = open_book(&paths).unwrap();
        assert!(matches!(
            compare(&book, None, &old[0]),
            Some(Notice::Warning(_))
        ));
    }

    #[test]
    fn key_with_the_address_of_someone_else_is_pointed_out() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let read = |line: &str| read_candidates(line.as_bytes(), "file").unwrap();
        add(&paths, "Anna", &[], &read(&ssh_line("anna@x.org")), &[]).unwrap();
        add(&paths, "Ben", &[], &[], &[]).unwrap();
        let book = open_book(&paths).unwrap();
        let found = warnings(&book, "Ben", &read(&ssh_line("anna@x.org")));
        assert!(found[0].contains("Anna already has"), "{found:?}");
        let found = warnings(&book, "Ben", &read(&ssh_line("ben@x.org")));
        assert_eq!(found, [] as [String; 0]);
    }

    #[test]
    fn every_name_on_a_key_is_compared() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let theirs = KeyStore::new(dir.path().join("theirs"));
        let make = |name: &str| {
            let profile = km_core::algorithm::PgpProfile::GnupgCompatible;
            theirs.generate(profile, name, None, None).unwrap()
        };
        let read = |id: &str| {
            let text = theirs.export_public(id).unwrap();
            read_candidates(text.as_bytes(), "file").unwrap()
        };
        let anna = make("Anna <anna@x.org>").info.fingerprint;
        add(&paths, "Anna Berg", &[], &read(&anna), &[]).unwrap();
        add(
            &paths,
            "Carl",
            &[],
            &read(&make("Carl").info.fingerprint),
            &[],
        )
        .unwrap();
        let book = open_book(&paths).unwrap();
        for (second, owner) in [("A <ANNA@x.org>", "Anna Berg"), ("carl <c@y.org>", "Carl")] {
            let id = make("Mallory <mallory@y.org>").info.fingerprint;
            let found = warnings(&book, "Mallory", &read(&id));
            assert_eq!(found, [] as [String; 0]);
            theirs
                .edit(&id, None, |key, password| {
                    km_pgp::edit::add_user_id(key, password, second)
                })
                .unwrap();
            let found = warnings(&book, "Mallory", &read(&id));
            assert_eq!(found.len(), 1, "{second}");
            assert!(
                found[0].contains(&format!("{owner} already has")),
                "{found:?}"
            );
        }
    }

    #[test]
    fn verified_key_enters_the_list_of_signers_once() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let keys = read_candidates(ssh_line("anna@x.org").as_bytes(), "file").unwrap();
        add(&paths, "Anna", &[], &keys, &[]).unwrap();
        let id = &keys[0].key.id;
        assert!(allow_signing(&paths, "Anna", id).is_err());
        set_trust(&paths, "Anna", id, Trust::Verified).unwrap();
        allow_signing(&paths, "Anna", id).unwrap();
        allow_signing(&paths, "Anna", id).unwrap();
        let list = std::fs::read_to_string(allowed_signers_file(&paths)).unwrap();
        assert_eq!(list.lines().count(), 1, "{list}");
        assert!(list.starts_with("anna@x.org namespaces="));
    }

    #[test]
    fn signer_enters_the_list_that_git_reads() {
        if !km_testkit::have_tools(&["git"]) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let keys = read_candidates(ssh_line("").as_bytes(), "file").unwrap();
        add(&paths, "Anna", &[], &keys, &[]).unwrap();
        let id = &keys[0].key.id;
        set_trust(&paths, "Anna", id, Trust::Verified).unwrap();
        let error = format!("{:#}", allow_signing(&paths, "Anna", id).unwrap_err());
        assert!(error.contains("contacts add 'Anna' --address"), "{error}");
        add(&paths, "Anna", &["anna@x.org".to_owned()], &[], &[]).unwrap();

        let config = paths.git_config().unwrap();
        km_platform::fs::create_private_dir(config.parent().unwrap()).unwrap();
        let other = dir.path().join("signers");
        // Git gives the backslash of Windows a meaning.
        let shown = other.display().to_string().replace('\\', "/");
        let option = format!("[gpg \"ssh\"]\nallowedSignersFile = {shown}\n");
        std::fs::write(&config, &option).unwrap();
        assert_eq!(allow_signing(&paths, "Anna", id).unwrap(), None);
        assert!(
            std::fs::read_to_string(&other)
                .unwrap()
                .contains("anna@x.org")
        );
        assert!(!allowed_signers_file(&paths).exists());
        assert!(is_allowed_signer(&paths, &keys[0].key));

        // Without the option, git would not read the usual list.
        std::fs::write(&config, "").unwrap();
        allow_signing(&paths, "Anna", id).unwrap();
        let text = std::fs::read_to_string(&config).unwrap();
        assert!(text.contains("allowed_signers"), "{text}");
        assert!(is_allowed_signer(&paths, &keys[0].key));
    }
}
