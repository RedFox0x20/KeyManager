//! People, their keys, and whether the user has checked these keys.
//!
//! The list is a readable JSON file. OpenPGP keys themselves stay in the key
//! store of the application, where all other functions find them; the list
//! refers to them by their fingerprints.

use km_core::stored::{self, StoredError};
use km_platform::fs::{Existing, WriteError, create_private_dir, write_private};
use km_ssh::key::describe_public;
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};

const VERSION: u32 = 1;

/// Changing or reading the list failed.
#[derive(Debug, thiserror::Error)]
pub enum ContactError {
    /// The file cannot be accessed.
    #[error("cannot access {path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
    /// The file has other contents.
    #[error("{path} is damaged: {source}")]
    Damaged {
        /// The file.
        path: PathBuf,
        /// What is wrong with it.
        source: serde_json::Error,
    },
    /// The file comes from a newer program.
    #[error("{0} was written by a newer version of this program")]
    TooNew(PathBuf),
    /// The file cannot be written.
    #[error(transparent)]
    Write(#[from] WriteError),
    /// No person matches.
    #[error("there is no contact `{0}`")]
    NotFound(String),
    /// Several people match.
    #[error("several contacts match `{query}`: {}", .matches.join(", "))]
    Ambiguous {
        /// What was searched for.
        query: String,
        /// Their names.
        matches: Vec<String>,
    },
    /// The person has no such key.
    #[error("{name} has no key `{key}`")]
    NoSuchKey {
        /// The person.
        name: String,
        /// What was searched for.
        key: String,
    },
    /// The person has several keys that match.
    #[error("{name} has several keys; choose one by its fingerprint: {}", .keys.join(", "))]
    SeveralKeys {
        /// The person.
        name: String,
        /// The fingerprints.
        keys: Vec<String>,
    },
    /// Two people cannot have the same key.
    #[error("this key already belongs to the contact {0}")]
    KeyOfAnother(String),
    /// The text cannot be stored.
    #[error("the {0} is empty or contains control characters")]
    Unusable(&'static str),
    /// Signatures are accepted by address.
    #[error("{0} has no mail address, which the list of allowed signers needs")]
    NoAddress(String),
}

/// What the user thinks of a key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Trust {
    /// Nobody has checked whose key this is.
    #[default]
    Unknown,
    /// The user compared the fingerprint with the owner.
    Verified,
    /// The key must not be used.
    Rejected,
}

impl Trust {
    /// Name for people.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unknown => "Not verified",
            Self::Verified => "Verified",
            Self::Rejected => "Rejected",
        }
    }

    /// The more careful one of two opinions.
    const fn careful(self, other: Self) -> Self {
        match (self, other) {
            (Self::Rejected, _) | (_, Self::Rejected) => Self::Rejected,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            (Self::Verified, Self::Verified) => Self::Verified,
        }
    }
}

/// Kind of a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    /// OpenPGP certificate.
    OpenPgp,
    /// SSH public key.
    Ssh,
    /// Recipient for files in the format of age.
    Age,
}

impl Kind {
    /// Name for people.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::OpenPgp => "OpenPGP",
            Self::Ssh => "SSH",
            Self::Age => "age",
        }
    }
}

/// A key of a person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactKey {
    /// What the key is for.
    pub kind: Kind,
    /// Fingerprint, or the whole recipient for age.
    pub id: String,
    /// The SSH public key as one line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// Whether the user has checked it.
    #[serde(default)]
    pub trust: Trust,
    /// Where it came from, such as a server or a file.
    #[serde(default)]
    pub source: String,
    /// When it was added, in seconds since 1970.
    #[serde(default)]
    pub added: u64,
}

fn now() -> u64 {
    jiff::Timestamp::now().as_second().try_into().unwrap_or(0)
}

fn check(text: &str, what: &'static str) -> Result<String, ContactError> {
    let text = text.trim();
    if text.is_empty() || text.contains(char::is_control) {
        return Err(ContactError::Unusable(what));
    }
    Ok(text.to_owned())
}

impl ContactKey {
    fn new(kind: Kind, id: String, source: &str) -> Self {
        Self {
            kind,
            id,
            public_key: None,
            trust: Trust::Unknown,
            source: source.to_owned(),
            added: now(),
        }
    }

    /// Refers to a key in the OpenPGP key store.
    #[must_use]
    pub fn open_pgp(fingerprint: &str, source: &str) -> Self {
        Self::new(Kind::OpenPgp, fingerprint.to_owned(), source)
    }

    /// Holds an SSH public key.
    ///
    /// # Errors
    /// Fails when the line is something else.
    pub fn ssh(line: &str, source: &str) -> Result<Self, km_ssh::key::KeyError> {
        let info = describe_public(line)?;
        let mut key = Self::new(Kind::Ssh, info.fingerprint, source);
        key.public_key = Some(info.public_key);
        Ok(key)
    }

    /// Holds a recipient for age. The text is not interpreted, because plugins
    /// can define their own forms.
    ///
    /// # Errors
    /// Fails when the text is empty or has more than one line.
    pub fn age(recipient: &str, source: &str) -> Result<Self, ContactError> {
        let recipient = check(recipient, "recipient")?;
        Ok(Self::new(Kind::Age, recipient, source))
    }

    fn matches(&self, query: &str) -> bool {
        let digits: String = query.split_whitespace().collect();
        self.id == query.trim()
            || match self.kind {
                // Anything shorter is easy to imitate.
                Kind::OpenPgp => {
                    let digits = digits.to_uppercase();
                    self.id == digits.strip_prefix("0X").unwrap_or(&digits)
                }
                Kind::Ssh => self.id.strip_prefix("SHA256:") == Some(&digits),
                Kind::Age => false,
            }
    }
}

/// A person.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contact {
    /// Name, which is unique.
    pub name: String,
    /// Mail addresses.
    #[serde(default)]
    pub addresses: Vec<String>,
    /// Keys.
    #[serde(default)]
    pub keys: Vec<ContactKey>,
}

impl Contact {
    /// Finds one key by its complete fingerprint, or the only key there is.
    ///
    /// # Errors
    /// Fails when no key or more than one fits.
    pub fn key(&self, query: Option<&str>) -> Result<&ContactKey, ContactError> {
        let fits = |key: &&ContactKey| query.is_none_or(|query| key.matches(query));
        let keys: Vec<_> = self.keys.iter().filter(fits).collect();
        match keys[..] {
            [key] => Ok(key),
            [] => Err(ContactError::NoSuchKey {
                name: self.name.clone(),
                key: query.unwrap_or_default().to_owned(),
            }),
            _ => Err(ContactError::SeveralKeys {
                name: self.name.clone(),
                keys: keys.iter().map(|key| key.id.clone()).collect(),
            }),
        }
    }

    /// Entry for the file `allowed_signers`, which makes `ssh-keygen` and git
    /// accept signatures by this key.
    ///
    /// # Errors
    /// Fails when the person has no mail address or the key is no SSH key.
    pub fn signer_line(&self, key: &ContactKey) -> Result<String, ContactError> {
        let address = self
            .addresses
            .first()
            .ok_or_else(|| ContactError::NoAddress(self.name.clone()))?;
        let public_key = key
            .public_key
            .as_ref()
            .ok_or_else(|| ContactError::NoSuchKey {
                name: self.name.clone(),
                key: "for SSH".to_owned(),
            })?;
        Ok(format!("{address} namespaces=\"git,file\" {public_key}"))
    }
}

/// What happened when a key was added.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Added {
    /// Whether the person did not have this key before.
    pub new: bool,
    /// The key as it is stored now.
    pub key: ContactKey,
    /// Other keys of the same kind that the person already had. A new key for
    /// a known person can be an attempt to deceive.
    pub others: Vec<ContactKey>,
}

#[derive(Serialize, Deserialize)]
struct File {
    /// Checked by [`stored::read`]. Without a number it is the first one.
    #[serde(default)]
    version: u32,
    contacts: Vec<Contact>,
}

/// All contacts.
#[derive(Debug, Clone)]
pub struct Book {
    path: PathBuf,
    contacts: Vec<Contact>,
}

impl Book {
    /// Reads the list, which does not need to exist.
    ///
    /// # Errors
    /// Fails when the file is unreadable or damaged.
    pub fn open(path: &Path) -> Result<Self, ContactError> {
        match std::fs::read(path) {
            Ok(data) => Self::read(path, &data),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self {
                path: path.to_owned(),
                contacts: Vec::new(),
            }),
            Err(source) => Err(ContactError::Io {
                path: path.to_owned(),
                source,
            }),
        }
    }

    /// Reads the contents of a list that belongs to this path.
    ///
    /// # Errors
    /// Fails when they are damaged or come from a newer program.
    pub fn read(path: &Path, data: &[u8]) -> Result<Self, ContactError> {
        let path = path.to_owned();
        match stored::read::<File>(data, stored::VERSION, VERSION) {
            Ok(file) => Ok(Self {
                path,
                contacts: file.contacts,
            }),
            Err(StoredError::TooNew) => Err(ContactError::TooNew(path)),
            Err(StoredError::Damaged(source)) => Err(ContactError::Damaged { path, source }),
        }
    }

    /// The contents of the file.
    ///
    /// # Errors
    /// Never fails in practice, since everything in it can be written as JSON.
    pub fn to_text(&mut self) -> Result<String, ContactError> {
        self.contacts
            .sort_by_cached_key(|contact| contact.name.to_lowercase());
        let file = File {
            version: VERSION,
            contacts: self.contacts.clone(),
        };
        let text = serde_json::to_string_pretty(&file);
        let text = text.map_err(|source| ContactError::Damaged {
            path: self.path.clone(),
            source,
        })?;
        Ok(text + "\n")
    }

    /// Adds people, addresses and keys from an older list, such as one from a
    /// backup. Where both have a key, the more careful opinion about it counts:
    /// what was rejected, or is no longer verified, stays so.
    pub fn add_older(&mut self, older: Self) {
        for person in older.contacts {
            let mut new = Vec::new();
            for key in person.keys {
                let mut own = self.contacts.iter_mut().flat_map(|own| &mut own.keys);
                match own.find(|own| own.kind == key.kind && own.id == key.id) {
                    Some(own) => own.trust = own.trust.careful(key.trust),
                    None => new.push(key),
                }
            }
            let name = person.name.to_lowercase();
            let mut people = self.contacts.iter_mut();
            if let Some(own) = people.find(|own| own.name.to_lowercase() == name) {
                own.keys.append(&mut new);
                for address in person.addresses {
                    if !own
                        .addresses
                        .iter()
                        .any(|a| a.eq_ignore_ascii_case(&address))
                    {
                        own.addresses.push(address);
                    }
                }
            } else {
                self.contacts.push(Contact {
                    keys: new,
                    ..person
                });
            }
        }
    }

    /// Stores the list.
    ///
    /// # Errors
    /// Fails when the file cannot be written. The previous one is then intact.
    pub fn save(&mut self) -> Result<(), ContactError> {
        let text = self.to_text()?;
        if let Some(parent) = self.path.parent() {
            create_private_dir(parent).map_err(|source| ContactError::Io {
                path: parent.to_owned(),
                source,
            })?;
        }
        Ok(write_private(
            &self.path,
            text.as_bytes(),
            Existing::Replace,
        )?)
    }

    /// All people, sorted by name.
    #[must_use]
    pub fn contacts(&self) -> &[Contact] {
        &self.contacts
    }

    fn position(&self, query: &str) -> Result<usize, ContactError> {
        let query = query.trim();
        let wanted = query.to_lowercase();
        let find = |fits: &dyn Fn(&Contact) -> bool| -> Vec<usize> {
            let people = self.contacts.iter().enumerate();
            people.filter(|(_, c)| fits(c)).map(|(i, _)| i).collect()
        };
        let mut found = find(&|c| {
            c.name.to_lowercase() == wanted
                || c.addresses.iter().any(|a| a.eq_ignore_ascii_case(query))
        });
        if found.is_empty() && !wanted.is_empty() {
            found = find(&|c| {
                let addresses = c.addresses.iter();
                addresses
                    .chain([&c.name])
                    .any(|text| text.to_lowercase().contains(&wanted))
            });
        }
        match found[..] {
            [index] => Ok(index),
            [] => Err(ContactError::NotFound(query.to_owned())),
            _ => Err(ContactError::Ambiguous {
                query: query.to_owned(),
                matches: found
                    .iter()
                    .map(|&index| self.contacts[index].name.clone())
                    .collect(),
            }),
        }
    }

    /// Finds a person by name or address, or a part of them.
    ///
    /// # Errors
    /// Fails when nobody or more than one person matches.
    pub fn find(&self, query: &str) -> Result<&Contact, ContactError> {
        Ok(&self.contacts[self.position(query)?])
    }

    /// The person with exactly this name.
    #[must_use]
    pub fn named(&self, name: &str) -> Option<&Contact> {
        let name = name.trim().to_lowercase();
        self.contacts.iter().find(|c| c.name.to_lowercase() == name)
    }

    /// The person with exactly this mail address.
    #[must_use]
    pub fn with_address(&self, address: &str) -> Option<&Contact> {
        self.contacts.iter().find(|contact| {
            contact
                .addresses
                .iter()
                .any(|own| own.eq_ignore_ascii_case(address))
        })
    }

    /// The person who has a key, and the key.
    #[must_use]
    pub fn owner(&self, kind: Kind, id: &str) -> Option<(&Contact, &ContactKey)> {
        self.contacts.iter().find_map(|contact| {
            let mut keys = contact.keys.iter();
            let key = keys.find(|key| key.kind == kind && key.id == id)?;
            Some((contact, key))
        })
    }

    /// Adds a person, or addresses to the person with this name.
    ///
    /// # Errors
    /// Fails when a text is unusable.
    pub fn add(&mut self, name: &str, addresses: &[String]) -> Result<(), ContactError> {
        let name = check(name, "name")?;
        let addresses = addresses
            .iter()
            .map(|address| {
                let address = check(address, "address")?;
                // Lists of allowed signers give these characters a meaning.
                let usable = !address.contains([' ', ',', '"', '*', '?', '!', '#']);
                usable
                    .then_some(address)
                    .ok_or(ContactError::Unusable("address"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let lower = name.to_lowercase();
        let old = self
            .contacts
            .iter()
            .position(|c| c.name.to_lowercase() == lower);
        let index = old.unwrap_or_else(|| {
            self.contacts.push(Contact {
                name,
                ..Contact::default()
            });
            self.contacts.len() - 1
        });
        let own = &mut self.contacts[index].addresses;
        for address in addresses {
            if !own.iter().any(|old| old.eq_ignore_ascii_case(&address)) {
                own.push(address);
            }
        }
        Ok(())
    }

    /// Adds a key to the person with this name. A key that is already there
    /// keeps its trust.
    ///
    /// # Errors
    /// Fails when the key belongs to someone else.
    pub fn add_key(&mut self, name: &str, key: ContactKey) -> Result<Added, ContactError> {
        let index = self.position(name)?;
        if let Some((owner, old)) = self.owner(key.kind, &key.id) {
            if owner.name != self.contacts[index].name {
                return Err(ContactError::KeyOfAnother(owner.name.clone()));
            }
            return Ok(Added {
                new: false,
                key: old.clone(),
                others: Vec::new(),
            });
        }
        let keys = &mut self.contacts[index].keys;
        let others = keys.iter().filter(|old| old.kind == key.kind);
        let others = others.cloned().collect();
        keys.push(key.clone());
        Ok(Added {
            new: true,
            key,
            others,
        })
    }

    /// Records what the user thinks of a key.
    ///
    /// # Errors
    /// Fails when there is no such person or key.
    pub fn set_trust(&mut self, name: &str, id: &str, trust: Trust) -> Result<(), ContactError> {
        let index = self.position(name)?;
        let contact = &mut self.contacts[index];
        let key = contact.keys.iter_mut().find(|key| key.id == id);
        let missing = ContactError::NoSuchKey {
            name: contact.name.clone(),
            key: id.to_owned(),
        };
        key.ok_or(missing)?.trust = trust;
        Ok(())
    }

    /// Removes a person, or only one key.
    ///
    /// # Errors
    /// Fails when there is no such person or key.
    pub fn remove(&mut self, name: &str, key: Option<&str>) -> Result<(), ContactError> {
        let index = self.position(name)?;
        let Some(key) = key else {
            self.contacts.remove(index);
            return Ok(());
        };
        let id = self.contacts[index].key(Some(key))?.id.clone();
        self.contacts[index].keys.retain(|key| key.id != id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use km_core::algorithm::SshAlgorithm;

    fn book() -> (tempfile::TempDir, Book) {
        let dir = tempfile::tempdir().unwrap();
        let mut book = Book::open(&dir.path().join("data/contacts.json")).unwrap();
        book.add("Anna Berg", &["anna@x.org".to_owned()]).unwrap();
        book.add("Ben", &[]).unwrap();
        (dir, book)
    }

    #[test]
    fn list_survives_being_stored() {
        let (_dir, mut book) = book();
        let key = ContactKey::age("age1pq1abc", "typed").unwrap();
        book.add_key("Ben", key).unwrap();
        book.set_trust("Ben", "age1pq1abc", Trust::Verified)
            .unwrap();
        book.save().unwrap();
        let again = Book::open(&book.path).unwrap();
        assert_eq!(again.contacts(), book.contacts());
        let text = std::fs::read_to_string(&book.path).unwrap();
        assert!(text.contains("\"trust\": \"verified\""), "{text}");
    }

    #[test]
    fn damaged_and_newer_files_are_not_taken_for_empty_ones() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("contacts.json");
        std::fs::write(&path, "{").unwrap();
        assert!(matches!(
            Book::open(&path),
            Err(ContactError::Damaged { .. })
        ));
        std::fs::write(&path, r#"{"version":2,"contacts":[]}"#).unwrap();
        assert!(matches!(Book::open(&path), Err(ContactError::TooNew(_))));
        // A later version may look different, and is still not called damaged.
        std::fs::write(&path, r#"{"version":2,"people":{}}"#).unwrap();
        assert!(matches!(Book::open(&path), Err(ContactError::TooNew(_))));
        std::fs::write(&path, r#"{"contacts":[]}"#).unwrap();
        assert_eq!(Book::open(&path).unwrap().contacts(), []);
    }

    #[test]
    fn people_are_found_by_name_and_address() {
        let (_dir, mut book) = book();
        for query in ["anna", "ANNA@x.org", "Anna Berg"] {
            assert_eq!(book.find(query).unwrap().name, "Anna Berg", "{query}");
        }
        book.add("Anna", &[]).unwrap();
        // The complete name wins over a part of another one.
        assert_eq!(book.find("anna").unwrap().name, "Anna");
        assert!(matches!(
            book.find("n"),
            Err(ContactError::Ambiguous { .. })
        ));
        assert!(matches!(book.find(""), Err(ContactError::NotFound(_))));
    }

    #[test]
    fn different_key_for_a_known_person_is_reported() {
        let (_dir, mut book) = book();
        let old = ContactKey::open_pgp(&"A".repeat(40), "file");
        let added = book.add_key("anna", old.clone()).unwrap();
        assert_eq!(added.others, Vec::<ContactKey>::new());
        book.set_trust("anna", &old.id, Trust::Verified).unwrap();
        let again = book.add_key("anna", old.clone()).unwrap();
        assert_eq!((again.new, again.key.trust), (false, Trust::Verified));
        let new = ContactKey::open_pgp(&"B".repeat(40), "file");
        let added = book.add_key("anna", new.clone()).unwrap();
        assert_eq!(added.key.trust, Trust::Unknown);
        assert_eq!(added.others[0].id, old.id);
        let error = book.add_key("ben", new).unwrap_err();
        assert!(matches!(error, ContactError::KeyOfAnother(_)), "{error}");
    }

    #[test]
    fn older_list_does_not_undo_an_opinion() {
        let (_dir, mut new) = book();
        let mut old = new.clone();
        let opinions = [
            (Trust::Rejected, Trust::Verified, Trust::Rejected),
            (Trust::Unknown, Trust::Verified, Trust::Unknown),
            (Trust::Verified, Trust::Verified, Trust::Verified),
            (Trust::Verified, Trust::Rejected, Trust::Rejected),
        ];
        for (number, (here, saved, _)) in opinions.into_iter().enumerate() {
            let key = ContactKey::age(&format!("age{number}"), "").unwrap();
            for (book, trust) in [(&mut new, here), (&mut old, saved)] {
                book.add_key("Anna Berg", key.clone()).unwrap();
                book.set_trust("Anna Berg", &key.id, trust).unwrap();
            }
        }
        // Only in one of the lists.
        old.add("Carla", &["c@x.org".to_owned()]).unwrap();
        old.add_key("Carla", ContactKey::age("agec", "").unwrap())
            .unwrap();
        old.add("ben", &["ben@x.org".to_owned()]).unwrap();
        new.add_key("Ben", ContactKey::age("ageb", "").unwrap())
            .unwrap();
        new.set_trust("Ben", "ageb", Trust::Rejected).unwrap();
        new.add_older(old);
        for (number, (.., expected)) in opinions.into_iter().enumerate() {
            let (_, key) = new.owner(Kind::Age, &format!("age{number}")).unwrap();
            assert_eq!(key.trust, expected, "{number}");
        }
        assert_eq!(new.contacts().len(), 3);
        let ben = new.named("Ben").unwrap();
        assert_eq!(ben.addresses, ["ben@x.org"]);
        assert_eq!(ben.keys[0].trust, Trust::Rejected);
        assert!(new.owner(Kind::Age, "agec").is_some());
    }

    #[test]
    fn short_key_ids_are_not_enough() {
        let (_dir, mut book) = book();
        let id = "0123456789ABCDEF0123456789ABCDEF01234567";
        book.add_key("Ben", ContactKey::open_pgp(id, "")).unwrap();
        let ben = book.find("Ben").unwrap();
        assert!(ben.key(Some(&id[24..])).is_err());
        let spaced = "0123 4567 89ab cdef 0123 4567 89ab cdef 0123 4567";
        assert_eq!(ben.key(Some(spaced)).unwrap().id, id);
        assert_eq!(ben.key(None).unwrap().id, id);
    }

    #[test]
    fn line_for_allowed_signers_is_understood() {
        let (_dir, mut book) = book();
        let key = km_ssh::key::generate(SshAlgorithm::Ed25519, "note", None).unwrap();
        let line = key.public_key().to_openssh().unwrap();
        let key = ContactKey::ssh(&line, "file").unwrap();
        book.add_key("anna", key.clone()).unwrap();
        let line = book.find("anna").unwrap().signer_line(&key).unwrap();
        assert!(line.starts_with("anna@x.org namespaces=\"git,file\" ssh-ed25519 "));
        assert!(!line.contains("note"));
        assert!(book.find("Ben").unwrap().signer_line(&key).is_err());
    }

    #[test]
    fn addresses_cannot_change_the_meaning_of_a_list() {
        let (_dir, mut book) = book();
        for address in ["*", "a@x.org,*", "a b", "a\nb", ""] {
            assert!(book.add("Ben", &[address.to_owned()]).is_err(), "{address}");
        }
    }
}
