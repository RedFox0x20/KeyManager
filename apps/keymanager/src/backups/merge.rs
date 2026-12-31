//! What a restore does with files that both sides say something about.
//!
//! An older backup does not know what was revoked, distrusted or rejected since. So
//! these lists are combined, and whatever says "no" counts. This happens before the
//! files are written: a separate step afterwards could fail or never run.

use km_backup::archive::{BackupError, Decision, Sides};
use km_core::settings::keep_distrust;
use km_core::stored::StoredError;
use km_discovery::contacts::{Book, ContactError, Kind, Trust};
use km_pgp::store::update_older;
use km_ssh::key::describe_public;
use km_x509::chain::Certificate;
use km_x509::revocation::Record;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::path::Path;
use zeroize::Zeroizing;

const CONTACTS: &str = "data/contacts.json";
const TRUSTED: &str = "data/trusted-authorities.pem";
const DISTRUSTED: &str = "data/distrusted-authorities.pem";
const SIGNERS: &str = "ssh/allowed_signers";
const KNOWN_HOSTS: &str = "ssh/known_hosts";
const LOGINS: &str = "ssh/authorized_keys";
const SETTINGS: &str = "config/settings.toml";
const CERTIFICATES: &str = "data/certificates/";
const SSH_AUTHORITIES: &str = "data/ssh-ca/";
const OPENPGP: &str = "data/openpgp/";

/// Why a file cannot be combined with another one.
enum Fault {
    Damaged,
    /// It comes from a newer version of this program.
    TooNew,
}

impl From<StoredError> for Fault {
    fn from(error: StoredError) -> Self {
        match error {
            StoredError::TooNew => Self::TooNew,
            StoredError::Damaged(_) => Self::Damaged,
        }
    }
}

/// Decides about the files of one restore, and collects what the user should know.
#[derive(Default)]
pub struct Merge {
    notes: RefCell<Vec<String>>,
}

fn combined(text: String) -> Decision {
    Decision::Combined {
        contents: Zeroizing::new(text.into_bytes()),
        copy: false,
    }
}

fn read_book(data: &[u8]) -> Result<Book, Fault> {
    // The path would only be part of errors, which are not shown.
    Book::read(Path::new(CONTACTS), data).map_err(|error| match error {
        ContactError::TooNew(_) => Fault::TooNew,
        _ => Fault::Damaged,
    })
}

/// Reads a list of authorities. The first version left empty files behind.
fn read_authorities(data: &[u8]) -> Result<Vec<Certificate>, Fault> {
    if data.trim_ascii().is_empty() {
        return Ok(Vec::new());
    }
    Certificate::read_all(data).map_err(|_| Fault::Damaged)
}

fn to_pem(list: &[Certificate]) -> Decision {
    combined(list.iter().map(Certificate::to_pem).collect())
}

/// The lines of a file of OpenSSH that mean something.
fn lines(text: &str) -> impl Iterator<Item = &str> {
    let lines = text.lines().map(str::trim);
    lines.filter(|line| !line.is_empty() && !line.starts_with('#'))
}

/// The key in a line of such a file. All keys begin with the same letters, because
/// the length of the name of their algorithm comes first.
fn key_in(line: &str) -> Option<&str> {
    line.split_whitespace()
        .find(|word| word.starts_with("AAAA"))
}

fn text_here(sides: &Sides<'_>, path: &str) -> Result<Option<String>, BackupError> {
    let data = sides.here(path)?;
    Ok(data.map(|data| String::from_utf8_lossy(&data).into_owned()))
}

fn saved_text(sides: &Sides<'_>, path: &str) -> String {
    String::from_utf8_lossy(sides.saved(path).unwrap_or_default()).into_owned()
}

/// Whether the revocation list of an authority comes from the backup, and not from
/// here.
fn takes_saved_list(sides: &Sides<'_>, name: &str) -> Result<bool, BackupError> {
    let certificate = format!("{CERTIFICATES}{name}/certificate.pem");
    let first = |data: &[u8]| read_authorities(data).ok()?.into_iter().next();
    let ours = sides.here(&certificate)?.and_then(|data| first(&data));
    let saved = sides.saved(&certificate).and_then(first);
    if let (Some(ours), Some(saved)) = (ours, saved)
        && !ours.is_same_owner(&saved)
    {
        // Each list belongs to the authority that signed it.
        return Ok(sides.includes(&certificate));
    }
    let record = format!("{CERTIFICATES}{name}/revoked.json");
    let number = |data: &[u8]| Record::read(data).map_or(0, |record| record.number);
    let ours = sides.here(&record)?.map(|data| number(&data));
    Ok(ours.is_none_or(|ours| ours < sides.saved(&record).map_or(0, number)))
}

impl Merge {
    /// What the user should know after the restore.
    pub fn into_notes(self) -> Vec<String> {
        self.notes.into_inner()
    }

    fn note(&self, text: impl Into<String>) {
        let text = text.into();
        let mut notes = self.notes.borrow_mut();
        if !notes.contains(&text) {
            notes.push(text);
        }
    }

    /// Decides about one file, see [`km_backup::archive::Decide`].
    pub fn decide(&self, path: &str, sides: &Sides<'_>) -> Result<Decision, BackupError> {
        match path {
            CONTACTS => self.combine(path, sides, read_book, |mut here, saved| {
                here.add_older(saved);
                here.to_text().ok()
            }),
            DISTRUSTED => self.distrusted(sides),
            TRUSTED => self.trusted(sides),
            SIGNERS => self.signers(sides),
            KNOWN_HOSTS => known_hosts(sides),
            LOGINS => self.logins(sides),
            SETTINGS => self.settings(sides),
            _ => {
                if let Some(rest) = path.strip_prefix(CERTIFICATES)
                    && let Some((name, file)) = rest.split_once('/')
                {
                    return match file {
                        "revoked.json" => self.record(path, name, sides),
                        "crl.pem" => revocation_list(path, name, sides),
                        _ => Ok(Decision::Saved),
                    };
                }
                if let Some(rest) = path.strip_prefix(SSH_AUTHORITIES)
                    && let Some((_, file)) = rest.split_once('/')
                {
                    return ssh_authority(path, file, sides);
                }
                match path.strip_prefix(OPENPGP) {
                    Some(name) if !name.contains('/') => self.open_pgp(path, name, sides),
                    Some(name) if name.starts_with("revoked/") => revoked_key(path, sides),
                    _ => Ok(Decision::Saved),
                }
            }
        }
    }

    /// Combines two versions of a file. `join` adds the one in the backup to the
    /// one that is here.
    fn combine<T>(
        &self,
        path: &str,
        sides: &Sides<'_>,
        read: impl Fn(&[u8]) -> Result<T, Fault>,
        join: impl FnOnce(T, T) -> Option<String>,
    ) -> Result<Decision, BackupError> {
        let Some(here) = sides.here(path)? else {
            return Ok(Decision::Saved);
        };
        let saved = match read(sides.saved(path).unwrap_or_default()) {
            Ok(saved) => saved,
            Err(Fault::Damaged) => return Ok(Decision::Skip("it is damaged in the backup".into())),
            Err(Fault::TooNew) => {
                let reason = "in the backup, it is from a newer version of this program";
                return Ok(Decision::Skip(reason.to_owned()));
            }
        };
        match read(&here) {
            Ok(here) => Ok(join(here, saved).map_or(Decision::Keep, combined)),
            Err(Fault::Damaged) => Ok(self.replace_damaged(path)),
            Err(Fault::TooNew) => {
                let reason = "the file here is from a newer version of this program";
                Ok(Decision::Skip(reason.to_owned()))
            }
        }
    }

    /// Lets the backup repair a file.
    fn replace_damaged(&self, path: &str) -> Decision {
        self.note(format!(
            "{path} was damaged here, so the one from the backup took its place. Check what you \
             revoked, distrusted or rejected after the backup was made."
        ));
        Decision::SavedWithCopy
    }

    fn distrusted(&self, sides: &Sides<'_>) -> Result<Decision, BackupError> {
        if sides.here(DISTRUSTED)?.is_none()
            && sides
                .saved(DISTRUSTED)
                .unwrap_or_default()
                .trim_ascii()
                .is_empty()
        {
            // Would count as damaged.
            return Ok(Decision::Skip("it is empty".to_owned()));
        }
        self.combine(DISTRUSTED, sides, read_authorities, |mut here, saved| {
            let before = here.len();
            let new = saved.into_iter().filter(|new| !here.contains(new));
            let new: Vec<_> = new.collect();
            here.extend(new);
            (here.len() > before).then(|| here.iter().map(Certificate::to_pem).collect())
        })
    }

    /// Leaves out what the user distrusts, here or in the backup.
    fn trusted(&self, sides: &Sides<'_>) -> Result<Decision, BackupError> {
        let read = |data: &[u8]| read_authorities(data).unwrap_or_default();
        let mut refused = sides.saved(DISTRUSTED).map(read).unwrap_or_default();
        if let Some(here) = sides.here(DISTRUSTED)? {
            refused.extend(read(&here));
        }
        let is_refused = |own: &Certificate| refused.iter().any(|other| own.is_same_owner(other));
        if sides.here(TRUSTED)?.is_some() {
            return self.combine(TRUSTED, sides, read_authorities, |mut here, saved| {
                let new = saved.into_iter().filter(|new| !here.contains(new));
                let new: Vec<_> = new.collect();
                here.extend(new);
                here.retain(|own| !is_refused(own));
                Some(here.iter().map(Certificate::to_pem).collect())
            });
        }
        let Ok(mut list) = read_authorities(sides.saved(TRUSTED).unwrap_or_default()) else {
            return Ok(Decision::Saved);
        };
        let before = list.len();
        list.retain(|own| !is_refused(own));
        Ok(if list.is_empty() {
            Decision::Skip("you trust none of the authorities in it".to_owned())
        } else if list.len() == before {
            Decision::Saved
        } else {
            to_pem(&list)
        })
    }

    /// The record of what an authority revoked.
    fn record(&self, path: &str, name: &str, sides: &Sides<'_>) -> Result<Decision, BackupError> {
        let takes_saved = takes_saved_list(sides, name)?;
        let read = |data: &[u8]| Record::read(data).map_err(Fault::from);
        self.combine(path, sides, read, |mut here, saved| {
            let before = here.clone();
            let listed = if takes_saved { &saved } else { &here };
            let listed: BTreeSet<_> = listed.revoked.iter().map(|r| r.serial.clone()).collect();
            here.add_older(saved);
            if here.revoked.iter().any(|r| !listed.contains(&r.serial)) {
                self.note(format!(
                    "The revocation list of the authority {name} does not name all certificates \
                     that you revoked. Make a new one with `keymanager cert crl {name}`."
                ));
            }
            (here != before).then(|| here.to_text().ok())?
        })
    }

    /// Adds signers from the backup, except those that the user does not trust here.
    /// A line that is here can have stricter limits, so it counts.
    fn signers(&self, sides: &Sides<'_>) -> Result<Decision, BackupError> {
        let book = sides.here(CONTACTS)?;
        let book = book.and_then(|data| read_book(&data).ok());
        let people = book.iter().flat_map(Book::contacts);
        let refused: BTreeSet<_> = people
            .flat_map(|person| &person.keys)
            .filter(|key| key.kind == Kind::Ssh && key.trust != Trust::Verified)
            .filter_map(|key| key_in(key.public_key.as_deref()?))
            .collect();
        let is_refused = |line: &str| key_in(line).is_some_and(|key| refused.contains(key));
        let saved = saved_text(sides, SIGNERS);
        if lines(&saved).any(is_refused) {
            self.note(
                "The list of allowed signers in the backup has keys that you do not trust here. \
                 They were left out.",
            );
        }
        if let Some(mut text) = text_here(sides, SIGNERS)? {
            let own: BTreeSet<_> = lines(&text).filter_map(key_in).map(str::to_owned).collect();
            let is_new = |line: &&str| key_in(line).is_some_and(|key| !own.contains(key));
            let new = lines(&saved)
                .filter(is_new)
                .filter(|line| !is_refused(line));
            let new: Vec<_> = new.collect();
            if new.is_empty() {
                return Ok(Decision::Keep);
            }
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.extend(new.iter().flat_map(|line| [*line, "\n"]));
            return Ok(Decision::Combined {
                contents: Zeroizing::new(text.into_bytes()),
                copy: true,
            });
        }
        if !lines(&saved).any(is_refused) {
            return Ok(Decision::Saved);
        }
        let kept = saved.lines().filter(|line| !is_refused(line.trim()));
        Ok(combined(kept.flat_map(|line| [line, "\n"]).collect()))
    }

    /// Says when keys may log in to this account again. Nobody can tell whether they
    /// were removed here or never were here.
    fn logins(&self, sides: &Sides<'_>) -> Result<Decision, BackupError> {
        if let Some(here) = text_here(sides, LOGINS)? {
            let own: BTreeSet<_> = lines(&here).filter_map(key_in).collect();
            let saved = saved_text(sides, LOGINS);
            let new = lines(&saved).filter_map(key_in);
            let new = new.filter(|key| !own.contains(key)).count();
            if new > 0 {
                self.note(format!(
                    "Keys that may log in to this account again, because the backup allows them: \
                     {new}. Check {LOGINS} and remove those that you no longer trust."
                ));
            }
        }
        Ok(Decision::Saved)
    }

    fn settings(&self, sides: &Sides<'_>) -> Result<Decision, BackupError> {
        let Some(here) = text_here(sides, SETTINGS)? else {
            return Ok(Decision::Saved);
        };
        let saved = saved_text(sides, SETTINGS);
        Ok(match keep_distrust(Path::new(SETTINGS), &saved, &here) {
            Ok(None) => Decision::Saved,
            Ok(Some(text)) => {
                self.note("The authorities of the system stay untrusted, as in the settings here.");
                combined(text)
            }
            Err(_) => {
                self.note(
                    "The settings here and in the backup could not be compared. Check whether you \
                     want to trust the authorities of the system.",
                );
                Decision::SavedWithCopy
            }
        })
    }

    /// Adds what is known here to a key, above all a revocation.
    fn open_pgp(&self, path: &str, name: &str, sides: &Sides<'_>) -> Result<Decision, BackupError> {
        const DAMAGED: &str = "it is damaged in the backup";
        const HALVES: [&str; 2] = [".key.asc", ".pub.asc"];
        let Some(id) = HALVES.iter().find_map(|half| name.strip_suffix(half)) else {
            return Ok(Decision::Saved);
        };
        let mut files = Vec::new();
        for half in HALVES {
            files.extend(sides.here(&format!("{OPENPGP}{id}{half}"))?);
        }
        let saved = sides.saved(path).unwrap_or_default();
        if files.is_empty() {
            let record = format!("{OPENPGP}revoked/{id}.asc");
            if let Some(revoked) = sides.here(&record)? {
                if update_older(saved, &[saved]).is_err() {
                    return Ok(Decision::Skip(DAMAGED.to_owned()));
                }
                return Ok(match update_older(saved, &[revoked.as_slice()]) {
                    Ok(Some(key)) => {
                        self.note(format!(
                            "You deleted the OpenPGP key {id} here, and the backup brought it \
                             back. What was revoked stays revoked."
                        ));
                        Decision::Combined {
                            contents: Zeroizing::new(key.text.as_bytes().to_vec()),
                            copy: false,
                        }
                    }
                    _ => Decision::Skip(format!("{record} is damaged, and says what was revoked")),
                });
            }
            // Stays when a key is deleted.
            let revocation = format!("{OPENPGP}revocation/{id}.asc");
            if sides.here(&revocation)?.is_some() {
                self.note(format!(
                    "You deleted the OpenPGP key {id} here, and the backup brought it back. If it \
                     was revoked, import {revocation} to revoke it again."
                ));
            }
            return Ok(Decision::Saved);
        }
        if update_older(saved, &[saved]).is_err() {
            return Ok(Decision::Skip(DAMAGED.to_owned()));
        }
        let files: Vec<_> = files.iter().map(|file| file.as_slice()).collect();
        Ok(match update_older(saved, &files) {
            Ok(None) => Decision::Keep,
            Ok(Some(key)) => Decision::Combined {
                contents: Zeroizing::new(key.text.as_bytes().to_vec()),
                copy: key.replaces_secret,
            },
            Err(_) => self.replace_damaged(path),
        })
    }
}

/// What is left of a deleted key. Both sides can know of a revocation.
fn revoked_key(path: &str, sides: &Sides<'_>) -> Result<Decision, BackupError> {
    let Some(here) = sides.here(path)? else {
        return Ok(Decision::Saved);
    };
    let saved = sides.saved(path).unwrap_or_default();
    Ok(match update_older(saved, &[here.as_slice()]) {
        Ok(Some(key)) => combined(key.text.to_string()),
        Ok(None) | Err(_) => Decision::Keep,
    })
}

fn known_hosts(sides: &Sides<'_>) -> Result<Decision, BackupError> {
    let Some(here) = text_here(sides, KNOWN_HOSTS)? else {
        return Ok(Decision::Saved);
    };
    let saved = saved_text(sides, KNOWN_HOSTS);
    let known: BTreeSet<_> = lines(&saved).collect();
    let revoked = lines(&here).filter(|line| line.starts_with("@revoked"));
    let revoked: Vec<_> = revoked.filter(|line| !known.contains(line)).collect();
    if revoked.is_empty() {
        return Ok(Decision::Saved);
    }
    let mut text: String = revoked.iter().flat_map(|line| [*line, "\n"]).collect();
    text.push_str(&saved);
    Ok(Decision::Combined {
        contents: Zeroizing::new(text.into_bytes()),
        copy: true,
    })
}

/// The latest list that an authority signed. An older one would allow certificates
/// that were revoked since.
fn revocation_list(path: &str, name: &str, sides: &Sides<'_>) -> Result<Decision, BackupError> {
    Ok(if takes_saved_list(sides, name)? {
        Decision::Saved
    } else if sides.here(path)?.is_some() {
        Decision::Keep
    } else {
        Decision::Skip("the authority signed a newer list here".to_owned())
    })
}

fn ssh_authority(path: &str, file: &str, sides: &Sides<'_>) -> Result<Decision, BackupError> {
    let Some(here) = sides.here(path)? else {
        return Ok(Decision::Saved);
    };
    Ok(match file {
        // Made again from the records if they do not fit.
        "revoked.krl" | "revoked.source" => Decision::Keep,
        _ => match file.strip_prefix("revoked/") {
            Some(name) if name.starts_with("key-") => {
                let key = std::str::from_utf8(&here).ok();
                let is_intact = key.is_some_and(|key| describe_public(key.trim()).is_ok());
                if is_intact {
                    Decision::Keep
                } else {
                    Decision::Saved
                }
            }
            // The name says everything.
            Some(_) => Decision::Keep,
            None => Decision::Saved,
        },
    })
}
