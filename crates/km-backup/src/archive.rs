//! Making, checking and restoring backups. The format is described at the top
//! of this crate.

use crate::{RECOVERY_TEXT, passphrase};
use jiff::Timestamp;
use km_core::stored::{self, StoredError};
use km_pgp::message::{self, MessageError, Options, Sealed};
use km_platform::batch::{Batch, BatchError};
use km_platform::fs::{Access, Existing, Staged, TEMPORARY, WriteError};
use km_platform::paths::Paths;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::ops::Range;
use std::path::{Component, Path, PathBuf};
use tar::{EntryType, Header};
use zeroize::Zeroizing;

/// The record of what happened on this computer. It is no key, changes with
/// every backup, and must not replace the record of another computer.
const RECORD: &str = "activity.jsonl";

/// Values for settings that the administrator or home-manager provides. The
/// program only reads them, and they are often links to files that nobody can
/// change.
const PROVIDED: &str = "defaults.toml";

/// Where the settings are in every backup.
const SETTINGS: &str = "config/settings.toml";
/// Where they were in backups of the first version from a system that keeps
/// settings and data in the same folder, which is macOS.
const OLD_SETTINGS: &str = "data/settings.toml";

const FORMAT: u32 = 1;
const README: &str = "README.txt";
const MANIFEST: &str = "manifest.json";
/// Everything is held in memory, because nothing may be used before the end of
/// the message was checked.
const MAX_SIZE: u64 = 1024 * 1024 * 1024;

/// Making or using a backup failed.
#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    /// The passphrase does not open the backup.
    #[error("the passphrase is wrong")]
    WrongPassphrase,
    /// The file is something else.
    #[error("this is not a backup: {0}")]
    NotABackup(String),
    /// The backup contradicts itself.
    #[error("the backup is damaged: {0}")]
    Damaged(String),
    /// The backup was made by a newer program.
    #[error("the backup was made by a newer version of this program")]
    TooNew,
    /// There is too much to back up.
    #[error("the files are larger than 1 GiB together; remove large files that are not keys")]
    TooLarge,
    /// There is nothing to back up.
    #[error("there are no files to back up yet")]
    Empty,
    /// A backup among the files it protects would get lost with them.
    #[error("store the backup outside of {0}, or it gets lost together with the keys")]
    Inside(PathBuf),
    /// The backup has no such file or folder.
    #[error("the backup does not contain `{0}`")]
    NoSuchItem(String),
    /// Other files would be lost.
    #[error("these files exist already with other contents: {}", .0.join(", "))]
    Exists(Vec<String>),
    /// A new backup does not work, and an older one stays.
    #[error("the new backup cannot be read again, so it was not saved: {0}")]
    Unreadable(Box<BackupError>),
    /// Encryption failed.
    #[error(transparent)]
    Message(MessageError),
    /// A file could not be written.
    #[error(transparent)]
    Write(#[from] WriteError),
    /// Restoring failed. Everything is as it was before, or else the error names
    /// the files that are not.
    #[error(transparent)]
    Restore(#[from] BatchError),
    /// A file could not be read.
    #[error("cannot access {path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
}

fn io_error(path: &Path) -> impl FnOnce(io::Error) -> BackupError {
    let path = path.to_owned();
    move |source| BackupError::Io { path, source }
}

// Taking the error itself lets this function be handed to `map_err` directly.
// It only turns the error into text, so the ownership has no other effect.
#[expect(clippy::needless_pass_by_value, reason = "used with `map_err`")]
fn damaged(error: impl ToString) -> BackupError {
    BackupError::Damaged(error.to_string())
}

/// The folders that belong to a backup.
#[derive(Debug, Clone)]
pub struct Places {
    ssh: PathBuf,
    config: PathBuf,
    data: PathBuf,
}

impl Places {
    /// The folders in use.
    #[must_use]
    pub fn of(paths: &Paths) -> Self {
        let settings = paths.settings_file();
        Self {
            ssh: paths.ssh().to_owned(),
            config: settings.parent().unwrap_or(&settings).to_owned(),
            data: paths.data().to_owned(),
        }
    }

    /// Folders with the names in the backup below another one.
    #[must_use]
    pub fn below(folder: &Path) -> Self {
        Self {
            ssh: folder.join("ssh"),
            config: folder.join("config"),
            data: folder.join("data"),
        }
    }

    fn all(&self) -> impl Iterator<Item = (&'static str, &Path)> {
        let all = [
            ("ssh", &self.ssh),
            ("config", &self.config),
            ("data", &self.data),
        ];
        // Some systems keep settings and data in the same folder.
        let same = self.config == self.data;
        all.into_iter()
            .filter(move |(name, _)| !(same && *name == "config"))
            .map(|(name, path)| (name, path.as_path()))
    }

    /// Where a file from the backup belongs.
    fn locate(&self, path: &str) -> PathBuf {
        let (top, rest) = path.split_once('/').unwrap_or((path, ""));
        let folder = match top {
            "ssh" => &self.ssh,
            "config" => &self.config,
            _ => &self.data,
        };
        // Joining an empty path would add a slash.
        if rest.is_empty() {
            folder.clone()
        } else {
            folder.join(rest)
        }
    }
}

/// A file or folder in a backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Path with `/` between folders, starting with `ssh`, `config` or `data`.
    pub path: String,
    /// Size in bytes.
    pub size: u64,
    /// Unix permissions.
    pub mode: u32,
    /// Hash of the contents in hexadecimal digits, or `None` for a folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

impl Entry {
    /// Whether this is a folder.
    #[must_use]
    pub const fn is_folder(&self) -> bool {
        self.sha256.is_none()
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    /// Checked by [`stored::read`]. Without a number it is the first one.
    #[serde(default)]
    format: u32,
    /// In the form `2026-12-31T23:59:59Z`.
    created: String,
    entries: Vec<Entry>,
}

/// Something that was not saved or not restored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Skipped {
    /// The path on this computer.
    pub path: PathBuf,
    /// Why it was left out.
    pub reason: String,
}

/// What a new backup contains.
#[derive(Debug)]
pub struct Created {
    /// Number of files.
    pub files: usize,
    /// Their size together.
    pub size: u64,
    /// What was left out although it may matter.
    pub skipped: Vec<Skipped>,
}

struct Collected {
    entry: Entry,
    contents: Zeroizing<Vec<u8>>,
}

#[derive(Default)]
struct Collection {
    items: Vec<Collected>,
    skipped: Vec<Skipped>,
    size: u64,
}

#[cfg(unix)]
fn mode(metadata: &std::fs::Metadata) -> u32 {
    std::os::unix::fs::PermissionsExt::mode(&metadata.permissions()) & 0o777
}

#[cfg(not(unix))]
fn mode(metadata: &std::fs::Metadata) -> u32 {
    if metadata.is_dir() { 0o700 } else { 0o600 }
}

fn hash(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest.iter().fold(String::new(), |mut text, byte| {
        // Writing to a string cannot fail.
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// Whether this is the path of the provided settings in a backup.
fn is_provided(path: &str) -> bool {
    // Some systems keep settings and data in the same folder.
    path.split_once('/')
        .is_some_and(|(top, rest)| ["config", "data"].contains(&top) && rest == PROVIDED)
}

/// Why the file behind a link cannot be replaced, or `None` if it can or the
/// path is no link.
fn unwritable_link(path: &Path) -> Option<String> {
    if !path.symlink_metadata().is_ok_and(|m| m.is_symlink()) {
        return None;
    }
    // The owner of a Nix store could write there, but must not.
    if path
        .canonicalize()
        .is_ok_and(|target| target.starts_with("/nix/store"))
    {
        return Some("it is a link into the Nix store, which must not change".to_owned());
    }
    // Starts to write like the real thing, because permissions alone do not tell
    // whether it works. The temporary file disappears at once.
    match Staged::new(path, Existing::Replace, Access::Private) {
        Ok(_) => None,
        Err(WriteError::Io { source, .. }) => Some(format!(
            "it is a link to a file that cannot be written: {source}"
        )),
        Err(error) => Some(error.to_string()),
    }
}

fn read_file(path: &Path, size: u64) -> io::Result<Zeroizing<Vec<u8>>> {
    // With the right size from the start, no copies of a secret stay behind.
    let capacity = usize::try_from(size).unwrap_or_default() + 1;
    let mut contents = Zeroizing::new(Vec::with_capacity(capacity));
    std::fs::File::open(path)?.read_to_end(&mut contents)?;
    Ok(contents)
}

/// Whether a file only makes processes wait for each other.
fn is_lock(folder: &str, name: &str, path: &Path) -> bool {
    folder.split('/').next() == Some("data")
        // Exactly this spelling, because all our locks have it and any other
        // file belongs in the backup.
        && name.rsplit_once('.').is_some_and(|(_, ending)| ending == "lock")
        && path.metadata().is_ok_and(|m| m.is_file() && m.len() == 0)
}

impl Collection {
    fn skip(&mut self, path: &Path, reason: impl Into<String>) {
        self.skipped.push(Skipped {
            path: path.to_owned(),
            reason: reason.into(),
        });
    }

    /// Adds a folder with everything in it.
    fn folder(&mut self, name: &str, path: &Path) -> Result<(), BackupError> {
        let metadata = path.metadata().map_err(io_error(path))?;
        let entries = std::fs::read_dir(path).map_err(io_error(path))?;
        self.items.push(Collected {
            entry: Entry {
                path: name.to_owned(),
                size: 0,
                mode: mode(&metadata),
                sha256: None,
            },
            contents: Zeroizing::default(),
        });
        let mut children: Vec<_> = entries.collect::<Result<_, _>>().map_err(io_error(path))?;
        children.sort_by_key(std::fs::DirEntry::file_name);
        for child in children {
            let path = child.path();
            match child.file_name().to_str() {
                Some(own) if own.starts_with(TEMPORARY) => {}
                Some(own) if name == "data" && own == RECORD => {}
                Some(own) if is_provided(&format!("{name}/{own}")) => {}
                Some(own) if is_lock(name, own, &path) => {}
                Some(own) if !own.contains('\\') => self.child(&format!("{name}/{own}"), &path)?,
                _ => self.skip(&path, "its name has unusual characters"),
            }
        }
        Ok(())
    }

    fn child(&mut self, name: &str, path: &Path) -> Result<(), BackupError> {
        let is_link = path
            .symlink_metadata()
            .is_ok_and(|metadata| metadata.file_type().is_symlink());
        let metadata = match path.metadata() {
            Ok(metadata) => metadata,
            Err(_) if is_link => {
                self.skip(path, "it is a link that leads nowhere");
                return Ok(());
            }
            // Deleted in the meantime.
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                self.skip(path, error.to_string());
                return Ok(());
            }
        };
        if metadata.is_dir() {
            if is_link {
                self.skip(path, "it is a link to a folder");
                return Ok(());
            }
            return match self.folder(name, path) {
                Err(BackupError::Io { path, source }) => {
                    self.skip(&path, source.to_string());
                    Ok(())
                }
                result => result,
            };
        }
        // Sockets and pipes hold no data.
        if !metadata.is_file() {
            return Ok(());
        }
        self.size = self.size.saturating_add(metadata.len());
        if self.size > MAX_SIZE {
            return Err(BackupError::TooLarge);
        }
        let contents = match read_file(path, metadata.len()) {
            Ok(contents) => contents,
            Err(error) => {
                self.skip(path, error.to_string());
                return Ok(());
            }
        };
        self.items.push(Collected {
            entry: Entry {
                path: name.to_owned(),
                size: contents.len() as u64,
                mode: mode(&metadata),
                sha256: Some(hash(&contents)),
            },
            contents,
        });
        Ok(())
    }

    fn of(places: &Places) -> Result<Self, BackupError> {
        let mut collection = Self::default();
        for (name, path) in places.all() {
            if path.is_dir() {
                collection.folder(name, path)?;
            }
        }
        // Found among the data if both are in the same folder. A backup must not
        // depend on the system on which it was made.
        let mut items = collection.items.iter();
        if let Some(index) = items.position(|item| item.entry.path == OLD_SETTINGS)
            && places.config == places.data
        {
            let mut settings = collection.items.remove(index);
            SETTINGS.clone_into(&mut settings.entry.path);
            collection.items.push(Collected {
                entry: settings_folder(),
                contents: Zeroizing::default(),
            });
            collection.items.push(settings);
        }
        Ok(collection)
    }

    /// The archive, not encrypted yet.
    fn pack(&self, created: Timestamp) -> io::Result<Zeroizing<Vec<u8>>> {
        let manifest = Manifest {
            format: FORMAT,
            created: created.to_string(),
            entries: self.items.iter().map(|item| item.entry.clone()).collect(),
        };
        let manifest = serde_json::to_vec_pretty(&manifest)?;
        // Room for headers, long names and padding of each file.
        let sizes = self.items.iter().map(|item| item.contents.len() + 4096);
        let capacity = sizes.sum::<usize>() + manifest.len() + 16 * 1024;
        let mut data = Zeroizing::new(Vec::with_capacity(capacity));
        let mut archive = tar::Builder::new(&mut *data);
        let mut add = |entry: &Entry, contents: &[u8]| {
            let mut header = Header::new_gnu();
            header.set_mode(entry.mode);
            header.set_size(contents.len() as u64);
            header.set_mtime(created.as_second().try_into().unwrap_or(0));
            if entry.is_folder() {
                header.set_entry_type(EntryType::Directory);
            }
            archive.append_data(&mut header, &entry.path, contents)
        };
        for (name, contents) in [
            (README, RECOVERY_TEXT.as_bytes()),
            (MANIFEST, manifest.as_slice()),
        ] {
            let entry = Entry {
                path: name.to_owned(),
                size: 0,
                mode: 0o600,
                sha256: Some(String::new()),
            };
            add(&entry, contents)?;
        }
        for item in &self.items {
            add(&item.entry, &item.contents)?;
        }
        archive.finish()?;
        drop(archive);
        Ok(data)
    }
}

/// Usual name of a backup made now.
#[must_use]
pub fn default_name() -> String {
    let day = jiff::ZonedDateTime::now().date();
    format!("keymanager-{day}.tar.pgp")
}

/// Writes an encrypted backup of the folders to a file that only the owner can
/// read. It is read again to be sure that it works, before it gets its name.
///
/// # Errors
/// Fails when there is nothing to back up, the file exists and must stay, or
/// something cannot be read or written. An older backup is intact then.
pub fn create(
    places: &Places,
    passphrase: &SecretString,
    file: &Path,
    existing: Existing,
) -> Result<Created, BackupError> {
    let absolute = std::path::absolute(file).map_err(io_error(file))?;
    let folder = absolute.parent().unwrap_or(&absolute);
    let folder = folder.canonicalize().map_err(io_error(folder))?;
    for (_, place) in places.all() {
        if let Ok(place) = place.canonicalize()
            && folder.starts_with(&place)
        {
            return Err(BackupError::Inside(place));
        }
    }
    // Fails before the slow part if the file exists.
    let mut output = Staged::new(file, existing, Access::Private)?;
    let collection = Collection::of(places)?;
    let files = collection.items.iter().filter(|i| !i.entry.is_folder());
    let files = files.count();
    if files == 0 {
        return Err(BackupError::Empty);
    }
    let archive = collection.pack(Timestamp::now()).map_err(io_error(file))?;
    let options = Options {
        passwords: vec![passphrase.clone()],
        ..Options::default()
    };
    message::encrypt(&options, &archive[..], &mut output).map_err(BackupError::Message)?;
    // Before it replaces an older backup, which would still work.
    Backup::open(output.temporary_path(), passphrase)
        .map_err(|error| BackupError::Unreadable(Box::new(error)))?;
    output.commit()?;
    Ok(Created {
        files,
        size: collection.size,
        skipped: collection.skipped,
    })
}

/// How a file on this computer compares with the one in the backup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    /// The contents are the same.
    Same,
    /// The contents differ.
    Different,
    /// The file is only in the backup.
    Missing,
    /// The backup has just the public half of a key whose secret half is here
    /// or in another file of the backup. It is never restored.
    PublicOnly,
    /// Provided settings from an older backup, which differ or are missing
    /// here. They are never restored.
    Provided,
}

/// Result of comparing a backup with this computer.
#[derive(Debug, Default)]
pub struct Comparison {
    /// Every file in the backup.
    pub files: Vec<(String, State)>,
    /// Files on this computer that the backup does not contain.
    pub not_in_backup: Vec<String>,
}

/// What was restored.
#[derive(Debug, Default)]
pub struct Restored {
    /// Paths of the files that were written, as in the backup.
    pub written: Vec<String>,
    /// Number of files that were there already with the same contents.
    pub same: usize,
    /// Public halves that were left out, because they would have taken the
    /// place of a secret key or would not fit it.
    pub kept: Vec<String>,
    /// Files that were left alone because they are not the user's to change:
    /// provided settings, and links to files that cannot be written. Also those
    /// that [`Decision::Skip`] left out.
    pub skipped: Vec<Skipped>,
    /// Paths of written files that also hold what was here, see
    /// [`Decision::Combined`].
    pub combined: Vec<String>,
    /// Paths of files that stay as they are, see [`Decision::Keep`].
    pub newer: Vec<String>,
    /// Copies of files that were replaced.
    pub copies: Vec<PathBuf>,
}

/// What happens to one file that differs from the one in the backup or is missing.
#[derive(Debug)]
pub enum Decision {
    /// It gets the contents from the backup. If it holds a key, a copy of the old
    /// file is kept.
    Saved,
    /// The same, and in any case with a copy of the old file.
    SavedWithCopy,
    /// It gets these contents, made from both sides.
    Combined {
        /// The new contents.
        contents: Zeroizing<Vec<u8>>,
        /// Whether to keep a copy of the old file.
        copy: bool,
    },
    /// It stays as it is, because the backup says nothing new.
    Keep,
    /// It is not restored, for this reason.
    Skip(String),
}

/// Both sides of a restore, for whoever decides about a file.
pub struct Sides<'a> {
    backup: &'a Backup,
    places: &'a Places,
    writable: &'a dyn Fn(&str) -> bool,
}

impl Sides<'_> {
    /// The contents of a file in the backup.
    #[must_use]
    pub fn saved(&self, path: &str) -> Option<&[u8]> {
        self.backup
            .contents
            .contains_key(path)
            .then(|| self.backup.contents(path))
    }

    /// The contents of the file at the same place here, if there is one.
    ///
    /// # Errors
    /// Fails when it exists and cannot be read.
    pub fn here(&self, path: &str) -> Result<Option<Zeroizing<Vec<u8>>>, BackupError> {
        let path = self.places.locate(path);
        let size = match path.metadata() {
            Ok(metadata) => metadata.len(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(io_error(&path)(error)),
        };
        read_file(&path, size).map(Some).map_err(io_error(&path))
    }

    /// Whether this restore includes a file of the backup.
    #[must_use]
    pub fn includes(&self, path: &str) -> bool {
        self.backup.contents.contains_key(path) && (self.writable)(path)
    }
}

/// Decides about a file by its path in the backup.
pub type Decide<'a> = dyn Fn(&str, &Sides<'_>) -> Result<Decision, BackupError> + 'a;

/// A backup that was decrypted and checked.
pub struct Backup {
    created: Timestamp,
    /// Folders come before their contents.
    entries: Vec<Entry>,
    archive: Zeroizing<Vec<u8>>,
    contents: BTreeMap<String, Range<usize>>,
}

/// Collects decrypted data up to a limit.
struct Limited<'a>(&'a mut Zeroizing<Vec<u8>>);

impl Write for Limited<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        // The limit is for the files; headers and padding come on top.
        if (self.0.len() + data.len()) as u64 > 2 * MAX_SIZE {
            return Err(io::Error::other("the backup is too large"));
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn decrypt(message: &[u8], passphrase: &SecretString) -> Result<Zeroizing<Vec<u8>>, BackupError> {
    let sealed = Sealed::read(message).map_err(|e| BackupError::NotABackup(e.to_string()))?;
    if !sealed.is_encrypted() || !sealed.accepts_password() {
        let reason = "it is not encrypted with a passphrase";
        return Err(BackupError::NotABackup(reason.to_owned()));
    }
    let mut data = Zeroizing::new(Vec::with_capacity(message.len() * 2));
    let passwords = [passphrase.clone()];
    sealed
        .open(&[], &passwords, &[], &mut Limited(&mut data))
        .map_err(|error| match error {
            MessageError::CannotOpen => BackupError::WrongPassphrase,
            error => damaged(error),
        })?;
    Ok(data)
}

/// Whether a path stays inside the folders of a backup on every system.
fn is_safe(path: &str) -> bool {
    let parts = || Path::new(path).components();
    let top = path.split('/').next().unwrap_or_default();
    ["ssh", "config", "data"].contains(&top)
        && !path.contains(['\\', '\0'])
        && !(cfg!(windows) && path.contains(':'))
        && parts().all(|part| matches!(part, Component::Normal(_)))
        // Without `.`, double slashes and the like.
        && parts().count() == path.split('/').count()
}

/// The two files of one key, as paths in a backup.
struct Halves {
    secret: String,
    public: String,
}

impl Halves {
    /// The halves of which one has this path.
    fn of(path: &str) -> Option<Self> {
        let (folder, name) = path.rsplit_once('/')?;
        let (secret, public) = match folder {
            "data/openpgp" => (".key.asc", ".pub.asc"),
            "data/age" | "data/minisign" => (".key", ".pub"),
            _ if folder == "ssh" || folder.starts_with("data/ssh-ca/") => ("", ".pub"),
            _ if folder.starts_with("data/certificates/") => {
                let is_half = ["key.pem", "certificate.pem"].contains(&name);
                return is_half.then(|| Self {
                    secret: format!("{folder}/key.pem"),
                    public: format!("{folder}/certificate.pem"),
                });
            }
            _ => return None,
        };
        let key = name
            .strip_suffix(public)
            .or_else(|| name.strip_suffix(secret))?;
        Some(Self {
            secret: format!("{folder}/{key}{secret}"),
            public: format!("{folder}/{key}{public}"),
        })
    }

    /// Whether the secret file holds the public half too, so that only one of
    /// the files may exist.
    fn share_a_file(&self) -> bool {
        self.secret.starts_with("data/openpgp/")
    }
}

/// The key to which a note belongs: that an OpenPGP key is the user's own, its
/// prepared revocation, or what an authority withdrew. Without that, the authority
/// would allow it again.
fn noted_key(path: &str) -> Option<String> {
    if let Some((name, file)) = path
        .strip_prefix("data/certificates/")
        .and_then(|rest| rest.split_once('/'))
    {
        let is_note = ["revoked.json", "crl.pem"].contains(&file);
        return is_note.then(|| format!("data/certificates/{name}/key.pem"));
    }
    if let Some((name, file)) = path
        .strip_prefix("data/ssh-ca/")
        .and_then(|rest| rest.split_once('/'))
    {
        return file
            .starts_with("revoked")
            .then(|| format!("data/ssh-ca/{name}/authority"));
    }
    let own = path.strip_prefix("data/openpgp/own/");
    let id = own.or_else(|| {
        let name = path.strip_prefix("data/openpgp/revocation/")?;
        name.strip_suffix(".asc")
    })?;
    Some(format!("data/openpgp/{id}.key.asc"))
}

/// The entry for the folder of the settings.
fn settings_folder() -> Entry {
    Entry {
        path: "config".to_owned(),
        size: 0,
        mode: 0o700,
        sha256: None,
    }
}

/// Gives the settings in an older backup from macOS the name that they have in
/// all others.
fn name_settings(entries: &mut Vec<Entry>, contents: &mut BTreeMap<String, Range<usize>>) {
    if contents.contains_key(SETTINGS) {
        return;
    }
    let (Some(range), Some(index)) = (
        contents.remove(OLD_SETTINGS),
        entries.iter().position(|entry| entry.path == OLD_SETTINGS),
    ) else {
        return;
    };
    let mut settings = entries.remove(index);
    SETTINGS.clone_into(&mut settings.path);
    if !entries.iter().any(|entry| entry.path == "config") {
        entries.push(settings_folder());
    }
    entries.push(settings);
    contents.insert(SETTINGS.to_owned(), range);
}

/// A file that will be written.
struct Change<'a> {
    entry: &'a Entry,
    /// Contents other than those in the backup.
    combined: Option<Zeroizing<Vec<u8>>>,
    /// Whether to keep a copy of the file that is here.
    copy: bool,
}

/// What a restore will do.
#[derive(Default)]
struct Plan<'a> {
    changes: Vec<Change<'a>>,
    /// Files here that would be replaced.
    conflicts: Vec<String>,
    /// The result, if everything can be written.
    restored: Restored,
}

/// Reads the archive and checks it against its manifest.
fn unpack(archive: Zeroizing<Vec<u8>>) -> Result<Backup, BackupError> {
    let mut manifest = None;
    let mut found = BTreeMap::new();
    for entry in tar::Archive::new(&archive[..]).entries().map_err(damaged)? {
        let entry = entry.map_err(damaged)?;
        let path = String::from_utf8(entry.path_bytes().into_owned()).map_err(damaged)?;
        let path = path.trim_end_matches('/').to_owned();
        let kind = entry.header().entry_type();
        // Links and devices could reach other files.
        if !matches!(kind, EntryType::Regular | EntryType::Directory) {
            return Err(damaged(format!("`{path}` is neither a file nor a folder")));
        }
        let start = usize::try_from(entry.raw_file_position()).map_err(damaged)?;
        let end = usize::try_from(entry.size())
            .ok()
            .and_then(|size| start.checked_add(size))
            .filter(|end| *end <= archive.len())
            .ok_or_else(|| damaged(format!("`{path}` is cut off")))?;
        let range = start..end;
        if path == README {
            continue;
        }
        if path == MANIFEST && manifest.is_none() {
            manifest = Some(range);
            continue;
        }
        if !is_safe(&path) {
            return Err(damaged(format!("`{path}` is not a path in a backup")));
        }
        if found.insert(path.clone(), (kind.is_dir(), range)).is_some() {
            return Err(damaged(format!("`{path}` appears twice")));
        }
    }
    let manifest = manifest
        .ok_or_else(|| BackupError::NotABackup("the list of files is missing".to_owned()))?;
    let manifest: Manifest =
        stored::read(&archive[manifest], "format", FORMAT).map_err(|error| match error {
            StoredError::TooNew => BackupError::TooNew,
            StoredError::Damaged(error) => damaged(error),
        })?;
    let mut contents = BTreeMap::new();
    for entry in &manifest.entries {
        let path = &entry.path;
        let (is_folder, range) = found
            .remove(path)
            .ok_or_else(|| damaged(format!("`{path}` is missing")))?;
        let data = &archive[range.clone()];
        let intact = match &entry.sha256 {
            Some(expected) => {
                !is_folder && data.len() as u64 == entry.size && hash(data) == *expected
            }
            None => is_folder,
        };
        if !intact {
            return Err(damaged(format!("`{path}` differs from the list of files")));
        }
        if !is_folder {
            contents.insert(path.clone(), range);
        }
    }
    if let Some(path) = found.into_keys().next() {
        return Err(damaged(format!("`{path}` is not in the list of files")));
    }
    let mut entries = manifest.entries;
    name_settings(&mut entries, &mut contents);
    Ok(Backup {
        created: manifest.created.parse().map_err(damaged)?,
        entries,
        archive,
        contents,
    })
}

impl Backup {
    /// Decrypts a backup in memory and compares every file with its hash.
    ///
    /// Generated passphrases are also accepted without dashes or in lower case.
    ///
    /// # Errors
    /// Fails when the passphrase is wrong or anything was changed.
    pub fn open(file: &Path, passphrase: &SecretString) -> Result<Self, BackupError> {
        let size = file.metadata().map_err(io_error(file))?.len();
        if size > 2 * MAX_SIZE {
            return Err(BackupError::NotABackup("it is too large".to_owned()));
        }
        let message = std::fs::read(file).map_err(io_error(file))?;
        let archive = match decrypt(&message, passphrase) {
            Err(BackupError::WrongPassphrase) => {
                let corrected = passphrase::normalize(passphrase)
                    .filter(|new| new.expose_secret() != passphrase.expose_secret())
                    .ok_or(BackupError::WrongPassphrase)?;
                decrypt(&message, &corrected)?
            }
            result => result?,
        };
        unpack(archive)
    }

    /// When the backup was made, in seconds since 1970.
    #[must_use]
    pub fn created(&self) -> u64 {
        self.created.as_second().try_into().unwrap_or(0)
    }

    /// Everything in the backup.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    fn contents(&self, path: &str) -> &[u8] {
        self.contents
            .get(path)
            .and_then(|range| self.archive.get(range.clone()))
            .unwrap_or_default()
    }

    /// Compares one file. The two files of a key are looked at together.
    fn state(&self, entry: &Entry, places: &Places) -> State {
        let state = self.file_state(entry, places);
        if is_provided(&entry.path) && state != State::Same {
            return State::Provided;
        }
        let Some(halves) = Halves::of(&entry.path) else {
            return state;
        };
        let is_here = |path: &str| places.locate(path).symlink_metadata().is_ok();
        let is_saved = |path: &str| self.contents.contains_key(path);
        if entry.path == halves.public {
            let outdone = if halves.share_a_file() {
                is_saved(&halves.secret) || is_here(&halves.secret)
            } else {
                !is_saved(&halves.secret) && is_here(&halves.secret)
            };
            if outdone && state != State::Same {
                return State::PublicOnly;
            }
        } else if state == State::Missing && self.replaces_public(&halves, places) {
            return State::Different;
        }
        state
    }

    /// Whether a public half here has to go when the secret half is restored.
    fn replaces_public(&self, halves: &Halves, places: &Places) -> bool {
        (halves.share_a_file() || !self.contents.contains_key(&halves.public))
            && places.locate(&halves.public).symlink_metadata().is_ok()
    }

    fn file_state(&self, entry: &Entry, places: &Places) -> State {
        let path = places.locate(&entry.path);
        match path.metadata() {
            Err(_) if path.symlink_metadata().is_err() => State::Missing,
            Ok(metadata) if metadata.is_file() && metadata.len() == entry.size => {
                let same = read_file(&path, entry.size)
                    .is_ok_and(|data| data.as_slice() == self.contents(&entry.path));
                if same { State::Same } else { State::Different }
            }
            _ => State::Different,
        }
    }

    fn files(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().filter(|entry| !entry.is_folder())
    }

    /// Whether a file, or the secret key that includes it, is in the backup.
    fn has(&self, path: &str) -> bool {
        let is_included = |halves: Halves| {
            halves.share_a_file()
                && halves.public == path
                && self.contents.contains_key(&halves.secret)
        };
        self.contents.contains_key(path) || Halves::of(path).is_some_and(is_included)
    }

    /// Compares the backup with the files on this computer. Writes nothing.
    ///
    /// # Errors
    /// Fails when a folder cannot be read.
    pub fn compare(&self, places: &Places) -> Result<Comparison, BackupError> {
        let files = self.files();
        let files = files.map(|entry| (entry.path.clone(), self.state(entry, places)));
        let here = Collection::of(places)?.items;
        let others = here.into_iter().map(|item| item.entry);
        Ok(Comparison {
            files: files.collect(),
            not_in_backup: others
                .filter(|entry| !entry.is_folder() && !self.has(&entry.path))
                .map(|entry| entry.path)
                .collect(),
        })
    }

    /// Writes files from the backup like [`Self::restore_with`], and replaces
    /// others with the contents from the backup. Only for files that mean nothing
    /// to the program: this can undo that something was revoked.
    ///
    /// # Errors
    /// See [`Self::restore_with`].
    pub fn restore(
        &self,
        places: &Places,
        items: &[String],
        existing: Existing,
    ) -> Result<Restored, BackupError> {
        self.restore_with(places, items, existing, &|_, _| Ok(Decision::Saved))
    }

    /// Writes files from the backup. `items` are paths of files or folders in
    /// the backup; without any, everything is restored. A secret key brings its
    /// public half and the notes about it along.
    ///
    /// The two files of a key count as one: a secret key takes the place of its
    /// public half, but never the other way round.
    ///
    /// `decide` is asked about each file that is missing or different, before
    /// anything changes. So there is no moment in which a file has only the older
    /// contents, whatever happens to the computer meanwhile.
    ///
    /// Provided settings and links to files that cannot be written are skipped.
    ///
    /// Before a key or a file of OpenSSH is replaced, the old one is copied to the
    /// folder `backups` next to it, or `replaced` for `OpenPGP` keys.
    ///
    /// Either all files are restored or none. Only a crash in the short moment
    /// when they get their names can leave some of them; restoring once more
    /// then finishes the work.
    ///
    /// # Errors
    /// Fails when a file would change and `existing` is [`Existing::Keep`], or
    /// when something cannot be read or written.
    pub fn restore_with(
        &self,
        places: &Places,
        items: &[String],
        existing: Existing,
        decide: &Decide<'_>,
    ) -> Result<Restored, BackupError> {
        let items: Vec<_> = items
            .iter()
            .map(|item| item.trim_end_matches('/'))
            .collect();
        let contains = |item: &str, path: &str| {
            let rest = path.strip_prefix(item);
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        if let Some(unknown) = items
            .iter()
            .find(|item| !self.entries.iter().any(|entry| entry.path == **item))
        {
            return Err(BackupError::NoSuchItem((*unknown).to_owned()));
        }
        let named = |path: &str| items.is_empty() || items.iter().any(|item| contains(item, path));
        let chosen = |path: &str| {
            let halves = Halves::of(path).filter(|halves| halves.public == path);
            let secret = halves
                .map(|halves| halves.secret)
                .or_else(|| noted_key(path));
            named(path) || secret.is_some_and(|key| self.contents.contains_key(&key) && named(&key))
        };
        let mut plan = self.plan(places, &chosen, decide)?;
        if existing == Existing::Keep && !plan.conflicts.is_empty() {
            return Err(BackupError::Exists(plan.conflicts));
        }
        let mut batch = Batch::default();
        self.create_folders(places, &plan.changes, chosen, &mut batch)?;
        for change in &plan.changes {
            let path = places.locate(&change.entry.path);
            if change.copy {
                let copies = &mut plan.restored.copies;
                keep_copy(places, &change.entry.path, copies, &mut batch)?;
            }
            // Before the secret half, so that restoring once more finishes the
            // work after a crash in between.
            if let Some(halves) = Halves::of(&change.entry.path)
                && halves.secret == change.entry.path
                && existing == Existing::Replace
                && !change.entry.path.starts_with("data/certificates/")
                && self.replaces_public(&halves, places)
            {
                batch.remove(&places.locate(&halves.public));
            }
            let contents = match &change.combined {
                Some(contents) => contents,
                None => self.contents(&change.entry.path),
            };
            batch
                .write(&path, contents, existing, Some(change.entry.mode))
                .map_err(BatchError::from)?;
        }
        batch.commit()?;
        Ok(plan.restored)
    }

    /// Finds out what has to change, and writes nothing.
    fn plan(
        &self,
        places: &Places,
        chosen: &dyn Fn(&str) -> bool,
        decide: &Decide<'_>,
    ) -> Result<Plan<'_>, BackupError> {
        let states = self.files().filter(|entry| chosen(&entry.path));
        let states: Vec<_> = states
            .map(|entry| (entry, self.state(entry, places)))
            .collect();
        // Known before the first write, so that restoring does not stop halfway.
        let blocked = blocked(&states, places);
        let writable = |path: &str| chosen(path) && !blocked.contains_key(path);
        let sides = Sides {
            backup: self,
            places,
            writable: &writable,
        };
        let mut plan = Plan::default();
        let restored = &mut plan.restored;
        for (entry, state) in states {
            let skip = |reason: &str| Skipped {
                path: places.locate(&entry.path),
                reason: reason.to_owned(),
            };
            if let Some(reason) = blocked.get(entry.path.as_str()) {
                restored.skipped.push(skip(reason));
                continue;
            }
            let halves = Halves::of(&entry.path);
            match state {
                State::Same => {
                    restored.same += 1;
                    continue;
                }
                State::PublicOnly => {
                    restored.kept.push(entry.path.clone());
                    continue;
                }
                // Blocked, so it was skipped above.
                State::Provided => continue,
                State::Missing | State::Different => {}
            }
            if halves
                .as_ref()
                .is_some_and(|h| self.misfits(h, entry, places, writable))
            {
                restored.kept.push(entry.path.clone());
                continue;
            }
            let here = sides.here(&entry.path)?;
            let (combined, copy) = match decide(&entry.path, &sides)? {
                Decision::Saved => {
                    let is_key = |here: &Zeroizing<Vec<u8>>| holds_key(&entry.path, here);
                    (None, here.as_ref().is_some_and(is_key))
                }
                Decision::SavedWithCopy => (None, true),
                Decision::Combined { contents, .. } if here.as_ref() == Some(&contents) => {
                    restored.newer.push(entry.path.clone());
                    continue;
                }
                Decision::Combined { contents, copy } => (Some(contents), copy),
                Decision::Keep => {
                    restored.newer.push(entry.path.clone());
                    continue;
                }
                Decision::Skip(reason) => {
                    restored.skipped.push(skip(&reason));
                    continue;
                }
            };
            if state == State::Different {
                // Names the file that is there.
                let public = halves.filter(|halves| {
                    halves.secret == entry.path && !places.locate(&entry.path).exists()
                });
                let conflict = public.map_or_else(|| entry.path.clone(), |h| h.public);
                plan.conflicts.push(conflict);
            }
            if combined.is_some() {
                restored.combined.push(entry.path.clone());
            }
            restored.written.push(entry.path.clone());
            plan.changes.push(Change {
                entry,
                combined,
                copy: copy && here.is_some(),
            });
        }
        Ok(plan)
    }

    /// Whether this is a public half restored without the secret one, which
    /// differs from the secret here.
    fn misfits(
        &self,
        halves: &Halves,
        entry: &Entry,
        places: &Places,
        chosen: impl Fn(&str) -> bool,
    ) -> bool {
        let secret = self.files().find(|file| file.path == halves.secret);
        entry.path == halves.public
            && !chosen(&halves.secret)
            && places.locate(&halves.secret).exists()
            && secret.is_some_and(|secret| self.file_state(secret, places) != State::Same)
    }

    /// Creates the folders that are missing, with their permissions.
    fn create_folders(
        &self,
        places: &Places,
        changes: &[Change<'_>],
        chosen: impl Fn(&str) -> bool,
        batch: &mut Batch,
    ) -> Result<(), BatchError> {
        let mut needed = BTreeSet::new();
        for change in changes {
            let mut path = change.entry.path.as_str();
            while let Some((parent, _)) = path.rsplit_once('/') {
                needed.insert(parent);
                path = parent;
            }
        }
        for entry in self.entries.iter().filter(|entry| entry.is_folder()) {
            let path = places.locate(&entry.path);
            let wanted = needed.contains(entry.path.as_str()) || chosen(&entry.path);
            if wanted {
                batch.create_dir(&path, Some(entry.mode))?;
            }
        }
        Ok(())
    }
}

/// Paths in the backup of files that cannot be restored, with the reasons.
fn blocked<'a>(states: &[(&'a Entry, State)], places: &Places) -> BTreeMap<&'a str, String> {
    let reason = |entry: &Entry, state| match state {
        State::Provided => {
            Some("it holds provided settings, which do not come from a backup".to_owned())
        }
        State::Different => unwritable_link(&places.locate(&entry.path)),
        State::Same | State::Missing | State::PublicOnly => None,
    };
    states
        .iter()
        .filter_map(|(entry, state)| Some((entry.path.as_str(), reason(entry, *state)?)))
        .collect()
}

/// Whether a file that is here may hold a secret key, or is one of OpenSSH, which
/// people write by hand. A certificate belongs to its key.
fn holds_key(path: &str, contents: &[u8]) -> bool {
    // Keys can be anywhere below ~/.ssh.
    const MARK: &[u8] = b"PRIVATE KEY";
    let is_half = Halves::of(path)
        .is_some_and(|halves| halves.secret == path || path.starts_with("data/certificates/"));
    let is_account = path.starts_with("data/acme/") && path.ends_with("/account.json");
    is_half || is_account || contents.windows(MARK.len()).any(|part| part == MARK)
}

/// Copies a file that is here, before another one takes its place. The names are
/// those that the stores for these keys use themselves.
fn keep_copy(
    places: &Places,
    path: &str,
    copies: &mut Vec<PathBuf>,
    batch: &mut Batch,
) -> Result<(), BackupError> {
    const PGP: &str = "data/openpgp";
    const PGP_COPIES: &str = "data/openpgp/replaced";
    let file = places.locate(path);
    let size = file.metadata().map_err(io_error(&file))?.len();
    let contents = read_file(&file, size).map_err(io_error(&file))?;
    let (folder, name) = path.rsplit_once('/').unwrap_or(("data", path));
    let time = jiff::ZonedDateTime::now().strftime("%Y-%m-%dT%H-%M-%S");
    let (folder, start, end) = if [PGP, PGP_COPIES].contains(&folder) {
        // `ID.key.asc`, or a copy with the name `ID-1.asc`.
        let id = name.split(['.', '-']).next().unwrap_or(name);
        (PGP_COPIES.to_owned(), format!("{id}-"), ".asc")
    } else if folder.ends_with("/backups") {
        let name = name.rsplit_once('.').map_or(name, |(name, _)| name);
        (folder.to_owned(), format!("{name}.{time}"), "")
    } else {
        (format!("{folder}/backups"), format!("{name}.{time}"), "")
    };
    let folder = places.locate(&folder);
    batch.create_dir(&folder, None).map_err(BatchError::from)?;
    let mut number = 1_u32;
    let copy = loop {
        let name = match (end, number) {
            ("", 1) => start.clone(),
            ("", _) => format!("{start}-{number:02}"),
            _ => format!("{start}{number}{end}"),
        };
        let copy = folder.join(name);
        if copy.symlink_metadata().is_err() && !copies.contains(&copy) {
            break copy;
        }
        number += 1;
    };
    batch
        .write(&copy, &contents, Existing::Keep, None)
        .map_err(BatchError::from)?;
    copies.push(copy);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(text: &str) -> SecretString {
        SecretString::from(text)
    }

    /// An archive with these entries and a manifest for them.
    fn archive(entries: &[(&str, EntryType, &[u8])], listed: &[&str]) -> Zeroizing<Vec<u8>> {
        let manifest = Manifest {
            format: FORMAT,
            created: Timestamp::now().to_string(),
            entries: entries
                .iter()
                .filter(|(path, ..)| listed.contains(path))
                .map(|(path, kind, data)| Entry {
                    path: (*path).to_owned(),
                    size: data.len() as u64,
                    mode: if kind.is_dir() { 0o700 } else { 0o600 },
                    sha256: (!kind.is_dir()).then(|| hash(data)),
                })
                .collect(),
        };
        let manifest = serde_json::to_vec(&manifest).unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        let all = [(MANIFEST, EntryType::Regular, manifest.as_slice())];
        for (path, kind, data) in all.iter().chain(entries) {
            let mut header = Header::new_gnu();
            // Written directly, because the library refuses bad paths.
            header.as_old_mut().name[..path.len()].copy_from_slice(path.as_bytes());
            header.set_entry_type(*kind);
            header.set_mode(0o600);
            header.set_size(data.len() as u64);
            if kind.is_symlink() || kind.is_hard_link() {
                header.set_link_name("/etc/passwd").unwrap();
            }
            header.set_cksum();
            builder.append(&header, *data).unwrap();
        }
        Zeroizing::new(builder.into_inner().unwrap())
    }

    fn problem(entries: &[(&str, EntryType, &[u8])], listed: &[&str]) -> String {
        match unpack(archive(entries, listed)) {
            Ok(_) => "none".to_owned(),
            Err(error) => error.to_string(),
        }
    }

    #[test]
    fn paths_that_leave_the_target_are_refused() {
        let file = EntryType::Regular;
        assert_eq!(problem(&[("ssh/a", file, b"x")], &["ssh/a"]), "none");
        for path in [
            "../evil",
            "ssh/../../evil",
            "/etc/evil",
            "ssh/./a",
            "ssh//a",
            "other/a",
            "ssh/a\\b",
        ] {
            let text = problem(&[(path, file, b"x")], &[path]);
            assert!(text.contains("not a path in a backup"), "{path}: {text}");
        }
    }

    #[test]
    fn links_and_devices_are_refused() {
        for kind in [
            EntryType::Symlink,
            EntryType::Link,
            EntryType::Char,
            EntryType::Block,
            EntryType::Fifo,
        ] {
            let text = problem(&[("ssh/a", kind, b"")], &["ssh/a"]);
            assert!(text.contains("neither a file nor a folder"), "{text}");
        }
    }

    #[test]
    fn backup_of_a_newer_program_is_not_called_damaged() {
        let open = |manifest: &str| {
            let mut builder = tar::Builder::new(Vec::new());
            let mut header = Header::new_gnu();
            header.set_size(manifest.len() as u64);
            builder
                .append_data(&mut header, MANIFEST, manifest.as_bytes())
                .unwrap();
            unpack(Zeroizing::new(builder.into_inner().unwrap()))
        };
        // The rest may look different by then.
        let error = open(r#"{"format":2,"files":{}}"#).err().unwrap();
        assert!(matches!(error, BackupError::TooNew), "{error}");
        let error = open(r#"{"format":1,"files":{}}"#).err().unwrap();
        assert!(matches!(error, BackupError::Damaged(_)), "{error}");
    }

    #[test]
    fn archive_and_manifest_must_agree() {
        let file = EntryType::Regular;
        let two = [("ssh/a", file, &b"x"[..]), ("ssh/b", file, b"y")];
        assert!(problem(&two, &["ssh/a"]).contains("not in the list"));
        let twice = [("ssh/a", file, &b"x"[..]), ("ssh/a", file, b"x")];
        assert!(problem(&twice, &["ssh/a"]).contains("appears twice"));
        let mut changed = archive(&two, &["ssh/a", "ssh/b"]);
        let contents = changed.iter().rposition(|&byte| byte == b'y').unwrap();
        changed[contents] = b'z';
        let error = unpack(changed).err().unwrap();
        assert!(error.to_string().contains("differs"), "{error}");
        let mut cut = archive(&two, &["ssh/a", "ssh/b"]);
        cut.truncate(1024);
        assert!(unpack(cut).is_err());
    }

    fn sample() -> (tempfile::TempDir, Places) {
        let dir = tempfile::tempdir().unwrap();
        let places = Places::below(&dir.path().join("home"));
        std::fs::create_dir_all(&places.ssh).unwrap();
        std::fs::write(places.ssh.join("id"), "key").unwrap();
        std::fs::write(places.ssh.join("config"), "Host a\n").unwrap();
        (dir, places)
    }

    #[test]
    fn backup_is_refused_inside_the_folders_it_protects() {
        let (_dir, places) = sample();
        let file = places.ssh.join("backup");
        let error = create(&places, &secret("pw"), &file, Existing::Keep).unwrap_err();
        assert!(matches!(error, BackupError::Inside(_)), "{error}");
    }

    #[test]
    fn existing_files_are_replaced_only_on_request() {
        let (dir, places) = sample();
        let file = dir.path().join("backup");
        create(&places, &secret("pw"), &file, Existing::Keep).unwrap();
        let backup = Backup::open(&file, &secret("pw")).unwrap();
        std::fs::write(places.ssh.join("config"), "Host b\n").unwrap();
        std::fs::remove_file(places.ssh.join("id")).unwrap();
        let error = backup.restore(&places, &[], Existing::Keep).err().unwrap();
        assert!(matches!(&error, BackupError::Exists(files) if files == &["ssh/config"]));
        // Nothing was written, not even the missing file.
        assert!(!places.ssh.join("id").exists());

        let items = ["ssh/id".to_owned()];
        let restored = backup.restore(&places, &items, Existing::Keep).unwrap();
        assert_eq!(restored.written, ["ssh/id"]);
        let restored = backup.restore(&places, &[], Existing::Replace).unwrap();
        assert_eq!((restored.written.len(), restored.same), (1, 1));
        let config = std::fs::read(places.ssh.join("config")).unwrap();
        assert_eq!(config, b"Host a\n");
        let old: Vec<_> = std::fs::read_dir(places.ssh.join("backups"))
            .unwrap()
            .map(|entry| std::fs::read(entry.unwrap().path()).unwrap())
            .collect();
        assert_eq!(old, [b"Host b\n"]);
        assert_eq!(restored.copies.len(), 1);

        let unknown = ["ssh/i".to_owned()];
        let error = backup.restore(&places, &unknown, Existing::Keep);
        assert!(matches!(error, Err(BackupError::NoSuchItem(_))));
    }

    /// A backup of these files.
    fn backup_of(dir: &Path, files: &[(&str, &str)]) -> Backup {
        let places = Places::below(&dir.join("old"));
        put(&places, files);
        let file = dir.join("backup");
        create(&places, &secret("pw"), &file, Existing::Replace).unwrap();
        Backup::open(&file, &secret("pw")).unwrap()
    }

    fn put(places: &Places, files: &[(&str, &str)]) {
        for (path, contents) in files {
            let path = places.locate(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
    }

    const SECRET: &str = "data/openpgp/A.key.asc";
    const PUBLIC: &str = "data/openpgp/A.pub.asc";

    #[test]
    fn restored_secret_key_takes_the_place_of_its_public_half() {
        let dir = tempfile::tempdir().unwrap();
        let backup = backup_of(
            dir.path(),
            &[
                (SECRET, "secret"),
                ("data/openpgp/own/A", ""),
                ("data/openpgp/revocation/A.asc", "r"),
            ],
        );
        let here = Places::below(&dir.path().join("new"));
        put(&here, &[(PUBLIC, "public")]);
        let comparison = backup.compare(&here).unwrap();
        assert!(
            comparison
                .files
                .contains(&(SECRET.to_owned(), State::Different))
        );
        assert_eq!(comparison.not_in_backup, [] as [String; 0]);
        let items = [SECRET.to_owned()];
        let error = backup.restore(&here, &items, Existing::Keep).unwrap_err();
        assert!(matches!(&error, BackupError::Exists(files) if files == &[PUBLIC]));
        backup.restore(&here, &items, Existing::Replace).unwrap();
        assert!(!here.locate(PUBLIC).exists());
        assert_eq!(std::fs::read(here.locate(SECRET)).unwrap(), b"secret");
        // What is known about the key came along.
        assert!(here.locate("data/openpgp/own/A").exists());
        assert!(here.locate("data/openpgp/revocation/A.asc").exists());
    }

    #[test]
    fn public_half_never_replaces_a_secret_key() {
        for (public, secret_file) in [
            (PUBLIC, SECRET),
            ("ssh/id.pub", "ssh/id"),
            ("data/age/me.pub", "data/age/me.key"),
            ("data/minisign/me.pub", "data/minisign/me.key"),
            (
                "data/certificates/a/certificate.pem",
                "data/certificates/a/key.pem",
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let backup = backup_of(dir.path(), &[(public, "public")]);
            let here = Places::below(&dir.path().join("new"));
            put(&here, &[(secret_file, "secret")]);
            let comparison = backup.compare(&here).unwrap();
            assert_eq!(comparison.files, [(public.to_owned(), State::PublicOnly)]);
            assert_eq!(comparison.not_in_backup, [secret_file]);
            let restored = backup.restore(&here, &[], Existing::Replace).unwrap();
            assert_eq!(restored.kept, [public]);
            assert!(!here.locate(public).exists(), "{public}");
            let kept = std::fs::read(here.locate(secret_file)).unwrap();
            assert_eq!(kept, b"secret");
        }
    }

    #[test]
    fn halves_of_different_keys_are_not_mixed() {
        let dir = tempfile::tempdir().unwrap();
        let backup = backup_of(
            dir.path(),
            &[("ssh/id", "old"), ("ssh/id.pub", "old public")],
        );
        let here = Places::below(&dir.path().join("new"));
        put(&here, &[("ssh/id", "new"), ("ssh/id.pub", "new public")]);
        let items = ["ssh/id.pub".to_owned()];
        let restored = backup.restore(&here, &items, Existing::Replace).unwrap();
        assert_eq!(restored.kept, items);
        let items = ["ssh/id".to_owned()];
        let restored = backup.restore(&here, &items, Existing::Replace).unwrap();
        assert_eq!(restored.written, ["ssh/id", "ssh/id.pub"]);
    }

    fn copies(here: &Places, folder: &str) -> Vec<(String, String)> {
        let entries = std::fs::read_dir(here.locate(folder)).into_iter().flatten();
        let mut found: Vec<_> = entries
            .map(|entry| {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                (name, std::fs::read_to_string(path).unwrap())
            })
            .collect();
        found.sort();
        found
    }

    #[test]
    fn every_replaced_key_keeps_a_copy() {
        for (path, folder) in [
            ("ssh/id", "ssh/backups"),
            ("ssh/authorized_keys", "ssh/backups"),
            ("data/age/me.key", "data/age/backups"),
            ("data/minisign/me.key", "data/minisign/backups"),
            ("data/ssh-ca/work/authority", "data/ssh-ca/work/backups"),
            (
                "data/certificates/ca/key.pem",
                "data/certificates/ca/backups",
            ),
            (
                "data/certificates/ca/certificate.pem",
                "data/certificates/ca/backups",
            ),
            ("data/acme/ab/account.json", "data/acme/ab/backups"),
            (SECRET, "data/openpgp/replaced"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let backup = backup_of(dir.path(), &[(path, "old")]);
            let here = Places::below(&dir.path().join("new"));
            // Twice within a second.
            for text in ["first", "second"] {
                put(&here, &[(path, text)]);
                let restored = backup.restore(&here, &[], Existing::Replace).unwrap();
                assert_eq!(restored.copies.len(), 1, "{path}");
                assert_eq!(std::fs::read_to_string(&restored.copies[0]).unwrap(), text);
                assert_eq!(std::fs::read(here.locate(path)).unwrap(), b"old");
            }
            let copies = copies(&here, folder);
            assert_eq!(copies.len(), 2, "{path}: {copies:?}");
            // Nothing is replaced, so there is nothing to copy.
            let restored = backup.restore(&here, &[], Existing::Replace).unwrap();
            assert_eq!((restored.copies.len(), restored.same), (0, 1));
        }
    }

    #[test]
    fn copies_are_no_exception() {
        const COPY: &str = "data/openpgp/replaced/A-1.asc";
        const OTHER: &str = "ssh/deep/key";
        let text = |key| format!("-----BEGIN PGP PRIVATE KEY BLOCK-----\n{key}");
        let dir = tempfile::tempdir().unwrap();
        let (one, two) = (text("one"), text("two"));
        let backup = backup_of(dir.path(), &[(COPY, &one), (OTHER, &one)]);
        let here = Places::below(&dir.path().join("new"));
        put(&here, &[(COPY, &two), (OTHER, &two), (SECRET, "x")]);
        backup.restore(&here, &[], Existing::Replace).unwrap();
        let found = copies(&here, "data/openpgp/replaced");
        let expected = [("A-1.asc".to_owned(), one), ("A-2.asc".to_owned(), two)];
        assert_eq!(found, expected);
        assert_eq!(copies(&here, "ssh/deep/backups").len(), 1);
    }

    #[test]
    fn decisions_are_followed() {
        let dir = tempfile::tempdir().unwrap();
        let saved = [
            ("data/combined", "old"),
            ("data/equal", "old"),
            ("data/keep", "old"),
            ("data/new", "old"),
            ("data/skip", "old"),
            ("data/copy", "old"),
        ];
        let backup = backup_of(dir.path(), &saved);
        let here = Places::below(&dir.path().join("new"));
        for (path, _) in saved.iter().filter(|(path, _)| *path != "data/new") {
            put(&here, &[(path, "here")]);
        }
        let combined = |text: &str| Decision::Combined {
            contents: Zeroizing::new(text.as_bytes().to_vec()),
            copy: false,
        };
        let decide = |path: &str, sides: &Sides<'_>| {
            assert_eq!(sides.saved(path), Some(&b"old"[..]));
            assert_eq!(sides.saved("data/other"), None);
            assert!(sides.includes(path));
            let text = sides.here(path)?;
            assert_eq!(text.is_none(), path == "data/new");
            Ok(match path {
                "data/combined" => combined("both"),
                "data/new" => combined("changed"),
                "data/equal" => combined("here"),
                "data/keep" => Decision::Keep,
                "data/skip" => Decision::Skip("because".to_owned()),
                _ => Decision::SavedWithCopy,
            })
        };
        // Only what would change is in the way.
        let error = backup.restore_with(&here, &[], Existing::Keep, &decide);
        let Err(BackupError::Exists(files)) = error else {
            panic!("nothing was in the way")
        };
        assert_eq!(files, ["data/combined", "data/copy"]);
        let restored = backup
            .restore_with(&here, &[], Existing::Replace, &decide)
            .unwrap();
        assert_eq!(restored.combined, ["data/combined", "data/new"]);
        assert_eq!(restored.newer, ["data/equal", "data/keep"]);
        assert_eq!(restored.skipped[0].reason, "because");
        assert_eq!(restored.copies.len(), 1);
        let read = |path| std::fs::read_to_string(here.locate(path)).unwrap();
        let texts = saved.map(|(path, _)| read(path));
        assert_eq!(texts, ["both", "here", "here", "changed", "here", "old"]);
    }

    /// Without its record, an authority would allow again what it withdrew.
    #[test]
    fn authority_brings_the_record_of_what_it_withdrew() {
        let dir = tempfile::tempdir().unwrap();
        let files = [
            ("data/certificates/ca/key.pem", "k"),
            ("data/certificates/ca/certificate.pem", "c"),
            ("data/certificates/ca/revoked.json", "r"),
            ("data/certificates/ca/crl.pem", "l"),
            ("data/certificates/ca/other", "o"),
            ("data/ssh-ca/work/authority", "k"),
            ("data/ssh-ca/work/revoked/1", ""),
            ("data/ssh-ca/work/revoked.krl", "l"),
        ];
        let backup = backup_of(dir.path(), &files);
        let here = Places::below(&dir.path().join("new"));
        let items = [files[0].0.to_owned(), files[5].0.to_owned()];
        let restored = backup.restore(&here, &items, Existing::Keep).unwrap();
        assert_eq!(restored.written.len(), files.len() - 1);
        assert!(!here.locate("data/certificates/ca/other").exists());
    }

    /// Older versions saved the provided settings, in the folder for data on
    /// systems that use the same one for both.
    #[test]
    fn provided_settings_of_an_older_backup_are_never_written() {
        let file = EntryType::Regular;
        let folder = EntryType::Directory;
        for top in ["config", "data"] {
            let path = format!("{top}/{PROVIDED}");
            let entries = [
                (top, folder, &b""[..]),
                (&path, file, b"old"),
                ("ssh", folder, b""),
                ("ssh/id", file, b"key"),
            ];
            let backup = unpack(archive(&entries, &entries.map(|(path, ..)| path))).unwrap();
            for (here, existing) in [
                (None, Existing::Keep),
                (Some("new"), Existing::Keep),
                (Some("new"), Existing::Replace),
            ] {
                let dir = tempfile::tempdir().unwrap();
                let places = Places::below(dir.path());
                if let Some(contents) = here {
                    put(&places, &[(&path, contents)]);
                }
                let comparison = backup.compare(&places).unwrap();
                assert!(comparison.files.contains(&(path.clone(), State::Provided)));
                let restored = backup.restore(&places, &[], existing).unwrap();
                assert_eq!(restored.written, ["ssh/id"]);
                assert_eq!(restored.skipped[0].path, places.locate(&path));
                let now = std::fs::read_to_string(places.locate(&path)).ok();
                assert_eq!(now.as_deref(), here);
            }
        }
    }

    /// Places as on macOS, where settings and data share a folder.
    fn shared(folder: &Path) -> Places {
        Places {
            config: folder.join("data"),
            ..Places::below(folder)
        }
    }

    #[test]
    fn settings_travel_between_all_systems() {
        for (from, to) in [
            (
                shared as fn(&Path) -> Places,
                Places::below as fn(&Path) -> Places,
            ),
            (Places::below, shared),
            (shared, shared),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (old, new) = (from(&dir.path().join("old")), to(&dir.path().join("new")));
            put(&old, &[(SETTINGS, "mine"), ("data/contacts.json", "{}")]);
            let file = dir.path().join("backup");
            create(&old, &secret("pw"), &file, Existing::Keep).unwrap();
            let backup = Backup::open(&file, &secret("pw")).unwrap();
            let paths: Vec<_> = backup.files().map(|entry| entry.path.as_str()).collect();
            assert!(paths.contains(&SETTINGS), "{paths:?}");
            assert!(!paths.contains(&OLD_SETTINGS), "{paths:?}");
            backup.restore(&new, &[], Existing::Keep).unwrap();
            assert_eq!(std::fs::read(new.locate(SETTINGS)).unwrap(), b"mine");
            assert!(new.locate("data/contacts.json").exists());
            for places in [&old, &new] {
                let comparison = backup.compare(places).unwrap();
                assert!(comparison.files.iter().all(|(_, s)| *s == State::Same));
                assert_eq!(comparison.not_in_backup, [] as [String; 0]);
            }
        }
    }

    #[test]
    fn settings_in_an_older_backup_from_macos_are_found() {
        let (file, folder) = (EntryType::Regular, EntryType::Directory);
        let entries = [("data", folder, &b""[..]), (OLD_SETTINGS, file, b"mine")];
        let open = || unpack(archive(&entries, &["data", OLD_SETTINGS])).unwrap();
        for places in [Places::below as fn(&Path) -> Places, shared] {
            let dir = tempfile::tempdir().unwrap();
            let places = places(dir.path());
            let restored = open().restore(&places, &[], Existing::Keep).unwrap();
            assert_eq!(restored.written, [SETTINGS]);
            assert_eq!(std::fs::read(places.locate(SETTINGS)).unwrap(), b"mine");
        }
    }

    #[test]
    fn locks_are_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let files = [
            ("data/contacts.json", "{}"),
            ("data/contacts.lock", ""),
            ("data/openpgp/.lock", ""),
        ];
        let backup = backup_of(dir.path(), &files);
        let files: Vec<_> = backup.files().map(|entry| entry.path.as_str()).collect();
        assert_eq!(files, ["data/contacts.json"]);
    }

    #[test]
    fn comparison_finds_every_difference() {
        let (dir, places) = sample();
        let file = dir.path().join("backup");
        create(&places, &secret("pw"), &file, Existing::Keep).unwrap();
        std::fs::write(places.ssh.join("config"), "Host b\n").unwrap();
        std::fs::remove_file(places.ssh.join("id")).unwrap();
        std::fs::write(places.ssh.join("new"), "").unwrap();
        let backup = Backup::open(&file, &secret("pw")).unwrap();
        let comparison = backup.compare(&places).unwrap();
        let expected = [
            ("ssh/config".to_owned(), State::Different),
            ("ssh/id".to_owned(), State::Missing),
        ];
        assert_eq!(comparison.files, expected);
        assert_eq!(comparison.not_in_backup, ["ssh/new"]);
    }

    #[test]
    fn generated_passphrase_may_be_typed_carelessly() {
        let (dir, places) = sample();
        let file = dir.path().join("backup");
        let passphrase = passphrase::generate();
        create(&places, &passphrase, &file, Existing::Keep).unwrap();
        let typed = passphrase.expose_secret().replace('-', "").to_lowercase();
        assert!(Backup::open(&file, &secret(&typed)).is_ok());
        let error = Backup::open(&file, &passphrase::generate()).err().unwrap();
        assert!(matches!(error, BackupError::WrongPassphrase), "{error}");
    }
}
