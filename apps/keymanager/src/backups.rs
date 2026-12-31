//! What the command line and the graphical interface have in common when they
//! back up and recover keys.

mod merge;

use crate::activity;
use crate::dates;
use crate::messages::{printable, read_secret_text};
use crate::own;
use anyhow::{Context as _, Result, bail};
use km_backup::archive::{Backup, Created, Places, Restored};
use km_backup::paper::{self, Page};
use km_backup::shares::{MAX_SHARES, Share, combine, read_all};
use km_pgp::store::KeyStore;
use km_platform::fs::{Existing, is_same_file, lock, write_private};
use km_platform::paths::Paths;
use km_ssh::authority::Authorities;
use km_ssh::key::{KeyError, current, fingerprint, is_old};
use km_ssh::store::{PrivatePart, StoreError, is_private_key};
use km_ssh::{LineEnding, health};
use secrecy::{ExposeSecret, SecretString};
use std::fs::File;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use zeroize::Zeroizing;

/// How many shares to make, and how many of them are enough.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parts {
    pub threshold: u8,
    pub count: u8,
}

impl FromStr for Parts {
    type Err = String;

    /// Reads a text such as `3/5`.
    fn from_str(text: &str) -> Result<Self, String> {
        let numbers = text.split_once('/').and_then(|(threshold, count)| {
            Some(Self {
                threshold: threshold.trim().parse().ok()?,
                count: count.trim().parse().ok()?,
            })
        });
        numbers
            .filter(|parts| (2..=parts.count).contains(&parts.threshold))
            .filter(|parts| parts.count <= MAX_SHARES)
            .ok_or_else(|| {
                "write it like 3/5: any 3 of 5 shares are enough. At least 2 must be needed"
                    .to_owned()
            })
    }
}

const fn existing(replace: bool) -> Existing {
    if replace {
        Existing::Replace
    } else {
        Existing::Keep
    }
}

/// Refuses to write the page with the passphrase over the backup.
pub fn check_outputs(backup: &Path, paper: Option<&Path>) -> Result<()> {
    match paper {
        Some(paper) if is_same_file(backup, paper) => bail!(
            "the backup and the page to print are the same file, {}; choose another name for one",
            paper.display()
        ),
        _ => Ok(()),
    }
}

/// Makes a backup of everything.
pub fn create(
    paths: &Paths,
    passphrase: &SecretString,
    file: &Path,
    replace: bool,
) -> Result<Created> {
    let places = Places::of(paths);
    let created = km_backup::archive::create(&places, passphrase, file, existing(replace))?;
    activity::record(paths, activity::BACKED_UP, &file.display().to_string());
    Ok(created)
}

/// Where files from a backup go.
#[derive(Debug, Clone)]
pub enum Target {
    /// Folders `ssh`, `config` and `data` below this one.
    Folder(PathBuf),
    /// Where the files belong.
    InPlace,
}

/// Keeps other processes from changing what a restore combines with the backup, or
/// else a revocation at the same time could get lost.
fn lock_stores(paths: &Paths) -> Result<Vec<File>> {
    let data = paths.data();
    // Whoever holds the lock of the contacts may wait for that of the OpenPGP keys, so
    // the order matters. The names are those that the stores use.
    let stores = [
        "settings.lock",
        "allowed_signers.lock",
        "contacts.lock",
        ".keymanager-authorities",
        "certificates/.keymanager-lock",
        "openpgp/.lock",
    ];
    let mut authorities: Vec<_> = std::fs::read_dir(paths.ssh_authorities())
        .into_iter()
        .flatten()
        .filter_map(|entry| Some(entry.ok()?.path().join(".lock")))
        .collect();
    authorities.sort();
    let stores = stores.iter().map(|name| data.join(name));
    // Without the folder, there is nothing to lose. The restore creates it with the
    // right permissions.
    let files = stores
        .chain(authorities)
        .filter(|file| file.parent().is_some_and(Path::is_dir));
    files
        .map(|file| lock(&file).with_context(|| format!("cannot lock {}", file.display())))
        .collect()
}

/// What a restore did.
#[derive(Debug)]
pub struct Outcome {
    pub files: Restored,
    /// What the user should know or do.
    pub notes: Vec<String>,
}

/// Writes files from a backup. Nothing that was revoked, distrusted or rejected here
/// is undone by an older backup, see [`merge`].
pub fn restore(
    paths: &Paths,
    backup: &Backup,
    target: &Target,
    items: &[String],
    replace: bool,
) -> Result<Outcome> {
    let places = match target {
        Target::Folder(folder) => Places::below(folder),
        Target::InPlace => Places::of(paths),
    };
    let own = own::own_ssh(paths)?;
    let merge = merge::Merge::default();
    let restored = {
        let _locks = match target {
            Target::Folder(_) => Vec::new(),
            Target::InPlace => lock_stores(paths)?,
        };
        let items = with_records(backup, items);
        let existing = existing(replace);
        backup.restore_with(&places, &items, existing, &|path, sides| {
            merge.decide(path, sides)
        })
    };
    let mut notes = merge.into_notes();
    if matches!(target, Target::InPlace) {
        // An older backup does not withdraw what the user confirmed here.
        for fingerprint in &own {
            if let Err(error) = own::claim_ssh(paths, fingerprint) {
                notes.push(format!(
                    "The SSH key {fingerprint} counts as unconfirmed: {error:#}"
                ));
            }
        }
        // The list has to name what was revoked here and in the backup.
        if let Err(error) = Authorities::new(paths.ssh_authorities()).refresh_lists() {
            notes.push(format!(
                "Not all revocation lists for SSH servers are up to date: {error}. Try again with \
                 `keymanager ssh-ca revocation-list`."
            ));
        }
    }
    let files = restored?;
    let subject = match target {
        Target::Folder(folder) => folder.display().to_string(),
        Target::InPlace => format!("{} files in place", files.written.len()),
    };
    activity::record(paths, "Restored from a backup", &subject);
    Ok(Outcome { files, notes })
}

/// The items to restore, with the records of unconfirmed SSH keys if there are
/// SSH keys among them.
fn with_records(backup: &Backup, items: &[String]) -> Vec<String> {
    let mut all = items.to_vec();
    if items
        .iter()
        .any(|item| item.split('/').next() == Some("ssh"))
    {
        let paths = backup.entries().iter().map(|entry| &entry.path);
        all.extend(paths.filter(|path| path.starts_with(own::RECORDS)).cloned());
    }
    all
}

/// Describes each of these shares in one line, and gives its text in the next
/// one.
pub fn share_text(shares: &[Share]) -> Zeroizing<String> {
    let count = shares.len();
    let texts: Vec<_> = shares
        .iter()
        .map(|share| {
            let head = format!(
                "Share {} of {count}, set {}. Any {} shares are enough.\n",
                share.number(),
                share.set(),
                share.threshold()
            );
            Zeroizing::new([&head, share.to_text().expose_secret(), "\n"].concat())
        })
        .collect();
    // Putting everything together at once leaves no copies in memory.
    let texts: Vec<_> = texts.iter().map(|text| text.as_str()).collect();
    Zeroizing::new(texts.join("\n"))
}

/// Gets a passphrase back from texts with shares.
pub fn combine_text(text: &str) -> Result<SecretString> {
    let mut shares = Vec::new();
    for (index, share) in read_all(text).into_iter().enumerate() {
        shares.push(share.with_context(|| format!("share {} in the text", index + 1))?);
    }
    Ok(combine(&shares)?)
}

fn today() -> String {
    dates::format(km_pgp::info::now())
}

/// One page for each share.
pub fn share_pages(shares: &[Share]) -> Vec<Page> {
    let count = shares.len();
    let pages = shares.iter().map(|share| Page {
        title: format!("Key Manager: share {} of {count}", share.number()),
        text: vec![
            format!(
                "Set {}, made on {}. Any {} of the {count} shares together give back the \
                 passphrase of a backup. Fewer reveal nothing.",
                share.set(),
                today(),
                share.threshold()
            ),
            "Keep each share in a different place or with a different person. To use them, run \
             `keymanager backup combine`, or enter them on the page Backup."
                .to_owned(),
        ],
        secret: Zeroizing::new(share.to_text().expose_secret().to_owned()),
        ..Page::default()
    });
    pages.collect()
}

/// A page with the passphrase of a backup.
pub fn passphrase_page(passphrase: &SecretString) -> Page {
    Page {
        title: "Key Manager: passphrase of a backup".to_owned(),
        text: vec![format!(
            "Made on {}. Keep this page apart from the backup file.",
            today()
        )],
        warning: Some("Whoever has this page and the backup file has all your keys.".to_owned()),
        secret: Zeroizing::new(passphrase.expose_secret().to_owned()),
        long: false,
    }
}

/// A secret key to put on paper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaperKey {
    Ssh(String),
    /// Fingerprint, or a part of the name.
    Pgp(String),
    /// A text file, such as an identity for age.
    File(PathBuf),
}

/// Refuses to replace the file that is being read.
pub fn refuse_same(input: &Path, output: &Path) -> Result<()> {
    if is_same_file(input, output) {
        bail!(
            "{} would be replaced by its own copy; choose another name for the output",
            output.display()
        );
    }
    Ok(())
}

/// Writes a page with one secret key into a file for printing. Returns what to
/// be careful about.
pub fn print_key(
    paths: &Paths,
    key: &PaperKey,
    output: &Path,
    replace: bool,
) -> Result<Option<String>> {
    match key {
        PaperKey::Ssh(name) => {
            let key = km_ssh::store::KeyStore::new(paths.ssh()).get(name)?;
            refuse_same(&key.path, output)?;
        }
        PaperKey::File(file) => refuse_same(file, output)?,
        // The key has several files, so none in their folder may be replaced.
        PaperKey::Pgp(_) => {
            for file in std::fs::read_dir(paths.openpgp())? {
                refuse_same(&file?.path(), output)?;
            }
        }
    }
    let page = key_page(paths, key)?;
    let mut warnings: Vec<_> = page.warning.clone().into_iter().collect();
    if let PaperKey::Ssh(name) = key
        && is_old(page.secret.as_bytes())
    {
        let old = health::old_file(&paths.ssh().join(name));
        let old = old.with_command(crate::ssh_keys::convert_command(name));
        warnings.push(format!("{old} Then make this page again."));
    }
    write_paper(paths, &[page], output, replace)?;
    Ok((!warnings.is_empty()).then(|| warnings.join("\n")))
}

/// Makes a page with one secret key.
fn key_page(paths: &Paths, key: &PaperKey) -> Result<Page> {
    let (title, text, protected) = match key {
        PaperKey::Ssh(name) => {
            let entry = km_ssh::store::KeyStore::new(paths.ssh()).get(name)?;
            let (text, protected) = read_key(&entry.path)?;
            (format!("SSH key {name}"), text, protected)
        }
        PaperKey::Pgp(query) => {
            let store = KeyStore::new(paths.openpgp());
            let entry = store.find(query)?;
            let text = store.export_secret(&entry.info.fingerprint)?;
            (
                format!("OpenPGP key of {}", printable(entry.info.name())),
                Zeroizing::new(text.expose_secret().to_owned()),
                entry.is_protected(),
            )
        }
        PaperKey::File(path) => {
            let (text, protected) = read_key(path)?;
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            (format!("Secret key {}", printable(&name)), text, protected)
        }
    };
    let clean: Vec<_> = text
        .lines()
        .flat_map(|line| [line.trim_end(), "\n"])
        .collect();
    let secret = Zeroizing::new(clean.concat());
    if paper::read_listing(&paper::listing(&secret)).ok().as_ref() != Some(&secret) {
        bail!("this file contains text that cannot be typed from paper");
    }
    let warning = if protected {
        "The key is protected by its passphrase, which is not on this page. Without it, the page \
         is useless."
    } else {
        "This page IS the key: nothing protects it. Whoever sees or photographs the page can use \
         the key. Lock it away."
    };
    Ok(Page {
        title,
        text: vec![
            format!("Made on {}.", today()),
            "Scan the code to get the key file. Or type the lines with their numbers and checks \
             into a text file, and run `keymanager backup from-paper FILE`. It finds mistakes and \
             makes the key file, which you can then import."
                .to_owned(),
        ],
        warning: Some(warning.to_owned()),
        secret,
        long: true,
    })
}

/// Reads a secret key, and tells whether it is certainly protected.
fn read_key(path: &Path) -> Result<(Zeroizing<String>, bool)> {
    let text = std::fs::File::open(path).and_then(read_secret_text);
    let text = text.with_context(|| format!("cannot read {}", path.display()))?;
    if text.trim().is_empty() {
        bail!("{} is empty", path.display());
    }
    let protected = matches!(
        km_ssh::key::unlock(text.as_bytes(), None),
        Err(KeyError::PassphraseNeeded)
    ) || text.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----")
        || text.starts_with("-----BEGIN AGE ENCRYPTED FILE-----");
    Ok((text, protected))
}

/// Writes pages for printing into a file that only the owner can read. The
/// file is never opened.
pub fn write_paper(paths: &Paths, pages: &[Page], file: &Path, replace: bool) -> Result<()> {
    let html = paper::html(pages)?;
    write_private(file, html.as_bytes(), existing(replace))?;
    activity::record(paths, "Made pages to print", &file.display().to_string());
    Ok(())
}

/// Whether ssh would find this file among its keys, also through links.
fn is_used_by_ssh(paths: &Paths, file: &Path) -> Result<bool> {
    let folder = paths.ssh();
    let real = file.canonicalize().or_else(|_| std::path::absolute(file))?;
    if real
        .parent()
        .is_some_and(|parent| is_same_file(parent, folder))
    {
        return Ok(true);
    }
    let entries = match std::fs::read_dir(folder) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        entries => entries.with_context(|| format!("cannot read {}", folder.display()))?,
    };
    for entry in entries {
        if is_same_file(&entry?.path(), file) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether an error means that a passphrase is needed.
pub fn needs_passphrase(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref(),
        Some(StoreError::Key(KeyError::PassphraseNeeded))
    )
}

/// Saves a key that someone typed from paper. Returns whether it is an SSH key
/// that nobody confirmed, among those that ssh uses.
///
/// Among those, a key gets the current format. If it is encrypted in an older one,
/// this needs its passphrase: see [`needs_passphrase`].
pub fn type_in(
    paths: &Paths,
    typed: &str,
    file: &Path,
    replace: bool,
    passphrase: Option<&SecretString>,
) -> Result<bool> {
    let mut text = paper::read_listing(typed)?;
    let store = km_ssh::store::KeyStore::new(paths.ssh());
    let key_here = || -> Result<_> {
        let mut keys = store.list()?.into_iter();
        Ok(keys.find(|key| is_same_file(&key.path, file)))
    };
    if is_private_key(&text) && is_used_by_ssh(paths, file)? {
        // Whoever cannot be named cannot be doubted, and the key would count as the
        // user's own as soon as its public key is next to it.
        let key = current(text.as_bytes(), passphrase).map_err(StoreError::from)?;
        if is_old(text.as_bytes()) {
            let current = key.to_openssh(LineEnding::LF).map_err(KeyError::from);
            text = current.map_err(StoreError::from)?;
        }
    }
    let fingerprint = fingerprint(text.as_bytes(), None).ok();
    own::with_doubt(paths, fingerprint.as_slice(), || {
        Ok(write_private(file, text.as_bytes(), existing(replace))?)
    })?;
    let subject = file.display().to_string();
    activity::record(paths, "Typed in a key from paper", &subject);
    let key = key_here()?.filter(|key| key.private != PrivatePart::Missing);
    Ok(key.is_some_and(|key| !own::is_own_ssh(paths, &key.fingerprint)))
}

/// What to do with the file for printing.
pub const PAPER_HINT: &str = "Open the file in a browser and print it, then delete the file. Some \
                              printers keep copies of what they print.";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_of_shares_are_read() {
        let parts = Parts {
            threshold: 3,
            count: 5,
        };
        assert_eq!("3/5".parse(), Ok(parts));
        for text in ["", "3", "1/5", "6/5", "3/200", "a/b", "-1/3"] {
            assert!(text.parse::<Parts>().is_err(), "{text}");
        }
    }

    #[test]
    fn paper_warns_about_a_key_without_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let store = km_ssh::store::KeyStore::new(paths.ssh());
        let algorithm = km_core::algorithm::SshAlgorithm::Ed25519;
        let secret = SecretString::from("pw");
        store.generate("open", algorithm, "", None).unwrap();
        store
            .generate("locked", algorithm, "", Some(&secret))
            .unwrap();
        let warning = |name: &str| {
            let page = key_page(&paths, &PaperKey::Ssh(name.to_owned())).unwrap();
            let typed = paper::listing(&page.secret);
            assert_eq!(*paper::read_listing(&typed).unwrap(), *page.secret);
            page.warning.unwrap()
        };
        assert!(warning("open").contains("IS the key"));
        assert!(warning("locked").contains("protected by its passphrase"));
    }
}
