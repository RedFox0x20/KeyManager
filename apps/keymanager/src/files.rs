//! What the command line and the graphical interface have in common for age,
//! minisign and releases.

use crate::activity;
use crate::cards;
use crate::messages::{
    KnownKeys, Outcome, Report, Standing, overall, printable, with_extension, write_file,
};
use anyhow::{Context as _, Result, bail};
use km_files::age::{Audience, Opener, Sealed, encrypt};
use km_files::identities::Identities;
use km_files::minisign::{self, PublicKey, Signature};
use km_files::progress::Progress;
use km_files::release::{Checked, MANIFEST, Manifest, State};
use km_files::{PrivatePart, folder};
use km_hardware::fido::Prompts;
use km_pgp::message::{self, Signer};
use km_platform::fs::{Access, Existing};
use km_platform::paths::Paths;
use km_ssh::signature::FILE_NAMESPACE;
use secrecy::SecretString;
use serde::Serialize;
use std::fs::File;
use std::io::{self, Cursor, Read, Seek, Write};
use std::path::{Path, PathBuf};

/// Our stored keys for age.
pub fn age_keys(paths: &Paths) -> Identities {
    Identities::new(paths.data().join("age"))
}

/// Our stored keys for minisign.
pub fn minisign_keys(paths: &Paths) -> minisign::Keys {
    minisign::Keys::new(paths.data().join("minisign"))
}

/// Stable name for JSON output.
pub const fn private_state(private: PrivatePart) -> &'static str {
    match private {
        PrivatePart::Missing => "missing",
        PrivatePart::Encrypted => "encrypted",
        PrivatePart::Unencrypted => "unencrypted",
    }
}

/// Name of the encrypted file for a file or folder.
pub fn encrypted_name(path: &Path) -> PathBuf {
    if path.is_dir() {
        // Also right for `.` and for names with a slash at the end.
        let full = path.canonicalize().unwrap_or_else(|_| path.to_owned());
        return with_extension(&full, "tar.age");
    }
    with_extension(path, "age")
}

/// Name of the decrypted file.
pub fn decrypted_name(path: &Path) -> Option<PathBuf> {
    let is_age = path.extension()?.eq_ignore_ascii_case("age");
    is_age.then(|| path.with_extension(""))
}

/// Whether the name says that a folder is inside.
pub fn is_folder_name(path: &Path) -> bool {
    decrypted_name(path).is_some_and(|inside| {
        inside
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("tar"))
    })
}

/// Opens a file and announces its size.
pub fn open_counted(path: &Path, progress: &Progress) -> Result<impl Read + use<>> {
    let read = || format!("cannot read {}", path.display());
    let file = File::open(path).with_context(read)?;
    progress.expect(file.metadata().with_context(read)?.len());
    Ok(progress.reader(file))
}

/// Encrypts a file, or a folder with everything in it.
pub fn encrypt_path(
    source: &Path,
    audience: &Audience,
    armor: bool,
    output: &mut dyn Write,
    progress: &Progress,
) -> Result<()> {
    if source.is_dir() {
        folder::encrypt(source, audience, armor, output, progress)?;
    } else {
        encrypt(audience, armor, open_counted(source, progress)?, output)?;
    }
    Ok(())
}

/// Decrypts and unpacks a folder into an existing one.
pub fn unpack(
    sealed: Sealed<impl Read>,
    opener: &Opener,
    target: &Path,
    replace: bool,
) -> Result<Vec<PathBuf>> {
    let existing = if replace {
        Existing::Replace
    } else {
        Existing::Keep
    };
    Ok(folder::decrypt(sealed, opener, target, existing)?)
}

/// Keys that minisign signatures are compared with.
pub struct MinisignKeys(Vec<(String, PublicKey)>);

impl MinisignKeys {
    /// All stored keys.
    pub fn load(paths: &Paths) -> Result<Self> {
        let keys = minisign_keys(paths).list()?.into_iter();
        Ok(Self(keys.map(|entry| (entry.name, entry.key)).collect()))
    }

    /// Only this one.
    pub fn only(name: impl Into<String>, key: PublicKey) -> Self {
        Self(vec![(name.into(), key)])
    }

    /// Checks a signature. `open` starts to read the data from the beginning.
    pub fn verify<R: Read + Seek>(
        &self,
        signature: &Signature,
        open: impl Fn() -> io::Result<R>,
    ) -> Result<Report> {
        let id = signature.key_id();
        let mut outcome = Outcome::UnknownKey;
        let mut summary = "Cannot be checked: the key is not among your minisign keys.".to_owned();
        // Anyone can create a key with the same ID, so each one is tried.
        for (name, key) in self.0.iter().filter(|(_, key)| key.id() == id) {
            let data = open().context("cannot read the signed data")?;
            if signature.verify(key, data)? {
                outcome = Outcome::Valid;
                summary = format!("Valid signature with the minisign key {}.", printable(name));
                let comment = signature.trusted_comment();
                if !comment.is_empty() {
                    summary.push_str(" Comment: ");
                    summary.push_str(&printable(&comment.replace('\t', ", ")));
                }
                break;
            }
            outcome = Outcome::Invalid;
            summary = format!(
                "WRONG signature. It does not fit the minisign key {}, or something was changed.",
                printable(name)
            );
        }
        let known = outcome == Outcome::Valid;
        // The user added the key to check signatures with it.
        let trust = if known {
            Standing::Allowed
        } else {
            Standing::Unknown
        };
        Ok(Report {
            outcome,
            trust,
            summary,
            key: Some(id),
            created: signature.created().filter(|_| known),
            intact: known,
            by_gnupg: false,
            needs_sha1: false,
            warnings: Vec::new(),
        })
    }
}

type Sign = Box<dyn Fn(&[u8]) -> Result<String>>;

/// A key that signs releases.
pub struct ReleaseSigner {
    /// Extension of the signature file.
    extension: &'static str,
    sign: Sign,
}

impl ReleaseSigner {
    /// Signs with an SSH key from a file or with a security key, which asks
    /// for its PIN through `prompts`.
    pub fn ssh(key: km_ssh::PrivateKey, prompts: fn() -> Result<Prompts>) -> Self {
        Self {
            extension: "sig",
            sign: Box::new(move |data| cards::sign_ssh(&key, FILE_NAMESPACE, data, prompts)),
        }
    }

    pub fn pgp(signer: Signer) -> Self {
        Self {
            extension: "asc",
            sign: Box::new(move |data| Ok(message::sign(&signer, data)?)),
        }
    }

    pub fn minisign(paths: &Paths, name: &str, passphrase: Option<&SecretString>) -> Result<Self> {
        let key = minisign_keys(paths).load(name, passphrase)?;
        Ok(Self {
            extension: key.algorithm().extension(),
            sign: Box::new(move |data| Ok(key.sign(data, Some(MANIFEST), None)?)),
        })
    }
}

/// The folder of a release: the only folder given, or the one of the first file.
pub fn release_folder(files: &[PathBuf]) -> Result<PathBuf> {
    match files {
        [] => bail!("choose a folder or files"),
        [folder] if folder.is_dir() => Ok(folder.clone()),
        [first, ..] => Ok(match first.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_owned(),
            _ => PathBuf::from("."),
        }),
    }
}

/// Signature files that exist for a list.
fn signature_files(manifest: &Path) -> impl Iterator<Item = PathBuf> {
    km_files::release::SIGNATURES
        .iter()
        .map(move |extension| with_extension(manifest, extension))
        .filter(|path| path.symlink_metadata().is_ok())
}

/// Lists files with their hashes, and signs the list with each key. Returns the
/// files that were written.
///
/// A list that fits already stays, so that another signature can be added.
pub fn sign_release(
    paths: &Paths,
    files: &[PathBuf],
    signers: &[ReleaseSigner],
    replace: bool,
    progress: &Progress,
) -> Result<Vec<PathBuf>> {
    if signers.is_empty() {
        bail!("choose at least one key to sign with");
    }
    let base = release_folder(files)?;
    let path = base.join(MANIFEST);
    let text = Manifest::create(&base, files, MANIFEST, progress)?.to_string();
    let old = match std::fs::read(&path) {
        Ok(old) => Some(old),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(error).with_context(|| format!("cannot read {}", path.display()));
        }
    };
    let is_current = old.as_deref() == Some(text.as_bytes());
    let targets: Vec<_> = signers
        .iter()
        .map(|signer| with_extension(&path, signer.extension))
        .collect();
    if !is_current && old.is_some() && !replace {
        bail!("{} already exists, for other files", path.display());
    }
    if !is_current && let Some(outdated) = signature_files(&path).find(|f| !targets.contains(f)) {
        bail!(
            "{} belongs to another list of files; delete it, or sign with that kind of key too",
            outdated.display()
        );
    }
    if let Some(target) = targets.iter().find(|target| !replace && target.exists()) {
        bail!("{} already exists", target.display());
    }
    // Everything that can fail comes before the first change.
    let signatures: Vec<_> = signers
        .iter()
        .map(|signer| (signer.sign)(text.as_bytes()))
        .collect::<Result<_>>()?;
    let mut written = Vec::new();
    let mut write = |path: PathBuf, text: &str| -> Result<()> {
        write_file(&path, replace, Access::Default, |output| {
            Ok(output.write_all(text.as_bytes())?)
        })?;
        written.push(path);
        Ok(())
    };
    if !is_current {
        write(path, &text)?;
    }
    for (target, signature) in targets.into_iter().zip(&signatures) {
        write(target, signature)?;
    }
    activity::record(paths, "Signed a release", &base.display().to_string());
    Ok(written)
}

/// The result of checking a release, with the worst news first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReleaseOutcome {
    /// A signature does not fit the list.
    InvalidSignature,
    /// Nobody signed the list.
    Unsigned,
    FilesChanged,
    FilesMissing,
    /// Files are there that the list does not mention.
    AdditionalFiles,
    /// Everything fits, but nobody confirmed whose key signed the list.
    Unconfirmed,
    /// Everything fits, but the key is not known here.
    UnknownKey,
    Valid,
}

impl ReleaseOutcome {
    const fn summary(self) -> &'static str {
        match self {
            Self::InvalidSignature => {
                "A signature of the list of files is wrong. Do not use these files."
            }
            Self::Unsigned => "The list of files is not signed, so anyone could have written it.",
            Self::FilesChanged => "Files were changed. Do not use them.",
            Self::FilesMissing => "Files are missing.",
            Self::AdditionalFiles => "There are files that nobody signed.",
            Self::Unconfirmed => {
                "The files fit the list, but nobody confirmed whose key signed it."
            }
            Self::UnknownKey => "The files fit the list, but the key that signed it is not known.",
            Self::Valid => "Genuine and complete.",
        }
    }
}

/// Everything that was found out about a release.
#[derive(Debug)]
pub struct ReleaseReport {
    pub outcome: ReleaseOutcome,
    pub signatures: Vec<Report>,
    pub files: Vec<Checked>,
}

impl ReleaseReport {
    /// The result in a sentence or two.
    pub fn summary(&self) -> &'static str {
        let is_missing = |file: &Checked| file.state == State::Missing;
        if self.outcome == ReleaseOutcome::Valid && self.files.iter().any(is_missing) {
            // The user accepted that.
            return "The files that are here are genuine. Others are missing.";
        }
        self.outcome.summary()
    }
}

/// What to accept in a release.
#[derive(Debug, Clone, Copy, Default)]
pub struct Tolerance {
    /// Files may be missing, as after downloading only some of them.
    pub missing: bool,
    /// Other files may be in the folder.
    pub additional: bool,
}

/// Checks a release: a folder, or the list of files in it.
pub fn verify_release(
    path: &Path,
    known: &KnownKeys,
    minisign: &MinisignKeys,
    tolerance: Tolerance,
    progress: &Progress,
) -> Result<ReleaseReport> {
    let list = if path.is_dir() {
        path.join(MANIFEST)
    } else {
        path.to_owned()
    };
    let base = release_folder(std::slice::from_ref(&list))?;
    let name = list.file_name().and_then(|name| name.to_str());
    let name = name.context("the list of files has an unusable name")?;
    let text = std::fs::read(&list).with_context(|| format!("cannot read {}", list.display()))?;
    let mut signatures = Vec::new();
    for file in signature_files(&list) {
        let cannot = || format!("cannot check {}", file.display());
        let signature = std::fs::read(&file).with_context(cannot)?;
        if minisign::is_signature(&signature) {
            let signature = String::from_utf8_lossy(&signature);
            let signature = Signature::parse(&signature).with_context(cannot)?;
            signatures.push(minisign.verify(&signature, || Ok(Cursor::new(&text)))?);
        } else {
            let reports = known.verify(&signature, FILE_NAMESPACE, || Ok(&text[..]));
            signatures.extend(reports.with_context(cannot)?);
        }
    }
    let text = std::str::from_utf8(&text).context("the list of files is not text")?;
    let files = Manifest::parse(text)
        .with_context(|| format!("cannot use {}", list.display()))?
        .check(&base, name, progress)?;
    let any = |state| files.iter().any(|file| file.state == state);
    let signed = overall(&signatures);
    let outcome = if signatures.is_empty() {
        ReleaseOutcome::Unsigned
    } else if signed == Outcome::Invalid {
        // Before all else that may be wrong.
        ReleaseOutcome::InvalidSignature
    } else if any(State::Changed) {
        ReleaseOutcome::FilesChanged
    } else if any(State::Missing) && !tolerance.missing || !any(State::Intact) {
        ReleaseOutcome::FilesMissing
    } else if any(State::Additional) && !tolerance.additional {
        ReleaseOutcome::AdditionalFiles
    } else {
        match signed {
            Outcome::Valid => ReleaseOutcome::Valid,
            Outcome::Unconfirmed => ReleaseOutcome::Unconfirmed,
            Outcome::UnknownKey => ReleaseOutcome::UnknownKey,
            Outcome::Invalid => ReleaseOutcome::InvalidSignature,
        }
    };
    Ok(ReleaseReport {
        outcome,
        signatures,
        files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_added_and_removed_again() {
        let file = Path::new("dir/report.pdf");
        assert_eq!(encrypted_name(file), Path::new("dir/report.pdf.age"));
        let encrypted = Path::new("dir/photos.tar.age");
        assert_eq!(
            decrypted_name(encrypted).as_deref(),
            Some(Path::new("dir/photos.tar"))
        );
        assert!(is_folder_name(encrypted));
        assert!(!is_folder_name(Path::new("dir/report.pdf.age")));
        assert_eq!(decrypted_name(file), None);
        let folder = tempfile::tempdir().unwrap();
        let name = encrypted_name(&folder.path().join("."));
        assert!(name.to_string_lossy().ends_with(".tar.age"), "{name:?}");
        assert_eq!(
            name.parent(),
            folder.path().canonicalize().unwrap().parent()
        );
    }
}
