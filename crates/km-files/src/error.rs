//! What can go wrong.

use km_platform::fs::WriteError;
use std::io;
use std::path::{Path, PathBuf};

/// An operation on keys, files, folders or releases failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The name cannot be used for a file.
    #[error("`{0}` is not a usable name; use letters, digits and . _ - only")]
    InvalidName(String),
    /// Nothing has this name.
    #[error("there is no key named `{0}`")]
    NotFound(String),
    /// The name is taken.
    #[error("there is already a key named `{0}`")]
    Exists(String),
    /// Only the public part is here.
    #[error("`{0}` is the public key of someone else, without its private key")]
    NoPrivateKey(String),
    /// The file with the public part was lost.
    #[error("the file with the public key of `{0}` is missing")]
    NoPublicKey(String),
    /// An empty passphrase would leave the key unprotected by accident.
    #[error("the passphrase is empty")]
    EmptyPassphrase,
    /// The key or file is encrypted and no passphrase was given.
    #[error("a passphrase is needed")]
    PassphraseNeeded,
    /// The passphrase does not match.
    #[error("the passphrase is wrong")]
    WrongPassphrase,

    /// The text is no key of the expected kind.
    #[error("this is not {0}")]
    Unrecognized(&'static str),
    /// A key is written wrongly.
    #[error("`{key}` cannot be used: {reason}")]
    InvalidRecipient {
        /// The beginning of the key.
        key: String,
        /// What is wrong with it.
        reason: &'static str,
    },
    /// An identity file with several keys has no single public key.
    #[error("the file must contain exactly one key, but has {0}")]
    SeveralKeys(usize),
    /// Nobody could open the result.
    #[error("choose at least one recipient or a password")]
    NoRecipient,
    /// The specification of age forbids this.
    #[error(
        "a file cannot have both post-quantum and classical recipients, because the weakest key \
         decides how safe it is; encrypt it separately for {}",
        .0.join(", ")
    )]
    MixedRecipients(
        /// The classical recipients.
        Vec<String>,
    ),
    /// None of the given keys fits.
    #[error("none of the keys opens this file")]
    NoMatchingKey,
    /// Opening would take unreasonably long.
    #[error("the file demands too much work to check a password, so it was not opened")]
    ExcessiveWork,
    /// The contents were changed or cut off.
    #[error("the file is damaged, incomplete or was changed")]
    Damaged,

    /// A folder contains something that cannot be packed, or an archive
    /// something that must not be unpacked.
    #[error("{path}: {reason}")]
    Unsafe {
        /// Name of the entry.
        path: String,
        /// Why it is refused.
        reason: &'static str,
    },
    /// The archive cannot be read.
    #[error("the file does not contain a folder that can be unpacked: {0}")]
    Archive(io::Error),

    /// The list of files is not understood.
    #[error("line {line} of the list of files is wrong: {reason}")]
    Manifest {
        /// Number of the line, counted from 1.
        line: usize,
        /// What is wrong with it.
        reason: &'static str,
    },
    /// A release needs files.
    #[error("there are no files to sign")]
    NoFiles,
    /// The list can only name files below its own folder.
    #[error("{} is not inside {}", .file.display(), .base.display())]
    Outside {
        /// The file.
        file: PathBuf,
        /// The folder of the release.
        base: PathBuf,
    },
    /// The signature cannot be made or read.
    #[error("{0}")]
    Minisign(String),

    /// A file could not be written.
    #[error(transparent)]
    Write(#[from] WriteError),
    /// A file could not be read, written or removed.
    #[error("cannot access {path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
    /// The input could not be read.
    #[error("cannot read the data: {0}")]
    Input(io::Error),
    /// The output could not be written.
    #[error("cannot write the result: {0}")]
    Output(io::Error),
}

impl Error {
    /// Whether another passphrase could help.
    #[must_use]
    pub const fn is_passphrase(&self) -> bool {
        matches!(
            self,
            Self::EmptyPassphrase | Self::PassphraseNeeded | Self::WrongPassphrase
        )
    }
}

/// Adds the path to an error of the system.
pub fn at(path: &Path) -> impl FnOnce(io::Error) -> Error {
    let path = path.to_owned();
    move |source| Error::Io { path, source }
}
