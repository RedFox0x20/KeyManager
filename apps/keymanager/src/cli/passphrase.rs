//! Obtains passphrases without exposing them to other processes.

use crate::messages::read_secret_text;
use anyhow::{Context, Result};
use clap::Args;
use secrecy::{ExposeSecret, SecretString};
use std::cell::OnceCell;
use std::fs::File;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

/// A passphrase is needed and cannot be asked for.
#[derive(Debug, thiserror::Error)]
pub enum PassphraseError {
    #[error(
        "a passphrase is needed; use --passphrase-file or --passphrase-fd when no terminal is available"
    )]
    NoTerminal,
    #[error("the passphrase is empty; use --no-passphrase for an unprotected key")]
    Empty,
    #[error("the passphrases do not match")]
    Mismatch,
    #[error("a PIN is needed; name a file that holds it when no terminal is available")]
    NoPin,
    #[error("the PINs do not match")]
    PinMismatch,
    #[error("the password is wrong")]
    Wrong,
}

/// Where a passphrase comes from. It is never an argument itself, because
/// other users of the system can see the arguments of a process.
#[derive(Debug, Args)]
pub struct Source {
    /// Read the passphrase from the first line of a file
    #[arg(long, value_name = "FILE", conflicts_with = "passphrase_fd")]
    passphrase_file: Option<PathBuf>,

    /// Read the passphrase from an open file descriptor
    // Known on every system, because other options refer to it.
    #[arg(long, value_name = "NUMBER", hide = cfg!(not(unix)))]
    passphrase_fd: Option<u32>,

    /// What was read. A pipe has it only once.
    #[arg(skip)]
    read: OnceCell<SecretString>,
}

fn first_line(file: std::io::Result<File>) -> std::io::Result<SecretString> {
    let text = file.and_then(read_secret_text)?;
    Ok(SecretString::from(text.lines().next().unwrap_or_default()))
}

/// First line of a file or pipe.
pub fn read_file(path: &Path) -> Result<SecretString> {
    first_line(File::open(path))
        .with_context(|| format!("cannot read the passphrase from {}", path.display()))
}

#[cfg(unix)]
fn read_descriptor(number: u32) -> Result<SecretString> {
    first_line(km_platform::descriptor::reader(number))
        .with_context(|| format!("cannot read the passphrase from the file descriptor {number}"))
}

#[cfg(not(unix))]
fn read_descriptor(_: u32) -> Result<SecretString> {
    anyhow::bail!("this system has no --passphrase-fd; use --passphrase-file")
}

/// Asks for a passphrase once.
pub fn ask(text: &str, batch: bool) -> Result<SecretString> {
    if batch || !std::io::stdin().is_terminal() {
        return Err(PassphraseError::NoTerminal.into());
    }
    Ok(SecretString::from(rpassword::prompt_password(text)?))
}

impl Source {
    /// Whether the user said where the passphrase is.
    pub const fn is_named(&self) -> bool {
        self.passphrase_file.is_some() || self.passphrase_fd.is_some()
    }

    /// The passphrase, unless it has to be asked for.
    pub fn given(&self) -> Result<Option<SecretString>> {
        if let Some(passphrase) = self.read.get() {
            return Ok(Some(passphrase.clone()));
        }
        let passphrase = match (&self.passphrase_file, self.passphrase_fd) {
            (Some(path), _) => read_file(path)?,
            (None, Some(fd)) => read_descriptor(fd)?,
            (None, None) => return Ok(None),
        };
        Ok(Some(self.read.get_or_init(|| passphrase).clone()))
    }

    /// The passphrase of an existing key.
    pub fn existing(&self, text: &str, batch: bool) -> Result<SecretString> {
        self.given()?.map_or_else(|| ask(text, batch), Ok)
    }

    /// A passphrase for a new key, typed twice.
    pub fn new_one(&self, batch: bool) -> Result<SecretString> {
        let passphrase = if let Some(passphrase) = self.given()? {
            passphrase
        } else {
            ask_new(batch)?
        };
        if passphrase.expose_secret().is_empty() {
            return Err(PassphraseError::Empty.into());
        }
        Ok(passphrase)
    }
}

/// Asks for a new passphrase twice.
pub fn ask_new(batch: bool) -> Result<SecretString> {
    let first = ask("New passphrase: ", batch)?;
    if first.expose_secret().is_empty() {
        return Err(PassphraseError::Empty.into());
    }
    let second = ask("Repeat the passphrase: ", batch)?;
    if first.expose_secret() != second.expose_secret() {
        return Err(PassphraseError::Mismatch.into());
    }
    Ok(first)
}

/// Asks for the PIN of a card.
pub fn ask_pin(text: &str, batch: bool) -> Result<SecretString> {
    if batch || !std::io::stdin().is_terminal() {
        return Err(PassphraseError::NoPin.into());
    }
    ask(text, batch)
}

/// Asks for a new PIN twice.
pub fn ask_new_pin(batch: bool) -> Result<SecretString> {
    let first = ask_pin("New PIN: ", batch)?;
    let second = ask_pin("Repeat the new PIN: ", batch)?;
    if first.expose_secret() != second.expose_secret() {
        return Err(PassphraseError::PinMismatch.into());
    }
    Ok(first)
}
