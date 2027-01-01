//! Obtains passphrases without exposing them to other processes.

use crate::messages::read_secret_text;
use crate::prompt;
use anyhow::{Context, Result};
use clap::Args;
use secrecy::{ExposeSecret, SecretString};
use std::cell::OnceCell;
use std::fs::File;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

/// A passphrase is needed and cannot be asked for, or is not good enough. Each names
/// the option that helps.
#[derive(Debug, thiserror::Error)]
pub enum PassphraseError {
    #[error("a passphrase is needed, and nobody can be asked for it here; use {0}")]
    NoTerminal(&'static str),
    #[error("the passphrase is empty{0}")]
    Empty(&'static str),
    #[error("the passphrases do not match")]
    Mismatch,
    #[error("a PIN is needed, and nobody can be asked for it here; {0}")]
    NoPin(&'static str),
    #[error("the PINs do not match")]
    PinMismatch,
    #[error("the password is wrong")]
    Wrong,
}

/// The options of [`Source`].
const OPTIONS: &str = "--passphrase-file or --passphrase-fd";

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

/// Whether the user can type something that nobody else sees. The questions go to the
/// terminal itself, so the data can come from a pipe.
fn can_ask(batch: bool) -> bool {
    // Tests that run in the terminal of a developer must not wait for an answer.
    let is_test = cfg!(debug_assertions) && std::env::var_os("KEYMANAGER_NO_TERMINAL").is_some();
    !batch && (std::io::stdin().is_terminal() || (!is_test && prompt::has_terminal()))
}

/// Asks for a passphrase once. `option` is what a script has to use instead.
pub fn ask(text: &str, option: &'static str, batch: bool) -> Result<SecretString> {
    if !can_ask(batch) {
        return Err(PassphraseError::NoTerminal(option).into());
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
        self.given()?.map_or_else(|| ask(text, OPTIONS, batch), Ok)
    }

    /// The PIN of a card, which these options can hold too.
    pub fn pin(&self, text: &str, batch: bool) -> Result<SecretString> {
        let instead = "use --passphrase-file or --passphrase-fd";
        self.given()?
            .map_or_else(|| ask_pin(text, instead, batch), Ok)
    }

    /// A passphrase for a new key, typed twice. The command has to know the option
    /// `--no-passphrase`.
    pub fn new_one(&self, batch: bool) -> Result<SecretString> {
        self.new_with(NO_PASSPHRASE, batch)
    }

    /// A new passphrase for something that must have one.
    pub fn required(&self, batch: bool) -> Result<SecretString> {
        self.new_with("", batch)
    }

    fn new_with(&self, without: &'static str, batch: bool) -> Result<SecretString> {
        match self.given()? {
            Some(passphrase) => not_empty(passphrase, without),
            None => ask_twice(OPTIONS, without, batch),
        }
    }
}

/// The new passphrase of a key that exists.
#[derive(Debug, Args)]
pub struct New {
    /// Read the new passphrase from the first line of a file
    #[arg(long, value_name = "FILE", conflicts_with = "no_passphrase")]
    new_passphrase_file: Option<PathBuf>,

    /// Store the key without protection
    #[arg(long)]
    no_passphrase: bool,
}

impl New {
    pub fn read(&self, batch: bool) -> Result<Option<SecretString>> {
        if self.no_passphrase {
            return Ok(None);
        }
        match &self.new_passphrase_file {
            Some(file) => not_empty(read_file(file)?, NO_PASSPHRASE),
            None => ask_twice("--new-passphrase-file", NO_PASSPHRASE, batch),
        }
        .map(Some)
    }
}

/// What to do if a key shall have no passphrase.
const NO_PASSPHRASE: &str = "; use --no-passphrase for an unprotected key";

pub(super) fn not_empty(passphrase: SecretString, without: &'static str) -> Result<SecretString> {
    if passphrase.expose_secret().is_empty() {
        return Err(PassphraseError::Empty(without).into());
    }
    Ok(passphrase)
}

/// Asks for a new password twice. `option` is what a script has to use instead.
pub fn ask_new(option: &'static str, batch: bool) -> Result<SecretString> {
    ask_twice(option, "", batch)
}

fn ask_twice(option: &'static str, without: &'static str, batch: bool) -> Result<SecretString> {
    let first = not_empty(ask("New passphrase: ", option, batch)?, without)?;
    let second = ask("Repeat the passphrase: ", option, batch)?;
    if first.expose_secret() != second.expose_secret() {
        return Err(PassphraseError::Mismatch.into());
    }
    Ok(first)
}

/// Asks twice for the passphrase of a new key that need not have one. Asks again if the
/// two differ.
pub fn ask_optional(of: &str) -> Result<Option<SecretString>> {
    loop {
        let text = format!("Passphrase for {of} (empty for none): ");
        let first = SecretString::from(rpassword::prompt_password(text)?);
        if first.expose_secret().is_empty() {
            return Ok(None);
        }
        let second = SecretString::from(rpassword::prompt_password("Repeat the passphrase: ")?);
        if first.expose_secret() == second.expose_secret() {
            return Ok(Some(first));
        }
        crate::messages::ask("The passphrases do not match. Try again.\n");
    }
}

/// Asks for the PIN of a card. `instead` is what a script has to do.
pub fn ask_pin(text: &str, instead: &'static str, batch: bool) -> Result<SecretString> {
    if !can_ask(batch) {
        return Err(PassphraseError::NoPin(instead).into());
    }
    Ok(SecretString::from(rpassword::prompt_password(text)?))
}

/// Asks for a new PIN twice.
pub fn ask_new_pin(batch: bool) -> Result<SecretString> {
    let instead = "use --new-pin-file";
    let first = ask_pin("New PIN: ", instead, batch)?;
    let second = ask_pin("Repeat the new PIN: ", instead, batch)?;
    if first.expose_secret() != second.expose_secret() {
        return Err(PassphraseError::PinMismatch.into());
    }
    Ok(first)
}
