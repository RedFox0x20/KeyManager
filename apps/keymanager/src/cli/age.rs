//! `keymanager age`: keys, files and folders in the format of age.

use super::message::{Target, is_stream, open};
use super::passphrase::{self, Source};
use super::{Context, Exit};
use crate::activity;
use crate::contacts::{Advice, open_book};
use crate::files::{
    age_keys, decrypted_name, encrypt_path, encrypted_name, is_folder_name, private_state, unpack,
};
use crate::messages::read_secret_text;
use anyhow::{Context as _, Result, bail};
use clap::{Args, Subcommand};
use km_files::PrivatePart;
use km_files::age::{Algorithm, Audience, Opener, Recipient, Sealed, encrypt};
use km_files::identities::{Entry, Identities, is_private, is_protected};
use km_files::progress::Progress;
use km_platform::fs::Access;
use secrecy::SecretString;
use serde::Serialize;
use std::io::{self, IsTerminal, Read};
use std::path::{Path, PathBuf};

#[derive(Debug, Subcommand)]
pub enum Command {
    /// List your keys, and those of other people
    List,
    /// Create a key, post-quantum by default
    Generate(Generate),
    /// Store a key from a file: a private one, or the public one of someone else
    Import(Import),
    /// Print the public key, which others need to encrypt for you
    Export {
        name: String,
        /// Print the private key, still protected by its passphrase
        #[arg(long)]
        secret: bool,
    },
    /// Change, add or remove the passphrase of a private key
    Passwd {
        name: String,
        /// Current passphrase
        #[command(flatten)]
        source: Source,
        #[command(flatten)]
        new: passphrase::New,
    },
    /// Delete a key
    Delete { name: String },
    /// Encrypt a file or a folder for people, or with a password
    Encrypt(Encrypt),
    /// Decrypt a file or a folder
    Decrypt(Decrypt),
}

fn algorithm(name: &str) -> Result<Algorithm, String> {
    let ids = Algorithm::ALL.iter().map(|a| a.id());
    let found = Algorithm::ALL.iter().find(|a| a.id() == name);
    found
        .copied()
        .ok_or_else(|| format!("expected one of: {}", ids.collect::<Vec<_>>().join(", ")))
}

#[derive(Debug, Args)]
pub struct Generate {
    /// Name of the key
    name: String,
    /// `mlkem768-x25519`, or `x25519` for older software
    #[arg(long, value_parser = algorithm, default_value = Algorithm::Hybrid.id())]
    algorithm: Algorithm,
    #[command(flatten)]
    source: Source,
    /// Store the key without protection
    #[arg(long, conflicts_with_all = ["passphrase_file", "passphrase_fd"])]
    no_passphrase: bool,
}

#[derive(Debug, Args)]
pub struct Import {
    /// Name for the key
    name: String,
    /// The file, or `-` for standard input
    file: PathBuf,
    /// Passphrase that opens a private key, or will protect it
    #[command(flatten)]
    source: Source,
    /// Store a private key without protection. One that has a passphrase keeps it
    #[arg(long, conflicts_with_all = ["passphrase_file", "passphrase_fd"])]
    no_passphrase: bool,
}

#[derive(Debug, Args)]
pub struct Encrypt {
    /// The file or folder, or `-` for standard input
    file: PathBuf,
    /// Someone who can open the result: a stored name or an `age1…` key; can
    /// be repeated
    #[arg(short, long = "recipient", value_name = "KEY")]
    recipients: Vec<String>,
    /// File with one `age1…` key per line; can be repeated
    #[arg(short = 'R', long, value_name = "FILE")]
    recipients_file: Vec<PathBuf>,
    /// Ask for a password that opens the result, instead of keys
    #[arg(long, conflicts_with_all = ["password_file", "recipients", "recipients_file"])]
    password: bool,
    /// Read such a password from the first line of a file
    #[arg(long, value_name = "FILE", conflicts_with_all = ["recipients", "recipients_file"])]
    password_file: Option<PathBuf>,
    /// Produce text instead of binary data
    #[arg(long)]
    armor: bool,
    #[command(flatten)]
    target: Target,
}

#[derive(Debug, Args)]
pub struct Decrypt {
    /// The file, or `-` for standard input
    file: PathBuf,
    /// Use this key instead of trying each of yours
    #[arg(long, value_name = "NAME")]
    key: Option<String>,
    /// Read the password of the file from the first line of a file
    #[arg(long, value_name = "FILE", conflicts_with = "key")]
    password_file: Option<PathBuf>,
    /// Unpack an encrypted folder. `--output` names the folder to put it in,
    /// and `--force` replaces files there
    #[arg(long)]
    unpack: bool,
    #[command(flatten)]
    target: Target,
    /// Passphrase of the key
    #[command(flatten)]
    source: Source,
}

#[derive(Serialize)]
struct Row<'a> {
    name: &'a str,
    algorithm: &'static str,
    strength: &'static str,
    public_key: String,
    private_key: &'static str,
}

impl<'a> From<&'a Entry> for Row<'a> {
    fn from(entry: &'a Entry) -> Self {
        Self {
            name: &entry.name,
            algorithm: entry.algorithm().id(),
            strength: entry.algorithm().strength().id(),
            public_key: entry.recipient.to_string(),
            private_key: private_state(entry.private),
        }
    }
}

fn line(entry: &Entry) -> String {
    format!(
        "{:<20} {:<16} {:<10} {}\n",
        entry.name,
        entry.algorithm().id(),
        entry.algorithm().strength().label(),
        private_state(entry.private)
    )
}

pub fn run(command: &Command, cx: &Context) -> Result<Exit> {
    let keys = age_keys(&cx.paths);
    match command {
        Command::List => {
            let list = keys.list()?;
            let rows: Vec<_> = list.iter().map(Row::from).collect();
            let text: String = list.iter().map(line).collect();
            cx.out.print(&rows, &text)?;
        }
        Command::Generate(args) => {
            // Checked before asking for a passphrase twice.
            keys.check_free(&args.name)?;
            let secret = if args.no_passphrase {
                None
            } else {
                Some(args.source.new_one(cx.batch)?)
            };
            let key = keys.generate(&args.name, args.algorithm, secret.as_ref())?;
            activity::record(&cx.paths, "Created an age key", &key.name);
            show(&key, cx)?;
        }
        Command::Import(args) => {
            let key = import(args, &keys, cx)?;
            activity::record(&cx.paths, "Imported an age key", &key.name);
            show(&key, cx)?;
        }
        Command::Export { name, secret } => {
            if *secret {
                let text = keys.export_private(name)?;
                cx.out.text(&text)?;
                activity::record(&cx.paths, "Exported a private age key", name);
            } else {
                let text = keys.get(name)?.recipient.to_string();
                cx.out.text(&format!("{text}\n"))?;
            }
        }
        Command::Passwd { name, source, new } => {
            let old = match keys.get(name)?.private {
                PrivatePart::Missing => bail!("only the public part of {name} is here"),
                PrivatePart::Encrypted => {
                    let question = format!("Current passphrase of {name}: ");
                    Some(source.existing(&question, cx.batch)?)
                }
                PrivatePart::Unencrypted => None,
            };
            let new = new.read(cx.batch)?;
            keys.change_passphrase(name, old.as_ref(), new.as_ref())?;
            activity::record(&cx.paths, "Changed a passphrase", name);
            cx.message(&match new {
                Some(_) => format!("Changed the passphrase of {name}."),
                None => format!("The private key of {name} has no passphrase now."),
            });
        }
        Command::Delete { name } => {
            // Also if its public file is lost.
            let loss = if keys.private_path(name)?.exists() {
                " Files encrypted for it can then not be opened any more."
            } else {
                keys.get(name)?;
                ""
            };
            cx.confirm(&format!("Delete the age key {name} permanently?{loss}"))?;
            keys.delete(name)?;
            activity::record(&cx.paths, "Deleted an age key", name);
            cx.message(&format!("Deleted {name}."));
        }
        Command::Encrypt(args) => encrypt_file(args, &keys, cx)?,
        Command::Decrypt(args) => decrypt_file(args, &keys, cx)?,
    }
    Ok(Exit::Success)
}

/// Prints the public key, or everything as JSON.
fn show(key: &Entry, cx: &Context) -> Result<()> {
    cx.out
        .print(Row::from(key), &format!("{}\n", key.recipient))
}

fn import(args: &Import, keys: &Identities, cx: &Context) -> Result<Entry> {
    keys.check_free(&args.name)?;
    let text = read_secret_text(open(&args.file)?)
        .with_context(|| format!("cannot read {}", args.file.display()))?;
    let secret = if is_protected(&text) {
        Some(args.source.existing("Passphrase of the key: ", cx.batch)?)
    } else if is_private(&text) && !args.no_passphrase {
        Some(args.source.new_one(cx.batch)?)
    } else {
        None
    };
    Ok(keys.import(&args.name, &text, secret.as_ref())?)
}

fn audience(args: &Encrypt, keys: &Identities, cx: &Context) -> Result<Audience> {
    if let Some(file) = &args.password_file {
        return Ok(Audience::Password(passphrase::read_file(file)?));
    }
    if args.password {
        return Ok(Audience::Password(passphrase::ask_new(
            "--password-file",
            cx.batch,
        )?));
    }
    let mut recipients = Vec::new();
    for key in &args.recipients {
        // Whoever types a whole key has it from somewhere else.
        if let Ok(stored) = keys.get(key)
            && let Some(note) = Advice::for_age(&open_book(&cx.paths)?, &stored).note()?
        {
            cx.message(&format!("note: {note}"));
        }
        recipients.push(keys.recipient(key)?);
    }
    for file in &args.recipients_file {
        let cannot = || format!("cannot use {}", file.display());
        let text = std::fs::read_to_string(file).with_context(cannot)?;
        recipients.extend(Recipient::parse_all(&text).with_context(cannot)?);
    }
    if recipients.is_empty() {
        return Err(km_files::Error::NoRecipient.into());
    }
    Ok(Audience::Recipients(recipients))
}

fn encrypt_file(args: &Encrypt, keys: &Identities, cx: &Context) -> Result<()> {
    let usual = encrypted_name(&args.file);
    let target = args.target.file(&args.file, Some(usual), cx)?;
    let file = target.as_deref();
    let audience = audience(args, keys, cx)?;
    if !audience.is_quantum_safe() {
        cx.message(
            "warning: Not post-quantum, because the recipients have X25519 keys. Someone who \
             records this file now could read it with a future quantum computer.",
        );
    }
    // Binary data would garble a terminal.
    let armor = args.armor || (file.is_none() && io::stdout().is_terminal());
    args.target.write(file, Access::Default, cx, |mut output| {
        if is_stream(&args.file) {
            return Ok(encrypt(&audience, armor, open(&args.file)?, &mut output)?);
        }
        let progress = Progress::default();
        cx.wait_with("Encrypting", &progress, || {
            encrypt_path(&args.file, &audience, armor, output, &progress)
        })
    })?;
    record(&cx.paths, "Encrypted with age", &args.file);
    file.map_or(Ok(()), |file| cx.out.file(file))
}

fn record(paths: &km_platform::paths::Paths, action: &str, file: &Path) {
    activity::record(paths, action, &file.display().to_string());
}

/// Finds the key that opens the file, or asks for its password.
fn find_opener(
    args: &Decrypt,
    sealed: &Sealed<impl Read>,
    keys: &Identities,
    cx: &Context,
) -> Result<Opener> {
    if sealed.needs_password() {
        if args.key.is_some() {
            bail!("this file opens with a password, not with a key");
        }
        let password = match &args.password_file {
            Some(file) => passphrase::read_file(file)?,
            None => args.source.existing("Password of the file: ", cx.batch)?,
        };
        return Ok(Opener::Password(password));
    }
    if args.password_file.is_some() {
        bail!("this file opens with a key, not with a password");
    }
    let mut candidates = match &args.key {
        Some(name) => vec![keys.get(name)?],
        None => keys.list()?,
    };
    candidates.retain(|key| key.private != PrivatePart::Missing && sealed.accepts(key.algorithm()));
    // Those that need no question come first.
    candidates.sort_by_key(|key| key.private == PrivatePart::Encrypted);
    // A pipe can be read only once.
    let given = args.source.given()?;
    let mut wrong = None;
    for key in &candidates {
        let passphrase: Option<SecretString> = match (&given, key.private) {
            (_, PrivatePart::Unencrypted) => None,
            (Some(given), _) => Some(given.clone()),
            (None, _) => {
                let text = format!("Passphrase of {}: ", key.name);
                Some(args.source.existing(&text, cx.batch)?)
            }
        };
        match keys.load(&key.name, passphrase.as_ref()) {
            Ok(identity) if sealed.opens_with(&identity)? => {
                return Ok(Opener::Identity(identity));
            }
            Ok(_) => {}
            Err(error) if error.is_passphrase() && candidates.len() > 1 => {
                if given.is_none() {
                    cx.message(&format!("Wrong passphrase; skipping {}.", key.name));
                }
                wrong = Some(error);
            }
            Err(error) => return Err(error.into()),
        }
    }
    match wrong {
        Some(error) => Err(error.into()),
        None => bail!("you do not have a key that opens this file"),
    }
}

fn decrypt_file(args: &Decrypt, keys: &Identities, cx: &Context) -> Result<()> {
    if args.unpack {
        return unpack_file(args, keys, cx);
    }
    let usual = decrypted_name(&args.file);
    let target = args.target.file(&args.file, usual, cx)?;
    let file = target.as_deref();
    let sealed = Sealed::read(open(&args.file)?)?;
    let opener = find_opener(args, &sealed, keys, cx)?;
    args.target
        .write_contents(file, Access::Private, cx, |mut output| {
            Ok(sealed.open(&opener, &mut output)?)
        })?;
    record(&cx.paths, "Decrypted with age", &args.file);
    if is_folder_name(&args.file) {
        cx.message("This is a folder in one file. Use --unpack to get its contents.");
    }
    file.map_or(Ok(()), |file| cx.out.file(file))
}

fn unpack_file(args: &Decrypt, keys: &Identities, cx: &Context) -> Result<()> {
    let folder = match (&args.target.output, args.file.parent()) {
        (Some(folder), _) if is_stream(folder) => bail!("a folder cannot go to standard output"),
        (Some(folder), _) => folder.clone(),
        (None, Some(parent)) if !parent.as_os_str().is_empty() => parent.to_owned(),
        (None, _) => PathBuf::from("."),
    };
    if !folder.is_dir() {
        bail!("{} is not a folder; create it first", folder.display());
    }
    let sealed = Sealed::read(open(&args.file)?)?;
    let opener = find_opener(args, &sealed, keys, cx)?;
    let created = unpack(sealed, &opener, &folder, args.target.force)?;
    record(&cx.paths, "Decrypted with age", &args.file);
    cx.out.files(&created)
}
