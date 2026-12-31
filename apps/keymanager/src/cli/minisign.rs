//! `keymanager minisign`: keys and signatures in the format of minisign.

use super::message::{Target, is_stream, open, print_verified};
use super::passphrase::{self, Source};
use super::{Context, Demand, Exit};
use crate::activity;
use crate::files::{MinisignKeys, minisign_keys, private_state};
use crate::messages::{read_secret_text, with_extension};
use anyhow::{Context as _, Result, bail};
use clap::{Args, Subcommand};
use km_files::PrivatePart;
use km_files::minisign::{Algorithm, Entry, Keys, PublicKey, Signature, is_protected};
use km_platform::fs::Access;
use secrecy::SecretString;
use serde::Serialize;
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::PathBuf;

/// The default kind of key, Ed25519, is not post-quantum. SLH-DSA is, but
/// minisign 0.12 and older cannot read it.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// List your keys, and those of other people
    List,
    /// Create a key
    Generate {
        /// Name of the key
        name: String,
        /// `ed25519`, or `slh-dsa-128s`, which is post-quantum but cannot be read
        /// by minisign 0.12 and older
        #[arg(long, value_parser = algorithm, default_value = Algorithm::Ed25519.id())]
        algorithm: Algorithm,
        #[command(flatten)]
        source: Source,
        /// Store the key without protection
        #[arg(long, conflicts_with_all = ["passphrase_file", "passphrase_fd"])]
        no_passphrase: bool,
    },
    /// Store a key from a file: a private one, or the public one of someone else
    Import {
        /// Name for the key
        name: String,
        /// The file, or `-` for standard input
        file: PathBuf,
        /// Passphrase of the private key
        #[command(flatten)]
        source: Source,
        /// Accept a private key that has no passphrase
        #[arg(long, conflicts_with_all = ["passphrase_file", "passphrase_fd"])]
        no_passphrase: bool,
    },
    /// Print the public key, which others need to check your signatures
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
    /// Sign a file
    Sign(Sign),
    /// Check a signature
    Verify(Verify),
}

fn algorithm(name: &str) -> Result<Algorithm, String> {
    let ids = Algorithm::ALL.iter().map(|a| a.id());
    let found = Algorithm::ALL.iter().find(|a| a.id() == name);
    found
        .copied()
        .ok_or_else(|| format!("expected one of: {}", ids.collect::<Vec<_>>().join(", ")))
}

#[derive(Debug, Args)]
pub struct Sign {
    /// The file, or `-` for standard input
    file: PathBuf,
    /// Key to sign with. Default: the only one you have
    #[arg(long, value_name = "NAME")]
    key: Option<String>,
    /// Text that is signed too and shown when checking. Default: the time and
    /// the name of the file
    #[arg(long, value_name = "TEXT")]
    comment: Option<String>,
    #[command(flatten)]
    target: Target,
    #[command(flatten)]
    source: Source,
}

#[derive(Debug, Args)]
pub struct Verify {
    /// The signature
    signature: PathBuf,
    /// The signed file, or `-` for standard input. Default: the name of the
    /// signature without its extension
    file: Option<PathBuf>,
    /// Accept only this stored key
    #[arg(long, value_name = "NAME")]
    key: Option<String>,
    /// Accept only this public key, written in one line
    #[arg(long, value_name = "KEY", conflicts_with = "key")]
    public_key: Option<String>,
    #[command(flatten)]
    demand: Demand,
}

#[derive(Serialize)]
struct Row<'a> {
    name: &'a str,
    id: String,
    algorithm: &'static str,
    strength: &'static str,
    public_key: String,
    private_key: &'static str,
}

impl<'a> From<&'a Entry> for Row<'a> {
    fn from(entry: &'a Entry) -> Self {
        Self {
            name: &entry.name,
            id: entry.key.id(),
            algorithm: entry.key.algorithm().id(),
            strength: entry.key.algorithm().strength().id(),
            public_key: entry.key.line(),
            private_key: private_state(entry.private),
        }
    }
}

fn line(entry: &Entry) -> String {
    format!(
        "{:<20} {:<16} {:<13} {}\n",
        entry.name,
        entry.key.id(),
        entry.key.algorithm().strength().label(),
        private_state(entry.private)
    )
}

pub fn run(command: &Command, cx: &Context) -> Result<Exit> {
    let keys = minisign_keys(&cx.paths);
    let show = |key: &Entry| {
        cx.out
            .print(Row::from(key), &format!("{}\n", key.key.line()))
    };
    match command {
        Command::List => {
            let list = keys.list()?;
            let rows: Vec<_> = list.iter().map(Row::from).collect();
            let text: String = list.iter().map(line).collect();
            cx.out.print(&rows, &text)?;
        }
        Command::Generate {
            name,
            algorithm,
            source,
            no_passphrase,
        } => {
            // Checked before asking for a passphrase twice.
            keys.check_free(name)?;
            let secret = if *no_passphrase {
                None
            } else {
                Some(source.new_one(cx.batch)?)
            };
            let key = keys.generate(name, *algorithm, secret.as_ref())?;
            activity::record(&cx.paths, "Created a minisign key", name);
            cx.message(algorithm.note());
            show(&key)?;
        }
        Command::Import {
            name,
            file,
            source,
            no_passphrase,
        } => {
            keys.check_free(name)?;
            let text = read_secret_text(open(file)?)
                .with_context(|| format!("cannot read {}", file.display()))?;
            let secret = if is_protected(&text) {
                Some(source.existing("Passphrase of the key: ", cx.batch)?)
            } else {
                None
            };
            if km_files::minisign::is_private(&text) && secret.is_none() && !no_passphrase {
                bail!(
                    "this private key has no passphrase; add one with `minisign -C`, or use \
                     --no-passphrase"
                );
            }
            let key = keys.import(name, &text, secret.as_ref())?;
            activity::record(&cx.paths, "Imported a minisign key", name);
            show(&key)?;
        }
        Command::Export { name, secret } => {
            if *secret {
                let text = keys.export_private(name)?;
                cx.out.text(&text)?;
                activity::record(&cx.paths, "Exported a private minisign key", name);
            } else {
                let text = keys.get(name)?.key.text();
                cx.out.text(&text)?;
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
            if !keys.private_path(name)?.exists() {
                keys.get(name)?;
            }
            cx.confirm(&format!("Delete the minisign key {name} permanently?"))?;
            keys.delete(name)?;
            activity::record(&cx.paths, "Deleted a minisign key", name);
            cx.message(&format!("Deleted {name}."));
        }
        Command::Sign(args) => sign(args, &keys, cx)?,
        Command::Verify(args) => return verify(args, &keys, cx),
    }
    Ok(Exit::Success)
}

/// The key to sign with: the one asked for, or the only one there is.
pub fn signing_key(keys: &Keys, name: Option<&str>) -> Result<Entry> {
    if let Some(name) = name {
        return Ok(keys.get(name)?);
    }
    let own = keys.list()?.into_iter();
    let mut own = own.filter(|key| key.private != PrivatePart::Missing);
    match (own.next(), own.next()) {
        (Some(key), None) => Ok(key),
        (None, _) => bail!("there is no key; create one with `keymanager minisign generate`"),
        (Some(_), Some(_)) => bail!("you have several keys; choose one with --key"),
    }
}

fn sign(args: &Sign, keys: &Keys, cx: &Context) -> Result<()> {
    let entry = signing_key(keys, args.key.as_deref())?;
    // Checked before slow work.
    let suffix = entry.key.algorithm().extension();
    let usual = with_extension(&args.file, suffix);
    let target = args.target.file(&args.file, Some(usual), cx)?;
    let passphrase: Option<SecretString> = match entry.private {
        PrivatePart::Encrypted => {
            let text = format!("Passphrase of {}: ", entry.name);
            Some(args.source.existing(&text, cx.batch)?)
        }
        _ => None,
    };
    let key = keys.load(&entry.name, passphrase.as_ref())?;
    let name = args.file.file_name().filter(|_| !is_stream(&args.file));
    let name = name.map(|name| name.to_string_lossy());
    let signature = key.sign(open(&args.file)?, name.as_deref(), args.comment.as_deref())?;
    let file = target.as_deref();
    args.target.write(file, Access::Default, cx, |output| {
        Ok(output.write_all(signature.as_bytes())?)
    })?;
    activity::record(
        &cx.paths,
        "Signed with minisign",
        &args.file.display().to_string(),
    );
    file.map_or(Ok(()), |file| cx.out.file(file))
}

fn verify(args: &Verify, keys: &Keys, cx: &Context) -> Result<Exit> {
    let known = match (&args.key, &args.public_key) {
        (Some(name), _) => MinisignKeys::only(name, keys.get(name)?.key),
        (_, Some(line)) => {
            let key = PublicKey::parse(line)?;
            MinisignKeys::only(key.id(), key)
        }
        _ => MinisignKeys::load(&cx.paths)?,
    };
    let mut text = String::new();
    let cannot = || format!("cannot read {}", args.signature.display());
    open(&args.signature)?
        .read_to_string(&mut text)
        .with_context(cannot)?;
    let signature = Signature::parse(&text)?;
    let file = match &args.file {
        Some(file) => file.clone(),
        None if args.signature.extension().is_some_and(|e| {
            e.eq_ignore_ascii_case("minisig") || e.eq_ignore_ascii_case("minisig2")
        }) =>
        {
            args.signature.with_extension("")
        }
        None => bail!("name the signed file after the signature"),
    };
    let report = if is_stream(&file) {
        if is_stream(&args.signature) {
            bail!("only one of the two files can come from standard input");
        }
        let mut data = Vec::new();
        open(&file)?.read_to_end(&mut data)?;
        known.verify(&signature, || Ok(Cursor::new(&data)))?
    } else {
        known
            .verify(&signature, || File::open(&file))
            .with_context(|| format!("cannot check {}", file.display()))?
    };
    print_verified(report.outcome, std::slice::from_ref(&report), None, cx)?;
    Ok(args.demand.exit(report.outcome, cx))
}
