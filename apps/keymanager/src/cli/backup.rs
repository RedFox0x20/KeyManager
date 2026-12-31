//! `keymanager backup`: encrypted backups, shares of a passphrase, and paper.

use super::message::open;
use super::output::lines;
use super::passphrase::Source;
use super::{Context, Exit};
use crate::backups::{
    self, PAPER_HINT, PaperKey, Parts, Target, combine_text, passphrase_page, print_key,
    refuse_same, share_pages, share_text, write_paper,
};
use crate::dates;
use crate::messages::{printable, read_secret_text};
use crate::own::SSH_HINT;
use anyhow::{Context as _, Result, anyhow, bail};
use clap::{ArgGroup, Args, Subcommand};
use km_backup::archive::{Backup, BackupError, Entry, Places, Skipped, State, default_name};
use km_backup::shares::{Share, ShareError, combine, split};
use km_backup::{RECOVERY_TEXT, paper, passphrase};
use secrecy::{ExposeSecret, SecretString};
use serde::{Serialize, Serializer};
use std::fmt::Write as _;
use std::io::{BufRead, Write as _};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Encrypt all SSH keys, OpenPGP keys, certificates and settings into one file
    Create(Create),
    /// List the contents of a backup
    Inspect {
        file: PathBuf,
        #[command(flatten)]
        unlock: Unlock,
    },
    /// Decrypt a backup completely and compare it with this computer. Writes nothing
    Test {
        file: PathBuf,
        #[command(flatten)]
        unlock: Unlock,
    },
    /// Get files back from a backup
    Restore(Restore),
    /// Create a random passphrase that is easy to write down
    Passphrase,
    /// Split a passphrase into shares, of which some are enough
    Split {
        /// For example 3/5: any 3 of 5 shares are enough
        parts: Parts,
        /// Write a page to print for each share into this HTML file
        #[arg(long, value_name = "FILE")]
        paper: Option<PathBuf>,
        /// Replace the file if it exists
        #[arg(long, requires = "paper")]
        force: bool,
        #[command(flatten)]
        source: Source,
    },
    /// Get a passphrase back from its shares
    Combine {
        /// Text files with one or more shares. Without any, you can type them
        files: Vec<PathBuf>,
    },
    /// Make a page to print with one secret key
    Paper(Paper),
    /// Turn a key that was typed from paper into a file again
    FromPaper {
        /// The typed text, or `-` for standard input
        file: PathBuf,
        /// Where to write the key. Default: standard output
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
        /// Replace the file if it exists
        #[arg(long)]
        force: bool,
        // Only for an SSH key in an older format that goes to ~/.ssh.
        #[command(flatten)]
        source: Source,
    },
    /// Explain how to open a backup without this program
    Explain,
}

#[derive(Debug, Args)]
pub struct Create {
    /// Default: keymanager-DATE.tar.pgp in the current folder
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
    /// Replace files that exist
    #[arg(long)]
    force: bool,
    /// Create a random passphrase and show it
    #[arg(long, conflicts_with_all = ["passphrase_file", "passphrase_fd"])]
    recovery: bool,
    /// Split the passphrase into shares, for example 3/5. Creates a random one
    /// unless you choose it
    #[arg(long, value_name = "K/N")]
    split: Option<Parts>,
    /// Write the passphrase or the shares as pages to print into this HTML file,
    /// instead of showing them
    #[arg(long, value_name = "FILE")]
    paper: Option<PathBuf>,
    #[command(flatten)]
    source: Source,
}

/// The passphrase of a backup, or its shares.
#[derive(Debug, Args)]
pub struct Unlock {
    #[command(flatten)]
    source: Source,
    /// Read shares from a text file; can be repeated
    #[arg(long = "share-file", value_name = "FILE", conflicts_with_all = ["passphrase_file", "passphrase_fd"])]
    share_files: Vec<PathBuf>,
    /// Type shares instead of the passphrase
    #[arg(long, conflicts_with_all = ["share_files", "passphrase_file", "passphrase_fd"])]
    shares: bool,
}

#[derive(Debug, Args)]
#[command(group = ArgGroup::new("target").required(true).args(["to", "in_place"]))]
#[command(group = ArgGroup::new("what").args(["items", "all"]))]
pub struct Restore {
    file: PathBuf,
    /// Restore into this folder, with the folders ssh, config and data in it
    #[arg(long, value_name = "FOLDER")]
    to: Option<PathBuf>,
    /// Restore to where the files belong. Needs --item or --all
    #[arg(long, requires = "what")]
    in_place: bool,
    // This is the help text, which shows backticks as they are.
    #[expect(clippy::doc_markdown, reason = "part of the help text")]
    /// File or folder as `backup inspect` lists it, such as ssh/id_work or
    /// data/openpgp; can be repeated
    #[arg(long = "item", value_name = "PATH")]
    items: Vec<String>,
    /// Restore everything
    #[arg(long)]
    all: bool,
    /// Replace files that exist with other contents. Replaced keys are copied first,
    /// and what you revoked, distrusted or rejected stays so
    #[arg(long)]
    force: bool,
    #[command(flatten)]
    unlock: Unlock,
}

impl Restore {
    /// What to do when files are in the way.
    fn replace_hint(&self) -> &'static str {
        if self.to.is_some() {
            "Nothing was restored. Choose an empty folder, or replace the files with --force"
        } else {
            "Nothing was restored. Replace them with --force, or choose other files with --item"
        }
    }
}

#[derive(Debug, Args)]
#[command(group = ArgGroup::new("key").required(true).args(["ssh", "pgp", "file"]))]
pub struct Paper {
    /// SSH key
    #[arg(long, value_name = "NAME")]
    ssh: Option<String>,
    /// OpenPGP key: fingerprint, key ID or a part of the name
    #[arg(long, value_name = "KEY")]
    pgp: Option<String>,
    /// Text file with a secret key, such as an identity for age
    #[arg(long, value_name = "FILE")]
    file: Option<PathBuf>,
    /// The HTML file to write
    #[arg(short, long, value_name = "FILE")]
    output: PathBuf,
    /// Replace the file if it exists
    #[arg(long)]
    force: bool,
}

#[derive(Serialize)]
struct ShareRow {
    number: u8,
    threshold: u8,
    set: String,
    #[serde(serialize_with = "expose")]
    text: SecretString,
}

fn expose<S: Serializer>(text: &SecretString, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(text.expose_secret())
}

#[derive(Serialize)]
struct CreatedRow<'a> {
    file: &'a Path,
    files: usize,
    size: u64,
    skipped: &'a [Skipped],
    #[serde(skip_serializing_if = "Option::is_none")]
    passphrase: Option<&'a str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    shares: Vec<ShareRow>,
}

#[derive(Serialize)]
struct Contents<'a> {
    created: u64,
    entries: &'a [Entry],
}

#[derive(Serialize)]
struct FileRow<'a> {
    path: &'a str,
    state: State,
}

#[derive(Serialize)]
struct Tested<'a> {
    created: u64,
    files: Vec<FileRow<'a>>,
    not_in_backup: &'a [String],
}

#[derive(Serialize)]
struct RestoredRow<'a> {
    written: &'a [String],
    unchanged: usize,
    /// Public halves that were left out.
    kept: &'a [String],
    /// Files that are not the user's to change.
    skipped: &'a [Skipped],
    /// Written files that also hold what was here.
    combined: &'a [String],
    /// Files that stay, because the backup says nothing new.
    newer: &'a [String],
    /// Copies of replaced files.
    copies: &'a [PathBuf],
    notes: &'a [String],
}

fn rows(shares: &[Share]) -> Vec<ShareRow> {
    let row = |share: &Share| ShareRow {
        number: share.number(),
        threshold: share.threshold(),
        set: share.set().to_string(),
        text: share.to_text(),
    };
    shares.iter().map(row).collect()
}

fn read(file: &Path) -> Result<Zeroizing<String>> {
    read_secret_text(open(file)?).with_context(|| format!("cannot read {}", file.display()))
}

/// Asks for one share after the other until there are enough.
fn type_shares(cx: &Context) -> Result<SecretString> {
    if cx.batch {
        bail!("shares cannot be typed with --batch; use files");
    }
    let mut shares: Vec<Share> = Vec::new();
    let mut lines = std::io::stdin().lock().lines();
    loop {
        eprint!("Share {}: ", shares.len() + 1);
        std::io::stderr().flush()?;
        let line = lines.next().context("there are not enough shares")??;
        let line = Zeroizing::new(line);
        if line.trim().is_empty() {
            continue;
        }
        match line.parse::<Share>() {
            Ok(share) => shares.push(share),
            Err(error) => {
                cx.message(&format!("{error}. Try again."));
                continue;
            }
        }
        match combine(&shares) {
            Ok(passphrase) => return Ok(passphrase),
            Err(error @ ShareError::Missing { .. }) => cx.message(&format!("{error}.")),
            Err(error) => {
                shares.pop();
                cx.message(&format!("{error}. This share was ignored."));
            }
        }
    }
}

fn read_shares(files: &[PathBuf]) -> Result<SecretString> {
    let texts: Vec<_> = files.iter().map(|file| read(file)).collect::<Result<_>>()?;
    let texts: Vec<_> = texts.iter().map(|text| text.as_str()).collect();
    combine_text(&Zeroizing::new(texts.join("\n\n")))
}

impl Unlock {
    fn passphrase(&self, cx: &Context) -> Result<SecretString> {
        if self.shares {
            type_shares(cx)
        } else if self.share_files.is_empty() {
            self.source.existing("Passphrase of the backup: ", cx.batch)
        } else {
            read_shares(&self.share_files)
        }
    }

    fn open(&self, file: &Path, cx: &Context) -> Result<Backup> {
        // Before asking for the passphrase.
        std::fs::File::open(file).with_context(|| format!("cannot read {}", file.display()))?;
        Ok(Backup::open(file, &self.passphrase(cx)?)?)
    }
}

fn create(args: &Create, cx: &Context) -> Result<()> {
    let file = args.output.clone().unwrap_or_else(|| default_name().into());
    for file in [Some(&file), args.paper.as_ref()].into_iter().flatten() {
        if !args.force && file.symlink_metadata().is_ok() {
            bail!("{} already exists; replace it with --force", file.display());
        }
    }
    backups::check_outputs(&file, args.paper.as_deref())?;
    let given = args.source.given()?;
    let generated = given.is_none() && (args.recovery || args.split.is_some());
    let passphrase = if generated {
        passphrase::generate()
    } else {
        args.source.new_one(cx.batch)?
    };
    let shares = match args.split {
        Some(parts) => split(&passphrase, parts.threshold, parts.count)?,
        None => Vec::new(),
    };
    let created = backups::create(&cx.paths, &passphrase, &file, args.force)?;
    for skipped in &created.skipped {
        let path = printable(&skipped.path.display().to_string());
        cx.message(&format!("warning: left out {path}: {}", skipped.reason));
    }
    let mut on_paper = false;
    if let Some(paper) = &args.paper {
        let pages = if shares.is_empty() {
            vec![passphrase_page(&passphrase)]
        } else {
            share_pages(&shares)
        };
        match write_paper(&cx.paths, &pages, paper, args.force) {
            Ok(()) => {
                cx.message(&format!("Wrote {}. {PAPER_HINT}", paper.display()));
                on_paper = true;
            }
            // Without the passphrase, the backup would be useless.
            Err(error) => cx.message(&format!("warning: no page to print: {error:#}")),
        }
    }
    let shown = generated && shares.is_empty() && !on_paper;
    let shown_shares = if on_paper { &[][..] } else { &shares };
    let mut text = Zeroizing::new(format!("{}\n", file.display()));
    if shown {
        // No formatting and no growing afterwards: both would leave a copy of the
        // passphrase in memory.
        let label = "Passphrase: ";
        let passphrase = passphrase.expose_secret();
        text.reserve(label.len() + passphrase.len() + 1);
        text.push_str(label);
        text.push_str(passphrase);
        text.push('\n');
    }
    if !shown_shares.is_empty() {
        text.push('\n');
        text.push_str(&share_text(shown_shares));
    }
    let row = CreatedRow {
        file: &file,
        files: created.files,
        size: created.size,
        skipped: &created.skipped,
        passphrase: shown.then(|| passphrase.expose_secret()),
        shares: rows(shown_shares),
    };
    cx.out.print(row, &text)?;
    cx.message(&format!(
        "Saved {} files. Copy the backup to another device, and keep the passphrase elsewhere.",
        created.files
    ));
    Ok(())
}

fn inspect(backup: &Backup, cx: &Context) -> Result<()> {
    let lines = backup.entries().iter().map(|entry| {
        let end = if entry.is_folder() { "/" } else { "" };
        let path = printable(&entry.path);
        format!("{:03o} {:>10} {path}{end}\n", entry.mode, entry.size)
    });
    let text: String = lines.collect();
    cx.message(&format!("Made on {}.", dates::format(backup.created())));
    let contents = Contents {
        created: backup.created(),
        entries: backup.entries(),
    };
    cx.out.print(contents, &text)
}

fn test(backup: &Backup, cx: &Context) -> Result<()> {
    let comparison = backup.compare(&Places::of(&cx.paths))?;
    let mut text = format!(
        "The backup from {} is intact. It holds {} files.\n",
        dates::format(backup.created()),
        comparison.files.len()
    );
    for (path, state) in &comparison.files {
        let note = match state {
            State::Same => continue,
            State::Different => "differs from the file here",
            State::Missing => "is only in the backup",
            State::PublicOnly => "is just the public half of a key whose secret half is here",
            State::Provided => "holds provided settings, which are not restored",
        };
        // Writing to a string cannot fail.
        let _ = writeln!(text, "{} {note}", printable(path));
    }
    for path in &comparison.not_in_backup {
        let _ = writeln!(text, "{} is NOT in the backup", printable(path));
    }
    let files = comparison.files.iter();
    let tested = Tested {
        created: backup.created(),
        files: files
            .map(|(path, state)| FileRow {
                path,
                state: *state,
            })
            .collect(),
        not_in_backup: &comparison.not_in_backup,
    };
    cx.out.print(tested, &text)
}

fn restore(args: &Restore, cx: &Context) -> Result<()> {
    let backup = args.unlock.open(&args.file, cx)?;
    let target = args.to.clone().map_or(Target::InPlace, Target::Folder);
    let outcome = backups::restore(&cx.paths, &backup, &target, &args.items, args.force);
    let outcome = outcome.map_err(|error| match error.downcast_ref() {
        Some(BackupError::Exists(_)) => anyhow!("{error}. {}", args.replace_hint()),
        _ => error,
    })?;
    let restored = &outcome.files;
    let text = lines(&restored.written, |text, path| {
        writeln!(text, "{}", printable(path))
    });
    let row = RestoredRow {
        written: &restored.written,
        unchanged: restored.same,
        kept: &restored.kept,
        skipped: &restored.skipped,
        combined: &restored.combined,
        newer: &restored.newer,
        copies: &restored.copies,
        notes: &outcome.notes,
    };
    cx.out.print(row, &text)?;
    cx.message(&format!(
        "Restored {} files; {} were here already.",
        restored.written.len(),
        restored.same + restored.newer.len()
    ));
    for path in &restored.combined {
        cx.message(&format!("Combined {} with what was here.", printable(path)));
    }
    for copy in &restored.copies {
        let copy = printable(&copy.display().to_string());
        cx.message(&format!("Kept a copy of the replaced file in {copy}."));
    }
    for path in &restored.kept {
        cx.message(&format!(
            "Left out {}: it is only the public half of a key, and does not replace the secret one.",
            printable(path)
        ));
    }
    for skipped in &restored.skipped {
        let path = printable(&skipped.path.display().to_string());
        cx.message(&format!("Skipped {path}: {}.", skipped.reason));
    }
    for note in &outcome.notes {
        cx.message(&format!("NOTE: {}", printable(note)));
    }
    Ok(())
}

pub fn run(command: &Command, cx: &Context) -> Result<Exit> {
    match command {
        Command::Create(args) => create(args, cx)?,
        Command::Inspect { file, unlock } => inspect(&unlock.open(file, cx)?, cx)?,
        Command::Test { file, unlock } => test(&unlock.open(file, cx)?, cx)?,
        Command::Restore(args) => restore(args, cx)?,
        Command::Passphrase => {
            let passphrase = passphrase::generate();
            let text = passphrase.expose_secret();
            cx.out.print(text, &Zeroizing::new([text, "\n"].concat()))?;
        }
        Command::Split {
            parts,
            paper,
            force,
            source,
        } => {
            let passphrase = source.existing("Passphrase to split: ", cx.batch)?;
            let shares = split(&passphrase, parts.threshold, parts.count)?;
            if let Some(file) = paper {
                write_paper(&cx.paths, &share_pages(&shares), file, *force)?;
                cx.out.path(file)?;
                cx.message(PAPER_HINT);
            } else {
                cx.out.print(rows(&shares), &share_text(&shares))?;
            }
        }
        Command::Combine { files } => {
            let passphrase = if files.is_empty() {
                type_shares(cx)?
            } else {
                read_shares(files)?
            };
            let text = passphrase.expose_secret();
            cx.out.print(text, &Zeroizing::new([text, "\n"].concat()))?;
        }
        Command::Paper(args) => {
            let key = match (&args.ssh, &args.pgp, &args.file) {
                (Some(name), ..) => PaperKey::Ssh(name.clone()),
                (_, Some(key), _) => PaperKey::Pgp(key.clone()),
                (_, _, Some(file)) => PaperKey::File(file.clone()),
                _ => bail!("choose a key"),
            };
            if let Some(warning) = print_key(&cx.paths, &key, &args.output, args.force)? {
                cx.message(&warning);
            }
            cx.out.path(&args.output)?;
            cx.message(PAPER_HINT);
        }
        Command::FromPaper {
            file,
            output,
            force,
            source,
        } => {
            let typed = read(file)?;
            if let Some(path) = output.as_deref().filter(|path| *path != Path::new("-")) {
                refuse_same(file, path)?;
                let save = |secret| backups::type_in(&cx.paths, &typed, path, *force, secret);
                let is_doubtful = match save(None) {
                    Err(error) if backups::needs_passphrase(&error) => {
                        let question = "Passphrase of the SSH key on the page: ";
                        save(Some(&source.existing(question, cx.batch)?))
                    }
                    result => result,
                }?;
                if is_doubtful {
                    cx.message(&format!("The key is not verified. {SSH_HINT}"));
                }
                cx.out.path(path)?;
            } else {
                let text = paper::read_listing(&typed)?;
                cx.out.print(text.as_str(), &text)?;
            }
        }
        Command::Explain => cx.out.print(RECOVERY_TEXT, RECOVERY_TEXT)?,
    }
    Ok(Exit::Success)
}
