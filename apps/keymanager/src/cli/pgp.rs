//! `keymanager pgp`: OpenPGP keys and their exchange with GnuPG.

use super::message::{Target, open, warn};
use super::output::{Output, lines};
use super::passphrase::{self, Source};
use super::rows::{OldRow, outdated};
use super::{Context, Exit};
use crate::activity::record;
use crate::dates;
use crate::messages::{other_revocation, printable, read_secret};
use crate::new_keys;
use crate::outdated_pgp;
use crate::pgp_import::{copies_note, old_passphrase_note, replaced_note, settle, unclaimed_note};
use anyhow::{Context as _, Result};
use clap::{Args, Subcommand, ValueEnum};
use km_core::algorithm::PgpProfile;
use km_core::outdated::Outdated;
use km_pgp::edit;
use km_pgp::gnupg::Gnupg;
use km_pgp::info::{Status, now};
use km_pgp::store::{Import, Imported, KeyEntry, KeyStore, SecretPart};
use km_platform::fs::Access;
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// KEY is a fingerprint, a key ID or a part of the name.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// List the OpenPGP keys of this application
    List,
    /// Show a key with its names and subkeys
    Show { key: String },
    /// Create a key. It is post-quantum, unless your GnuPG cannot use such keys
    Generate(Generate),
    /// Import keys or revocations from a file
    Import {
        /// The file, or `-` for standard input
        file: PathBuf,
        /// A secret key in it is your own. Otherwise signatures by it count as
        /// not verified
        #[arg(long)]
        mine: bool,
    },
    /// Confirm that a key is your own, so that its signatures are trusted
    Claim { key: String },
    /// Print a key as text
    Export {
        key: String,
        /// Print the secret key, still protected by its passphrase
        #[arg(long)]
        secret: bool,
        /// Print the subkeys that log in, as lines for `authorized_keys`
        #[arg(long, conflicts_with = "secret")]
        ssh: bool,
        #[command(flatten)]
        target: Target,
    },
    /// Change, add or remove the passphrase of a key
    Passwd {
        key: String,
        /// Current passphrase
        #[command(flatten)]
        source: Source,
        #[command(flatten)]
        new: passphrase::New,
    },
    /// Change when a key expires
    Expire {
        key: String,
        /// `never`, a lifetime such as 90d, 6m or 3y, or the last day of use
        #[arg(long, value_name = "WHEN", value_parser = expiry)]
        expires: Expiry,
        #[command(flatten)]
        source: Source,
    },
    /// Add a name to a key
    AddName {
        key: String,
        /// For example `Name <address>`
        name: String,
        #[command(flatten)]
        source: Source,
    },
    /// Withdraw a name from a key
    RevokeName {
        key: String,
        name: String,
        #[command(flatten)]
        source: Source,
    },
    /// Add a new encryption subkey; the old ones still open old messages
    RotateEncryption {
        key: String,
        #[command(flatten)]
        source: Source,
    },
    /// Add a subkey that logs in to servers over SSH
    ///
    /// The agent offers it to SSH programs together with the key. `pgp export
    /// --ssh` prints the line that a server needs. It is not post-quantum.
    AddLogin {
        key: String,
        #[command(flatten)]
        source: Source,
    },
    /// Withdraw a key for good
    Revoke {
        key: String,
        #[arg(long, value_enum, default_value_t = Reason::Unspecified)]
        reason: Reason,
        /// Explanation that everyone can read
        #[arg(long, default_value = "")]
        message: String,
        /// Use the revocation that was made together with the key. It needs no
        /// passphrase and gives no reason
        #[arg(
            long,
            conflicts_with_all = ["reason", "message", "passphrase_file", "passphrase_fd"]
        )]
        prepared: bool,
        #[command(flatten)]
        source: Source,
    },
    /// Delete a key; its revocation stays
    Delete { key: String },
    /// Exchange keys with GnuPG
    #[command(subcommand)]
    Gnupg(Exchange),
}

#[derive(Debug, Args)]
pub struct Generate {
    /// Name on the key, for example `Name <address>`
    name: String,
    /// Algorithms; see `keymanager algorithms`
    #[arg(long)]
    algorithm: Option<PgpProfile>,
    /// `never`, a lifetime such as 90d, 6m or 3y, or the last day of use
    #[arg(long, value_name = "WHEN", default_value = dates::DEFAULT_LIFETIME, value_parser = expiry)]
    expires: Expiry,
    #[command(flatten)]
    source: Source,
    /// Store the key without protection
    #[arg(long, conflicts_with_all = ["passphrase_file", "passphrase_fd"])]
    no_passphrase: bool,
}

#[derive(Debug, Subcommand)]
pub enum Exchange {
    /// List the keys in the GnuPG keyring
    List,
    /// Copy a key from GnuPG
    Import {
        /// Fingerprint
        key: String,
        /// Copy the secret key too
        #[arg(long)]
        secret: bool,
        /// The secret key is your own
        #[arg(long, requires = "secret")]
        mine: bool,
        #[command(flatten)]
        source: Source,
    },
    /// Copy a key to GnuPG
    Export {
        key: String,
        /// Copy the secret key too
        #[arg(long)]
        secret: bool,
    },
}

/// Wrapped, because `clap` gives a plain `Option` another meaning.
#[derive(Debug, Clone, Copy)]
pub struct Expiry(Option<u64>);

fn expiry(text: &str) -> Result<Expiry, String> {
    dates::parse_expiry(text).map(Expiry)
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Reason {
    Unspecified,
    /// Another key takes its place
    Superseded,
    /// Someone else may have the key
    Compromised,
    /// The key is no longer needed
    Retired,
}

impl From<Reason> for edit::Reason {
    fn from(reason: Reason) -> Self {
        match reason {
            Reason::Unspecified => Self::Unspecified,
            Reason::Superseded => Self::Superseded,
            Reason::Compromised => Self::Compromised,
            Reason::Retired => Self::Retired,
        }
    }
}

#[derive(Serialize)]
struct NameRow<'a> {
    name: &'a str,
    revoked: bool,
}

// These are the fields of the JSON output, which has to stay as it is. They are
// facts that do not depend on each other.
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent facts in the output"
)]
#[derive(Serialize)]
struct SubkeyRow<'a> {
    fingerprint: &'a str,
    algorithm: &'a str,
    strength: Option<&'static str>,
    created: u64,
    expires: Option<u64>,
    revoked: bool,
    encrypts: bool,
    signs: bool,
    logs_in: bool,
    /// The card that holds the secret.
    card: Option<String>,
}

#[derive(Serialize)]
struct KeyRow<'a> {
    fingerprint: &'a str,
    version: u8,
    algorithm: &'a str,
    strength: Option<&'static str>,
    status: &'static str,
    created: u64,
    expires: Option<u64>,
    /// Why the owner revoked it.
    revocation: Option<&'a str>,
    /// Key of somebody else who seems to have revoked it for the owner. Nobody checked
    /// this.
    revoked_by: Option<&'a str>,
    private_key: &'static str,
    /// Whether it is recorded as the user's own.
    own: bool,
    /// The card that holds the secret primary key.
    card: Option<String>,
    names: Vec<NameRow<'a>>,
    subkeys: Vec<SubkeyRow<'a>>,
    /// What is no longer secure about it, or will not be for long.
    outdated: Vec<OldRow<'a>>,
}

/// The card that holds the secret of a primary key or subkey.
fn card_of(key: &KeyEntry, part: &str) -> Option<String> {
    let part = key.on_card.iter().find(|p| p.fingerprint == part)?;
    Some(part.card_name())
}

pub fn print_key(key: &KeyEntry, out: &Output) -> Result<()> {
    out.print(KeyRow::new(key, &outdated_pgp::of_key(key)), &details(key))
}

fn print_list<'a>(keys: impl IntoIterator<Item = &'a KeyEntry>, out: &Output) -> Result<()> {
    let keys = keys.into_iter().map(|key| (key, outdated_pgp::of_key(key)));
    let keys: Vec<_> = keys.collect();
    let rows: Vec<_> = keys
        .iter()
        .map(|(key, old)| KeyRow::new(key, old))
        .collect();
    out.print(
        rows,
        &keys.iter().map(|(key, _)| line(key)).collect::<String>(),
    )
}

const fn secret_state(key: &KeyEntry) -> &'static str {
    match key.secret {
        SecretPart::Missing => "missing",
        SecretPart::Encrypted if key.partly_open => "partly-encrypted",
        SecretPart::Encrypted => "encrypted",
        SecretPart::Unencrypted => "unencrypted",
    }
}

const fn status(status: Status) -> &'static str {
    match status {
        Status::Valid => "valid",
        Status::Expired => "expired",
        Status::Revoked => "revoked",
    }
}

impl<'a> KeyRow<'a> {
    fn new(key: &'a KeyEntry, old: &'a [Outdated]) -> Self {
        let info = &key.info;
        let id = km_core::algorithm::Strength::id;
        Self {
            fingerprint: &info.fingerprint,
            version: info.version,
            algorithm: &info.algorithm,
            strength: info.strength.map(id),
            status: status(info.status(now())),
            created: info.created,
            expires: info.expires,
            revocation: info.revoked.as_deref(),
            revoked_by: info.revoked_by.as_deref(),
            private_key: secret_state(key),
            own: key.own,
            card: card_of(key, &info.fingerprint),
            outdated: outdated(old),
            names: info
                .user_ids
                .iter()
                .map(|user| NameRow {
                    name: &user.name,
                    revoked: user.revoked,
                })
                .collect(),
            subkeys: info
                .subkeys
                .iter()
                .map(|subkey| SubkeyRow {
                    fingerprint: &subkey.fingerprint,
                    algorithm: &subkey.algorithm,
                    strength: subkey.strength.map(id),
                    created: subkey.created,
                    expires: subkey.expires,
                    revoked: subkey.revoked,
                    encrypts: subkey.encrypts,
                    signs: subkey.signs,
                    logs_in: subkey.authenticates,
                    card: card_of(key, &subkey.fingerprint),
                })
                .collect(),
        }
    }
}

const fn list_state(key: &KeyEntry) -> &'static str {
    match key.secret {
        SecretPart::Missing if !key.on_card.is_empty() => "on card",
        _ => secret_state(key),
    }
}

fn line(key: &KeyEntry) -> String {
    let info = &key.info;
    let strength = info.strength.map_or("Unknown", |s| s.label());
    format!(
        "{} {:<12} {:<8} {:<16} {}\n",
        info.fingerprint,
        strength,
        status(info.status(now())),
        list_state(key),
        printable(info.name())
    )
}

fn details(key: &KeyEntry) -> String {
    let info = &key.info;
    let mut text = String::new();
    // Writing to a string cannot fail.
    let _ = writeln!(text, "Fingerprint  {}", info.fingerprint);
    for user in &info.user_ids {
        let note = if user.revoked { " (revoked)" } else { "" };
        let _ = writeln!(text, "Name         {}{note}", printable(&user.name));
    }
    let _ = writeln!(text, "Algorithm    {}", info.algorithm);
    let _ = writeln!(text, "Created      {}", dates::format(info.created));
    let _ = writeln!(text, "Expires      {}", dates::format_expiry(info.expires));
    let _ = writeln!(text, "Status       {}", status(info.status(now())));
    if let Some(reason) = &info.revoked {
        let _ = writeln!(text, "Revocation   {}", printable(reason));
    } else if let Some(revoker) = &info.revoked_by {
        let _ = writeln!(text, "Revoked by   {revoker}, which was not checked");
    }
    let note = if key.offline_primary {
        ", without the primary key"
    } else {
        ""
    };
    let _ = writeln!(text, "Secret key   {}{note}", list_state(key));
    if key.has_secret() && !key.own {
        let _ = writeln!(text, "Owner        not confirmed to be you");
    }
    if let Some(card) = card_of(key, &info.fingerprint) {
        let _ = writeln!(text, "Card         {card}");
    }
    for subkey in &info.subkeys {
        let mut uses = Vec::new();
        if subkey.encrypts {
            uses.push("encryption");
        }
        if subkey.signs {
            uses.push("signing");
        }
        if subkey.authenticates {
            uses.push("login");
        }
        if subkey.revoked {
            uses.push("revoked");
        }
        let _ = writeln!(
            text,
            "Subkey       {}\n             {}, {}, expires {}",
            subkey.fingerprint,
            subkey.algorithm,
            uses.join(", "),
            dates::format_expiry(subkey.expires)
        );
        if let Some(card) = card_of(key, &subkey.fingerprint) {
            let _ = writeln!(text, "             on the card {card}");
        }
    }
    text
}

/// Reads a file that may hold a secret key.
fn read(file: &Path) -> Result<Zeroizing<Vec<u8>>> {
    read_secret(open(file)?).with_context(|| format!("cannot read {}", file.display()))
}

pub fn current_passphrase(
    key: &KeyEntry,
    source: &Source,
    cx: &Context,
) -> Result<Option<SecretString>> {
    match key.secret {
        SecretPart::Encrypted => {
            let text = format!("Passphrase of {}: ", printable(key.info.name()));
            source.existing(&text, cx.batch).map(Some)
        }
        SecretPart::Missing | SecretPart::Unencrypted => Ok(None),
    }
}

fn list(keys: &KeyStore, cx: &Context) -> Result<()> {
    let listing = keys.list()?;
    for path in &listing.damaged {
        cx.message(&format!("warning: cannot read {}", path.display()));
    }
    // Those of others are only in the data for scripts.
    for key in listing.keys.iter().filter(|key| key.has_secret()) {
        for outdated in outdated_pgp::of_key(key) {
            let name = printable(key.info.name());
            cx.message(&format!("{name}: {}", printable(&outdated.to_string())));
        }
    }
    print_list(&listing.keys, &cx.out)
}

fn generate(args: &Generate, keys: &KeyStore, cx: &Context) -> Result<()> {
    // Checked before asking for a passphrase twice.
    km_pgp::key::check_user_id(&args.name)?;
    let algorithm = super::algorithm(args.algorithm, new_keys::pgp, new_keys::pgp_warning, cx)?;
    let secret = if args.no_passphrase {
        None
    } else {
        Some(args.source.new_one(cx.batch)?)
    };
    let key = cx.wait("Creating the key", || {
        keys.generate(algorithm, &args.name, args.expires.0, secret.as_ref())
    })?;
    record(&cx.paths, "Created an OpenPGP key", key.info.name());
    let revocation = keys.revocation_path(&key.info.fingerprint);
    cx.message(&format!(
        "If you ever lose the key, publish this revocation: {}",
        revocation.display()
    ));
    tell_gnupg(&key, cx);
    print_key(&key, &cx.out)
}

/// Says how a change gets to GnuPG, if that uses the key.
fn tell_gnupg(key: &KeyEntry, cx: &Context) {
    #[cfg(unix)]
    if let Some(note) = crate::gnupg_setup::news_note(&cx.paths, key) {
        cx.message(&note);
    }
    // Our agent cannot stand in for that of GnuPG there.
    #[cfg(not(unix))]
    let _ = (key, cx);
}

fn export(
    key: &str,
    [secret, ssh]: [bool; 2],
    target: &Target,
    keys: &KeyStore,
    cx: &Context,
) -> Result<()> {
    let id = keys.find(key)?.info.fingerprint;
    if secret {
        let text = keys.export_secret(&id)?;
        let text = text.expose_secret();
        record(&cx.paths, "Exported a secret OpenPGP key", &id);
        return target.export(text.as_bytes(), Access::Private, cx, || cx.out.text(text));
    }
    let text = if ssh {
        keys.export_login(&id)?
    } else {
        keys.export_public(&id)?
    };
    target.export(text.as_bytes(), Access::Default, cx, || cx.out.text(&text))
}

/// Asks for the new passphrase only after the current one.
fn change_passphrase(
    key: &str,
    source: &Source,
    new: impl FnOnce() -> Result<Option<SecretString>>,
    keys: &KeyStore,
    cx: &Context,
) -> Result<()> {
    let key = keys.find(key)?;
    let old = current_passphrase(&key, source, cx)?;
    let new = new()?;
    keys.change_passphrase(&key.info.fingerprint, old.as_ref(), new.as_ref())?;
    record(&cx.paths, "Changed a passphrase", key.info.name());
    cx.message("Passphrase changed.");
    if let Some(note) = old_passphrase_note(keys, &key.info.fingerprint) {
        cx.message(&note);
    }
    Ok(())
}

fn revoke_prepared(key: &str, keys: &KeyStore, cx: &Context) -> Result<KeyEntry> {
    let key = keys.find(key)?;
    cx.confirm(&question("Revoke", &key))?;
    let key = keys.revoke_prepared(&key.info.fingerprint)?;
    record(&cx.paths, "Revoked an OpenPGP key", key.info.name());
    tell_gnupg(&key, cx);
    Ok(key)
}

fn revoke(
    key: &str,
    reason: edit::Reason,
    message: &str,
    source: &Source,
    keys: &KeyStore,
    cx: &Context,
) -> Result<KeyEntry> {
    let key = keys.find(key)?;
    cx.confirm(&question("Revoke", &key))?;
    let id = &key.info.fingerprint;
    let revoked = current_passphrase(&key, source, cx)
        .and_then(|passphrase| Ok(keys.revoke(id, passphrase.as_ref(), reason, message)?));
    let is_prepared = key.info.revoked.is_none() && keys.revocation_path(id).is_file();
    let key = revoked.inspect_err(|_| {
        if is_prepared {
            cx.message(&format!(
                "If you no longer have the passphrase or the secret key, use `keymanager pgp \
                 revoke {id} --prepared`."
            ));
        }
    })?;
    record(&cx.paths, "Revoked an OpenPGP key", key.info.name());
    tell_gnupg(&key, cx);
    Ok(key)
}

pub fn run(command: &Command, cx: &Context) -> Result<Exit> {
    let keys = KeyStore::new(cx.paths.openpgp());
    let show = |key: &KeyEntry| {
        if let Some(note) = other_revocation(&key.info) {
            cx.message(&note);
        }
        warn(&outdated_pgp::of_key(key), cx);
        print_key(key, &cx.out)
    };
    let change = |query: &str, source: &Source, action: &str, change: Change| -> Result<()> {
        let key = keys.find(query)?;
        let passphrase = current_passphrase(&key, source, cx)?;
        let key = keys.edit(&key.info.fingerprint, passphrase.as_ref(), change)?;
        record(&cx.paths, action, key.info.name());
        tell_gnupg(&key, cx);
        show(&key)
    };
    match command {
        Command::List => list(&keys, cx)?,
        Command::Show { key } => show(&keys.find(key)?)?,
        Command::Generate(args) => generate(args, &keys, cx)?,
        Command::Import { file, mine } => {
            print_imported(
                &report_import(keys.import(&read(file)?)?, *mine, &keys, cx)?,
                cx,
            )?;
        }
        Command::Claim { key } => {
            let key = keys.find(key)?;
            cx.confirm(&format!(
                "Is the key {} of {} your own?",
                key.info.fingerprint,
                printable(key.info.name())
            ))?;
            let key = keys.claim(&key.info.fingerprint)?;
            record(&cx.paths, "Confirmed an own OpenPGP key", key.info.name());
            show(&key)?;
        }
        Command::Export {
            key,
            secret,
            ssh,
            target,
        } => export(key, [*secret, *ssh], target, &keys, cx)?,
        Command::Passwd { key, source, new } => {
            change_passphrase(key, source, || new.read(cx.batch), &keys, cx)?;
        }
        Command::Expire {
            key,
            expires,
            source,
        } => {
            let date = expires.0;
            let set = move |key: &mut _, password: &_| edit::set_expiry(key, password, date);
            change(
                key,
                source,
                "Changed the expiry of an OpenPGP key",
                Box::new(set),
            )?;
        }
        Command::AddName { key, name, source } => {
            let name = name.clone();
            let add = move |key: &mut _, password: &_| edit::add_user_id(key, password, &name);
            change(key, source, "Added a name to an OpenPGP key", Box::new(add))?;
        }
        Command::RevokeName { key, name, source } => {
            let name = name.clone();
            let revoke =
                move |key: &mut _, password: &_| edit::revoke_user_id(key, password, &name);
            change(
                key,
                source,
                "Withdrew a name from an OpenPGP key",
                Box::new(revoke),
            )?;
        }
        Command::RotateEncryption { key, source } => {
            let add = |key: &mut _, password: &_| edit::add_encryption_subkey(key, password, None);
            change(key, source, "Added an encryption subkey", Box::new(add))?;
        }
        Command::AddLogin { key, source } => {
            let add = |key: &mut _, password: &_| edit::add_login_subkey(key, password, None);
            change(key, source, "Added a subkey for logging in", Box::new(add))?;
        }
        Command::Revoke {
            key,
            reason,
            message,
            source,
            prepared: false,
        } => {
            show(&revoke(key, (*reason).into(), message, source, &keys, cx)?)?;
        }
        Command::Revoke { key, .. } => show(&revoke_prepared(key, &keys, cx)?)?,
        Command::Delete { key } => delete(key, &keys, cx)?,
        Command::Gnupg(command) => exchange(command, &keys, cx)?,
    }
    Ok(Exit::Success)
}

fn delete(key: &str, keys: &KeyStore, cx: &Context) -> Result<()> {
    let key = keys.find(key)?;
    let id = &key.info.fingerprint;
    let mut text = question("Delete", &key);
    if let Some(copies) = copies_note(keys, id) {
        text = format!("{text} {copies}");
    }
    cx.confirm(&text)?;
    keys.delete(id)?;
    record(&cx.paths, "Deleted an OpenPGP key", key.info.name());
    cx.message(&format!("Deleted {id}."));
    Ok(())
}

/// Mentions what the user might not expect, and returns the stored keys.
///
/// A secret key counts as the user's own only after a confirmation.
fn report_import(
    mut import: Import,
    mine: bool,
    keys: &KeyStore,
    cx: &Context,
) -> Result<Vec<Imported>> {
    for skipped in &import.skipped {
        cx.message(&format!("warning: {}", printable(&skipped.to_string())));
    }
    for note in import.keys.iter().filter_map(replaced_note) {
        cx.message(&note);
    }
    settle(&cx.paths, keys, &mut import, |name| {
        Ok(mine || cx.is_mine(name)?)
    })?;
    for note in import.keys.iter().filter_map(unclaimed_note) {
        cx.message(&note);
    }
    for imported in &import.keys {
        warn(&outdated_pgp::of_key(&imported.key), cx);
    }
    Ok(import.keys)
}

fn print_imported(imported: &[Imported], cx: &Context) -> Result<()> {
    print_list(imported.iter().map(|imported| &imported.key), &cx.out)
}

type Change =
    Box<dyn FnOnce(&mut km_pgp::SecretKey, &km_pgp::Password) -> Result<(), km_pgp::key::KeyError>>;

fn question(action: &str, key: &KeyEntry) -> String {
    format!(
        "{action} {} ({}) permanently?",
        printable(key.info.name()),
        key.info.fingerprint
    )
}

fn exchange(command: &Exchange, keys: &KeyStore, cx: &Context) -> Result<()> {
    let gnupg = Gnupg::new(cx.paths.gnupg());
    match command {
        Exchange::List => {
            #[derive(Serialize)]
            struct Row<'a> {
                fingerprint: &'a str,
                names: &'a [String],
                /// `present` or `missing`. GnuPG does not say more.
                private_key: &'static str,
                usable: bool,
            }
            let list = gnupg.list()?;
            let rows: Vec<_> = list
                .iter()
                .map(|key| Row {
                    fingerprint: &key.fingerprint,
                    names: &key.user_ids,
                    private_key: if key.secret { "present" } else { "missing" },
                    usable: !key.unusable,
                })
                .collect();
            let text = lines(&list, |text, key| {
                writeln!(
                    text,
                    "{} {:<6} {}",
                    key.fingerprint,
                    if key.secret { "secret" } else { "public" },
                    printable(&key.user_ids.join(", "))
                )
            });
            cx.out.print(&rows, &text)?;
        }
        Exchange::Import {
            key,
            secret,
            mine,
            source,
        } => {
            let imported = if *secret {
                gnupg.require_secret(key)?;
                let text = "Passphrase in GnuPG (empty if there is none): ";
                let passphrase = source.existing(text, cx.batch)?;
                let key = gnupg.export_secret(key, Some(&passphrase))?;
                keys.import(key.expose_secret().as_bytes())?
            } else {
                keys.import(&gnupg.export_public(key)?)?
            };
            print_imported(&report_import(imported, *mine, keys, cx)?, cx)?;
        }
        Exchange::Export { key, secret } => {
            let key = keys.find(key)?;
            keys.copy_to_gnupg(&gnupg, &key, *secret)?;
            record(&cx.paths, "Copied a key to GnuPG", key.info.name());
            cx.message(&format!("Copied {} to GnuPG.", key.info.fingerprint));
        }
    }
    Ok(())
}
