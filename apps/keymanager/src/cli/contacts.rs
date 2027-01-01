//! `keymanager contacts`: other people, their keys, and whom to trust.

use super::rows::{known, time};
use super::{Context, Exit};
use crate::contacts::{
    Candidate, Notice, Search, accepting_lists, add, allow_signing, compare, export, grouped,
    is_allowed_signer, open_book, publish, read_candidates, remove, set_trust,
};
use crate::dates;
use crate::messages::printable;
use anyhow::{Context as _, Result, bail};
use clap::{ArgGroup, Args, Subcommand};
use km_core::algorithm::Strength;
use km_discovery::contacts::{Contact, ContactKey, Kind, Trust};
use km_discovery::forge::{GITHUB, GITLAB};
use km_discovery::server::Server;
use km_pgp::store::KeyStore;
use serde::Serialize;
use std::fmt::Write as _;
use std::io::Read;
use std::path::{Path, PathBuf};

/// CONTACT is a name, a mail address, or a part of them. KEY is a complete
/// fingerprint; it can be left out when there is only one key.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// List all people with their keys
    List,
    /// Show a person with all keys
    Show { contact: String },
    /// Add a person, or more details to one
    Add {
        name: String,
        /// Mail address; can be repeated
        #[arg(long = "address", value_name = "ADDRESS")]
        addresses: Vec<String>,
        /// Recipient for files in the format of age; can be repeated
        #[arg(long = "age", value_name = "RECIPIENT", allow_hyphen_values = false)]
        recipients: Vec<String>,
    },
    /// Look for keys on a server
    Find(Find),
    /// Add public keys from a file to a person, who is created if necessary
    Import {
        name: String,
        /// OpenPGP keys, SSH keys or age recipients, or `-` for standard input
        file: PathBuf,
    },
    /// State that you compared a fingerprint with its owner
    Trust {
        contact: String,
        key: Option<String>,
        /// The fingerprint as you got it from the owner. It must be the same
        #[arg(long, value_name = "FINGERPRINT", conflicts_with = "key")]
        fingerprint: Option<String>,
        /// Also let git and ssh-keygen accept signatures by this SSH key
        #[arg(long)]
        allow_signing: bool,
        /// Take the statement back
        #[arg(long, conflicts_with_all = ["fingerprint", "allow_signing"])]
        withdraw: bool,
    },
    /// Warn about everything that is signed with a key
    Reject {
        contact: String,
        key: Option<String>,
    },
    /// Remove a person, or only one key
    Remove {
        contact: String,
        /// Remove only this key
        key: Option<String>,
    },
    /// Send your own public OpenPGP key to a server, which cannot be undone
    Publish {
        /// Fingerprint, key ID or a part of the name
        key: String,
        /// The server, such as keys.openpgp.org
        #[arg(long, value_name = "HOST")]
        server: Server,
    },
    /// Print the public keys of a person
    Export { contact: String },
}

/// Nothing is stored without `--import`.
#[derive(Debug, Args)]
#[command(group = ArgGroup::new("what").required(true).args(["query", "github", "gitlab", "account"]))]
pub struct Find {
    /// A mail address, which asks its own domain, or a fingerprint
    query: Option<String>,
    /// SSH keys of a GitHub account
    #[arg(long, value_name = "USER", conflicts_with = "server")]
    github: Option<String>,
    /// SSH keys of a GitLab account
    #[arg(long, value_name = "USER", conflicts_with = "server")]
    gitlab: Option<String>,
    /// SSH keys of an account on another server of this kind
    #[arg(long, value_name = "USER", requires = "server")]
    account: Option<String>,
    /// Ask this server. For fingerprints the default is keys.openpgp.org
    #[arg(long, value_name = "HOST")]
    server: Option<Server>,
    /// Add what was found to the contacts
    #[arg(long)]
    import: bool,
    /// Name of the contact. Default: the name on the key
    #[arg(long, value_name = "CONTACT", requires = "import")]
    name: Option<String>,
    /// Add only the key with this fingerprint
    #[arg(long, value_name = "FINGERPRINT", requires = "import")]
    key: Option<String>,
}

/// A name for scripts, as in other commands.
const fn kind_id(kind: Kind) -> &'static str {
    match kind {
        Kind::OpenPgp => "openpgp",
        Kind::Ssh => "ssh",
        Kind::Age => "age",
    }
}

/// The fingerprint of a key, if it has one. Those of age are known by themselves.
fn fingerprint(key: &ContactKey) -> Option<&str> {
    (key.kind != Kind::Age).then_some(&key.id)
}

/// The key itself, if it is stored with the person.
fn public_key(key: &ContactKey) -> Option<&str> {
    match key.kind {
        Kind::Age => Some(&key.id),
        Kind::OpenPgp | Kind::Ssh => key.public_key.as_deref(),
    }
}

#[derive(Serialize)]
struct KeyRow<'a> {
    kind: &'static str,
    fingerprint: Option<&'a str>,
    public_key: Option<&'a str>,
    trust: Trust,
    source: Option<&'a str>,
    added: Option<u64>,
    /// Whether git and `ssh-keygen` accept signatures by it.
    allowed_signer: bool,
}

#[derive(Serialize)]
struct ContactRow<'a> {
    name: &'a str,
    addresses: &'a [String],
    keys: Vec<KeyRow<'a>>,
}

impl<'a> ContactRow<'a> {
    fn new(contact: &'a Contact, cx: &Context) -> Self {
        let keys = contact.keys.iter().map(|key| KeyRow {
            kind: kind_id(key.kind),
            fingerprint: fingerprint(key),
            public_key: public_key(key),
            trust: key.trust,
            source: known(&key.source),
            added: time(key.added),
            allowed_signer: is_allowed_signer(&cx.paths, key),
        });
        Self {
            name: &contact.name,
            addresses: &contact.addresses,
            keys: keys.collect(),
        }
    }
}

#[derive(Serialize)]
struct CandidateRow<'a> {
    kind: &'static str,
    fingerprint: Option<&'a str>,
    public_key: Option<&'a str>,
    name: Option<&'a str>,
    algorithm: Option<&'a str>,
    strength: Option<&'static str>,
    source: Option<&'a str>,
    problem: Option<&'a str>,
    warning: Option<String>,
}

fn describe_key(key: &ContactKey, cx: &Context) -> String {
    let mut text = format!(
        "{:<8} {}\n         {}",
        key.kind.label(),
        grouped(key),
        key.trust.label()
    );
    // Writing to a string cannot fail.
    if !key.source.is_empty() {
        let source = printable(&key.source);
        let _ = write!(text, ", from {source} on {}", dates::format(key.added));
    }
    if is_allowed_signer(&cx.paths, key) {
        text += ", in the list of allowed signers";
    }
    text + "\n"
}

fn describe(contact: &Contact, cx: &Context) -> String {
    let mut text = format!("{}\n", printable(&contact.name));
    for address in &contact.addresses {
        let _ = writeln!(text, "Address  {}", printable(address));
    }
    for key in &contact.keys {
        text += &describe_key(key, cx);
    }
    if contact.keys.is_empty() {
        text += "No keys yet\n";
    }
    text
}

fn show(name: &str, cx: &Context) -> Result<()> {
    let book = open_book(&cx.paths)?;
    let contact = book.find(name)?;
    cx.out
        .print(ContactRow::new(contact, cx), &describe(contact, cx))
}

fn describe_candidate(candidate: &Candidate) -> String {
    let key = &candidate.key;
    let mut text = format!("{:<8} {}\n", key.kind.label(), grouped(key));
    if let Some(name) = &candidate.name {
        let _ = writeln!(text, "         {}", printable(name));
    }
    let strength = candidate.strength.map_or("Unknown", Strength::label);
    let algorithm = candidate.algorithm.as_deref().unwrap_or("algorithm");
    let _ = writeln!(text, "         {algorithm}, {strength}");
    if let Some(problem) = &candidate.problem {
        let _ = writeln!(text, "         {problem}");
    }
    text
}

/// Shows what was found, and tells whether any of it is suspicious.
fn preview(
    candidates: &[Candidate],
    name: Option<&str>,
    print: bool,
    cx: &Context,
) -> Result<Vec<String>> {
    let book = open_book(&cx.paths)?;
    let notices: Vec<_> = candidates.iter().map(|c| compare(&book, name, c)).collect();
    if print {
        let rows = candidates.iter().zip(&notices).map(|(candidate, notice)| {
            let key = &candidate.key;
            CandidateRow {
                kind: kind_id(key.kind),
                fingerprint: fingerprint(key),
                public_key: public_key(key),
                name: candidate.name.as_deref(),
                algorithm: candidate.algorithm.as_deref(),
                strength: candidate.strength.map(Strength::id),
                source: known(&key.source),
                problem: candidate.problem.as_deref(),
                warning: match notice {
                    Some(Notice::Warning(text)) => Some(text.clone()),
                    _ => None,
                },
            }
        });
        let rows: Vec<_> = rows.collect();
        let text: String = candidates.iter().map(describe_candidate).collect();
        cx.out.print(&rows, &text)?;
    } else {
        for candidate in candidates {
            cx.message(describe_candidate(candidate).trim_end());
        }
    }
    for notice in notices.iter().flatten() {
        match notice {
            Notice::Known(text) => cx.message(text),
            Notice::Warning(text) => cx.message(&format!("WARNING: {text}")),
        }
    }
    let warnings = notices.into_iter().filter_map(|notice| match notice {
        Some(Notice::Warning(text)) => Some(text),
        Some(Notice::Known(_)) | None => None,
    });
    Ok(warnings.collect())
}

/// Shows the keys, and asks if something about them is suspicious. Returns the
/// warnings that the user agreed to.
fn agree(candidates: &[Candidate], name: &str, cx: &Context) -> Result<Vec<String>> {
    let warnings = preview(candidates, Some(name), false, cx)?;
    if !warnings.is_empty() {
        cx.confirm("Add it anyway?")?;
    }
    Ok(warnings)
}

fn find(args: &Find, cx: &Context) -> Result<()> {
    let account = |host: &str, user: &str| -> Result<Search> {
        Ok(Search::Account(host.parse()?, user.to_owned()))
    };
    let search = match (&args.query, &args.github, &args.gitlab, &args.account) {
        (Some(query), ..) => Search::new(query, args.server.clone())?,
        (_, Some(user), ..) => account(GITHUB, user)?,
        (_, _, Some(user), _) => account(GITLAB, user)?,
        (_, _, _, Some(user)) => {
            let server = args
                .server
                .clone()
                .context("name the server with --server")?;
            Search::Account(server, user.clone())
        }
        _ => bail!("say what to look for"),
    };
    cx.message(&format!("Asking {}…", search.servers()?));
    let mut found = cx.wait("Waiting for an answer", || search.run())?;
    if let Some(wanted) = &args.key {
        let wanted: String = wanted.split_whitespace().collect();
        found.retain(|candidate| candidate.key.id.eq_ignore_ascii_case(&wanted));
        if found.is_empty() {
            bail!("no key with this fingerprint was found");
        }
    }
    if !args.import {
        preview(&found, None, true, cx)?;
        cx.message("Nothing was stored. Add --import to keep it.");
        return Ok(());
    }
    // Different OpenPGP keys for one address: only one of them can be right.
    if args.key.is_none() && found.iter().filter(|c| c.key.kind == Kind::OpenPgp).count() > 1 {
        preview(&found, None, false, cx)?;
        bail!("several keys were found; choose one with --key");
    }
    let suggested = found.first().map(Candidate::suggested_name);
    let name = args.name.clone().or_else(|| {
        // An existing person keeps the name that the user gave.
        let book = open_book(&cx.paths).ok()?;
        let owner = book.with_address(found.first()?.address.as_deref()?)?;
        Some(owner.name.clone())
    });
    let name = name
        .or(suggested.filter(|name| !name.is_empty()))
        .context("the key has no name; choose one with --name")?;
    let accepted = preview(&found, Some(&name), false, cx)?;
    cx.confirm(&format!("Add this to the contact {}?", printable(&name)))?;
    store(&name, &found, &accepted, cx)
}

fn store(name: &str, found: &[Candidate], accepted: &[String], cx: &Context) -> Result<()> {
    let added = add(&cx.paths, name, &[], found, accepted)?;
    if added.iter().any(|added| added.key.trust == Trust::Unknown) {
        cx.message(
            "Now compare the fingerprint with the owner, in person or by phone, and then run \
             `keymanager contacts trust`.",
        );
    }
    show(name, cx)
}

fn read(file: &Path) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    if file == Path::new("-") {
        std::io::stdin().read_to_end(&mut data)?;
    } else {
        data = std::fs::read(file).with_context(|| format!("cannot read {}", file.display()))?;
    }
    Ok(data)
}

/// The names of a person and the ID of a key.
fn select(contact: &str, key: Option<&str>, cx: &Context) -> Result<(String, ContactKey)> {
    let book = open_book(&cx.paths)?;
    let contact = book.find(contact)?;
    Ok((contact.name.clone(), contact.key(key)?.clone()))
}

fn trust(
    contact: &str,
    key: Option<&str>,
    fingerprint: Option<&str>,
    sign: bool,
    cx: &Context,
) -> Result<()> {
    let (name, key) = select(contact, fingerprint.or(key), cx)?;
    if key.trust != Trust::Verified {
        if fingerprint.is_none() {
            cx.message(&format!("{} key: {}", key.kind.label(), grouped(&key)));
            let question = format!(
                "Did {} confirm exactly this to you, in person or by phone?",
                printable(&name)
            );
            cx.confirm(&question)?;
        }
        set_trust(&cx.paths, &name, &key.id, Trust::Verified)?;
    }
    if sign && let Some(todo) = allow_signing(&cx.paths, &name, &key.id)? {
        cx.message(&todo);
    }
    show(&name, cx)
}

/// Removes a person, or only one key.
fn forget(contact: &str, key: Option<&str>, cx: &Context) -> Result<()> {
    let book = open_book(&cx.paths)?;
    let contact = book.find(contact)?;
    let (what, keys) = match key {
        Some(key) => {
            let key = contact.key(Some(key))?;
            let what = format!("the key {} of {}", key.id, contact.name);
            (what, std::slice::from_ref(key))
        }
        None => (contact.name.clone(), &contact.keys[..]),
    };
    // Afterwards, nobody would find the key in this program any more.
    warn_about_list(keys, cx);
    cx.confirm(&format!("Remove {}?", printable(&what)))?;
    remove(&cx.paths, &contact.name, key)?;
    cx.message(&format!("Removed {}.", printable(&what)));
    if contact.keys.iter().any(|key| key.kind == Kind::OpenPgp) {
        cx.message("OpenPGP keys stay in the key list; see `keymanager pgp delete`.");
    }
    Ok(())
}

/// Sends an own key to a server.
fn send(key: &str, server: &Server, cx: &Context) -> Result<()> {
    let key = KeyStore::new(cx.paths.openpgp()).find(key)?;
    let names: Vec<_> = key
        .info
        .user_ids
        .iter()
        .map(|u| printable(&u.name))
        .collect();
    cx.message(&format!("{}\n{}", key.info.fingerprint, names.join("\n")));
    cx.confirm(&format!(
        "Send this key with its names and addresses to {server}? Everyone can see them \
         there, for good."
    ))?;
    cx.message(&format!("Contacting {server}…"));
    cx.wait("Waiting for an answer", || {
        publish(&cx.paths, server, &key.info.fingerprint)
    })?;
    cx.message(&format!(
        "{server} accepted the key. Some servers show your name only after you confirm \
         your address there."
    ));
    Ok(())
}

pub fn run(command: &Command, cx: &Context) -> Result<Exit> {
    match command {
        Command::List => {
            let book = open_book(&cx.paths)?;
            let texts: Vec<_> = book.contacts().iter().map(|c| describe(c, cx)).collect();
            let rows = book.contacts().iter().map(|c| ContactRow::new(c, cx));
            let rows: Vec<_> = rows.collect();
            cx.out.print(rows, &texts.join("\n"))?;
        }
        Command::Show { contact } => show(contact, cx)?,
        Command::Add {
            name,
            addresses,
            recipients,
        } => {
            let keys = recipients.iter().map(|text| Candidate::age(text, "typed"));
            let keys = keys.collect::<Result<Vec<_>>>()?;
            let accepted = agree(&keys, name, cx)?;
            add(&cx.paths, name, addresses, &keys, &accepted)?;
            show(name, cx)?;
        }
        Command::Find(args) => find(args, cx)?,
        Command::Import { name, file } => {
            let source = if file == Path::new("-") {
                "standard input".to_owned()
            } else {
                file.display().to_string()
            };
            let keys = read_candidates(&read(file)?, &source)?;
            let accepted = agree(&keys, name, cx)?;
            store(name, &keys, &accepted, cx)?;
        }
        Command::Trust {
            contact,
            key,
            withdraw: true,
            ..
        } => {
            let (name, key) = select(contact, key.as_deref(), cx)?;
            set_trust(&cx.paths, &name, &key.id, Trust::Unknown)?;
            warn_about_list(std::slice::from_ref(&key), cx);
            show(&name, cx)?;
        }
        Command::Trust {
            contact,
            key,
            fingerprint,
            allow_signing,
            ..
        } => trust(
            contact,
            key.as_deref(),
            fingerprint.as_deref(),
            *allow_signing,
            cx,
        )?,
        Command::Reject { contact, key } => {
            let (name, key) = select(contact, key.as_deref(), cx)?;
            set_trust(&cx.paths, &name, &key.id, Trust::Rejected)?;
            warn_about_list(std::slice::from_ref(&key), cx);
            show(&name, cx)?;
        }
        Command::Remove { contact, key } => forget(contact, key.as_deref(), cx)?,
        Command::Publish { key, server } => send(key, server, cx)?,
        Command::Export { contact } => {
            let book = open_book(&cx.paths)?;
            let text = export(&cx.paths, book.find(contact)?)?;
            cx.out.text(&text)?;
        }
    }
    Ok(Exit::Success)
}

/// Other programs do not know what the user thinks of a key.
fn warn_about_list(keys: &[ContactKey], cx: &Context) {
    for file in accepting_lists(&cx.paths, keys) {
        let what = if keys.len() == 1 {
            "this key"
        } else {
            "a key of this person"
        };
        cx.message(&format!(
            "WARNING: git still accepts {what}. Remove its line from {}.",
            file.display()
        ));
    }
}
