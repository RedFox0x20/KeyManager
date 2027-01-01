//! `keymanager ssh`: keys, agent, hosts and configuration.

use super::host_keys::{self, KnownRow};
use super::message::Target;
use super::output::{Output, lines};
use super::passphrase::{self, Source};
use super::rows::{OldRow, known, outdated};
use super::{Context, Exit, access, tailscale};
use crate::activity::{INSTALLED_SSH_KEY, LET_HOST_IN, record};
use crate::agent_keys;
use crate::host_access::account_here;
use crate::messages::{ask, printable};
use crate::new_keys;
use crate::own;
use crate::prompt::Subject;
use crate::report::Reporter;
use crate::rotation::{mentions, user_files};
use crate::ssh_keys;
use anyhow::{Context as _, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use km_core::algorithm::SshAlgorithm;
use km_core::outdated::Outdated;
use km_core::settings::Settings;
use km_platform::fs::Access;
use km_platform::paths::Paths;
use km_ssh::config::{Document, Scope, to_home_manager};
use km_ssh::config_file::{self, ConfigFile};
use km_ssh::health::{Unlisted, unlisted_keys};
use km_ssh::login::Login;
use km_ssh::session::{Asking, Client, HostKeyIssue, Outcome, SessionError, TestReport};
use km_ssh::store::{KeyEntry, KeyStore, PrivatePart};
use km_ssh::way_back::{self, HostKey, Wanted};
use km_ssh::{agent_client, store};
use secrecy::SecretString;
use serde::Serialize;
use std::fmt::Write as _;
use std::io::{IsTerminal, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Subcommand)]
pub enum Command {
    /// List the keys in ~/.ssh
    List,
    /// Create a key pair. It is post-quantum if your OpenSSH knows such keys
    Generate(Generate),
    /// Copy a private key into ~/.ssh
    ///
    /// A key in an older format, such as `BEGIN RSA PRIVATE KEY`, is stored in the
    /// current one with the same passphrase. Only this needs the passphrase.
    Import {
        /// Name of the new key
        name: String,
        /// The private key to copy
        file: PathBuf,
        /// The key is your own. Otherwise signatures by it count as not verified
        #[arg(long)]
        mine: bool,
        #[command(flatten)]
        source: Source,
    },
    /// Give a key in an older format the current one, with the same passphrase
    ///
    /// Formats such as `BEGIN RSA PRIVATE KEY` protect the passphrase badly. The key
    /// itself stays the same, so nothing changes for the servers. The original is
    /// kept in ~/.ssh/backups. A missing public key file is written too.
    Convert {
        name: String,
        #[command(flatten)]
        source: Source,
    },
    /// Confirm that an imported key is your own, so that its signatures are trusted
    Claim { name: String },
    /// Change, add or remove the passphrase of a key
    Passwd {
        name: String,
        /// Current passphrase
        #[command(flatten)]
        source: Source,
        #[command(flatten)]
        new: passphrase::New,
    },
    /// Delete a key with its certificate
    Delete { name: String },
    /// Print the public key
    Export {
        name: String,
        #[command(flatten)]
        target: Target,
    },
    /// Manage the keys held by the running SSH agent
    #[command(subcommand)]
    Agent(Agent),
    /// Connect to hosts
    #[command(subcommand)]
    Host(Host),
    /// Find devices in your Tailscale network
    #[command(subcommand)]
    Tailscale(tailscale::Command),
    /// View and edit the OpenSSH configuration
    Config(Config),
}

#[derive(Debug, Args)]
pub struct Generate {
    /// Name of the key file
    name: String,
    /// Algorithm; see `keymanager algorithms`
    #[arg(long)]
    algorithm: Option<SshAlgorithm>,
    /// Comment stored with the key
    #[arg(long, default_value = "")]
    comment: String,
    #[command(flatten)]
    source: Source,
    /// Store the key without protection
    #[arg(long, conflicts_with_all = ["passphrase_file", "passphrase_fd"])]
    no_passphrase: bool,
}

#[derive(Debug, Subcommand)]
pub enum Agent {
    /// List the keys in the agent
    List,
    /// Add a key to the agent that SSH uses now
    ///
    /// The agent of Key Manager asks you when a program uses the key for the first
    /// time. `keymanager agent add` has more choices for it.
    Add {
        name: String,
        /// Remove the key again after this many minutes
        #[arg(long, value_name = "MINUTES", value_parser = clap::value_parser!(u64).range(1..=525_600))]
        lifetime: Option<u64>,
        #[command(flatten)]
        source: Source,
    },
    /// Remove a key; its file stays
    Remove { name: String },
}

#[derive(Debug, Subcommand)]
pub enum Host {
    /// List the hosts in the configuration
    List,
    /// Open a session in this terminal
    Connect {
        host: String,
        /// Wait for a key press if the connection fails
        #[arg(long, hide = true)]
        wait_on_error: bool,
    },
    /// Check whether logging in with a key works
    ///
    /// In a terminal, you are asked for the passphrase of the key if it is needed. No
    /// command runs on the server.
    ///
    /// Ends with 3 if the server has another key than before or a revoked one, 4 if
    /// OpenSSH does not know its key yet, and 6 if it cannot be reached.
    Test { host: String },
    /// Show which keys of a server OpenSSH remembers
    KnownKeys { host: String },
    /// Make OpenSSH forget the key of a server that has a new one
    ///
    /// Do this only if you know why the key changed, and have the new fingerprint
    /// from the administrator. Otherwise somebody may be between you and the server.
    /// The files are copied to ~/.ssh/backups first.
    ForgetKey { host: String },
    /// Show which keys can log in to your account on the host
    ///
    /// Also shows the host's own keys that can log in to this computer.
    Keys { host: String },
    /// Remove keys from your account on the host
    ///
    /// In a terminal, you can choose from a list. Keys that are not on this computer can
    /// be removed too. To stop the host from logging in here, use `--both-ways`.
    RemoveKey {
        host: String,
        #[command(flatten)]
        choice: access::Choice,
        /// Wait for a key press before closing
        #[arg(long, hide = true)]
        wait: bool,
    },
    /// Add a public key to your account on the host
    DeployKey {
        host: String,
        /// Name of the key
        #[arg(long)]
        key: String,
        /// Also let your account on the host log in to this computer
        ///
        /// The host uses its own key, which is created there if it has none. In a
        /// terminal, you are asked for the file name and the passphrase of a new key.
        #[arg(long)]
        both_ways: bool,
        #[command(flatten)]
        remote: RemoteKey,
        /// Port of the server, if not the one in the configuration
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
        port: Option<u16>,
        /// Wait for a key press before closing
        #[arg(long, hide = true)]
        wait: bool,
        /// Folder in which the window waits for the result
        #[arg(long, hide = true)]
        report: Option<PathBuf>,
    },
}

/// The key of a host that may log in here.
#[derive(Debug, Args)]
pub struct RemoteKey {
    /// File name of the key on the host, in ~/.ssh there
    ///
    /// If there is no such key, it is created. Without this option, a key that the
    /// host has already is used.
    #[arg(long = "remote-name", value_name = "NAME", requires = "both_ways", value_parser = new_name)]
    name: Option<String>,
    /// Read the passphrase for a new key on the host from the first line of a file
    #[arg(
        long = "remote-passphrase-file",
        value_name = "FILE",
        requires = "both_ways"
    )]
    passphrase_file: Option<PathBuf>,
    /// Create the key on the host without a passphrase
    #[arg(
        long = "remote-no-passphrase",
        requires = "both_ways",
        conflicts_with = "passphrase_file"
    )]
    no_passphrase: bool,
}

fn new_name(text: &str) -> Result<String, store::StoreError> {
    store::check_new_name(text).map(|()| text.to_owned())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum File {
    /// ~/.ssh/config
    Config,
    /// ~/.ssh/keymanager.conf, for systems where the other file is read-only
    Hosts,
}

#[derive(Debug, Args)]
pub struct Config {
    /// The file to work with
    #[arg(long, value_enum, default_value_t = File::Config)]
    file: File,
    #[command(subcommand)]
    action: ConfigAction,
}

/// Nothing is written without `--save`.
#[derive(Debug, Args)]
pub(super) struct Save {
    /// Write the change, after making a dated backup
    #[arg(long)]
    save: bool,
}

#[derive(Debug, Subcommand)]
enum ConfigAction {
    /// Print the file
    Show,
    /// Let OpenSSH check the file
    Check,
    /// Print the configuration as home-manager options
    Nix,
    /// Add a section for a host
    AddHost {
        host: String,
        /// Options for the host, such as `User=me`
        #[arg(value_name = "OPTION=VALUE")]
        options: Vec<String>,
        #[command(flatten)]
        save: Save,
    },
    /// Remove the section of a host
    RemoveHost {
        host: String,
        #[command(flatten)]
        save: Save,
    },
    /// Set an option for a host
    Set {
        host: String,
        option: String,
        value: String,
        #[command(flatten)]
        save: Save,
    },
    /// Remove an option from a host
    Unset {
        host: String,
        option: String,
        #[command(flatten)]
        save: Save,
    },
    /// List the backups, newest first
    Backups,
    /// Restore a backup
    Restore {
        /// File name from `backups`
        backup: String,
        #[command(flatten)]
        save: Save,
    },
}

#[derive(Serialize)]
struct KeyRow<'a> {
    name: &'a str,
    algorithm: &'a str,
    strength: Option<&'static str>,
    fingerprint: &'a str,
    comment: Option<&'a str>,
    private_key: &'static str,
    /// Whether `ssh convert` has something to do.
    old_format: bool,
    /// What should be replaced or converted.
    outdated: Vec<OldRow<'a>>,
    public_key: &'a str,
    security_key: Option<SecurityKeyRow<'a>>,
}

/// Unknown properties are null, because the file is locked.
#[derive(Serialize)]
struct SecurityKeyRow<'a> {
    application: &'a str,
    needs_touch: Option<bool>,
    needs_pin: Option<bool>,
}

const fn private_state(private: PrivatePart) -> &'static str {
    match private {
        PrivatePart::Missing => "missing",
        PrivatePart::Encrypted | PrivatePart::OldFormat { encrypted: true } => "encrypted",
        PrivatePart::Unencrypted | PrivatePart::OldFormat { encrypted: false } => "unencrypted",
        PrivatePart::Unsupported => "unsupported",
    }
}

impl<'a> KeyRow<'a> {
    fn new(key: &'a KeyEntry, warnings: &'a [Outdated]) -> Self {
        Self {
            name: &key.name,
            algorithm: &key.algorithm,
            strength: key.strength.map(km_core::algorithm::Strength::id),
            fingerprint: &key.fingerprint,
            comment: known(&key.comment),
            private_key: private_state(key.private),
            old_format: key.private.is_old(),
            outdated: outdated(warnings),
            public_key: &key.public_key,
            security_key: key.security_key.as_ref().map(|device| SecurityKeyRow {
                application: &device.application,
                needs_touch: device.touch,
                needs_pin: device.pin,
            }),
        }
    }
}

pub fn print_key(key: &KeyEntry, out: &Output) -> Result<()> {
    out.print(KeyRow::new(key, &ssh_keys::warnings(key)), &describe(key))
}

pub fn print_keys(keys: &[KeyEntry], out: &Output) -> Result<()> {
    print_list(keys, &keys.iter().map(describe).collect::<String>(), out)
}

fn print_list(keys: &[KeyEntry], text: &str, out: &Output) -> Result<()> {
    let warnings: Vec<_> = keys.iter().map(ssh_keys::warnings).collect();
    let rows = keys.iter().zip(&warnings);
    let rows: Vec<_> = rows.map(|(key, old)| KeyRow::new(key, old)).collect();
    out.print(rows, text)
}

/// Lists the keys, and those about which only the name is known.
fn list(keys: &[KeyEntry], unlisted: &[Unlisted], cx: &Context) -> Result<()> {
    let mut text: String = keys.iter().map(describe).collect();
    let locked: Vec<_> = unlisted.iter().filter(|k| k.problem.is_none()).collect();
    if !locked.is_empty() {
        if !text.is_empty() {
            text.push('\n');
        }
        text += "Encrypted in an old format, which has to be converted to show more:\n";
        text += &lines(&locked, |text, key| {
            let command = ssh_keys::convert_command(&key.name);
            writeln!(text, "{:<20} {command}", printable(&key.name))
        });
    }
    print_list(keys, &text, &cx.out)?;
    for key in keys {
        warn_about(&key.name, ssh_keys::warnings(key), cx);
    }
    for key in unlisted {
        match &key.problem {
            None => warn_about(&key.name, [ssh_keys::locked(&key.name)], cx),
            Some(problem) => cx.message(&format!("{}: {problem}", key.name)),
        }
    }
    Ok(())
}

fn warn_about(name: &str, warnings: impl IntoIterator<Item = Outdated>, cx: &Context) {
    for warning in warnings {
        cx.message(&format!("{name}: {warning}"));
    }
}

/// Tells what is outdated about a key that is about to be used.
pub fn warn(keys: &KeyStore, name: &str, cx: &Context) {
    warn_about(name, ssh_keys::warnings_for(keys, name), cx);
}

/// Asks for the passphrase of a key if it has one, after telling what is outdated
/// about the key.
pub fn key_passphrase(name: &str, source: &Source, cx: &Context) -> Result<Option<SecretString>> {
    let keys = KeyStore::new(cx.paths.ssh());
    let private = keys.private_part(name)?;
    warn(&keys, name, cx);
    ask_for(name, private, source, cx)
}

fn ask_for(
    name: &str,
    private: PrivatePart,
    source: &Source,
    cx: &Context,
) -> Result<Option<SecretString>> {
    if !private.is_encrypted() {
        return Ok(None);
    }
    let question = Subject::Ssh.passphrase_question(name);
    source.existing(&question, cx.batch).map(Some)
}

fn describe(key: &KeyEntry) -> String {
    let strength = key.strength.map_or("Unknown", |s| s.label());
    let mut text = format!(
        "{:<20} {:<21} {:<10} {:<12} {} {}\n",
        printable(&key.name),
        printable(&key.algorithm),
        strength,
        private_state(key.private),
        key.fingerprint,
        printable(&key.comment)
    );
    if let Some(device) = &key.security_key {
        let note = crate::cards::describe_security_key(device);
        // Writing to a string cannot fail.
        let _ = writeln!(text, "{:<20} {note}", "");
    }
    text
}

pub fn client(paths: &km_platform::paths::Paths) -> Client {
    if !paths.is_relocated() {
        return Client::new();
    }
    let config = paths.ssh_config();
    if config.exists() {
        Client::with_config(config)
    } else {
        // OpenSSH refuses a missing file, but knows this word.
        Client::with_config("none")
    }
}

pub fn run(command: &Command, cx: &Context) -> Result<Exit> {
    let keys = KeyStore::new(cx.paths.ssh());
    let out = &cx.out;
    match command {
        Command::List => list(&keys.list()?, &unlisted_keys(cx.paths.ssh())?, cx)?,
        Command::Generate(args) => {
            // Checked before asking for a passphrase twice.
            store::check_new_name(&args.name)?;
            let algorithm =
                super::algorithm(args.algorithm, new_keys::ssh, new_keys::ssh_warning, cx)?;
            let secret = if args.no_passphrase {
                None
            } else {
                Some(args.source.new_one(cx.batch)?)
            };
            let key = cx.wait("Creating the key", || {
                keys.generate(&args.name, algorithm, &args.comment, secret.as_ref())
            })?;
            record(&cx.paths, "Created an SSH key", &key.name);
            print_key(&key, out)?;
        }
        Command::Import {
            name,
            file,
            mine,
            source,
        } => import(name, file, *mine, source, cx)?,
        Command::Convert { name, source } => convert(name, source, &keys, cx)?,
        Command::Claim { name } => {
            let key = keys.get(name)?;
            if key.private == PrivatePart::Missing {
                bail!("only the public part of {name} is here");
            }
            cx.confirm(&format!(
                "Is the key {name} ({}) your own?",
                key.fingerprint
            ))?;
            own::claim_ssh(&cx.paths, &key.fingerprint)?;
            record(&cx.paths, "Confirmed an own SSH key", name);
            cx.message(&format!("{name} counts as your own key now."));
        }
        Command::Passwd { name, source, new } => {
            let old = if keys.private_part(name)?.is_encrypted() {
                let name = printable(name);
                let question = format!("Current passphrase of the SSH key {name}: ");
                Some(source.existing(&question, cx.batch)?)
            } else {
                None
            };
            let new = new.read(cx.batch)?;
            let original = keys.change_passphrase(name, old.as_ref(), new.as_ref())?;
            record(&cx.paths, "Changed a passphrase", name);
            cx.message(&ssh_keys::changed_passphrase(name, original.as_deref()));
            warn(&keys, name, cx);
        }
        Command::Delete { name } => {
            let key = keys.get(name)?;
            let (name, id) = (&key.name, &key.fingerprint);
            let question = match (key.link_target(), key.certificate()) {
                (Some(target), _) => format!(
                    "Delete the link {name} ({id})? The key itself stays in {}.",
                    target.display()
                ),
                (None, Some(_)) => {
                    format!("Delete {name} ({id}) and its certificate permanently?")
                }
                (None, None) => format!("Delete {name} ({id}) permanently?"),
            };
            if let Some(note) = crate::rotation::git_note(&cx.paths, &key, None) {
                cx.message(&note);
            }
            cx.confirm(&question)?;
            cx.message(&delete_key(&cx.paths, &key)?);
        }
        Command::Export { name, target } => {
            let text = format!("{}\n", keys.get(name)?.public_key);
            target.export(text.as_bytes(), Access::Default, cx, || out.text(&text))?;
        }
        Command::Agent(command) => agent(command, &keys, cx)?,
        Command::Host(command) => return host(command, &keys, cx),
        Command::Tailscale(command) => tailscale::run(command, cx)?,
        Command::Config(command) => config(command, cx)?,
    }
    Ok(Exit::Success)
}

/// Copies a key into the folder of SSH.
fn import(name: &str, file: &Path, mine: bool, source: &Source, cx: &Context) -> Result<()> {
    let is_locked = own::import_needs_passphrase(file)?;
    let secret = if is_locked {
        // Checked before asking.
        KeyStore::new(cx.paths.ssh()).check_new(name)?;
        let question = format!("Passphrase of the SSH key in {}: ", file.display());
        Some(source.existing(&question, cx.batch)?)
    } else {
        None
    };
    let key = own::import_ssh(&cx.paths, file, name, secret.as_ref())?;
    record(&cx.paths, "Imported an SSH key", &key.name);
    let known = own::is_own_ssh(&cx.paths, &key.fingerprint);
    if !known && (mine || cx.is_mine(&key.name)?) {
        own::claim_ssh(&cx.paths, &key.fingerprint)?;
    } else if !known {
        cx.message(&format!("{} is not verified. {}", key.name, own::SSH_HINT));
    }
    print_key(&key, &cx.out)?;
    if is_locked {
        cx.message(&format!(
            "The copy has the current format. {} still has the old protection, so delete it when \
             you no longer need it.",
            file.display()
        ));
    }
    warn_about(&key.name, ssh_keys::warnings(&key), cx);
    Ok(())
}

/// Gives a key the current format, and shows it.
fn convert(name: &str, source: &Source, keys: &KeyStore, cx: &Context) -> Result<()> {
    let private = keys.private_part(name)?;
    let secret = if private.is_old() {
        ask_for(name, private, source, cx)?
    } else {
        None
    };
    match ssh_keys::convert(&cx.paths, name, secret.as_ref())? {
        Some(message) => cx.message(&message),
        None => cx.message(&format!("{name} has the current format already.")),
    }
    print_key(&keys.get(name)?, &cx.out)?;
    warn(keys, name, cx);
    Ok(())
}

fn agent(command: &Agent, keys: &KeyStore, cx: &Context) -> Result<()> {
    match command {
        Agent::List => {
            #[derive(Serialize)]
            struct Row<'a> {
                algorithm: &'a str,
                fingerprint: &'a str,
                comment: Option<&'a str>,
            }
            let keys = agent_client::list()?;
            let rows = keys.iter().map(|key| Row {
                algorithm: &key.algorithm,
                fingerprint: &key.fingerprint,
                comment: known(&key.comment),
            });
            let rows: Vec<_> = rows.collect();
            let text = lines(&keys, |text, key| {
                let (algorithm, comment) = (printable(&key.algorithm), printable(&key.comment));
                writeln!(text, "{algorithm:<20} {} {comment}", key.fingerprint)
            });
            cx.out.print(&rows, &text)
        }
        Agent::Add {
            name,
            lifetime,
            source,
        } => {
            let secret = key_passphrase(name, source, cx)?;
            let lifetime = lifetime.map(|minutes| Duration::from_secs(minutes * 60));
            let warning = agent_keys::add_ssh_in_use(&cx.paths, name, secret.as_ref(), lifetime)?;
            record(&cx.paths, "Added a key to the SSH agent", name);
            cx.message(&format!("Added {name} to the agent."));
            if let Some(warning) = warning {
                cx.message(&format!("warning: {warning}"));
            }
            Ok(())
        }
        Agent::Remove { name } => {
            agent_client::remove(&keys.get(name)?.public_key)?;
            record(&cx.paths, "Removed a key from the SSH agent", name);
            cx.message(&format!("Removed {name} from the agent."));
            Ok(())
        }
    }
}

/// Keeps a terminal window open so that messages can be read.
pub fn wait_for_enter() {
    if std::io::stdin().is_terminal() {
        ask("\nPress Enter to close this window. ");
        let _ = std::io::stdin().read_line(&mut String::new());
    }
}

/// Lists the hosts that have a section in the configuration.
fn list_hosts(cx: &Context) -> Result<()> {
    #[derive(Serialize)]
    struct Row {
        host: String,
        host_name: Option<String>,
        user: Option<String>,
        port: Option<u16>,
        file: PathBuf,
        /// Key files that the section names and that do not exist any more.
        missing_keys: Vec<PathBuf>,
    }
    let mut rows = Vec::new();
    for file in user_files(&cx.paths)? {
        for section in file.document.sections() {
            let Scope::Host(names) = &section.scope else {
                continue;
            };
            if section.scope.is_general() {
                continue;
            }
            let get = |option| section.get(option).map(str::to_owned);
            rows.extend(names.iter().map(|name| Row {
                host: name.clone(),
                host_name: get("HostName"),
                user: get("User"),
                port: get("Port").and_then(|port| port.parse().ok()),
                file: file.path.clone(),
                missing_keys: section.missing_keys(),
            }));
        }
    }
    let text = lines(&rows, |text, row| {
        let name = row.host_name.as_deref().unwrap_or(&row.host);
        let user = row.user.as_deref().map_or_default(|u| format!("{u}@"));
        let port = row.port.map_or_default(|p| format!(":{p}"));
        write!(text, "{:<24} {user}{name}{port}", row.host)?;
        for key in &row.missing_keys {
            write!(text, "  (key missing: {})", key.display())?;
        }
        writeln!(text)
    });
    cx.out.print(&rows, &text)
}

/// The word for the result of a test, and the exit code.
const fn test_result(report: &TestReport) -> (&'static str, Exit) {
    match (report.outcome, report.host_key_issue) {
        (Outcome::Success, _) => ("success", Exit::Success),
        (Outcome::Unreachable, _) => ("unreachable", Exit::Unreachable),
        (Outcome::NeedsAnswer, _) => ("needs-answer", Exit::Failure),
        (Outcome::AuthenticationFailed, _) => ("authentication-failed", Exit::Failure),
        (Outcome::HostKeyProblem, Some(HostKeyIssue::Changed)) => ("changed-host-key", Exit::Wrong),
        (Outcome::HostKeyProblem, Some(HostKeyIssue::Revoked)) => ("revoked-host-key", Exit::Wrong),
        (Outcome::HostKeyProblem, Some(HostKeyIssue::New) | None) => {
            ("unknown-host-key", Exit::Unknown)
        }
        // This says nothing about the server itself.
        (Outcome::HostKeyProblem, Some(HostKeyIssue::OnTheWay)) => {
            ("host-key-on-the-way", Exit::Failure)
        }
    }
}

fn test_host(client: &Client, host: &str, cx: &Context) -> Result<Exit> {
    #[derive(Serialize)]
    struct Row<'a> {
        outcome: &'static str,
        /// Fingerprint of the key that the server has.
        host_key: Option<&'a str>,
        /// What OpenSSH remembers, if the server has another key now.
        known_keys: Vec<KnownRow<'a>>,
        key_exchange: Option<&'a str>,
        post_quantum: Option<bool>,
        /// What OpenSSH said.
        messages: Option<&'a str>,
    }
    let report = cx.wait(&format!("Connecting to {}", printable(host)), || {
        client.test(host)
    })?;
    let asks = report.outcome == Outcome::NeedsAnswer && super::keys::is_interactive(cx);
    let report = if asks {
        cx.message("The server accepts your key. Logging in with it…");
        client.test_asking(host, &Asking::Terminal)?
    } else {
        report
    };
    let (outcome, exit) = test_result(&report);
    let known_keys = host_keys::known(client, host, &report);
    let mut text = host_keys::explain(host, &report, &known_keys)
        .unwrap_or_else(|| explain(report.outcome).to_owned());
    text.push('\n');
    if let Some(kex) = &report.key_exchange {
        let kind = match report.is_quantum_safe() {
            Some(true) => "post-quantum",
            _ => "not post-quantum",
        };
        // Writing to a string cannot fail.
        let _ = writeln!(text, "Key exchange: {kex} ({kind})");
    }
    // In the terminal, they were shown as they came.
    if report.outcome != Outcome::Success && !report.messages.is_empty() && !asks {
        // The server can put text of its own in here.
        for line in report.messages.lines() {
            let _ = writeln!(text, "{}", printable(line));
        }
    }
    let row = Row {
        outcome,
        host_key: report.host_key.as_deref(),
        known_keys: host_keys::rows(&known_keys),
        key_exchange: report.key_exchange.as_deref(),
        post_quantum: report.is_quantum_safe(),
        messages: known(&report.messages),
    };
    cx.out.print(row, &text)?;
    Ok(exit)
}

fn host(command: &Host, keys: &KeyStore, cx: &Context) -> Result<Exit> {
    let client = client(&cx.paths);
    match command {
        Host::List => list_hosts(cx)?,
        Host::Connect {
            host,
            wait_on_error,
        } => {
            if *wait_on_error {
                // In a window of its own, where nobody saw the command.
                cx.message(&format!("Connecting to {}…", printable(host)));
            }
            let status = client.connect(host)?.status()?;
            // OpenSSH uses 255 for its own errors, otherwise the exit code of
            // the last command, which is no reason to keep a window open.
            if status.code() == Some(255) {
                if *wait_on_error {
                    wait_for_enter();
                }
                return Ok(Exit::Failure);
            }
        }
        Host::Test { host } => return test_host(&client, host, cx),
        Host::KnownKeys { host } => return host_keys::show(&client, host, cx),
        Host::ForgetKey { host } => return host_keys::forget(&client, host, cx),
        Host::Keys { host } => access::show(&client, host, cx)?,
        Host::RemoveKey { host, choice, wait } => {
            let result = access::remove(&client, host, choice, cx);
            return end_of(result, *wait, cx);
        }
        Host::DeployKey {
            host,
            key,
            both_ways,
            remote,
            port,
            wait,
            report,
        } => {
            let client = client.with_port(*port);
            let both_ways = both_ways.then_some(remote);
            let work = || {
                let reporter = report.as_deref().map(Reporter::start).transpose()?;
                let result = keys.get(key).map_err(Into::into).and_then(|key| {
                    warn_about(&key.name, ssh_keys::warnings(&key), cx);
                    deploy(&client, host, &key, both_ways, cx)
                });
                if let Some(reporter) = reporter {
                    let problem = match &result {
                        Ok(deployed) => deployed.problem().map(str::to_owned),
                        Err(error) => Some(format!("{error:#}")),
                    };
                    reporter.finish(problem.as_deref());
                }
                Ok(result?.is_complete)
            };
            return end_of(work(), *wait, cx);
        }
    }
    Ok(Exit::Success)
}

/// Ends a command that may have a window of its own. It closes only after the user has
/// read what happened. `result` tells whether everything was done.
fn end_of(result: Result<bool>, wait: bool, cx: &Context) -> Result<Exit> {
    if wait {
        if let Err(error) = &result {
            cx.out
                .error(&format!("{error:#}"), super::exit::code(error));
        }
        wait_for_enter();
    }
    Ok(if result? {
        Exit::Success
    } else {
        Exit::Failure
    })
}

/// What became of installing a key.
#[derive(Debug, Default)]
struct Deployed {
    /// Whether nothing is left to do for the user.
    is_complete: bool,
    /// Whether the server accepts the key, as far as it tells.
    works: bool,
}

impl Deployed {
    /// What the window tells the user, who has read the details in the terminal.
    const fn problem(&self) -> Option<&'static str> {
        if !self.works {
            Some("the key cannot log in there yet; the terminal says why")
        } else if !self.is_complete {
            Some("the host cannot log in here yet; the terminal says why")
        } else {
            None
        }
    }
}

/// Adds a key to the account on a host, and the key of that account here if the
/// user wants it `both_ways`. Returns false if something is left for the user to do.
fn deploy(
    client: &Client,
    host: &str,
    key: &KeyEntry,
    both_ways: Option<&RemoteKey>,
    cx: &Context,
) -> Result<Deployed> {
    let passphrase = both_ways.map(RemoteKey::passphrase).transpose()?.flatten();
    if both_ways.is_some() {
        // Asked first, so that nothing has changed anywhere if the answer is no.
        cx.confirm(&format!(
            "Whoever controls your account on {host} will be able to log in to this computer as \
             you. Go on?"
        ))?;
    }
    cx.message(&format!("Connecting to {}…", printable(host)));
    let login = Login::open(client, host)?;
    if !super::keys::may_run_commands(&login, host, cx)? {
        bail!("nothing was sent to {host}; add the key there in another way");
    }
    cx.message("Logged in. Installing the key…");
    let mut deployed = install(&login, host, key, cx)?;
    if !deployed.works {
        // The user knows why by now.
    } else if km_ssh::rotation::refuses(client, host, &key.public_key).unwrap_or(false) {
        // For example because others may write to the home directory there.
        cx.message(&format!(
            "warning: {host} has {} in its list, but does not accept it. Check the settings of its \
             SSH server, and the permissions of ~ and ~/.ssh there.",
            key.name
        ));
        deployed = Deployed::default();
    } else {
        cx.message(&format!("{} can now log in to {host}.", key.name));
    }
    if let Some(remote) = both_ways {
        cx.message(&format!("Looking for the key of {}…", printable(host)));
        let key = key_of_host(&login, host, remote, passphrase, cx)?;
        deployed.is_complete &= let_in(&key, host, cx)?;
    }
    Ok(deployed)
}

/// Installs a key on a host. Returns false if the user has to do it instead.
fn install(login: &Login, host: &str, key: &KeyEntry, cx: &Context) -> Result<Deployed> {
    let name = &key.name;
    let is_refused = login.accepted().accepts(&key.public_key) == Some(false);
    if is_refused {
        cx.message(&super::keys::refused_kind(host, name, &key.public_key));
    }
    let account = login.account()?;
    if let Some(account) = account.filter(|account| !account.takes_keys()) {
        if login.knows(&account, &key.public_key)? {
            return Ok(Deployed {
                is_complete: true,
                works: !is_refused,
            });
        }
        cx.message(&format!(
            "{host} does not take new keys from ~/.ssh/authorized_keys, so {name} cannot log in \
             there yet. {}",
            account.instructions(host, &key.public_key)
        ));
        return Ok(Deployed::default());
    }
    login.install_key(&key.public_key)?;
    record(&cx.paths, INSTALLED_SSH_KEY, &format!("{name} on {host}"));
    if is_refused {
        cx.message(&format!("{name} is now in the list of keys on {host}."));
    }
    Ok(Deployed {
        is_complete: true,
        works: !is_refused,
    })
}

impl RemoteKey {
    /// The passphrase from the file, if the user named one.
    fn passphrase(&self) -> Result<Option<SecretString>> {
        let Some(file) = &self.passphrase_file else {
            return Ok(None);
        };
        let without = "; use --remote-no-passphrase for an unprotected key";
        passphrase::not_empty(passphrase::read_file(file)?, without).map(Some)
    }
}

/// Finds the key of the account on a host, or creates one. In a terminal, the user is
/// asked for what the options do not say.
fn key_of_host(
    login: &Login,
    host: &str,
    remote: &RemoteKey,
    mut passphrase: Option<SecretString>,
    cx: &Context,
) -> Result<HostKey> {
    let can_ask = !cx.batch && std::io::stdin().is_terminal();
    let host = &printable(host);
    let ours = KeyStore::new(cx.paths.ssh()).list()?;
    let mut wanted = Wanted {
        name: remote.name.as_deref(),
        algorithm: new_keys::ssh(&Settings::load(&cx.paths)?.defaults).algorithm,
        our_keys: &ours,
    };
    let mut found = login.find_key(&wanted)?;
    let chosen;
    if found.is_none() && wanted.name.is_none() && can_ask {
        cx.message(&format!("{host} has no key yet, so one is created there."));
        (chosen, found) = ask_remote_name(login, host, &wanted, cx)?;
        wanted.name = chosen.as_deref();
    }
    if let Some(key) = found {
        cx.message(&format!(
            "{host} has the key ~/.ssh/{} already. It is used as it is, with the passphrase \
             that it has. For another one, use --both-ways with --remote-name.",
            key.name
        ));
        return Ok(key);
    }
    if passphrase.is_none() && !remote.no_passphrase && can_ask {
        passphrase = passphrase::ask_optional(&format!("the new key on {host}"))?;
    }
    cx.message(&format!("Creating a key on {host}…"));
    let key = login.create_key(&wanted, passphrase.as_ref())?;
    let protection = if passphrase.is_some() {
        "with the passphrase"
    } else {
        "without a passphrase"
    };
    cx.message(&format!(
        "Created the key ~/.ssh/{} on {host}, {protection}.",
        key.name
    ));
    if !key.has_usual_name() {
        cx.message(&format!(
            "OpenSSH on {host} does not try this key by itself. Use it there with ssh -i \
             '~/.ssh/{0}', or add this line to ~/.ssh/config there: IdentityFile \"~/.ssh/{0}\"",
            key.name
        ));
    }
    Ok(key)
}

/// Asks for the file name of a new key on a host. Returns none for the usual one, and
/// the key if there is one with that name.
fn ask_remote_name(
    login: &Login,
    host: &str,
    wanted: &Wanted<'_>,
    cx: &Context,
) -> Result<(Option<String>, Option<HostKey>)> {
    let usual = way_back::usual_name(wanted.algorithm);
    loop {
        let text = super::answer(&format!("File name of the key on {host} [{usual}]: "))?;
        let name = text.trim();
        if name.is_empty() || name == usual {
            return Ok((None, None));
        }
        if let Err(error) = store::check_new_name(name) {
            cx.message(&format!("{error}. Try again."));
            continue;
        }
        let wanted = Wanted {
            name: Some(name),
            ..*wanted
        };
        match login.find_key(&wanted) {
            Ok(found) => return Ok((Some(name.to_owned()), found)),
            Err(error @ SessionError::Taken(_)) => cx.message(&format!("{error}.")),
            Err(error) => return Err(error.into()),
        }
    }
}

/// Allows a host to log in to this computer with its key. Returns false if the user has
/// to do it instead.
fn let_in(key: &HostKey, host: &str, cx: &Context) -> Result<bool> {
    let fingerprint = &key.fingerprint;
    let list = cx.paths.ssh_authorized_keys();
    let account = account_here(&cx.paths);
    if !account.takes_keys() {
        if account.knows_here(&key.public_key) {
            cx.message(&format!(
                "This computer accepts the key of {host} ({fingerprint}) already."
            ));
            return Ok(true);
        }
        cx.message(&format!(
            "This computer does not take new keys from ~/.ssh/authorized_keys, so {host} \
             ({fingerprint}) cannot log in here yet. {}",
            account.instructions("this computer", &key.public_key)
        ));
        return Ok(false);
    }
    let place = list.display();
    // The user can add the line there if we may not.
    let is_added = way_back::authorize(&list, &key.public_key)
        .with_context(|| format!("add this line to {place} yourself: {}", key.public_key))?;
    if is_added {
        record(&cx.paths, LET_HOST_IN, &format!("{host} ({fingerprint})"));
        cx.message(&format!(
            "Added the key of {host} ({fingerprint}) to {place}. It can log in here if this \
             computer runs an SSH server that accepts this type of key. This was not tested."
        ));
    } else {
        cx.message(&format!(
            "The key of {host} ({fingerprint}) is in {place} already."
        ));
    }
    Ok(true)
}

/// Deletes a key, and returns a message about what is left.
pub fn delete_key(paths: &Paths, key: &KeyEntry) -> Result<String> {
    let name = &key.name;
    let store = KeyStore::new(paths.ssh());
    let named_in = mentions(paths, key);
    let Some(target) = store.delete(name)? else {
        // First, so that it is noted even if the rest fails.
        record(paths, "Deleted an SSH key", name);
        // Before anything that can fail.
        let in_agent = agent_keys::forget_deleted(paths, key);
        own::forget_ssh(paths, &key.fingerprint)?;
        let mut text = format!("Deleted {name}.");
        if let Some(note) = in_agent {
            // Writing to a string cannot fail.
            let _ = write!(text, " {note}");
        }
        for original in store.originals(name) {
            // Writing to a string cannot fail.
            let _ = write!(
                text,
                " A copy from before its conversion is still in {}.",
                original.display()
            );
        }
        if !named_in.is_empty() {
            let places = named_in.join(", ");
            let _ = write!(text, " Your SSH configuration still names it: {places}.");
        }
        return Ok(text);
    };
    // Whether the key is confirmed stays known, because it still exists.
    record(paths, "Deleted a link to an SSH key", name);
    Ok(format!(
        "Deleted {name}, which was only a link. The key itself still exists in {}.",
        target.display()
    ))
}

/// One sentence about the outcome of a connection test.
pub const fn explain(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Success => "Logging in works.",
        Outcome::HostKeyProblem => {
            "The server's key is unknown or has changed. Connect once in a terminal to check it."
        }
        Outcome::NeedsAnswer => {
            "The server accepts your key, but the login was not completed. Either the key was not \
             unlocked, or the server asks for more than a key."
        }
        Outcome::AuthenticationFailed => "The server accepts none of your keys.",
        Outcome::Unreachable => "The server cannot be reached.",
    }
}

fn config(command: &Config, cx: &Context) -> Result<()> {
    let path = match command.file {
        File::Config => cx.paths.ssh_config(),
        File::Hosts => cx.paths.ssh_hosts(),
    };
    let mut file = ConfigFile::open(path)?;
    let mut document = Document::parse(file.text());
    let save = match &command.action {
        ConfigAction::Show => return cx.out.text(file.text()),
        ConfigAction::Nix => {
            return cx.out.text(&to_home_manager(&document));
        }
        ConfigAction::Check => {
            let message = if config_file::check(file.text())? {
                "OpenSSH accepts the file."
            } else {
                "Not checked: OpenSSH is missing, or the check would run a program named in the file."
            };
            cx.message(message);
            return Ok(());
        }
        ConfigAction::Backups => {
            #[derive(Serialize)]
            struct Row {
                name: String,
                file: PathBuf,
            }
            let rows = file.backups().into_iter().filter_map(|file| {
                let name = file.file_name()?.to_string_lossy().into_owned();
                Some(Row { name, file })
            });
            let rows: Vec<_> = rows.collect();
            let text = lines(&rows, |text, row| writeln!(text, "{}", row.name));
            return cx.out.print(&rows, &text);
        }
        ConfigAction::AddHost {
            host,
            options,
            save,
        } => {
            document.add_host(host)?;
            for option in options {
                let Some((name, value)) = option.split_once('=') else {
                    bail!("`{option}` is not in the form OPTION=VALUE");
                };
                document.add_value(host, name, value)?;
            }
            save
        }
        ConfigAction::RemoveHost { host, save } => {
            document.remove_host(host)?;
            save
        }
        ConfigAction::Set {
            host,
            option,
            value,
            save,
        } => {
            document.set(host, option, value)?;
            save
        }
        ConfigAction::Unset { host, option, save } => {
            if !document.unset(host, option)? {
                bail!("{option} is not set for {host}");
            }
            save
        }
        ConfigAction::Restore { backup, save } => {
            // Only names from the list, so this cannot read other files.
            let Some(path) = file
                .backups()
                .into_iter()
                .find(|path| path.file_name().is_some_and(|name| name == backup.as_str()))
            else {
                bail!("there is no backup named `{backup}`");
            };
            document = Document::parse(&std::fs::read_to_string(path)?);
            save
        }
    };
    finish(&mut file, &document.to_string(), save, &cx.out, cx)
}

/// Shows the change, and saves it if that was requested.
pub(super) fn finish(
    file: &mut ConfigFile,
    text: &str,
    save: &Save,
    out: &Output,
    cx: &Context,
) -> Result<()> {
    #[derive(Serialize)]
    struct Row {
        diff: String,
        saved: bool,
        backup: Option<PathBuf>,
    }
    let diff = similar::TextDiff::from_lines(file.text(), text)
        .unified_diff()
        .header("current", "new")
        .to_string();
    if !save.save {
        out.print(
            Row {
                diff: diff.clone(),
                saved: false,
                backup: None,
            },
            &diff,
        )?;
        cx.message("Nothing was saved. Add --save to write this change.");
        return Ok(());
    }
    let saved = file.save(text)?;
    let path = file.path().display().to_string();
    record(&cx.paths, "Changed the SSH configuration", &path);
    out.print(
        Row {
            diff: diff.clone(),
            saved: true,
            backup: saved.backup.clone(),
        },
        &diff,
    )?;
    std::io::stdout().flush()?;
    match saved.backup {
        Some(backup) => cx.message(&format!("Saved. Backup: {}", backup.display())),
        None => cx.message("Saved."),
    }
    Ok(())
}
