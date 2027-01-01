//! `keymanager agent`: the agent that signs for other programs.

use super::passphrase::Source;
use super::pgp::current_passphrase;
use super::rows::{self, OldRow};
use super::{Context, Exit};
use crate::activity::record;
use crate::agent_keys;
use crate::agent_process::{self, Current, Started};
#[cfg(unix)]
use crate::gnupg_setup;
use crate::messages::{printable, shell_quote};
use crate::prompt::{self, User};
use crate::signing_setup::{
    CAN_BE_SWAPPED, CANNOT_ASK, MISSES_LOCK, describe_key, describe_other, outdated, refuses_keys,
};
use anyhow::{Context as _, Result, bail};
use clap::{Args, Subcommand};
#[cfg(unix)]
use km_agent::client::{self, Ended};
use km_agent::client::{Client, ClientError, HeldKey};
use km_agent::policy::{Approval, Approver as _, Policy, is_until_forgotten};
use km_agent::server::{Preferences, Setup};
use km_core::outdated::Outdated;
use km_core::settings::{Agent as AgentSettings, Settings};
use km_pgp::message::works_here;
use km_pgp::store::{KeyStore, SecretPart};
#[cfg(unix)]
use km_platform::tty::Tty;
use km_ssh::agent_client;
use km_ssh::store::KeyStore as SshKeyStore;
use serde::Serialize;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Start the agent in the background, unless it is running already
    ///
    /// It keeps unlocked keys in memory only, and runs until `stop` or until
    /// the computer is turned off. Prints the same shell command as `env`, so
    /// the start file of a shell can contain `eval "$(keymanager agent start)"`.
    /// In `PowerShell`, add `keymanager agent env | Invoke-Expression`.
    Start,
    /// Run the agent in the foreground, for service managers
    ///
    /// Questions appear in this terminal, or in a window when there is no
    /// terminal or the agent runs in its background.
    Run {
        /// Offer the keys of this SSH agent too, besides those that `join`
        /// added; can be repeated
        #[arg(long, value_name = "SOCKET")]
        join: Vec<PathBuf>,
        /// Leave the terminal, for `start`
        #[arg(long, hide = true)]
        detached: bool,
    },
    /// Show the state of the agent and its keys
    Status,
    /// Let the agent use a key
    Add(Add),
    /// Make the agent forget a key; its file stays
    Remove {
        /// Name or fingerprint, as `status` shows it
        key: String,
    },
    /// Keep all keys from being used until `unlock`
    Lock {
        #[command(flatten)]
        source: Source,
    },
    /// Allow the use of the keys again
    Unlock {
        #[command(flatten)]
        source: Source,
    },
    /// Stop the agent, which forgets all keys
    Stop,
    /// Offer the keys of another SSH agent too, such as that of GnuPG
    ///
    /// Programs then find all keys through this agent. The other agent keeps
    /// its keys and decides about their use.
    Join {
        // This is the help text, which shows backticks as they are.
        #[expect(clippy::doc_markdown, reason = "part of the help text")]
        /// Socket of the other agent; by default the one that SSH programs use
        /// now, from SSH_AUTH_SOCK
        socket: Option<PathBuf>,
    },
    /// No longer offer the keys of another agent
    Leave {
        /// Socket of the other agent, as `status` shows it
        socket: PathBuf,
    },
    /// Ask questions in this terminal instead of a window
    ///
    /// For a text console, or a login from another computer. Ends when the
    /// terminal is closed. Programs that you start in this terminal, such as ssh
    /// and git, can ask here. For programs elsewhere, use --wait: at the prompt of
    /// a shell, the agent does not ask, since the shell would read the answer.
    #[cfg(unix)]
    Terminal {
        /// Use a window again, if there is a desktop
        #[arg(long)]
        off: bool,
        /// Stay here until Ctrl+C, for questions from programs elsewhere
        #[arg(long, conflicts_with = "off")]
        wait: bool,
    },
    /// Let `gpg` use this agent instead of its own
    #[cfg(unix)]
    #[command(subcommand)]
    Gnupg(GnupgCommand),
    /// Print the shell command that makes SSH programs use this agent
    Env,
    /// Ask the user in a window, for the agent itself
    #[cfg(feature = "gui")]
    #[command(hide = true)]
    Ask {
        #[cfg(feature = "offscreen")]
        #[command(flatten)]
        offscreen: crate::gui::offscreen::Options,
    },
}

#[cfg(unix)]
#[derive(Debug, Subcommand)]
pub enum GnupgCommand {
    /// Prepare GnuPG and the settings; only shows the change without --save
    ///
    /// GnuPG gets the public halves of your keys. Its own keys stay where they
    /// are and keep working.
    Setup {
        /// Write the change
        #[arg(long)]
        save: bool,
    },
    /// Leave GnuPG to its own agent again
    Undo,
}

#[derive(Debug, Args)]
pub struct Add {
    /// Name of an SSH key in ~/.ssh
    #[arg(required_unless_present = "pgp")]
    name: Option<String>,
    /// OpenPGP key instead: fingerprint, key ID or a part of the name
    #[arg(long, value_name = "KEY", conflicts_with = "name")]
    pgp: Option<String>,
    /// When to ask you: `first` at the first use by each program, `ask` each time,
    /// `always` allows without asking, or for how many minutes a yes holds
    #[arg(long, value_name = "WHEN", default_value = "first", value_parser = parse_approval)]
    approval: Approval,
    /// Forget the key after this many minutes, or `never` while the agent runs;
    /// by default as the settings say
    #[arg(long, value_name = "MINUTES", value_parser = parse_lifetime)]
    lifetime: Option<Lifetime>,
    /// Allow only this purpose: `login`, `git`, `file` or another namespace of
    /// SSH signatures; can be repeated
    #[arg(long, value_name = "PURPOSE", conflicts_with = "pgp")]
    only: Vec<String>,
    #[command(flatten)]
    source: Source,
}

/// How long the agent keeps a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lifetime {
    /// As long as the agent runs.
    Unlimited,
    Limited(Duration),
}

/// Reads a number of minutes up to a year.
fn parse_minutes(text: &str) -> Option<Duration> {
    text.parse()
        .ok()
        .filter(|minutes| (1..=AgentSettings::MAX_MINUTES).contains(minutes))
        .map(|minutes: u64| Duration::from_secs(minutes * 60))
}

fn parse_lifetime(text: &str) -> Result<Lifetime, String> {
    if text == "never" {
        return Ok(Lifetime::Unlimited);
    }
    parse_minutes(text)
        .map(Lifetime::Limited)
        .ok_or_else(|| "use `never`, or a number of minutes".to_owned())
}

fn parse_approval(text: &str) -> Result<Approval, String> {
    match text {
        "first" => Ok(Approval::FIRST),
        "always" => Ok(Approval::Always),
        "ask" => Ok(Approval::Ask),
        minutes => parse_minutes(minutes)
            .map(Approval::Remember)
            .ok_or_else(|| "use `first`, `ask`, `always`, or a number of minutes".to_owned()),
    }
}

#[derive(Serialize)]
struct KeyRow<'a> {
    name: &'a str,
    algorithm: &'a str,
    fingerprint: &'a str,
    approval: &'static str,
    remember_seconds: Option<u64>,
    seconds_left: Option<u64>,
    only: &'a [String],
    certificate: Option<&'a str>,
    /// Whether the passphrase is needed at the next use.
    waiting: bool,
    /// The card, security key or token that has the secret.
    device: Option<&'a str>,
    /// SSH fingerprints of the subkeys of an OpenPGP key that log in.
    logs_in_with: &'a [String],
    /// What the user should replace.
    outdated: Vec<OldRow<'a>>,
}

impl<'a> KeyRow<'a> {
    fn new(key: &'a HeldKey, old: Option<&'a Outdated>) -> Self {
        let (approval, remember) = match key.policy.approval {
            Approval::Always => ("always", None),
            Approval::Ask => ("ask", None),
            Approval::Remember(time) if is_until_forgotten(time) => ("first", None),
            Approval::Remember(time) => ("remember", Some(time.as_secs())),
        };
        Self {
            name: &key.name,
            algorithm: &key.algorithm,
            fingerprint: &key.fingerprint,
            approval,
            remember_seconds: remember,
            seconds_left: key.policy.lifetime.map(|time| time.as_secs()),
            only: &key.policy.only,
            certificate: key.certificate.as_deref(),
            waiting: key.waiting,
            device: key.device.as_deref(),
            logs_in_with: &key.logs_in_with,
            outdated: rows::outdated(old),
        }
    }
}

#[derive(Serialize)]
struct OtherRow<'a> {
    socket: &'a Path,
    /// `None` when the agent does not answer.
    count: Option<usize>,
}

// The same facts as in the answer of the agent, which are independent of each other.
#[expect(clippy::struct_excessive_bools, reason = "independent facts")]
#[derive(Serialize)]
struct StatusRow<'a> {
    socket: &'a Path,
    locked: bool,
    keys: Vec<KeyRow<'a>>,
    others: Vec<OtherRow<'a>>,
    misses_lock: bool,
    /// Whether it has nowhere to ask the user.
    cannot_ask: bool,
    can_be_swapped: bool,
    gnupg: Option<GnupgRow<'a>>,
}

#[derive(Serialize)]
struct GnupgRow<'a> {
    socket: &'a Path,
    problem: Option<&'a str>,
    extra_problem: Option<&'a str>,
}

fn status(socket: &Path, cx: &Context) -> Result<()> {
    let status = Client::connect(socket)?.status()?;
    let mut text = if status.locked {
        "The agent is locked.\n".to_owned()
    } else if status.keys.is_empty() {
        "The agent is running and holds no keys.\n".to_owned()
    } else {
        String::new()
    };
    for key in &status.keys {
        // Writing to a string cannot fail.
        let _ = writeln!(
            text,
            "{}  {}\n  {}, {}",
            printable(&key.name),
            key.fingerprint,
            printable(&key.algorithm),
            describe_key(key)
        );
        for login in &key.logs_in_with {
            let _ = writeln!(text, "  logs in as {login}");
        }
        if let Some(certificate) = &key.certificate {
            let _ = writeln!(text, "  with the certificate `{}`", printable(certificate));
        }
        if let Some(outdated) = outdated(key) {
            let _ = writeln!(text, "  {outdated}");
        }
    }
    for other in &status.others {
        let _ = writeln!(text, "Also offered: {}", describe_other(other));
    }
    #[cfg(unix)]
    if let Some(gnupg) = &status.gnupg {
        let _ = writeln!(text, "{}", gnupg_setup::describe(gnupg));
    }
    if status.misses_lock {
        text += MISSES_LOCK;
        text.push('\n');
    }
    if refuses_keys(&status) {
        text += CANNOT_ASK;
        text.push('\n');
    }
    if status.can_be_swapped {
        text += CAN_BE_SWAPPED;
        text.push('\n');
    }
    let old: Vec<_> = status.keys.iter().map(outdated).collect();
    let keys = status.keys.iter().zip(&old);
    let row = StatusRow {
        socket,
        locked: status.locked,
        keys: keys
            .map(|(key, old)| KeyRow::new(key, old.as_ref()))
            .collect(),
        others: status
            .others
            .iter()
            .map(|other| OtherRow {
                socket: &other.socket,
                count: other.keys,
            })
            .collect(),
        misses_lock: status.misses_lock,
        cannot_ask: status.cannot_ask,
        can_be_swapped: status.can_be_swapped,
        gnupg: status.gnupg.as_ref().map(|gnupg| GnupgRow {
            socket: &gnupg.socket,
            problem: gnupg.problem.as_deref(),
            extra_problem: gnupg.extra_problem.as_deref(),
        }),
    };
    cx.out.print(row, &text)
}

fn add(args: &Add, client: &mut Client, cx: &Context) -> Result<()> {
    let policy = Policy {
        approval: args.approval,
        lifetime: match args.lifetime {
            Some(Lifetime::Unlimited) => None,
            Some(Lifetime::Limited(time)) => Some(time),
            None => Settings::load(&cx.paths)?.agent.lifetime(),
        },
        only: args.only.clone(),
        ..Policy::default()
    };
    let name = match (&args.pgp, &args.name) {
        (Some(query), _) => {
            let store = KeyStore::new(cx.paths.openpgp());
            let key = store.find(query)?;
            if !key.has_secret() {
                bail!("only the public part of this key is here");
            }
            let is_here = key.secret != SecretPart::Missing
                && works_here(&store.secret_key(&key.info.fingerprint)?);
            let passphrase = if is_here {
                current_passphrase(&key, &args.source, cx)?
            } else if args.source.is_named() {
                bail!("the agent asks for the PIN of the card itself, at the first use");
            } else {
                None
            };
            client.add_pgp(&key.info.fingerprint, passphrase.as_ref(), policy)?;
            key.info.name().to_owned()
        }
        (None, Some(name)) => {
            let passphrase = super::ssh::key_passphrase(name, &args.source, cx)?;
            agent_keys::add_ssh(client, &cx.paths, name, passphrase.as_ref(), policy)?;
            name.clone()
        }
        (None, None) => bail!("name a key"),
    };
    record(&cx.paths, "Added a key to the agent", &name);
    cx.message(&format!("The agent now holds {}.", printable(&name)));
    if args.approval != Approval::Always
        && let Some(warning) = agent_keys::warning(client)
    {
        cx.message(&format!("warning: {warning}"));
    }
    Ok(())
}

fn remove(query: &str, client: &mut Client, cx: &Context) -> Result<()> {
    let mut keys = client.status()?.keys;
    // A key and its certificates have one fingerprint and go together.
    let mut seen = BTreeSet::new();
    keys.retain(|key| seen.insert(key.fingerprint.clone()));
    let mut found = keys.iter().filter(|key| {
        key.name == query || key.fingerprint == query || {
            // SSH keys are known by their file name too.
            let own = SshKeyStore::new(cx.paths.ssh()).get(query);
            own.is_ok_and(|own| own.fingerprint == key.fingerprint)
        }
    });
    match (found.next(), found.next()) {
        (Some(key), None) => {
            client.remove(&key.fingerprint)?;
            record(&cx.paths, "Removed a key from the agent", &key.name);
            cx.message(&format!("The agent forgot {}.", printable(&key.name)));
            Ok(())
        }
        (None, _) => bail!("the agent holds no key called `{query}`"),
        (Some(_), Some(_)) => bail!("several keys have this name; use a fingerprint"),
    }
}

/// Tells the agent, if it is running, about a change that is saved already.
fn tell_agent(
    cx: &Context,
    order: impl FnOnce(&mut Client) -> Result<(), ClientError>,
) -> Result<()> {
    match Client::connect(&cx.paths.agent_socket()).and_then(|mut client| order(&mut client)) {
        Ok(()) | Err(ClientError::NotRunning) => Ok(()),
        Err(error) => {
            Err(error).context("saved, but the running agent did not take the change over")
        }
    }
}

/// Whether our agent has taken the place of the one that would listen there. It
/// still reaches that one.
fn stands_in_at(socket: &Path, cx: &Context) -> bool {
    let status = Client::connect(&cx.paths.agent_socket()).and_then(|mut client| client.status());
    let gnupg = status.ok().and_then(|status| status.gnupg);
    gnupg.is_some_and(|gnupg| gnupg.ssh.as_deref() == Some(socket))
}

fn join(socket: Option<&Path>, cx: &Context) -> Result<()> {
    let socket = match socket {
        Some(socket) => std::path::absolute(socket)?,
        None => agent_client::socket()
            .context("SSH_AUTH_SOCK is not set; name the socket of the other agent")?,
    };
    if socket == cx.paths.agent_socket() {
        bail!("this is the agent of Key Manager itself; name the socket of the other agent");
    }
    if Client::connect(&socket).is_err() && !stands_in_at(&socket, cx) {
        bail!("no agent answers at {}", socket.display());
    }
    Settings::update(&cx.paths, |settings| {
        settings.agent.add(&socket);
    })?;
    tell_agent(cx, |client| client.join(&socket))?;
    let socket = socket.display().to_string();
    record(&cx.paths, "Joined another SSH agent", &socket);
    cx.message(&format!("The agent also offers the keys of {socket}."));
    Ok(())
}

fn leave(socket: &Path, cx: &Context) -> Result<()> {
    let mut is_known = false;
    Settings::update(&cx.paths, |settings| {
        is_known = settings.agent.join.iter().any(|known| known == socket);
        settings.agent.join.retain(|known| known != socket);
    })?;
    if !is_known {
        bail!("the settings do not name {}", socket.display());
    }
    tell_agent(cx, |client| client.leave(socket))?;
    let socket = socket.display().to_string();
    record(&cx.paths, "Left another SSH agent", &socket);
    cx.message(&format!("The agent no longer offers the keys of {socket}."));
    Ok(())
}

#[cfg(unix)]
#[derive(Serialize)]
struct GnupgPlanRow<'a> {
    socket: &'a Path,
    /// Fingerprints of the keys whose public halves GnuPG gets.
    keys: Vec<&'a str>,
    /// Keys of which GnuPG has an older copy.
    changed: Vec<&'a str>,
    /// Keys that `GnuPG` will trust as the user's own.
    trusted: Vec<&'a str>,
    /// Keys that `GnuPG` gets without trust.
    unconfirmed: Vec<&'a str>,
    unusable: Vec<&'a str>,
    in_use: bool,
    saved: bool,
}

#[cfg(unix)]
fn fingerprints<'a>(keys: impl IntoIterator<Item = &'a km_pgp::store::KeyEntry>) -> Vec<&'a str> {
    keys.into_iter().map(|key| &*key.info.fingerprint).collect()
}

#[cfg(unix)]
fn set_up_gnupg(save: bool, cx: &Context) -> Result<()> {
    let plan = gnupg_setup::plan(&cx.paths)?;
    if save {
        gnupg_setup::apply(&cx.paths, &plan)?;
        record(&cx.paths, "Set up GnuPG to use the agent", "");
    }
    let row = GnupgPlanRow {
        socket: &plan.place.socket,
        keys: fingerprints(&plan.keys),
        changed: fingerprints(&plan.changed),
        trusted: fingerprints(plan.newly_trusted()),
        unconfirmed: fingerprints(plan.unconfirmed()),
        unusable: fingerprints(&plan.unusable),
        in_use: plan.state == gnupg_setup::State::Ours,
        saved: save,
    };
    cx.out.print(row, &plan.to_string())?;
    let is_done =
        plan.is_set && plan.keys.is_empty() && plan.changed.is_empty() && plan.unmarked.is_empty();
    cx.message(&if save || is_done {
        plan.next_steps()
    } else {
        "Nothing was changed. Add --save to write this.".to_owned()
    });
    Ok(())
}

/// Where the agent listens, for `SSH_AUTH_SOCK`.
#[derive(Serialize)]
struct EnvRow<'a> {
    socket: &'a Path,
}

/// Prints how SSH programs find the agent.
fn print_env(socket: &Path, cx: &Context) -> Result<()> {
    let text = environment(&socket.display().to_string(), cfg!(windows));
    cx.out.print(EnvRow { socket }, &text)
}

fn environment(socket: &str, for_power_shell: bool) -> String {
    if for_power_shell {
        // Two quotation marks stand for one in the text.
        format!("$env:SSH_AUTH_SOCK = '{}'\n", socket.replace('\'', "''"))
    } else {
        // Understood by fish as well as by POSIX shells.
        format!("export SSH_AUTH_SOCK={}\n", shell_quote(socket))
    }
}

/// Runs the agent until it is stopped.
fn serve(socket: &Path, join: &[PathBuf], detached: bool, cx: &Context) -> Result<()> {
    // A signal ends the agent in an orderly way, which includes its sockets.
    km_platform::temporary::leave_signals_alone();
    #[cfg(unix)]
    let passed = agent_process::Passed::take()?;
    if detached {
        km_platform::process::leave_terminal().context("cannot leave the terminal")?;
    }
    // Before the first key arrives.
    if let Err(error) = km_platform::process::protect_memory() {
        cx.message(&format!(
            "The keys in memory are not protected from other programs: {error}"
        ));
    }
    // The state of the agent tells whether this was possible.
    let _ = km_platform::process::lock_memory();
    let user = User {
        #[cfg(unix)]
        chosen: std::sync::Mutex::default(),
        open: prompt::Open::default(),
        terminal: !cx.batch && std::io::stdin().is_terminal(),
        paths: cx.paths.clone(),
    };
    if !user.can_ask() {
        cx.message("There is no terminal or display, so keys that need approval are refused.");
    }
    // A mistake in the settings must not leave the user without an agent.
    let settings = Settings::load(&cx.paths)
        .inspect_err(|error| cx.message(&format!("error: {error}")))
        .unwrap_or_default()
        .agent;
    let current = Arc::new(Current::new(cx.paths.clone(), settings.clone()));
    let (known, paths) = (Arc::clone(&current), cx.paths.clone());
    let offers = Box::new(move || agent_process::offers(&paths, &known.read()));
    let paths = cx.paths.clone();
    let files = Box::new(move || agent_process::ssh_files(&paths));
    #[cfg(unix)]
    let gnupg = (settings.gnupg || passed.gnupg.iter().any(Option::is_some))
        .then(|| gnupg_setup::for_agent(&cx.paths, passed.gnupg));
    #[cfg(unix)]
    if let Some(Err(broken)) = &gnupg {
        let problem = &broken.problem;
        cx.message(&format!("error: cannot serve GnuPG: {problem}"));
    }
    let mut others = settings.join;
    others.extend(join.iter().cloned());
    let preferences = Box::new(move || {
        let agent = current.read();
        Preferences {
            lifetime: agent.lifetime(),
            forget_on_lock: agent.forget_on_lock,
        }
    });
    let openpgp = cx.paths.openpgp();
    let setup = Setup {
        socket: socket.to_owned(),
        #[cfg(unix)]
        passed: passed.ssh,
        openpgp,
        others,
        offers,
        files,
        devices: agent_process::devices(&cx.paths),
        cards: Some(Box::new(crate::cards::source)),
        #[cfg(unix)]
        gnupg,
        approver: Arc::new(user),
        preferences,
    };
    let ended = km_agent::server::run(setup, || {
        cx.message(&format!("The agent is ready at {}.", socket.display()));
    });
    // Work for which nobody waits any more ends together with this program.
    km_platform::temporary::remove_all();
    Ok(ended?)
}

/// Asks the user in a window.
#[cfg(feature = "gui")]
fn ask(
    #[cfg(feature = "offscreen")] offscreen: &crate::gui::offscreen::Options,
    cx: &Context,
) -> Result<Exit> {
    let prompt = serde_json::from_reader(std::io::stdin().lock())?;
    #[cfg(feature = "offscreen")]
    if offscreen.run_prompt(&cx.paths, &prompt)? {
        return Ok(Exit::Success);
    }
    let Some(answer) = crate::gui::prompt::run(&cx.paths, prompt)? else {
        return Ok(Exit::Failure);
    };
    cx.out.raw(answer.as_bytes())?;
    Ok(Exit::Success)
}

/// Chooses whether the agent asks its questions in this terminal.
#[cfg(unix)]
fn ask_here(socket: &Path, off: bool, wait: bool, cx: &Context) -> Result<()> {
    if off {
        Client::connect(socket)?.use_terminal(None)?;
        cx.message("The agent no longer asks in a terminal.");
        return Ok(());
    }
    let terminal = km_platform::tty::current().context("this is not a terminal")?;
    if wait {
        return wait_for_questions(socket, &terminal, cx);
    }
    Client::connect(socket)?.use_terminal(Some(&terminal))?;
    cx.message(
        "The agent asks in this terminal from now on, for programs that you start here, such as \
         ssh and git. For questions from programs elsewhere, use `keymanager agent terminal \
         --wait`.",
    );
    Ok(())
}

pub fn run(command: &Command, cx: &Context) -> Result<Exit> {
    let socket: PathBuf = cx.paths.agent_socket();
    match command {
        Command::Start => {
            match agent_process::start(&cx.paths)? {
                Started::AlreadyRunning => cx.message("The agent is already running."),
                Started::New(messages) => cx.message(&messages),
            }
            print_env(&socket, cx)?;
        }
        Command::Run { join, detached } => serve(&socket, join, *detached, cx)?,
        Command::Status => status(&socket, cx)?,
        Command::Add(args) => add(args, &mut Client::connect(&socket)?, cx)?,
        Command::Remove { key } => remove(key, &mut Client::connect(&socket)?, cx)?,
        Command::Lock { source } => {
            let mut client = Client::connect(&socket)?;
            client.lock(&source.required(cx.batch)?)?;
            cx.message("The agent is locked.");
        }
        Command::Unlock { source } => {
            let mut client = Client::connect(&socket)?;
            client.unlock(&source.existing("Password of the agent: ", cx.batch)?)?;
            cx.message("The agent is unlocked.");
        }
        Command::Stop => {
            Client::connect(&socket)?.stop()?;
            cx.message("The agent has stopped.");
        }
        Command::Join { socket } => join(socket.as_deref(), cx)?,
        Command::Leave { socket } => leave(socket, cx)?,
        #[cfg(unix)]
        Command::Terminal { off, wait } => ask_here(&socket, *off, *wait, cx)?,
        #[cfg(unix)]
        Command::Gnupg(GnupgCommand::Setup { save }) => set_up_gnupg(*save, cx)?,
        #[cfg(unix)]
        Command::Gnupg(GnupgCommand::Undo) => {
            gnupg_setup::set(&cx.paths, false)?;
            record(&cx.paths, "Left GnuPG to its own agent", "");
            cx.message(&format!("Saved. {}", gnupg_setup::undo_steps()));
        }
        Command::Env => print_env(&socket, cx)?,
        #[cfg(feature = "gui")]
        Command::Ask {
            #[cfg(feature = "offscreen")]
            offscreen,
        } => {
            let answered = ask(
                #[cfg(feature = "offscreen")]
                offscreen,
                cx,
            );
            // The agent must not take a failure for a refusal.
            return Ok(answered.unwrap_or_else(|error| {
                cx.message(&format!("error: {error:#}"));
                Exit::CannotAsk
            }));
        }
    }
    Ok(Exit::Success)
}

/// Keeps the terminal, so that no shell reads the answers along with the agent.
#[cfg(unix)]
fn wait_for_questions(socket: &Path, terminal: &Path, cx: &Context) -> Result<()> {
    let kept = Tty::open(terminal).and_then(Tty::keep);
    let kept = kept.context("cannot use this terminal")?;
    let ended = client::ask_in_terminal(socket, terminal, || {
        cx.message("The agent asks in this terminal until you press Ctrl+C.");
    });
    // Before the shell comes back, and also after an error.
    drop(kept);
    cx.message(match ended? {
        Ended::Interrupted => "\nThe agent no longer asks in a terminal.",
        Ended::AgentStopped => "The agent has stopped.",
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn power_shell_gets_a_command_that_it_understands() {
        let pipe = r"\\.\pipe\keymanager-agent-O'Neil";
        let text = "$env:SSH_AUTH_SOCK = '\\\\.\\pipe\\keymanager-agent-O''Neil'\n";
        assert_eq!(environment(pipe, true), text);
        assert_eq!(
            environment("/run/a", false),
            "export SSH_AUTH_SOCK='/run/a'\n"
        );
    }

    #[test]
    fn approval_is_a_word_or_a_time() {
        assert_eq!(parse_approval("ask"), Ok(Approval::Ask));
        assert_eq!(parse_approval("first"), Ok(Approval::FIRST));
        let hour = Approval::Remember(Duration::from_secs(3600));
        assert_eq!(parse_approval("60"), Ok(hour));
        for wrong in ["", "0", "-1", "sometimes", "99999999999999999999"] {
            assert!(parse_approval(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn lifetime_is_never_or_a_time() {
        assert_eq!(parse_lifetime("never"), Ok(Lifetime::Unlimited));
        let hour = Lifetime::Limited(Duration::from_secs(3600));
        assert_eq!(parse_lifetime("60"), Ok(hour));
        for wrong in ["", "0", "4h", "525601"] {
            assert!(parse_lifetime(wrong).is_err(), "{wrong}");
        }
    }
}
