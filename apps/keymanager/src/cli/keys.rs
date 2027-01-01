//! `keymanager keys`: the health of all keys, and replacing old ones.

use super::output::lines;
use super::passphrase::Source;
use super::ssh::{client, explain};
use super::{Context, Exit, host_keys};
use crate::activity::{INSTALLED_SSH_KEY, record};
use crate::health::{self, Finding, Severity};
use crate::messages::printable;
use crate::new_keys;
use crate::prompt::Subject;
use crate::rotation::{
    self as shared, ConfigChange, Successor, describe_step, free_name, mentions, plan_additions,
    plan_replacement, usage,
};
use anyhow::{Result, bail};
use clap::{Args, Subcommand};
use km_core::algorithm::SshAlgorithm;
use km_platform::tools::POST_QUANTUM_SSH_KEY;
use km_ssh::authorized_keys::{self, Restrictions};
use km_ssh::login::{Commands, Login};
use km_ssh::rotation::{
    Identity, KeyTest, Rotation, RotationError, Rotations, Step, check_old_key_gone,
    remove_old_key, retire,
};
use km_ssh::session::{Client, Outcome};
use km_ssh::store::{KeyEntry, KeyStore, check_new_name};
use secrecy::SecretString;
use serde::Serialize;
use std::fmt::Write as _;
use std::io::IsTerminal;
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Look for weak, unprotected and expiring keys
    ///
    /// Ends with exit code 3 if something serious is found. For OpenPGP keys,
    /// see also `pgp expire` and `pgp rotate-encryption`.
    Health {
        /// Correct file permissions and restore missing public keys
        #[arg(long)]
        fix: bool,
    },
    /// Replace an SSH key, on this computer and on your servers
    ///
    /// Asks before it connects to a server, and removes the old key there only
    /// after a login with nothing but the new one. A server is done once it no
    /// longer accepts the old key. Run this again to continue.
    Rotate(Rotate),
    /// Show the SSH keys that are being replaced
    Rotations,
    /// Stop replacing an SSH key; both keys stay as they are
    CancelRotation {
        /// Name of the old key
        name: String,
    },
}

// Each is a flag of its own on the command line and is read by its name, so no
// two can be mixed up.
#[expect(clippy::struct_excessive_bools, reason = "independent flags")]
#[derive(Debug, Args)]
pub struct Rotate {
    /// Name of the old key
    name: String,
    /// Name of the new key, which may exist already
    #[arg(long, value_name = "NAME")]
    to: Option<String>,
    /// Algorithm of the new key; see `keymanager algorithms`
    #[arg(long)]
    algorithm: Option<SshAlgorithm>,
    /// Also work on this host, besides those in your configuration; can be
    /// repeated
    #[arg(long = "host", value_name = "HOST")]
    hosts: Vec<String>,
    /// Leave this host out, for example because you changed it yourself; can be
    /// repeated
    #[arg(long, value_name = "HOST")]
    skip: Vec<String>,
    /// With --yes, also remove the old key from the servers and retire it here
    #[arg(long)]
    finish: bool,
    /// The old key is used on no server; needed to retire it when no host is
    /// known
    #[arg(long, conflicts_with = "hosts")]
    no_hosts: bool,
    /// Retire the old key although parts of the SSH configuration may use it for
    /// hosts that are not known; needed with --yes if there are such parts
    #[arg(long)]
    accept_unresolved: bool,
    /// Passphrase of the new key
    #[command(flatten)]
    source: Source,
    /// Store the new key without protection
    #[arg(long, conflicts_with_all = ["passphrase_file", "passphrase_fd"])]
    no_passphrase: bool,
    /// Wait for a key press before closing
    #[arg(long, hide = true)]
    wait: bool,
}

#[derive(Serialize)]
struct HostRow<'a> {
    host: &'a str,
    /// `waiting`, `installed`, `verified` or `finished`.
    step: Step,
}

#[derive(Serialize)]
struct RotationRow<'a> {
    old: &'a str,
    new: &'a str,
    hosts: Vec<HostRow<'a>>,
    /// Where the old private key is now, once it is retired.
    retired: Option<PathBuf>,
}

impl<'a> RotationRow<'a> {
    fn new(rotation: &'a Rotation, retired: Option<PathBuf>) -> Self {
        let hosts = rotation.hosts.iter().map(|host| HostRow {
            host: &host.name,
            step: host.step,
        });
        Self {
            old: &rotation.old,
            new: &rotation.new,
            hosts: hosts.collect(),
            retired,
        }
    }
}

fn describe(rotation: &Rotation) -> String {
    let mut text = format!("{} -> {}\n", rotation.old, rotation.new);
    for host in &rotation.hosts {
        // Writing to a string cannot fail.
        let _ = writeln!(text, "  {:<24} {}", host.name, describe_step(host.step));
    }
    text
}

fn describe_finding(finding: &Finding) -> String {
    let severity = match finding.severity {
        Severity::Serious => "SERIOUS",
        Severity::Warning => "Warning",
        Severity::Notice => "Notice",
    };
    let command = finding.command.as_deref();
    let command = command.map_or_else(String::new, |c| format!("  $ {}\n", printable(c)));
    format!(
        "{severity}  {} {}\n  {}\n  {}\n{command}",
        finding.area.label(),
        printable(&finding.subject),
        printable(&finding.problem),
        printable(&finding.solution)
    )
}

fn check_health(fix: bool, cx: &Context) -> Result<Exit> {
    let mut findings = health::check(&cx.paths)?;
    let mut failed = false;
    if fix {
        for fix in findings.iter().filter_map(|finding| finding.fix.as_ref()) {
            // One that fails must not keep the others from being fixed.
            match fix.apply(&cx.paths) {
                Ok(()) => cx.message(&format!("{}: done.", fix.label())),
                Err(error) => {
                    failed = true;
                    cx.message(&format!("{}: {error:#}", fix.label()));
                }
            }
        }
        findings = health::check(&cx.paths)?;
    }
    let text: String = findings.iter().map(describe_finding).collect();
    cx.out.print(&findings, &text)?;
    if findings.is_empty() {
        cx.message(health::ALL_GOOD);
    }
    if failed {
        bail!("not every problem could be fixed");
    }
    let serious = findings.iter().any(|f| f.severity == Severity::Serious);
    Ok(if serious { Exit::Wrong } else { Exit::Success })
}

pub fn is_interactive(cx: &Context) -> bool {
    !cx.batch && std::io::stdin().is_terminal()
}

/// Asks a question to which no is a good answer too.
fn ask(question: &str, cx: &Context) -> Result<bool> {
    if cx.yes || !is_interactive(cx) {
        // Without a terminal, this fails and names the option --yes.
        return cx.confirm(question).map(|()| true);
    }
    super::ask(question)
}

/// Whether we may run something through a login. A key for one command would run
/// that command instead, so this is never decided without the user.
pub fn may_run_commands(login: &Login, host: &str, cx: &Context) -> Result<bool> {
    match login.commands() {
        Commands::Allowed => Ok(true),
        Commands::Forced => {
            cx.message(&format!(
                "{host}: the key that logs in there may run only one command."
            ));
            Ok(false)
        }
        Commands::Unknown => {
            cx.message(&format!(
                "{host}: the server does not tell whether the key that logs in may run only one \
                 command."
            ));
            if cx.yes || !is_interactive(cx) {
                return Ok(false);
            }
            let question = "If it may, that command would run now instead of ours. Go on?";
            ask(question, cx)
        }
    }
}

/// Warns that a server does not accept a key, whoever has it in the list there.
pub fn refused_kind(host: &str, name: &str, public_key: &str) -> String {
    let instead = if public_key.starts_with(POST_QUANTUM_SSH_KEY) {
        " Post-quantum keys need OpenSSH 10.6 or newer there. For older servers, create a key with \
         `--algorithm ed25519`."
    } else {
        ""
    };
    format!(
        "warning: {host} does not accept keys of this kind, so {name} cannot log in there \
         yet.{instead}"
    )
}

/// Everything that the steps of a rotation need.
struct Work<'a> {
    cx: &'a Context,
    rotations: Rotations,
    rotation: Rotation,
    old: KeyEntry,
    new: KeyEntry,
    client: Client,
    /// Whether something did not work.
    failed: bool,
}

/// Creates the successor, or finds it, and returns its passphrase if known.
fn begin(args: &Rotate, cx: &Context) -> Result<(Rotation, Option<SecretString>)> {
    let keys = KeyStore::new(cx.paths.ssh());
    let algorithm = super::algorithm(args.algorithm, new_keys::ssh, new_keys::ssh_warning, cx)?;
    keys.get(&args.name)?;
    let existing = keys.list()?;
    let name = match &args.to {
        Some(name) => name.clone(),
        None => free_name(algorithm, &existing),
    };
    let successor = if existing.iter().any(|key| key.name == name) {
        Successor::Existing(name)
    } else {
        check_new_name(&name)?;
        cx.message(&format!("Creating the new key {name}."));
        let passphrase = if args.no_passphrase {
            None
        } else {
            Some(args.source.new_one(cx.batch)?)
        };
        Successor::New {
            name,
            algorithm,
            passphrase,
        }
    };
    let rotation = shared::start(&cx.paths, &args.name, &successor)?;
    let passphrase = match successor {
        Successor::New { passphrase, .. } => passphrase,
        Successor::Existing(_) => None,
    };
    Ok((rotation, passphrase))
}

impl Work<'_> {
    fn save(&mut self, host: &str, step: Step) -> Result<()> {
        let old = &self.rotation.old;
        self.rotation = self.rotations.update(old, |r| r.set_step(host, step))?;
        Ok(())
    }

    /// Logs in on a host, and makes sure that no command runs there that is not
    /// ours. Returns `None` if the user or we decide against going on.
    fn log_in(&mut self, host: &str, identity: Option<&Identity>) -> Result<Option<Login>> {
        self.cx
            .message(&format!("Connecting to {}…", printable(host)));
        let login = match identity {
            Some(identity) => identity.log_in(&self.client, host),
            None => Login::open(&self.client, host).map_err(RotationError::from),
        };
        let login = match login {
            Ok(login) => login,
            Err(error) => {
                self.fail(host, &printable(&error.to_string()));
                return Ok(None);
            }
        };
        if may_run_commands(&login, host, self.cx)? {
            return Ok(Some(login));
        }
        let reason = "its login may run something else than what we send, so nothing was sent.";
        self.fail(host, reason);
        Ok(None)
    }

    /// Tries whether the new key can log in.
    fn test(&self, identity: &Identity, host: &str) -> Result<KeyTest> {
        let what = format!("Testing the new key on {}", printable(host));
        Ok(self.cx.wait(&what, || identity.test(&self.client, host))?)
    }

    fn hosts(&self, wanted: impl Fn(Step) -> bool) -> Vec<String> {
        let hosts = self.rotation.hosts.iter().filter(|host| wanted(host.step));
        hosts.map(|host| host.name.clone()).collect()
    }

    fn fail(&mut self, host: &str, reason: &str) {
        self.failed = true;
        self.cx.message(&format!("{host}: {reason}"));
    }

    /// Explains why the new key does not work.
    fn explain(&mut self, host: &str, test: &KeyTest) {
        let accepts = test.report.accepted.accepts(&self.rotation.new_public_key);
        let reason = match test.report.outcome {
            Outcome::Success | Outcome::AuthenticationFailed if accepts == Some(false) => {
                "The server does not accept keys of this kind."
            }
            Outcome::Success | Outcome::AuthenticationFailed => {
                "The server does not accept the new key."
            }
            other => {
                let known = host_keys::known(&self.client, host, &test.report);
                let reason = host_keys::explain(host, &test.report, &known);
                return self.show_reason(
                    host,
                    &reason.unwrap_or_else(|| explain(other).to_owned()),
                    test,
                );
            }
        };
        self.show_reason(host, reason, test);
    }

    fn show_reason(&mut self, host: &str, reason: &str, test: &KeyTest) {
        self.fail(host, reason);
        for line in test.report.messages.lines() {
            // The server can put text of its own in here.
            self.cx.message(&format!("  {}", printable(line)));
        }
    }

    fn install(&mut self, host: &str, identity: &Identity) -> Result<()> {
        let test = self.test(identity, host)?;
        if !test.works
            && matches!(
                test.report.outcome,
                Outcome::Unreachable | Outcome::HostKeyProblem
            )
        {
            self.explain(host, &test);
            return Ok(());
        }
        let failed = self.failed;
        let doubt = match self.log_in(host, None)? {
            None => Some(self.manual_instructions()),
            Some(login) => match authorized_keys::read(&login, &self.rotation) {
                Ok(found) if found.new == found.old => None,
                Ok(found) if found.new.is_empty() && !test.works => {
                    if !self.add_key(host, &login, &found)? {
                        return Ok(());
                    }
                    None
                }
                Ok(found) => Some(self.describe_difference(&found)),
                Err(error) => Some(format!(
                    "{}. {}",
                    printable(&error.to_string()),
                    self.manual_instructions()
                )),
            },
        };
        if let Some(doubt) = doubt {
            if !self.accept_doubt(host, &doubt, test.works)? {
                return Ok(());
            }
            // The user knows better than we do.
            self.failed = failed;
        }
        if !test.works {
            let test = self.test(identity, host)?;
            if !test.works {
                self.explain(host, &test);
                return Ok(());
            }
        }
        self.save(host, Step::Verified)?;
        self.cx
            .message(&format!("{host}: logging in with {} works.", self.new.name));
        Ok(())
    }

    /// Installs the new key with the restrictions of the old one. Returns
    /// whether that worked.
    fn add_key(&mut self, host: &str, login: &Login, found: &Restrictions) -> Result<bool> {
        let public_key = &self.rotation.new_public_key;
        if login.accepted().accepts(public_key) == Some(false) {
            let warning = refused_kind(host, &self.new.name, public_key);
            self.cx.message(&warning);
        }
        if let Err(error) = authorized_keys::install(login, found, public_key) {
            let reason = printable(&error.to_string());
            self.fail(host, &reason);
            return Ok(false);
        }
        self.save(host, Step::Installed)?;
        for options in found.old.iter().filter(|options| !options.is_empty()) {
            self.cx.message(&format!(
                "{host}: the new key has the same restrictions as the old one: {}",
                printable(options)
            ));
        }
        let subject = format!("{} on {host}", self.new.name);
        record(&self.cx.paths, INSTALLED_SSH_KEY, &subject);
        Ok(true)
    }

    fn manual_instructions(&self) -> String {
        format!(
            "The restrictions of {} cannot be carried over, so add this line to the authorized \
             keys yourself, and put the same options in front of it that the line of {} has:\n{}",
            self.old.name,
            self.old.name,
            self.rotation.new_public_key.trim()
        )
    }

    fn describe_difference(&self, found: &Restrictions) -> String {
        let public_key = &self.rotation.new_public_key;
        let lines = found.lines_for(public_key);
        // One by one, since this replaces line breaks.
        let expected: Vec<_> = lines.iter().map(|line| printable(line)).collect();
        let expected = expected.join("\n");
        if found.new.is_empty() {
            return format!(
                "the server accepts {}, but not because of ~/.ssh/authorized_keys. Expected \
                 there:\n{expected}",
                self.new.name
            );
        }
        format!(
            "{} is there already, but its restrictions differ from those of {}. Expected:\n\
             {expected}",
            self.new.name, self.old.name
        )
    }

    /// Decides what to do when the new key could allow more than the old one.
    /// Only the user can know that it is right, and only if the key works.
    fn accept_doubt(&mut self, host: &str, doubt: &str, works: bool) -> Result<bool> {
        if works && !self.cx.yes && is_interactive(self.cx) {
            self.cx.message(&format!("{host}: {doubt}"));
            let question = format!(
                "{} works on {host} already. Have you checked that it allows no more than {}?",
                self.new.name, self.old.name
            );
            return ask(&question, self.cx);
        }
        self.fail(host, doubt);
        self.cx.message(&format!(
            "Nothing was changed on {host}. After correcting it there, run this again without \
             --yes, or with `--skip {host}` once the old key is gone there too."
        ));
        Ok(false)
    }

    /// Installs and tests the new key where that was not done yet.
    fn install_all(&mut self, identity: &Identity) -> Result<()> {
        for host in self.hosts(|step| matches!(step, Step::Waiting | Step::Installed)) {
            let question = format!(
                "Connect to {host}, install {} there and test it?",
                self.new.name
            );
            if ask(&question, self.cx)? {
                self.install(&host, identity)?;
            }
        }
        Ok(())
    }

    fn save_config(&mut self, mut change: ConfigChange) -> Result<()> {
        let path = change.file.path().display().to_string();
        self.cx.message(&format!("\n{}", change.diff()));
        if change.file.is_managed() || change.system {
            let text = "is read-only. Make this change where you manage it.";
            self.cx.message(&format!("{path} {text}"));
            return Ok(());
        }
        if !ask(&format!("Save this change to {path}?"), self.cx)? {
            return Ok(());
        }
        let saved = match change.file.save(&change.text) {
            Ok(saved) => saved,
            Err(error) => {
                self.failed = true;
                self.cx.message(&format!("{path} was not changed: {error}"));
                return Ok(());
            }
        };
        record(&self.cx.paths, "Changed the SSH configuration", &path);
        if let Some(backup) = saved.backup {
            self.cx
                .message(&format!("Saved. Backup: {}", backup.display()));
        }
        Ok(())
    }

    /// Makes the configuration name the new key, once a host works with it.
    /// `everywhere` includes sections for hosts that we do not know.
    fn update_config(&mut self, everywhere: bool) -> Result<()> {
        let waiting = self.hosts(|step| matches!(step, Step::Waiting | Step::Installed));
        if !waiting.is_empty() {
            // These would lose their key, if several hosts share an option.
            return Ok(());
        }
        for change in plan_replacement(&self.cx.paths, &self.old, &self.new, everywhere)? {
            self.save_config(change)?;
        }
        let (changes, others) = plan_additions(&self.cx.paths, &self.rotation, &self.new)?;
        for change in changes {
            self.save_config(change)?;
        }
        if !others.is_empty() {
            self.cx.message(&format!(
                "OpenSSH does not try {} by itself for {}. Add an `IdentityFile` line, or use \
                 `ssh -i {}`.",
                self.new.name,
                others.join(", "),
                self.new.path.display()
            ));
        }
        Ok(())
    }

    /// Removes the old key from the servers where the new one works.
    fn remove_all(&mut self, identity: &Identity) -> Result<()> {
        for host in self.hosts(|step| step == Step::Verified) {
            let question = format!("Connect to {host} and remove {} there?", self.old.name);
            if !ask(&question, self.cx)? {
                continue;
            }
            // Things may have changed since the first test.
            let test = self.test(identity, &host)?;
            if !test.works {
                self.save(&host, Step::Installed)?;
                self.explain(&host, &test);
                continue;
            }
            // With the same key, it still works afterwards. A key for one command
            // cannot do it, but maybe the user can log in in another way.
            let own = identity.log_in(&self.client, &host);
            let own = own.is_ok_and(|login| login.commands() == Commands::Allowed);
            let identity = own.then_some(identity);
            let login = self.log_in(&host, identity)?;
            let result = login.map(|login| {
                remove_old_key(&login, &self.rotation)?;
                check_old_key_gone(&login, &self.client, &host, &self.rotation, &self.old)
            });
            match result {
                Some(Ok(())) => {
                    self.save(&host, Step::Finished)?;
                    let subject = format!("{} from {host}", self.old.name);
                    record(&self.cx.paths, "Removed an SSH key", &subject);
                    self.cx
                        .message(&format!("{host}: {} is removed.", self.old.name));
                }
                failed => {
                    if let Some(Err(error)) = failed {
                        self.fail(&host, &printable(&error.to_string()));
                    }
                    self.cx.message(&format!(
                        "If you remove the line with this key there yourself, run this again with \
                         `--skip {host}`:\n{}",
                        self.rotation.old_public_key.trim()
                    ));
                }
            }
        }
        Ok(())
    }

    /// Makes sure that a key without known hosts really has none. Otherwise,
    /// the user would lose access to servers that we do not know about.
    fn is_used_nowhere(&self, no_hosts: bool) -> Result<bool> {
        let old = &self.old.name;
        if no_hosts {
            return Ok(true);
        }
        if self.cx.yes || !is_interactive(self.cx) {
            bail!(
                "no host is known to use {old}, so it stays. Name its hosts with --host, or add \
                 --no-hosts if no server accepts it"
            );
        }
        let question = format!(
            "No host is known to use {old}, but servers may still accept it. Are you sure that \
             none does?"
        );
        ask(&question, self.cx)
    }

    /// Asks about parts of the configuration that may use the old key for hosts
    /// that we do not know. Returns whether the key can be given up there.
    fn settle(&self, places: &[String], accepted: bool) -> Result<bool> {
        if places.is_empty() || accepted {
            return Ok(true);
        }
        let old = &self.old.name;
        let list = lines(places, |text, place| {
            writeln!(text, "- {}", printable(place))
        });
        self.cx.message(&format!(
            "The SSH configuration may use {old} for hosts that are not listed here:\n{list}"
        ));
        if self.cx.yes || !is_interactive(self.cx) {
            self.cx.message(&format!(
                "So {old} stays. Name the hosts with --host, or add --accept-unresolved if no \
                 other server accepts it."
            ));
            return Ok(false);
        }
        let question = format!(
            "Have you checked this, so that {old} can be retired although servers that are not \
             listed may accept only this key?"
        );
        ask(&question, self.cx)
    }

    fn retire(&self) -> Result<Option<PathBuf>> {
        if let Some(note) = shared::git_note(&self.cx.paths, &self.old, Some(&self.new.name)) {
            self.cx.message(&format!("warning: {note}"));
        }
        let question = format!(
            "Move {} to the folder `retired`, where OpenSSH no longer uses it?",
            self.old.name
        );
        if !ask(&question, self.cx)? {
            return Ok(None);
        }
        let path = retire(&self.old)?;
        self.rotations.forget(&self.old.name)?;
        record(&self.cx.paths, "Retired an SSH key", &self.old.name);
        self.cx.message(&format!(
            "{} is now in {}. Delete it once you are sure that nothing needs it.",
            self.old.name,
            path.display()
        ));
        Ok(Some(path))
    }
}

/// The rotation that was begun earlier, or a new one. Returns also the
/// passphrase of the new key if it is known.
fn continue_or_begin(
    args: &Rotate,
    rotations: &Rotations,
    cx: &Context,
) -> Result<(Rotation, Option<SecretString>)> {
    match rotations.get(&args.name) {
        Ok(rotation) => {
            if let Some(name) = args.to.as_ref().filter(|name| **name != rotation.new) {
                bail!(
                    "{} is being replaced by {}, not by {name}; `keymanager keys cancel-rotation \
                     {}` stops that",
                    rotation.old,
                    rotation.new,
                    rotation.old
                );
            }
            Ok((rotation, None))
        }
        Err(RotationError::NotFound(_)) => begin(args, cx),
        Err(error) => Err(error.into()),
    }
}

/// Adds the hosts that were `found` or named, and leaves out the unwanted ones.
fn update_hosts(
    args: &Rotate,
    rotations: &Rotations,
    rotation: &Rotation,
    found: &[String],
) -> Result<Rotation> {
    let rotation = rotations.update(&rotation.old, |rotation| {
        for host in found {
            rotation.add_found(host);
        }
        for host in &args.hosts {
            rotation.add_host(host);
        }
        for host in &args.skip {
            rotation.skip_host(host);
        }
    })?;
    if args.no_hosts && !rotation.hosts.is_empty() {
        let hosts = rotation.hosts.iter().map(|host| host.name.as_str());
        bail!(
            "these hosts use {}: {}. Leave them out with --skip if that is wrong",
            rotation.old,
            hosts.collect::<Vec<_>>().join(", ")
        );
    }
    Ok(rotation)
}

fn rotate(args: &Rotate, cx: &Context) -> Result<Exit> {
    for host in &args.hosts {
        km_ssh::config::check_host_name(host)?;
    }
    let keys = KeyStore::new(cx.paths.ssh());
    let rotations = Rotations::new(cx.paths.ssh_rotations());
    let (rotation, mut passphrase) = continue_or_begin(args, &rotations, cx)?;
    // The configuration may have changed since the last time.
    let old = keys.get(&rotation.old)?;
    let found = usage(&cx.paths, &old)?;
    let rotation = update_hosts(args, &rotations, &rotation, &found.hosts)?;
    let new = keys.get(&rotation.new)?;
    rotation.check_keys(&old, &new)?;
    cx.message(&describe(&rotation));

    let mut work = Work {
        cx,
        rotations,
        rotation,
        old,
        new,
        client: client(&cx.paths),
        failed: false,
    };
    // With --yes nobody is asked, so these steps need a word of their own.
    let finish = args.finish || (!cx.yes && is_interactive(cx));
    let mut may_retire = false;
    // Asked before the configuration changes, since it would name the new key
    // for hosts that do not have it.
    let mut settled = false;
    if work.rotation.hosts.is_empty() {
        if !args.no_hosts {
            cx.message("No host is known to use this key. Name hosts with --host.");
        }
        may_retire = finish && work.is_used_nowhere(args.no_hosts)?;
        if may_retire {
            settled = work.settle(&found.unresolved, args.accept_unresolved)?;
        }
        if settled {
            work.update_config(true)?;
        }
    } else if !work.rotation.is_finished() {
        let unlocked = if work.new.private.is_encrypted() {
            if passphrase.is_none() {
                let text = Subject::Ssh.passphrase_question(&work.new.name);
                passphrase = Some(args.source.existing(&text, cx.batch)?);
            }
            Some(keys.load(&work.new.name, passphrase.as_ref())?)
        } else {
            None
        };
        let identity = Identity::new(&work.new, unlocked.as_ref())?;
        work.install_all(&identity)?;
        let is_ready = work.hosts(|step| step < Step::Verified).is_empty();
        settled = finish && is_ready && work.settle(&found.unresolved, args.accept_unresolved)?;
        work.update_config(settled)?;
        if finish {
            work.remove_all(&identity)?;
        }
    } else if finish {
        settled = work.settle(&found.unresolved, args.accept_unresolved)?;
        work.update_config(settled)?;
    }
    may_retire |= finish && work.rotation.is_finished();
    if may_retire && settled {
        // Whatever the reason, OpenSSH would look for a key that is gone.
        let left = mentions(&cx.paths, &work.old);
        settled = work.settle(&left, args.accept_unresolved)?;
    }
    if may_retire && !settled {
        work.failed |= cx.yes;
        may_retire = false;
    }
    let mut retired = None;
    if may_retire {
        retired = work.retire()?;
    } else if finish || !work.rotation.is_finished() {
        cx.message(&format!(
            "Not finished yet. Continue with `keymanager keys rotate {}`.",
            crate::ssh_keys::word(&work.old.name)
        ));
    }
    let text = describe(&work.rotation);
    cx.out
        .print(RotationRow::new(&work.rotation, retired), &text)?;
    if !cx.out.is_json() && cx.yes && !finish {
        cx.message("Add --finish to remove the old key from the servers and to retire it here.");
    }
    Ok(if work.failed {
        Exit::Failure
    } else {
        Exit::Success
    })
}

pub fn run(command: &Command, cx: &Context) -> Result<Exit> {
    let rotations = Rotations::new(cx.paths.ssh_rotations());
    match command {
        Command::Health { fix } => return check_health(*fix, cx),
        Command::Rotate(args) => {
            let result = rotate(args, cx);
            if args.wait {
                if let Err(error) = &result {
                    cx.out
                        .error(&format!("{error:#}"), super::exit::code(error));
                }
                super::ssh::wait_for_enter();
            }
            return result;
        }
        Command::Rotations => {
            let list = rotations.list()?;
            let rows: Vec<_> = list.iter().map(|r| RotationRow::new(r, None)).collect();
            cx.out
                .print(&rows, &list.iter().map(describe).collect::<String>())?;
        }
        Command::CancelRotation { name } => {
            rotations.forget(name)?;
            record(&cx.paths, "Stopped replacing an SSH key", name);
            cx.message("Stopped. Both keys stay, here and on the servers.");
        }
    }
    Ok(Exit::Success)
}
