//! `keymanager agent`: the agent that signs for other programs.

use super::passphrase::{self, Source};
use super::pgp::current_passphrase;
use super::{Context, Exit};
use crate::activity::record;
use crate::messages::printable;
use crate::prompt::{self, User};
use crate::signing_setup::describe_policy;
use anyhow::{Result, bail};
use clap::{Args, Subcommand};
use km_agent::client::{Client, HeldKey};
use km_agent::policy::{Approval, Policy};
use km_pgp::store::{KeyStore, SecretPart};
use km_ssh::store::{KeyStore as SshKeyStore, PrivatePart};
use serde::Serialize;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the agent until it is stopped
    ///
    /// It keeps unlocked keys in memory only. Questions appear in this
    /// terminal, or in a window when there is no terminal.
    Run,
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

#[derive(Debug, Args)]
pub struct Add {
    /// Name of an SSH key in ~/.ssh
    #[arg(required_unless_present = "pgp")]
    name: Option<String>,
    /// OpenPGP key instead: fingerprint, key ID or a part of the name
    #[arg(long, value_name = "KEY", conflicts_with = "name")]
    pgp: Option<String>,
    /// `always`, `ask`, or for how many minutes a yes holds
    #[arg(long, value_name = "WHEN", default_value = "always", value_parser = parse_approval)]
    approval: Approval,
    /// Forget the key after this many minutes
    #[arg(long, value_name = "MINUTES", value_parser = clap::value_parser!(u64).range(1..=525_600))]
    lifetime: Option<u64>,
    /// Allow only this purpose: `login`, `git`, `file` or another namespace of
    /// SSH signatures; can be repeated
    #[arg(long, value_name = "PURPOSE", conflicts_with = "pgp")]
    only: Vec<String>,
    #[command(flatten)]
    source: Source,
}

fn parse_approval(text: &str) -> Result<Approval, String> {
    match text {
        "always" => Ok(Approval::Always),
        "ask" => Ok(Approval::Ask),
        minutes => minutes
            .parse()
            .ok()
            .filter(|minutes| (1..=525_600).contains(minutes))
            .map(|minutes: u64| Approval::Remember(Duration::from_secs(minutes * 60)))
            .ok_or_else(|| "use `always`, `ask`, or a number of minutes".to_owned()),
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
}

impl<'a> From<&'a HeldKey> for KeyRow<'a> {
    fn from(key: &'a HeldKey) -> Self {
        let (approval, remember) = match key.policy.approval {
            Approval::Always => ("always", None),
            Approval::Ask => ("ask", None),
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
        }
    }
}

#[derive(Serialize)]
struct StatusRow<'a> {
    socket: &'a Path,
    locked: bool,
    keys: Vec<KeyRow<'a>>,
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
        text += &format!(
            "{}  {}\n  {}, {}\n",
            printable(&key.name),
            key.fingerprint,
            printable(&key.algorithm),
            describe_policy(&key.policy)
        );
    }
    let row = StatusRow {
        socket,
        locked: status.locked,
        keys: status.keys.iter().map(KeyRow::from).collect(),
    };
    cx.out.print(row, &text)
}

fn add(args: &Add, client: &mut Client, cx: &Context) -> Result<()> {
    let policy = Policy {
        approval: args.approval,
        lifetime: args
            .lifetime
            .map(|minutes| Duration::from_secs(minutes * 60)),
        only: args.only.clone(),
    };
    let name = match (&args.pgp, &args.name) {
        (Some(query), _) => {
            let key = KeyStore::new(cx.paths.openpgp()).find(query)?;
            if key.secret == SecretPart::Missing {
                bail!("only the public part of this key is here");
            }
            let passphrase = current_passphrase(&key, &args.source, cx)?;
            client.add_pgp(&key.info.fingerprint, passphrase.as_ref(), policy)?;
            key.info.name().to_owned()
        }
        (None, Some(name)) => {
            let keys = SshKeyStore::new(cx.paths.ssh());
            let passphrase = match keys.get(name)?.private {
                PrivatePart::Encrypted => {
                    let text = format!("Passphrase of {name}: ");
                    Some(args.source.existing(&text, cx.batch)?)
                }
                _ => None,
            };
            client.add_ssh(name, &keys.load(name, passphrase.as_ref())?, policy)?;
            name.clone()
        }
        (None, None) => bail!("name a key"),
    };
    record(&cx.paths, "Added a key to the agent", &name);
    cx.message(&format!("The agent now holds {}.", printable(&name)));
    Ok(())
}

fn remove(query: &str, client: &mut Client, cx: &Context) -> Result<()> {
    let keys = client.status()?.keys;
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

/// A path as a word for the shell.
fn shell_quote(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', "'\\''"))
}

pub fn run(command: &Command, cx: &Context) -> Result<Exit> {
    let socket: PathBuf = cx.paths.agent_socket();
    match command {
        Command::Run => {
            let user = User {
                terminal: !cx.batch && std::io::stdin().is_terminal(),
                paths: cx.paths.clone(),
            };
            if !user.terminal && !prompt::has_window() {
                cx.message(
                    "There is no terminal or display, so keys that need approval are refused.",
                );
            }
            km_agent::server::run(&socket, cx.paths.openpgp(), Arc::new(user), || {
                cx.message(&format!("The agent is ready at {}.", socket.display()));
            })?;
        }
        Command::Status => status(&socket, cx)?,
        Command::Add(args) => add(args, &mut Client::connect(&socket)?, cx)?,
        Command::Remove { key } => remove(key, &mut Client::connect(&socket)?, cx)?,
        Command::Lock { source } => {
            let mut client = Client::connect(&socket)?;
            let password = match source.given()? {
                Some(password) => password,
                None => passphrase::ask_new(cx.batch)?,
            };
            client.lock(&password)?;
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
        Command::Env => {
            // Understood by fish as well as by POSIX shells.
            let text = format!("export SSH_AUTH_SOCK={}\n", shell_quote(&socket));
            cx.out.print(&socket, &text)?;
        }
        #[cfg(feature = "gui")]
        Command::Ask {
            #[cfg(feature = "offscreen")]
            offscreen,
        } => {
            let prompt = serde_json::from_reader(std::io::stdin().lock())?;
            #[cfg(feature = "offscreen")]
            if offscreen.run_prompt(&cx.paths, &prompt)? {
                return Ok(Exit::Success);
            }
            let Some(answer) = crate::gui::prompt::run(&cx.paths, prompt)? else {
                return Ok(Exit::Failure);
            };
            cx.out.raw(answer.as_bytes())?;
        }
    }
    Ok(Exit::Success)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_is_a_word_or_a_time() {
        assert_eq!(parse_approval("ask"), Ok(Approval::Ask));
        let hour = Approval::Remember(Duration::from_secs(3600));
        assert_eq!(parse_approval("60"), Ok(hour));
        for wrong in ["", "0", "-1", "sometimes", "99999999999999999999"] {
            assert!(parse_approval(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn quoted_path_is_one_word_for_the_shell() {
        assert_eq!(shell_quote(Path::new("/a b/it's")), r"'/a b/it'\''s'");
    }
}
