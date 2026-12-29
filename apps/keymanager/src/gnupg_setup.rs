//! Lets our agent stand in for that of GnuPG.

use anyhow::{Context as _, Result};
use km_agent::client::{Client, GnupgStatus};
use km_agent::gnupg::{Broken, Setup};
use km_core::settings::Settings;
use km_pgp::gnupg::{AgentPlace, Gnupg};
use km_pgp::raw::parts;
use km_pgp::store::{KeyEntry, KeyStore};
use km_platform::paths::Paths;
use std::fmt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

/// What has to change.
pub struct Plan {
    pub place: AgentPlace,
    /// Whether the settings say so already.
    pub is_set: bool,
    /// Keys whose public half GnuPG does not have yet.
    pub keys: Vec<KeyEntry>,
    /// Keys that GnuPG cannot use.
    pub unusable: Vec<KeyEntry>,
    pub state: State,
}

/// Who answers `gpg` now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Ours,
    /// The agent of GnuPG, or its service manager for it.
    Theirs,
    Nobody,
}

fn state(paths: &Paths, place: &AgentPlace) -> State {
    let client = Client::connect(&paths.agent_socket());
    let status = client.and_then(|mut client| client.status());
    let ours = status.is_ok_and(|status| {
        let gnupg = status.gnupg;
        gnupg.is_some_and(|gnupg| gnupg.problem.is_none() && gnupg.socket == place.socket)
    });
    if ours {
        State::Ours
    } else if UnixStream::connect(&place.socket).is_ok() {
        State::Theirs
    } else {
        State::Nobody
    }
}

fn gnupg(paths: &Paths) -> Gnupg {
    // It would take the place that is meant for ours.
    Gnupg::new(paths.gnupg()).without_agent()
}

/// Finds out what is missing. Changes nothing.
pub fn plan(paths: &Paths) -> Result<Plan> {
    let gnupg = gnupg(paths);
    let place = gnupg.agent()?;
    let known = gnupg.list()?;
    let store = KeyStore::new(paths.openpgp());
    let (mut keys, mut unusable) = (Vec::new(), Vec::new());
    for key in store.list()?.keys {
        let id = &key.info.fingerprint;
        if !key.has_secret() {
            continue;
        }
        if parts(&store.public_key(id)?).is_empty() {
            unusable.push(key);
        } else if known.iter().all(|known| known.fingerprint != *id) {
            keys.push(key);
        }
    }
    Ok(Plan {
        is_set: Settings::load(paths)?.agent.gnupg,
        state: state(paths, &place),
        place,
        keys,
        unusable,
    })
}

/// Carries the plan out, except for what only the user can do.
pub fn apply(paths: &Paths, plan: &Plan) -> Result<()> {
    copy_keys(paths, plan)?;
    set(paths, true)
}

/// Gives GnuPG the public halves that it does not have.
pub fn copy_keys(paths: &Paths, plan: &Plan) -> Result<()> {
    let gnupg = gnupg(paths);
    let store = KeyStore::new(paths.openpgp());
    for key in &plan.keys {
        let id = &key.info.fingerprint;
        let name = || format!("GnuPG did not take the key of {}", key.info.name());
        let public = store.export_public(id)?;
        gnupg.import(public.as_ref()).with_context(name)?;
        gnupg.trust_as_own(id).with_context(name)?;
    }
    Ok(())
}

/// Changes the setting.
pub fn set(paths: &Paths, on: bool) -> Result<()> {
    let mut settings = Settings::load(paths)?;
    if settings.agent.gnupg != on {
        settings.agent.gnupg = on;
        settings.save(paths)?;
    }
    Ok(())
}

/// What the agent needs to know when it starts. `passed` are the sockets that a
/// service manager opened.
pub fn for_agent(paths: &Paths, passed: [Option<UnixListener>; 2]) -> Result<Setup, Broken> {
    let place = match gnupg(paths).agent() {
        Ok(place) => place,
        Err(error) => {
            let problem = error.to_string();
            return Err(Broken { passed, problem });
        }
    };
    let address = passed[0].as_ref().and_then(|s| s.local_addr().ok());
    let passed_at = address.as_ref().and_then(|a| a.as_pathname());
    Ok(Setup {
        socket: passed_at.map_or(place.socket, Path::to_owned),
        extra: Some(place.extra),
        ssh: place.ssh,
        passed,
        directory: paths.agent_socket().with_file_name("gnupg"),
        program: place.program,
        home: paths.gnupg(),
    })
}

/// How to make GnuPG give up its own agent.
pub const TURN_OFF: &str = "\
systemctl --user disable --now gpg-agent.socket gpg-agent-extra.socket \\
    gpg-agent-ssh.socket gpg-agent-browser.socket gpg-agent.service
gpgconf --kill gpg-agent";

/// How to start ours again.
pub const RESTART: &str = "keymanager agent stop && keymanager agent start";

impl Plan {
    /// What the user has to do afterwards.
    pub fn next_steps(&self) -> String {
        let used = std::env::var_os("SSH_AUTH_SOCK").map(PathBuf::from);
        let ssh = match &self.place.ssh {
            Some(ssh) if self.state != State::Ours && used.as_ref() == Some(ssh) => format!(
                "\n\nYour SSH programs use the agent of GnuPG. So that they still find its keys, run \
                 this afterwards, and let them use the agent of Key Manager:\n\nkeymanager agent \
                 join {}\nkeymanager agent env",
                ssh.display()
            ),
            _ => String::new(),
        };
        let steps = match self.state {
            State::Ours => "`gpg` uses the agent of Key Manager.".to_owned(),
            State::Theirs => format!(
                "GnuPG still has an agent of its own. Turn it off, and then start that of Key \
                 Manager again. With systemd:\n\n{TURN_OFF}\n{RESTART}\n\nWith home-manager, set \
                 `services.gpg-agent.enable = false` instead of the first command."
            ),
            State::Nobody => format!("Start the agent of Key Manager again:\n\n{RESTART}"),
        };
        steps + &ssh
    }
}

impl fmt::Display for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.is_set {
            writeln!(f, "Setting  agent.gnupg = true")?;
        }
        for key in &self.keys {
            let name = crate::messages::printable(key.info.name());
            let id = &key.info.fingerprint;
            writeln!(f, "Public key for GnuPG  {name}  {id}")?;
        }
        for key in &self.unusable {
            let name = crate::messages::printable(key.info.name());
            writeln!(f, "GnuPG cannot use this post-quantum key  {name}")?;
        }
        Ok(())
    }
}

/// Describes whether `gpg` uses our agent.
pub fn describe(status: &GnupgStatus) -> String {
    match (&status.problem, &status.extra_problem) {
        (Some(problem), _) => format!("`gpg` does not use this agent: {problem}"),
        (None, extra) => {
            let mut text = format!("`gpg` uses this agent, at {}", status.socket.display());
            if let Some(problem) = extra {
                text += &format!("\n`gpg` on other computers cannot use it: {problem}");
            }
            text
        }
    }
}
