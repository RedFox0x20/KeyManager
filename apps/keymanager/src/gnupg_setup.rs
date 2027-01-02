//! Lets our agent stand in for that of GnuPG.

use anyhow::{Context as _, Result};
use km_agent::client::{Client, GnupgStatus};
use km_agent::gnupg::{Broken, Setup};
use km_core::algorithm::Strength;
use km_core::settings::Settings;
use km_pgp::certificate;
use km_pgp::gnupg::{AgentPlace, Gnupg};
use km_pgp::info::KeyInfo;
use km_pgp::raw::parts;
use km_pgp::store::{KeyEntry, KeyStore};
use km_platform::paths::Paths;
use std::fmt::{self, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

/// What has to change.
pub struct Plan {
    pub place: AgentPlace,
    /// Whether the settings say so already.
    pub is_set: bool,
    /// Keys whose public half GnuPG does not have yet.
    pub keys: Vec<KeyEntry>,
    /// Keys of which GnuPG has an older copy, for example without a new subkey.
    pub changed: Vec<KeyEntry>,
    /// The user's own keys that `GnuPG` has, but does not know to be theirs. They
    /// may have confirmed them after an earlier setup.
    pub unmarked: Vec<KeyEntry>,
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
    let (mut keys, mut changed) = (Vec::new(), Vec::new());
    let (mut unmarked, mut unusable) = (Vec::new(), Vec::new());
    for key in store.list()?.keys {
        let id = &key.info.fingerprint;
        if !key.has_secret() {
            continue;
        }
        // GnuPG refuses the format, even with algorithms that it knows.
        if key.info.version > 4 || parts(&store.public_key(id)?).is_empty() {
            unusable.push(key);
            continue;
        }
        let Some(known) = known.iter().find(|known| known.fingerprint == *id) else {
            keys.push(key);
            continue;
        };
        if has_news(&store.export_public(id)?, &gnupg.export_public(id)?) {
            changed.push(key.clone());
        }
        // What the user decided in GnuPG stays.
        if key.own && !known.owner_judged {
            unmarked.push(key);
        }
    }
    Ok(Plan {
        is_set: Settings::load(paths)?.agent.gnupg,
        state: state(paths, &place),
        place,
        keys,
        changed,
        unmarked,
        unusable,
    })
}

/// Whether our copy of a key knows more than that of GnuPG.
fn has_news(ours: &str, theirs: &[u8]) -> bool {
    let first = |data| certificate::read(data).into_iter().next();
    match (first(ours.as_bytes()), first(theirs)) {
        (Some(ours), Some(theirs)) => ours.has_news_for(&theirs).unwrap_or(false),
        // GnuPG can have a key that we cannot read from it. Ours does no harm then.
        (ours, _) => ours.is_some(),
    }
}

/// What to say after a key was created or changed, if GnuPG uses our agent. It has
/// a copy of the public key that does not change by itself.
pub fn news_note(paths: &Paths, key: &KeyEntry) -> Option<String> {
    let is_used = Settings::load(paths).is_ok_and(|settings| settings.agent.gnupg);
    let is_known = key.has_secret() && key.info.version == 4;
    (is_used && is_known).then(|| {
        "GnuPG does not know about this yet. Tell it with `keymanager agent gnupg setup --save`."
            .to_owned()
    })
}

/// Carries the plan out, except for what only the user can do.
pub fn apply(paths: &Paths, plan: &Plan) -> Result<()> {
    copy_keys(paths, plan)?;
    set(paths, true)
}

/// Gives `GnuPG` the public halves that it does not have or that changed, and marks
/// the user's own keys as such.
fn copy_keys(paths: &Paths, plan: &Plan) -> Result<()> {
    let gnupg = gnupg(paths);
    let store = KeyStore::new(paths.openpgp());
    let failed = |key: &KeyEntry| format!("GnuPG did not take the key of {}", key.info.name());
    for key in plan.keys.iter().chain(&plan.changed) {
        let public = store.export_public(&key.info.fingerprint)?;
        let imported = gnupg.import(public.as_ref());
        imported.with_context(|| failed(key))?;
    }
    for key in plan.newly_trusted() {
        let trusted = gnupg.trust_as_own(&key.info.fingerprint);
        trusted.with_context(|| failed(key))?;
    }
    Ok(())
}

/// Changes the setting.
pub fn set(paths: &Paths, on: bool) -> Result<()> {
    Settings::update(paths, |settings| settings.agent.gnupg = on)?;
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

/// The same for the sockets that systemd opens for our agent.
const TURN_OFF_OURS: &str = "\
systemctl --user disable --now keymanager-agent-gnupg.socket \\
    keymanager-agent-gnupg-extra.socket";

/// How to give GnuPG its own agent back.
const TURN_ON: &str = "\
systemctl --user enable --now gpg-agent.socket gpg-agent-extra.socket \\
    gpg-agent-ssh.socket gpg-agent-browser.socket";

/// What the user has to do after [`set`] turned the setting off.
pub fn undo_steps() -> String {
    format!(
        "Start the agent again, so that it leaves GnuPG alone. If systemd opens the sockets for \
         it, turn them off first, or it goes on:\n\n{TURN_OFF_OURS}\n{RESTART}\n\nIf you turned \
         the agent of GnuPG off, turn it on again. With systemd:\n\n{TURN_ON}\n\nThe public keys \
         stay in GnuPG."
    )
}

/// How to start ours again.
pub const RESTART: &str = "keymanager agent stop && keymanager agent start";

impl Plan {
    /// Keys that `GnuPG` will trust as the user's own. It then believes them about
    /// the keys of others too, so a secret that anyone can have sent is not
    /// enough.
    pub fn newly_trusted(&self) -> impl Iterator<Item = &KeyEntry> {
        let new = self.keys.iter().filter(|key| key.own);
        new.chain(&self.unmarked)
    }

    /// New keys for `GnuPG` that may belong to somebody else.
    pub fn unconfirmed(&self) -> impl Iterator<Item = &KeyEntry> {
        self.keys.iter().filter(|key| !key.own)
    }

    /// What to do about keys that nobody confirmed, if there are any.
    pub fn unconfirmed_note(&self) -> Option<String> {
        let names: Vec<_> = self.unconfirmed().map(describe_key).collect();
        (!names.is_empty()).then(|| {
            format!(
                "You have not said that these keys are yours, so GnuPG gets them without trust: \
                 {}. If one is, confirm this on the page OpenPGP keys or with `keymanager pgp \
                 claim`, and then repeat this step.",
                names.join(", ")
            )
        })
    }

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

/// Why GnuPG cannot use a key.
fn reason(info: &KeyInfo) -> String {
    if info.strength.is_some_and(Strength::is_quantum_safe) {
        "it is post-quantum".to_owned()
    } else if info.version > 4 {
        "it has the current OpenPGP format, which GnuPG does not know".to_owned()
    } else {
        format!("our agent cannot use {} for GnuPG", info.algorithm)
    }
}

fn describe_key(key: &KeyEntry) -> String {
    let name = crate::messages::printable(key.info.name());
    format!("{name}  {}", key.info.fingerprint)
}

impl fmt::Display for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.is_set {
            writeln!(f, "Setting  agent.gnupg = true")?;
        }
        for key in &self.keys {
            writeln!(f, "Public key for GnuPG  {}", describe_key(key))?;
        }
        for key in &self.changed {
            writeln!(f, "Changed key for GnuPG  {}", describe_key(key))?;
        }
        for key in self.newly_trusted() {
            writeln!(f, "Your own key for GnuPG to trust  {}", describe_key(key))?;
        }
        for key in &self.unusable {
            let name = crate::messages::printable(key.info.name());
            writeln!(
                f,
                "GnuPG cannot use this key  {name}, because {}",
                reason(&key.info)
            )?;
        }
        if let Some(note) = self.unconfirmed_note() {
            writeln!(f, "{note}")?;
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
                // Writing to a string cannot fail.
                let _ = write!(text, "\n`gpg` on other computers cannot use it: {problem}");
            }
            text
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use km_core::algorithm::PgpProfile;

    #[test]
    fn reason_names_what_gnupg_does_not_know() {
        let home = tempfile::tempdir().unwrap();
        let store = KeyStore::new(home.path());
        let generate = |profile| store.generate(profile, "Me", None, None).unwrap().info;
        let post_quantum = generate(PgpProfile::default());
        assert_eq!(reason(&post_quantum), "it is post-quantum");
        let mut key = generate(PgpProfile::GnupgCompatible);
        key.algorithm = "Ed448".to_owned();
        assert!(reason(&key).contains("cannot use Ed448"));
        key.version = 6;
        assert!(reason(&key).contains("current OpenPGP format"));
    }
}
