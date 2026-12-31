//! What the command line and the graphical interface have in common when they
//! set up git and the agent.

use crate::messages::{allowed_signers_file, printable};
use anyhow::{Context as _, Result, bail};
use km_agent::client::{HeldKey, OtherAgent, Status};
use km_agent::git::{self, GPG_PROGRAM, GPGSM_PROGRAM, Git, Plan, Scope};
use km_agent::policy::{Approval, Policy, is_until_forgotten};
use km_core::outdated::Outdated;
use km_pgp::store::KeyStore;
use km_platform::fs::lock;
use km_platform::paths::Paths;
use km_platform::tools::find_program;
use km_ssh::store::KeyStore as SshKeyStore;
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// The command for git to make signatures with one of our programs.
fn signing_program(name: &str) -> Result<String> {
    if find_program(name).is_some() {
        // Stays right when an update moves the program.
        return Ok(name.to_owned());
    }
    let name = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    let file = std::env::current_exe()?.with_file_name(name);
    if !file.is_file() {
        bail!(
            "{} is missing; it belongs next to this program",
            file.display()
        );
    }
    Ok(file.display().to_string())
}

/// Warns when the command may stop working.
pub fn program_warning(plan: &Plan) -> Option<String> {
    let (_, name) = [
        ("gpg.program", GPG_PROGRAM),
        ("gpg.x509.program", GPGSM_PROGRAM),
    ]
    .into_iter()
    .find(|(option, _)| {
        let is_copy = |c: &git::Change| {
            let new = c.new.as_deref();
            c.name == *option && new.is_some_and(|new| new.starts_with("/nix/store/"))
        };
        plan.changes.iter().any(is_copy)
    })?;
    Some(format!(
        "{name} is not installed, so git would use a copy that Nix may remove. Install Key \
         Manager first."
    ))
}

pub fn git(paths: &Paths) -> Git {
    Git::new(paths.git_config())
}

/// Keeps other processes from changing the list of allowed signers. The lock
/// file is not next to the list, which is among the files of OpenSSH.
pub fn lock_signers(paths: &Paths) -> Result<std::fs::File> {
    let file = paths.data().join("allowed_signers.lock");
    lock(&file).context("cannot wait for other changes to the allowed signers")
}

/// Changes the settings of git and the list of allowed signers.
pub fn apply(paths: &Paths, scope: &Scope, plan: &Plan) -> Result<()> {
    let _lock = lock_signers(paths)?;
    Ok(git(paths).apply(scope, plan)?)
}

/// Names what a setup is for.
pub fn describe_scope(scope: &Scope) -> String {
    match scope {
        Scope::Global => "all repositories".to_owned(),
        Scope::Repository(directory) => directory.display().to_string(),
    }
}

/// Plans to sign with an SSH key from `~/.ssh`.
pub fn plan_ssh(paths: &Paths, scope: &Scope, name: &str) -> Result<Plan> {
    let key = SshKeyStore::new(paths.ssh()).get(name)?;
    let mut file = key.path.into_os_string();
    file.push(".pub");
    if !std::path::Path::new(&file).is_file() {
        bail!("{} is missing", file.display());
    }
    let key = git::Key::Ssh {
        file: file.into(),
        public_key: key.public_key,
    };
    let signers = allowed_signers_file(paths);
    Ok(git(paths).plan(scope, &key, None, &signers)?)
}

/// Plans to sign with one of the application's OpenPGP keys.
pub fn plan_pgp(paths: &Paths, scope: &Scope, query: &str) -> Result<Plan> {
    let key = KeyStore::new(paths.openpgp()).find(query)?;
    // `km-gpg` also signs with a key on a card.
    if !crate::messages::can_sign_somehow(&key) {
        bail!("the key of {} cannot sign", printable(key.info.name()));
    }
    let key = git::Key::OpenPgp(key.info.fingerprint);
    let signers = allowed_signers_file(paths);
    Ok(git(paths).plan(scope, &key, Some(&signing_program(GPG_PROGRAM)?), &signers)?)
}

/// Plans to sign with one of the stored certificates.
pub fn plan_certificate(paths: &Paths, scope: &Scope, query: &str) -> Result<Plan> {
    let own = crate::smime::find_signing(paths, query)?;
    km_x509::cms::check_strength(&own.certificate)?;
    if !own.can_sign() {
        bail!("the certificate `{}` cannot sign", own.name);
    }
    crate::smime::check_revoked(paths, &crate::smime::find(paths, &own.name)?)?;
    let key = git::Key::Certificate(own.name);
    let signers = allowed_signers_file(paths);
    Ok(git(paths).plan(
        scope,
        &key,
        Some(&signing_program(GPGSM_PROGRAM)?),
        &signers,
    )?)
}

/// Names another agent whose keys ours offers as well.
pub fn describe_other(other: &OtherAgent) -> String {
    let socket = other.socket.display();
    match other.keys {
        None => format!("{socket}, which does not answer"),
        Some(1) => format!("{socket}, with 1 key"),
        Some(keys) => format!("{socket}, with {keys} keys"),
    }
}

/// Told when keys should be forgotten at the screen lock, but cannot be.
pub const MISSES_LOCK: &str = "The agent cannot notice here when the screen is locked, so it \
                               keeps keys until their time is over.";

/// Told when the memory of the agent is not kept from the disk.
pub const CAN_BE_SWAPPED: &str = "When memory is short, the system can write unlocked keys to its \
                                  swap space, which is not encrypted. The service for systemd \
                                  prevents that.";

/// Told when the agent holds keys that it has to refuse.
pub const CANNOT_ASK: &str = "The agent has no terminal or display to ask in, so it refuses keys \
                              that need your approval or a passphrase. Let it ask with \
                              `keymanager agent terminal`, or add the key with `keymanager agent \
                              add --approval always`.";

/// Whether the agent has to refuse some of its keys, because it can ask nobody.
pub fn refuses_keys(status: &Status) -> bool {
    let needs_answer = |key: &HeldKey| key.waiting || key.policy.approval != Approval::Always;
    status.cannot_ask && status.keys.iter().any(needs_answer)
}

/// What the user should replace, as far as the agent has noticed it. If the key is
/// too old itself, a new one also helps with old servers, so only that is told.
pub fn outdated(key: &HeldKey) -> Option<Outdated> {
    let login = || key.sha1.then(Outdated::sha1_login);
    key.sha1_openpgp.then(Outdated::sha1_dsa).or_else(login)
}

/// Describes a key in the agent: its limits, and whether it is ready.
pub fn describe_key(key: &HeldKey) -> String {
    let policy = describe_policy(&key.policy);
    let mut text = match &key.device {
        Some(device) => format!("on {}; ", printable(device)),
        None => String::new(),
    };
    if key.waiting {
        // Security keys and tokens ask for theirs in their own way.
        let is_card = key.openpgp && key.device.is_some();
        let secret = if is_card { "PIN" } else { "passphrase" };
        // Writing to a string cannot fail.
        let _ = write!(text, "asks for the {secret} at the next use; then ");
    }
    text + &policy
}

/// Describes the limits of a key in the agent.
fn describe_policy(policy: &Policy) -> String {
    let mut text = match policy.approval {
        Approval::Always => "used without asking".to_owned(),
        Approval::Ask => "asks each time".to_owned(),
        Approval::Remember(time) if is_until_forgotten(time) => {
            "asks at the first use by each program".to_owned()
        }
        Approval::Remember(time) => format!("asks, then holds for {}", crate::dates::span(time)),
    };
    // Writing to a string cannot fail, so the results below do not matter.
    if !policy.only.is_empty() {
        let _ = write!(text, ", only for {}", printable(&policy.only.join(", ")));
    }
    if !policy.destinations.is_empty() {
        let hosts: BTreeSet<_> = policy.destinations.iter().map(|d| &*d.to.host).collect();
        let hosts: Vec<_> = hosts.into_iter().collect();
        let _ = write!(text, ", only to log in to {}", printable(&hosts.join(", ")));
    }
    if let Some(left) = policy.lifetime {
        let _ = write!(text, ", {} left", crate::dates::span(left));
    }
    text
}
