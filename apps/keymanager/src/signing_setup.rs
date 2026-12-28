//! What the command line and the graphical interface have in common when they
//! set up git and the agent.

use crate::messages::{allowed_signers_file, printable};
use anyhow::{Result, bail};
use km_agent::git::{self, GPG_PROGRAM, Git, Plan, Scope};
use km_agent::policy::{Approval, Policy};
use km_pgp::store::KeyStore;
use km_platform::paths::Paths;
use km_platform::tools::find_program;
use km_ssh::store::KeyStore as SshKeyStore;

/// The command for git to make OpenPGP signatures.
fn gpg_program() -> Result<String> {
    if find_program(GPG_PROGRAM).is_some() {
        // Stays right when an update moves the program.
        return Ok(GPG_PROGRAM.to_owned());
    }
    let name = format!("{GPG_PROGRAM}{}", std::env::consts::EXE_SUFFIX);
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
    let change = plan.changes.iter().find(|c| c.name == "gpg.program")?;
    change.new.starts_with("/nix/store/").then(|| {
        format!(
            "{} is not installed, so git would use a copy that Nix may remove. Install Key \
             Manager first.",
            GPG_PROGRAM
        )
    })
}

pub fn git(paths: &Paths) -> Git {
    Git::new(paths.git_config())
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
    Ok(git(paths).plan(scope, &key, GPG_PROGRAM, &signers)?)
}

/// Plans to sign with one of the application's OpenPGP keys.
pub fn plan_pgp(paths: &Paths, scope: &Scope, query: &str) -> Result<Plan> {
    let key = KeyStore::new(paths.openpgp()).find(query)?;
    if !crate::messages::can_sign(&key) {
        bail!("the key of {} cannot sign", printable(key.info.name()));
    }
    let key = git::Key::OpenPgp(key.info.fingerprint);
    let signers = allowed_signers_file(paths);
    Ok(git(paths).plan(scope, &key, &gpg_program()?, &signers)?)
}

/// Describes the limits of a key in the agent.
pub fn describe_policy(policy: &Policy) -> String {
    let mut text = match policy.approval {
        Approval::Always => "used without asking".to_owned(),
        Approval::Ask => "asks each time".to_owned(),
        Approval::Remember(time) => format!("asks, then holds for {}", crate::dates::span(time)),
    };
    if !policy.only.is_empty() {
        text += &format!(", only for {}", printable(&policy.only.join(", ")));
    }
    if let Some(left) = policy.lifetime {
        text += &format!(", {} left", crate::dates::span(left));
    }
    text
}
