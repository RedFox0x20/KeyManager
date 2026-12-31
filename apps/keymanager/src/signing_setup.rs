//! What the command line and the graphical interface have in common when they
//! set up git and the agent.

use crate::messages::{allowed_signers_file, printable, shell_quote};
use crate::program;
use anyhow::{Context as _, Result, bail};
use km_agent::client::{HeldKey, OtherAgent, Status};
use km_agent::git::{self, GPG_PROGRAM, GPGSM_PROGRAM, Git, GitError, Plan, Scope, Signers};
use km_agent::policy::{Approval, Policy, is_until_forgotten};
use km_core::outdated::Outdated;
use km_pgp::store::KeyStore;
use km_platform::fs::lock;
use km_platform::paths::Paths;
use km_platform::tools::find_program;
use km_ssh::store::KeyStore as SshKeyStore;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// The command for git to make signatures with one of our programs.
fn signing_program(name: &str) -> Result<String> {
    let image = std::env::var_os("APPDIR").filter(|folder| !folder.is_empty());
    let image = image.map(PathBuf::from);
    choose_program(name, find_program(name), program::path()?, image.as_deref())
}

/// `found` is the program in the search path, `own` this one, and `image` the place
/// of an `AppImage` that runs now.
fn choose_program(
    name: &str,
    found: Option<PathBuf>,
    own: &Path,
    image: Option<&Path>,
) -> Result<String> {
    // Each start puts the image into another folder, which is gone afterwards.
    let is_temporary = |file: &Path| {
        let real = |path: &Path| path.canonicalize().unwrap_or_else(|_| path.to_owned());
        image.is_some_and(|image| real(file).starts_with(real(image)))
    };
    if found.is_some_and(|file| !is_temporary(&file)) {
        // Stays right when an update moves the program.
        return Ok(name.to_owned());
    }
    let file_name = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    // On macOS, the path can be a link that somebody made only for this program.
    let real = own.canonicalize();
    let places = std::iter::once(own).chain(real.as_deref().ok());
    let file = places
        .map(|own| own.with_file_name(&file_name))
        .find(|file| file.is_file());
    let Some(file) = file else {
        bail!(
            "{file_name} is missing; it belongs next to {}",
            own.display()
        );
    };
    if is_temporary(&file) {
        let image = std::env::var_os("APPIMAGE").map(PathBuf::from);
        let image = image.map_or_else(
            || "KeyManager.AppImage".to_owned(),
            |image| shell_quote(&image.display().to_string()),
        );
        bail!(
            "git needs the command {name}, and an AppImage has no fixed place for it. Make a link \
             with this name to the AppImage, in a folder of your search path, and try again:\n\n\
             ln -s {image} ~/.local/bin/{name}"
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

/// The list of people whose SSH signatures git accepts. Without git, it is the usual
/// one of OpenSSH.
pub fn signers(paths: &Paths) -> Result<Signers> {
    let usual = allowed_signers_file(paths);
    match git(paths).signers(&Scope::Global, &usual) {
        Err(GitError::Start(_)) => Ok(Signers {
            file: usual,
            change: None,
        }),
        result => Ok(result?),
    }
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
    if !Path::new(&file).is_file() {
        bail!("{} is missing", file.display());
    }
    let key = git::Key::Ssh {
        file: file.into(),
        public_key: key.public_key,
    };
    let signers = allowed_signers_file(paths);
    // Without this program, OpenPGP signatures are checked as before.
    let program = signing_program(GPG_PROGRAM).ok();
    Ok(git(paths).plan(scope, &key, program.as_deref(), &signers)?)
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn place_that_disappears_is_not_given_to_git() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("mount/usr/bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("km-gpg"), "").unwrap();
        let (own, image) = (bin.join("keymanager"), dir.path().join("mount"));
        std::fs::write(&own, "").unwrap();
        let inside = || Some(bin.join("km-gpg"));
        for found in [None, inside()] {
            let error = choose_program("km-gpg", found, &own, Some(&image)).unwrap_err();
            let text = error.to_string();
            assert!(
                text.contains("ln -s ") && text.contains("/km-gpg"),
                "{text}"
            );
        }
        // The user made the link already.
        let link = dir.path().join("km-gpg");
        std::fs::write(&link, "").unwrap();
        let chosen = choose_program("km-gpg", Some(link), &own, Some(&image));
        assert_eq!(chosen.unwrap(), "km-gpg");
        // Another program runs from an image, such as a terminal.
        let other = dir.path().join("other");
        let chosen = choose_program("km-gpg", None, &own, Some(&other)).unwrap();
        assert_eq!(Path::new(&chosen), bin.join("km-gpg"));
    }

    #[test]
    fn companion_is_found_through_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("application");
        std::fs::create_dir(&bin).unwrap();
        std::fs::write(bin.join("keymanager"), "").unwrap();
        std::fs::write(bin.join("km-gpg"), "").unwrap();
        let link = dir.path().join("keymanager");
        std::os::unix::fs::symlink(bin.join("keymanager"), &link).unwrap();
        let chosen = choose_program("km-gpg", None, &link, None).unwrap();
        assert!(Path::new(&chosen).is_file(), "{chosen}");
    }
}
