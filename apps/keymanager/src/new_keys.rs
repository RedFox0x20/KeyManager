//! Which algorithm a new key gets if the user does not choose one.
//!
//! Post-quantum keys are the safest, but useless to somebody whose other programs
//! cannot read them. So this asks the programs that are installed. They can change while
//! the window is open, so it asks again after that.

use km_core::algorithm::{PgpProfile, SshAlgorithm};
use km_core::settings::Defaults;
use km_platform::tools::{GnupgSupport, POST_QUANTUM_SSH_KEY, SshSupport, Stamp, Support};
use std::sync::{PoisonError, RwLock};

/// An algorithm, and why it was chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Choice<T> {
    pub algorithm: T,
    /// If this program made the choice, and not the user.
    pub reason: Option<Reason>,
}

/// What the user should know about a choice that this program made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reason {
    pub why: &'static str,
    /// How to choose otherwise on the command line.
    pub instead: &'static str,
}

impl<T: PartialEq> Choice<T> {
    /// Why this program suggested an algorithm, as long as that is the selected one.
    #[cfg(feature = "gui")]
    pub fn why(&self, selected: &T) -> Option<&'static str> {
        let reason = self.reason.filter(|_| *selected == self.algorithm)?;
        Some(reason.why)
    }
}

/// What a post-quantum authority needs. That is more than its kind of key needs.
pub const POST_QUANTUM_AUTHORITY: &str =
    "Servers and clients need OpenSSH 10.6p2 or newer to accept a post-quantum authority.";

const SSH_IS_NEW: Reason = Reason {
    why: "Your OpenSSH supports post-quantum keys. Servers need OpenSSH 10.6 or newer to accept \
          them.",
    instead: "For older servers, create a key with `--algorithm ed25519`.",
};
const SSH_IS_MISSING: Reason = Reason {
    why: "Servers need OpenSSH 10.6 or newer to accept this post-quantum key.",
    instead: SSH_IS_NEW.instead,
};
const SSH_IS_OLD: Reason = Reason {
    why: "Your OpenSSH does not support post-quantum keys yet, so this key is a classical one.",
    instead: "With OpenSSH 10.6 or newer, use `--algorithm mldsa44-ed25519`.",
};
const SSH_IS_UNCLEAR: Reason = Reason {
    why: "Your OpenSSH did not tell which keys it supports, so this key is a classical one.",
    instead: SSH_IS_OLD.instead,
};
const AUTHORITY_IS_NEW: Reason = Reason {
    why: POST_QUANTUM_AUTHORITY,
    instead: "For older ones, create an authority with `--algorithm ed25519`.",
};
const AUTHORITY_IS_OLD: Reason = Reason {
    why: "Your OpenSSH does not accept post-quantum authorities by itself, so this one is \
          classical.",
    instead: "With OpenSSH 10.6p2 or newer everywhere, use `--algorithm mldsa44-ed25519`.",
};
const AUTHORITY_IS_UNCLEAR: Reason = Reason {
    why: "Your OpenSSH did not tell which authorities it accepts, so this one is classical.",
    instead: AUTHORITY_IS_OLD.instead,
};
const PGP_IS_NEW: Reason = Reason {
    why: "This key is post-quantum. GnuPG 2.4 and other older programs cannot use it.",
    instead: "For those, create a key with `--algorithm gnupg-compatible`.",
};
const PGP_IS_OLD: Reason = Reason {
    why: "Your GnuPG cannot use post-quantum keys of the OpenPGP standard, so this key is a \
          classical one.",
    instead: "If you do not need GnuPG, use `--algorithm mldsa65-mlkem768`.",
};

const PGP_IS_UNCLEAR: Reason = Reason {
    why: "Your GnuPG did not tell which keys it supports, so this key is a classical one.",
    instead: PGP_IS_OLD.instead,
};

/// What can be chosen for a kind of key, and what to say about it.
struct Candidates<T> {
    /// Also used if the program is not installed: then nothing speaks against it.
    best: T,
    supported: Reason,
    not_installed: Reason,
    /// For programs that are too old for the best one.
    classical: T,
    too_old: Reason,
    unclear: Reason,
}

fn choose<T>(
    wanted: Option<T>,
    support: impl FnOnce() -> Support,
    candidates: Candidates<T>,
) -> Choice<T> {
    if let Some(algorithm) = wanted {
        return Choice {
            algorithm,
            reason: None,
        };
    }
    let (algorithm, reason) = match support() {
        Support::Yes => (candidates.best, candidates.supported),
        Support::NotInstalled => (candidates.best, candidates.not_installed),
        Support::No => (candidates.classical, candidates.too_old),
        Support::Unknown => (candidates.classical, candidates.unclear),
    };
    Choice {
        algorithm,
        reason: Some(reason),
    }
}

/// The answer of a program, for as long as the program stays the same.
struct Cache<T>(RwLock<Option<(Option<Stamp>, T)>>);

impl<T: Clone> Cache<T> {
    const fn new() -> Self {
        Self(RwLock::new(None))
    }

    fn stored(&self) -> Option<(Option<Stamp>, T)> {
        // A value is replaced as a whole, so it is never half written.
        let stored = self.0.read().unwrap_or_else(PoisonError::into_inner);
        stored.clone()
    }

    fn store(&self, stamp: Option<Stamp>, answer: T) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = Some((stamp, answer));
    }

    /// The last answer. Asks only if there is none yet, since the window calls this
    /// for each picture.
    fn get(&self, stamp: impl FnOnce() -> Option<Stamp>, ask: impl FnOnce() -> T) -> T {
        if let Some((_, answer)) = self.stored() {
            return answer;
        }
        // Looked at before, so that a change in between is noticed the next time.
        let stamp = stamp();
        let answer = ask();
        self.store(stamp, answer.clone());
        answer
    }

    /// Asks again if the program is another one now, or in any case with `always`.
    /// Returns whether it asked.
    #[cfg(any(test, feature = "gui"))]
    fn refresh(&self, stamp: Option<Stamp>, ask: impl FnOnce() -> T, always: bool) -> bool {
        let is_same = self.stored().is_some_and(|(before, _)| before == stamp);
        if is_same && !always {
            return false;
        }
        self.store(stamp, ask());
        true
    }
}

static OPENSSH: Cache<SshSupport> = Cache::new();
static GNUPG: Cache<GnupgSupport> = Cache::new();

#[cfg(all(test, feature = "gui"))]
thread_local! {
    /// Takes the place of the installed OpenSSH in a test of the window.
    pub static SAMPLE: std::cell::RefCell<Option<SshSupport>> =
        const { std::cell::RefCell::new(None) };
}

fn openssh() -> SshSupport {
    #[cfg(all(test, feature = "gui"))]
    if let Some(sample) = SAMPLE.with_borrow(Clone::clone) {
        return sample;
    }
    OPENSSH.get(|| Stamp::of("ssh"), SshSupport::ask)
}

fn gnupg() -> GnupgSupport {
    GNUPG.get(|| Stamp::of("gpg"), GnupgSupport::ask)
}

/// The name of a kind of key in the list of OpenSSH.
const fn key_type(algorithm: SshAlgorithm) -> &'static str {
    match algorithm {
        SshAlgorithm::MlDsa44Ed25519 => POST_QUANTUM_SSH_KEY,
        SshAlgorithm::Ed25519 => "ssh-ed25519",
        SshAlgorithm::EcdsaP256 => "ecdsa-sha2-nistp256",
        SshAlgorithm::EcdsaP384 => "ecdsa-sha2-nistp384",
        SshAlgorithm::Rsa4096 => "ssh-rsa",
    }
}

/// The name of the signatures of an authority in the settings of OpenSSH.
const fn authority_algorithm(algorithm: SshAlgorithm) -> &'static str {
    match algorithm {
        // `ssh-rsa` stands for signatures with SHA-1 there.
        SshAlgorithm::Rsa4096 => "rsa-sha2-512",
        other => key_type(other),
    }
}

/// The algorithms of a key in the OpenPGP standard, RFC 9980 for the new ones. GnuPG
/// lists the others under their older numbers.
const fn algorithm_numbers(profile: PgpProfile) -> &'static [&'static str] {
    match profile {
        PgpProfile::MlDsa65MlKem768 => &["30", "35"],
        PgpProfile::MlDsa87MlKem1024 => &["31", "36"],
        PgpProfile::SlhDsa128MlKem768 => &["32", "35"],
        PgpProfile::GnupgCompatible => &["22", "18"],
    }
}

/// Warns if the OpenSSH here cannot use such a key. That is no error, because the key
/// can be for another computer.
pub fn ssh_warning(algorithm: SshAlgorithm) -> Option<&'static str> {
    let is_unsupported = openssh().key(key_type(algorithm)) == Support::No;
    is_unsupported.then_some(if algorithm.strength().is_quantum_safe() {
        "Your OpenSSH cannot use this kind of key. It needs version 10.6 or newer."
    } else {
        "Your OpenSSH cannot use this kind of key."
    })
}

/// The same for the key of an authority.
pub fn ssh_authority_warning(algorithm: SshAlgorithm) -> Option<&'static str> {
    let is_unsupported = openssh().authority(authority_algorithm(algorithm)) == Support::No;
    is_unsupported.then_some("Your OpenSSH does not accept this kind of authority by itself.")
}

/// The same for GnuPG.
pub fn pgp_warning(profile: PgpProfile) -> Option<&'static str> {
    let is_unsupported = gnupg().algorithms(algorithm_numbers(profile)) == Support::No;
    is_unsupported.then_some("Your GnuPG cannot use this kind of key.")
}

/// For new SSH keys.
pub fn ssh(defaults: &Defaults) -> Choice<SshAlgorithm> {
    choose(
        defaults.ssh,
        || openssh().key(key_type(SshAlgorithm::default())),
        Candidates {
            best: SshAlgorithm::default(),
            supported: SSH_IS_NEW,
            not_installed: SSH_IS_MISSING,
            classical: SshAlgorithm::Ed25519,
            too_old: SSH_IS_OLD,
            unclear: SSH_IS_UNCLEAR,
        },
    )
}

/// For the keys of new SSH authorities.
pub fn ssh_authority(defaults: &Defaults) -> Choice<SshAlgorithm> {
    choose(
        defaults.ssh,
        || openssh().authority(authority_algorithm(SshAlgorithm::default())),
        Candidates {
            best: SshAlgorithm::default(),
            supported: AUTHORITY_IS_NEW,
            not_installed: AUTHORITY_IS_NEW,
            classical: SshAlgorithm::Ed25519,
            too_old: AUTHORITY_IS_OLD,
            unclear: AUTHORITY_IS_UNCLEAR,
        },
    )
}

/// For new OpenPGP keys.
pub fn pgp(defaults: &Defaults) -> Choice<PgpProfile> {
    choose(
        defaults.pgp,
        || gnupg().algorithms(algorithm_numbers(PgpProfile::default())),
        Candidates {
            best: PgpProfile::default(),
            supported: PGP_IS_NEW,
            not_installed: PGP_IS_NEW,
            classical: PgpProfile::GnupgCompatible,
            too_old: PGP_IS_OLD,
            unclear: PGP_IS_UNCLEAR,
        },
    )
}

/// Asks the programs again if they changed, or in any case with `always`. This happens
/// in the background, so that the window need not wait, and calls `changed` if there
/// are new answers.
#[cfg(feature = "gui")]
pub fn refresh(always: bool, changed: impl FnOnce() + Send + 'static) {
    std::thread::spawn(move || {
        let ssh = OPENSSH.refresh(Stamp::of("ssh"), SshSupport::ask, always);
        let gpg = GNUPG.refresh(Stamp::of("gpg"), GnupgSupport::ask, always);
        if ssh || gpg {
            changed();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chosen(wanted: Option<SshAlgorithm>, support: Support) -> Choice<SshAlgorithm> {
        let candidates = Candidates {
            best: SshAlgorithm::MlDsa44Ed25519,
            supported: SSH_IS_NEW,
            not_installed: SSH_IS_MISSING,
            classical: SshAlgorithm::Ed25519,
            too_old: SSH_IS_OLD,
            unclear: SSH_IS_UNCLEAR,
        };
        choose(wanted, || support, candidates)
    }

    #[test]
    fn only_a_program_that_is_too_old_changes_the_choice() {
        let algorithm = |support| chosen(None, support).algorithm;
        assert_eq!(algorithm(Support::Yes), SshAlgorithm::MlDsa44Ed25519);
        assert_eq!(
            algorithm(Support::NotInstalled),
            SshAlgorithm::MlDsa44Ed25519
        );
        assert_eq!(algorithm(Support::No), SshAlgorithm::Ed25519);
    }

    #[test]
    fn unclear_answer_is_not_called_an_old_program() {
        let choice = chosen(None, Support::Unknown);
        assert_eq!(choice.algorithm, SshAlgorithm::Ed25519);
        assert_eq!(choice.reason, Some(SSH_IS_UNCLEAR));
    }

    #[test]
    fn program_is_asked_again_only_after_it_changed() {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("ssh");
        let stamp = || Stamp::at(program.clone());
        let cache = Cache::new();
        std::fs::write(&program, "old").unwrap();
        assert_eq!(cache.get(stamp, || 1), 1);
        assert_eq!(cache.get(stamp, || 2), 1);
        assert!(!cache.refresh(stamp(), || 2, false));
        std::fs::write(&program, "newer").unwrap();
        // Drawing never waits for a program that was asked once.
        assert_eq!(cache.get(stamp, || 2), 1);
        assert!(cache.refresh(stamp(), || 2, false));
        assert_eq!(cache.get(stamp, || 3), 2);
        assert!(cache.refresh(stamp(), || 3, true));
        // It can also disappear.
        std::fs::remove_file(&program).unwrap();
        assert!(cache.refresh(stamp(), || 4, false));
        assert!(!cache.refresh(stamp(), || 5, false));
        assert_eq!(cache.get(stamp, || 5), 4);
    }

    #[test]
    fn choice_of_the_user_always_counts() {
        let choice = chosen(Some(SshAlgorithm::MlDsa44Ed25519), Support::No);
        assert_eq!(choice.algorithm, SshAlgorithm::MlDsa44Ed25519);
        assert_eq!(choice.reason, None);
    }

    #[cfg(feature = "gui")]
    #[test]
    fn reason_disappears_when_the_user_selects_something_else() {
        let choice = chosen(None, Support::No);
        assert_eq!(choice.why(&SshAlgorithm::Ed25519), Some(SSH_IS_OLD.why));
        assert_eq!(choice.why(&SshAlgorithm::MlDsa44Ed25519), None);
    }
}
