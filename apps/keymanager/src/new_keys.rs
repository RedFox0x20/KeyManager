//! Which algorithm a new key gets if the user does not choose one.
//!
//! Post-quantum keys are the safest, but useless to somebody whose other programs
//! cannot read them. So this asks the programs that are installed.

use km_core::algorithm::{PgpProfile, SshAlgorithm};
use km_core::settings::Defaults;
use km_platform::tools::{
    gnupg_supports_post_quantum_keys, ssh_accepts_post_quantum_authorities,
    ssh_supports_post_quantum_keys,
};
use std::sync::OnceLock;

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
const AUTHORITY_IS_NEW: Reason = Reason {
    why: POST_QUANTUM_AUTHORITY,
    instead: "For older ones, create an authority with `--algorithm ed25519`.",
};
const AUTHORITY_IS_OLD: Reason = Reason {
    why: "Your OpenSSH does not accept post-quantum authorities by itself, so this one is \
          classical.",
    instead: "With OpenSSH 10.6p2 or newer everywhere, use `--algorithm mldsa44-ed25519`.",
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

/// What can be chosen for a kind of key, and what to say about it.
struct Candidates<T> {
    /// Also used if the program is not installed: then nothing speaks against it.
    best: T,
    supported: Reason,
    not_installed: Reason,
    /// For programs that are too old for the best one.
    classical: T,
    too_old: Reason,
}

/// `support` is `None` if the program is not installed.
fn choose<T>(
    wanted: Option<T>,
    support: impl FnOnce() -> Option<bool>,
    candidates: Candidates<T>,
) -> Choice<T> {
    if let Some(algorithm) = wanted {
        return Choice {
            algorithm,
            reason: None,
        };
    }
    let (algorithm, reason) = match support() {
        Some(true) => (candidates.best, candidates.supported),
        None => (candidates.best, candidates.not_installed),
        Some(false) => (candidates.classical, candidates.too_old),
    };
    Choice {
        algorithm,
        reason: Some(reason),
    }
}

/// For new SSH keys.
pub fn ssh(defaults: &Defaults) -> Choice<SshAlgorithm> {
    // Starting a program for each picture of the window would be slow.
    static SUPPORT: OnceLock<Option<bool>> = OnceLock::new();
    choose(
        defaults.ssh,
        || *SUPPORT.get_or_init(ssh_supports_post_quantum_keys),
        Candidates {
            best: SshAlgorithm::default(),
            supported: SSH_IS_NEW,
            not_installed: SSH_IS_MISSING,
            classical: SshAlgorithm::Ed25519,
            too_old: SSH_IS_OLD,
        },
    )
}

/// For the keys of new SSH authorities.
pub fn ssh_authority(defaults: &Defaults) -> Choice<SshAlgorithm> {
    static SUPPORT: OnceLock<Option<bool>> = OnceLock::new();
    choose(
        defaults.ssh,
        || *SUPPORT.get_or_init(ssh_accepts_post_quantum_authorities),
        Candidates {
            best: SshAlgorithm::default(),
            supported: AUTHORITY_IS_NEW,
            not_installed: AUTHORITY_IS_NEW,
            classical: SshAlgorithm::Ed25519,
            too_old: AUTHORITY_IS_OLD,
        },
    )
}

/// For new OpenPGP keys.
pub fn pgp(defaults: &Defaults) -> Choice<PgpProfile> {
    static SUPPORT: OnceLock<Option<bool>> = OnceLock::new();
    choose(
        defaults.pgp,
        || *SUPPORT.get_or_init(gnupg_supports_post_quantum_keys),
        Candidates {
            best: PgpProfile::default(),
            supported: PGP_IS_NEW,
            not_installed: PGP_IS_NEW,
            classical: PgpProfile::GnupgCompatible,
            too_old: PGP_IS_OLD,
        },
    )
}

/// Asks the programs in the background, so that the window need not wait for them.
#[cfg(feature = "gui")]
pub fn prepare() {
    std::thread::spawn(|| {
        ssh(&Defaults::default());
        ssh_authority(&Defaults::default());
        pgp(&Defaults::default());
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chosen(wanted: Option<SshAlgorithm>, support: Option<bool>) -> Choice<SshAlgorithm> {
        let candidates = Candidates {
            best: SshAlgorithm::MlDsa44Ed25519,
            supported: SSH_IS_NEW,
            not_installed: SSH_IS_MISSING,
            classical: SshAlgorithm::Ed25519,
            too_old: SSH_IS_OLD,
        };
        choose(wanted, || support, candidates)
    }

    #[test]
    fn only_a_program_that_is_too_old_changes_the_choice() {
        let algorithm = |support| chosen(None, support).algorithm;
        assert_eq!(algorithm(Some(true)), SshAlgorithm::MlDsa44Ed25519);
        assert_eq!(algorithm(None), SshAlgorithm::MlDsa44Ed25519);
        assert_eq!(algorithm(Some(false)), SshAlgorithm::Ed25519);
    }

    #[test]
    fn choice_of_the_user_always_counts() {
        let choice = chosen(Some(SshAlgorithm::MlDsa44Ed25519), Some(false));
        assert_eq!(choice.algorithm, SshAlgorithm::MlDsa44Ed25519);
        assert_eq!(choice.reason, None);
    }

    #[cfg(feature = "gui")]
    #[test]
    fn reason_disappears_when_the_user_selects_something_else() {
        let choice = chosen(None, Some(false));
        assert_eq!(choice.why(&SshAlgorithm::Ed25519), Some(SSH_IS_OLD.why));
        assert_eq!(choice.why(&SshAlgorithm::MlDsa44Ed25519), None);
    }
}
