//! The algorithms the application offers, and which one it uses by default.
//!
//! Each default is post-quantum where the format allows it. The GUI, the CLI
//! and the documentation all read this catalogue, so they cannot disagree.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// How an algorithm stands up to an attacker with a quantum computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Strength {
    /// Only post-quantum algorithms.
    PostQuantum,
    /// A post-quantum and a classical algorithm; both must be broken.
    Hybrid,
    /// Only algorithms that a large quantum computer could break.
    Classical,
}

impl Strength {
    /// Name shown to the user.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::PostQuantum => "Post-quantum",
            Self::Hybrid => "Hybrid",
            Self::Classical => "Classical",
        }
    }

    /// Stable name for JSON output.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::PostQuantum => "post-quantum",
            Self::Hybrid => "hybrid",
            Self::Classical => "classical",
        }
    }

    /// Whether the algorithm protects against quantum computers.
    #[must_use]
    pub const fn is_quantum_safe(self) -> bool {
        !matches!(self, Self::Classical)
    }
}

/// Kinds of classical algorithms, as authorities distinguish them when they say what has to
/// be replaced first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// Elliptic curves below 384 bits, such as P-256, Ed25519 and X25519.
    SmallCurve,
    /// P-384 and larger elliptic curves.
    LargeCurve,
    /// RSA.
    Rsa,
}

/// The given name does not belong to any algorithm in the catalogue.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown algorithm `{name}`; expected one of: {expected}")]
pub struct UnknownAlgorithm {
    name: String,
    expected: String,
}

macro_rules! catalogue {
    (
        $(#[$meta:meta])* $name:ident {
            $( $(#[$default:ident])? $variant:ident => $id:literal, $label:literal, $strength:ident, $brief:literal, $note:literal; )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum $name {
            $( #[doc = $note] $(#[$default])? #[serde(rename = $id)] $variant, )+
        }

        impl $name {
            /// Every algorithm, with the recommended one first.
            pub const ALL: &[Self] = &[$( Self::$variant ),+];

            /// Stable name for the command line, settings and JSON output.
            pub const fn id(self) -> &'static str {
                match self { $( Self::$variant => $id, )+ }
            }

            /// Name shown to the user.
            pub const fn label(self) -> &'static str {
                match self { $( Self::$variant => $label, )+ }
            }

            /// Resistance to quantum computers.
            pub const fn strength(self) -> Strength {
                match self { $( Self::$variant => Strength::$strength, )+ }
            }

            /// The most important part of [`Self::note`], in a few words.
            pub const fn brief(self) -> &'static str {
                match self { $( Self::$variant => $brief, )+ }
            }

            /// One sentence that helps the user choose.
            pub const fn note(self) -> &'static str {
                match self { $( Self::$variant => $note, )+ }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.id())
            }
        }

        impl FromStr for $name {
            type Err = UnknownAlgorithm;

            fn from_str(name: &str) -> Result<Self, Self::Err> {
                Self::ALL.iter().copied().find(|a| a.id() == name).ok_or_else(|| UnknownAlgorithm {
                    name: name.to_owned(),
                    expected: Self::ALL.iter().map(|a| a.id()).collect::<Vec<_>>().join(", "),
                })
            }
        }
    };
}

catalogue! {
    /// Algorithms for SSH keys.
    SshAlgorithm {
        #[default] MlDsa44Ed25519 => "mldsa44-ed25519", "ML-DSA-44 + Ed25519", Hybrid, "Needs OpenSSH 10.6 or newer",
            "Needs OpenSSH 10.6 or a compatible implementation on both ends.";
        Ed25519 => "ed25519", "Ed25519", Classical, "Accepted almost everywhere",
            "Small, fast and accepted almost everywhere.";
        EcdsaP256 => "ecdsa-p256", "ECDSA P-256", Classical, "NIST curve",
            "For systems that require NIST curves.";
        EcdsaP384 => "ecdsa-p384", "ECDSA P-384", Classical, "NIST curve, higher security",
            "For systems that require NIST curves at a higher security level.";
        Rsa4096 => "rsa4096", "RSA 4096", Classical, "For old systems",
            "For old systems that accept nothing else.";
    }
}

catalogue! {
    /// Sets of algorithms for OpenPGP keys.
    PgpProfile {
        #[default] MlDsa65MlKem768 => "mldsa65-mlkem768", "ML-DSA-65 + Ed25519, ML-KEM-768 + X25519", Hybrid, "Not for GnuPG 2.4",
            "RFC 9980 key. GnuPG 2.4 cannot use it.";
        MlDsa87MlKem1024 => "mldsa87-mlkem1024", "ML-DSA-87 + Ed448, ML-KEM-1024 + X448", Hybrid, "Higher security, not for GnuPG 2.4",
            "RFC 9980 key at a higher security level, with larger signatures. GnuPG 2.4 cannot use it.";
        SlhDsa128MlKem768 => "slhdsa128-mlkem768", "SLH-DSA-128s, ML-KEM-768 + X25519", Hybrid, "Slow and large, not for GnuPG 2.4",
            "Signatures rely only on hash functions. Signing is slow and signatures are large. GnuPG 2.4 cannot use it.";
        GnupgCompatible => "gnupg-compatible", "Ed25519 + X25519 (GnuPG compatible)", Classical, "Works with GnuPG",
            "Works with GnuPG and other existing OpenPGP software.";
    }
}

catalogue! {
    /// Algorithms for X.509 certificate keys.
    CertAlgorithm {
        #[default] MlDsa65 => "mldsa65", "ML-DSA-65", PostQuantum, "For private authorities",
            "For private certificate authorities. Software needs ML-DSA support to verify it.";
        MlDsa44 => "mldsa44", "ML-DSA-44", PostQuantum, "Smaller, lower security",
            "Smaller than ML-DSA-65, at a lower security level.";
        MlDsa87 => "mldsa87", "ML-DSA-87", PostQuantum, "Highest security, largest",
            "Highest security level, with the largest certificates.";
        EcdsaP256 => "ecdsa-p256", "ECDSA P-256", Classical, "Accepted by all browsers",
            "Accepted by all browsers and public certificate authorities.";
        EcdsaP384 => "ecdsa-p384", "ECDSA P-384", Classical, "Widely accepted, higher security",
            "Widely accepted, at a higher security level than P-256.";
        MlKem768 => "ml-kem-768", "ML-KEM-768", PostQuantum, "Only for encryption",
            "Only for receiving encrypted email and files, with a certificate from your own authority.";
        MlKem1024 => "ml-kem-1024", "ML-KEM-1024", PostQuantum, "Only for encryption, highest security",
            "Like ML-KEM-768, at the highest security level.";
    }
}

impl SshAlgorithm {
    /// Which kind of classical algorithm this is. Hybrid ones are none.
    #[must_use]
    pub const fn family(self) -> Option<Family> {
        match self {
            Self::MlDsa44Ed25519 => None,
            Self::Ed25519 | Self::EcdsaP256 => Some(Family::SmallCurve),
            Self::EcdsaP384 => Some(Family::LargeCurve),
            Self::Rsa4096 => Some(Family::Rsa),
        }
    }
}

impl PgpProfile {
    /// Which kind of classical algorithms these are. Hybrid ones are none.
    #[must_use]
    pub const fn family(self) -> Option<Family> {
        match self {
            Self::MlDsa65MlKem768 | Self::MlDsa87MlKem1024 | Self::SlhDsa128MlKem768 => None,
            Self::GnupgCompatible => Some(Family::SmallCurve),
        }
    }
}

impl CertAlgorithm {
    /// Which kind of classical algorithm this is.
    #[must_use]
    pub const fn family(self) -> Option<Family> {
        match self {
            Self::EcdsaP256 => Some(Family::SmallCurve),
            Self::EcdsaP384 => Some(Family::LargeCurve),
            Self::MlDsa65 | Self::MlDsa44 | Self::MlDsa87 | Self::MlKem768 | Self::MlKem1024 => {
                None
            }
        }
    }

    /// Algorithms whose keys can sign, which most certificates need.
    pub const SIGNING: &[Self] = &[
        Self::MlDsa65,
        Self::MlDsa44,
        Self::MlDsa87,
        Self::EcdsaP256,
        Self::EcdsaP384,
    ];

    /// Whether the key can sign. The others can only encrypt.
    #[must_use]
    pub const fn can_sign(self) -> bool {
        !matches!(self, Self::MlKem768 | Self::MlKem1024)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_ssh_algorithm_is_quantum_safe() {
        assert!(SshAlgorithm::default().strength().is_quantum_safe());
    }

    #[test]
    fn default_pgp_profile_is_quantum_safe() {
        assert!(PgpProfile::default().strength().is_quantum_safe());
    }

    #[test]
    fn profile_with_a_classical_part_is_hybrid() {
        for profile in PgpProfile::ALL {
            // Named after its parts, with a plus sign between two that belong together.
            let expected = match profile {
                PgpProfile::GnupgCompatible => Strength::Classical,
                _ if profile.label().contains(" + ") => Strength::Hybrid,
                _ => Strength::PostQuantum,
            };
            assert_eq!(profile.strength(), expected, "{profile}");
        }
    }

    #[test]
    fn default_certificate_algorithm_is_quantum_safe() {
        assert!(CertAlgorithm::default().strength().is_quantum_safe());
    }

    #[test]
    fn keys_that_can_only_encrypt_are_not_offered_for_signing() {
        let signing = CertAlgorithm::ALL.iter().copied().filter(|a| a.can_sign());
        assert_eq!(signing.collect::<Vec<_>>(), CertAlgorithm::SIGNING);
    }

    #[test]
    fn exactly_the_classical_algorithms_have_a_family() {
        macro_rules! check {
            ($($name:ident),+) => {$(
                for a in $name::ALL {
                    assert_eq!(a.family().is_none(), a.strength().is_quantum_safe(), "{a}");
                }
            )+};
        }
        check!(SshAlgorithm, PgpProfile, CertAlgorithm);
    }

    #[test]
    fn every_id_parses_back_to_its_algorithm() {
        for algorithm in SshAlgorithm::ALL {
            assert_eq!(algorithm.id().parse(), Ok(*algorithm));
        }
    }

    #[test]
    fn unknown_name_lists_the_valid_ones() {
        let error = "dsa".parse::<SshAlgorithm>().unwrap_err();
        assert!(error.to_string().contains("mldsa44-ed25519"), "{error}");
    }
}
