//! What authorities say about algorithms that are, or may soon be, unsafe, and the badge that
//! leads from an algorithm to it.
//!
//! The list is part of the program, since it does not look for news by itself. A new
//! entry goes to the top of [`ADVISORIES`].

use super::theme::Tone;
use super::widgets::badge_button;
use egui::{Context, Ui};
use jiff::civil::{Date, date};
use km_core::algorithm::Family;

/// How soon an algorithm should be replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Urgency {
    Now,
    Soon,
    Later,
}

impl Urgency {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Now => "Replace now",
            Self::Soon => "Replace soon",
            Self::Later => "Replace later",
        }
    }

    pub const fn tone(self) -> Tone {
        match self {
            Self::Now => Tone::Error,
            Self::Soon => Tone::Warning,
            Self::Later => Tone::Info,
        }
    }
}

/// Algorithms that an advisory warns about.
pub struct Affected {
    pub name: &'static str,
    pub urgency: Urgency,
    /// Which ones these are, in words that the user knows from their keys.
    pub details: &'static str,
    /// The kinds of keys among them that this program creates.
    families: &'static [Family],
}

pub struct Advisory {
    pub published: Date,
    pub title: &'static str,
    pub publisher: &'static str,
    pub summary: &'static str,
    /// The most urgent ones first.
    pub affected: &'static [Affected],
    /// What the publisher recommends.
    pub advice: &'static [&'static str],
    /// What we add: the meaning for the keys in this program.
    pub for_your_keys: &'static [&'static str],
    pub source: &'static str,
}

/// All advisories, the newest first.
pub const ADVISORIES: &[Advisory] = &[
    Advisory {
        published: date(2026, 12, 30),
        title: "USG Follow-Up Joint Statement on Post-Quantum Cryptography",
        publisher: "ODNI, ONCD, NSA, CISA and NIST (United States)",
        summary: "New mathematical discoveries are a risk to some public key algorithms. The agencies \
              ask everyone to replace these sooner than planned.",
        affected: &[
            Affected {
                name: "DSA",
                urgency: Urgency::Now,
                details: "Old SSH and OpenPGP keys.",
                families: &[],
            },
            Affected {
                name: "Deprecated Diffie-Hellman groups",
                urgency: Urgency::Now,
                details: "Such as the IKE groups 22, 23 and 24, which some VPNs use.",
                families: &[],
            },
            Affected {
                name: "Pairing-based cryptography",
                urgency: Urgency::Now,
                details: "Special elliptic curves. Key Manager does not use them.",
                families: &[],
            },
            Affected {
                name: "Elliptic curves over prime fields, except P-384 and P-521",
                urgency: Urgency::Soon,
                details: "Such as Ed25519, ECDSA P-256 and ECDH P-256.",
                families: &[Family::SmallCurve],
            },
        ],
        advice: &[
            "Move to the post-quantum standards of NIST.",
            "If that is not possible yet, use an algorithm that NIST still approves until then.",
            "Begin with what matters most: data that has to stay secret for long, keys that others \
         trust, and systems that the internet can reach.",
        ],
        for_your_keys: &[
            "X25519, Ed448 and X448 are curves of the same kind, although the statement does not name \
         them.",
            "Hybrid keys also contain such a curve, but an attacker has to break their post-quantum \
         part too.",
            "RSA, P-384 and P-521 are not on this list. They are not post-quantum either.",
        ],
        source: "https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/\
             4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/",
    },
    Advisory {
        published: date(2026, 12, 30),
        title: "Accelerating Cryptographic Algorithm Transition Timelines",
        publisher: "NIST (United States)",
        summary: "NIST has new dates for the end of public key algorithms that a quantum computer could \
              break. They replace the ones in SP 800-131A and IR 8547.",
        affected: &[
            Affected {
                name: "Finite-field Diffie-Hellman and MQV with FIPS 186-type parameters",
                urgency: Urgency::Now,
                details: "No longer allowed. Key Manager does not use them.",
                families: &[],
            },
            Affected {
                name: "Elliptic curves below 384 bits",
                urgency: Urgency::Soon,
                details: "Such as P-256 and Ed25519. Deprecated now. After 2027, only allowed to check \
                      signatures and to open what is already protected.",
                families: &[Family::SmallCurve],
            },
            Affected {
                name: "RSA, P-384 and larger curves",
                urgency: Urgency::Later,
                details: "Deprecated after 2028.",
                families: &[Family::Rsa, Family::LargeCurve],
            },
        ],
        advice: &[
            "Move away from curves below 384 bits now.",
            "Use ML-KEM, ML-DSA or SLH-DSA. NIST remains confident that these are secure.",
            "After 2032, NIST plans to allow no public key algorithm that a quantum computer could \
         break.",
        ],
        for_your_keys: &[
            "An RSA key or a P-384 key gives you more time than Ed25519 or P-256, but it also has to \
         be replaced.",
        ],
        source: "https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition",
    },
];

/// The newest advisory about this kind of algorithm, and how soon to replace it.
fn about(family: Family) -> Option<(&'static Advisory, Urgency)> {
    ADVISORIES.iter().find_map(|advisory| {
        let mut affected = advisory.affected.iter();
        let found = affected.find(|affected| affected.families.contains(&family))?;
        Some((advisory, found.urgency))
    })
}

/// What happens before the window goes to an advisory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Before {
    Nothing,
    /// The user is asked, because a form will close.
    Question,
}

/// The advisory that the user wants to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wish {
    /// Title of its card.
    pub title: &'static str,
    pub before: Before,
}

fn wish_id() -> egui::Id {
    egui::Id::unique("wanted advisory")
}

/// A badge that leads to the advisory about an algorithm, if there is one. The window does
/// the rest.
pub fn badge(ui: &mut Ui, family: Option<Family>, before: Before) {
    let Some((advisory, urgency)) = family.and_then(about) else {
        return;
    };
    let hint = format!("{}. Read why.", urgency.label());
    let button = badge_button(ui, urgency.tone(), "Advisory").on_hover_text(hint);
    if button.clicked() {
        let title = advisory.title;
        ui.data_mut(|data| data.insert_temp(wish_id(), Wish { title, before }));
    }
}

/// Hands over what the user clicked in this frame, once.
pub fn take_wish(ctx: &Context) -> Option<Wish> {
    ctx.data_mut(|data| {
        let wish = data.get_temp(wish_id());
        data.remove::<Wish>(wish_id());
        wish
    })
}

fn closing_id() -> egui::Id {
    egui::Id::unique("forms close for an advisory")
}

/// Lets every open form close itself, as if the user had cancelled it.
pub fn close_forms(ctx: &Context, closes: bool) {
    ctx.data_mut(|data| data.insert_temp(closing_id(), closes));
}

/// Whether forms have to close now. Dialogs with fields do it by themselves.
pub fn closes_forms(ctx: &Context) -> bool {
    ctx.data(|data| data.get_temp(closing_id()))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newest_advisory_and_most_urgent_algorithms_come_first() {
        assert!(ADVISORIES.is_sorted_by(|a, b| a.published >= b.published));
        for advisory in ADVISORIES {
            assert!(advisory.affected.is_sorted_by_key(|a| a.urgency));
        }
    }

    #[test]
    fn sources_are_complete_addresses() {
        for advisory in ADVISORIES {
            let source = advisory.source;
            assert!(source.starts_with("https://"), "{source}");
            assert!(!source.contains(char::is_whitespace), "{source}");
        }
    }

    #[test]
    fn every_kind_of_algorithm_has_the_advisory_that_names_it() {
        let found = |family| about(family).map(|(advisory, urgency)| (advisory.publisher, urgency));
        let agencies = "ODNI, ONCD, NSA, CISA and NIST (United States)";
        let nist = "NIST (United States)";
        assert_eq!(found(Family::SmallCurve), Some((agencies, Urgency::Soon)));
        assert_eq!(found(Family::LargeCurve), Some((nist, Urgency::Later)));
        assert_eq!(found(Family::Rsa), Some((nist, Urgency::Later)));
    }
}
