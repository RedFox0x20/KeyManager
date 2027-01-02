//! What authorities say about algorithms that are, or may soon be, unsafe.
//!
//! The list is part of the program, since it does not look for news by itself. A new
//! entry goes to the top of [`ADVISORIES`].

use super::{Page, Shared};
use crate::gui::theme::Tone;
use crate::gui::widgets::{badge, card, description, item_title, page_header, section_gap};
use egui::Ui;
use jiff::civil::{Date, date};

/// How soon an algorithm should be replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Urgency {
    Now,
    Soon,
}

impl Urgency {
    const fn label(self) -> &'static str {
        match self {
            Self::Now => "Replace now",
            Self::Soon => "Replace soon",
        }
    }

    const fn tone(self) -> Tone {
        match self {
            Self::Now => Tone::Error,
            Self::Soon => Tone::Warning,
        }
    }
}

/// Algorithms that an advisory warns about.
struct Affected {
    name: &'static str,
    urgency: Urgency,
    /// Which ones these are, in words that the user knows from their keys.
    details: &'static str,
}

struct Advisory {
    published: Date,
    title: &'static str,
    publisher: &'static str,
    summary: &'static str,
    /// The most urgent ones first.
    affected: &'static [Affected],
    /// What the publisher recommends.
    advice: &'static [&'static str],
    /// What we add: the meaning for the keys in this program.
    for_your_keys: &'static [&'static str],
    source: &'static str,
}

/// All advisories, the newest first.
const ADVISORIES: &[Advisory] = &[Advisory {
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
        },
        Affected {
            name: "Deprecated Diffie-Hellman groups",
            urgency: Urgency::Now,
            details: "Such as the IKE groups 22, 23 and 24, which some VPNs use.",
        },
        Affected {
            name: "Pairing-based cryptography",
            urgency: Urgency::Now,
            details: "Special elliptic curves. Key Manager does not use them.",
        },
        Affected {
            name: "Elliptic curves over prime fields, except P-384 and P-521",
            urgency: Urgency::Soon,
            details: "Such as Ed25519, ECDSA P-256 and ECDH P-256.",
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
}];

pub fn show(ui: &mut Ui, shared: &mut Shared) {
    page_header(
        ui,
        "Advisories",
        "Which algorithms authorities consider unsafe, or expect to be soon. New entries come with \
         new versions of Key Manager.",
    );
    for advisory in ADVISORIES {
        card(ui, advisory.title, |ui| contents(ui, advisory, shared));
    }
}

fn contents(ui: &mut Ui, advisory: &Advisory, shared: &mut Shared) {
    let published = advisory.published.strftime("%-d %B %Y");
    description(ui, format!("{published} · {}", advisory.publisher));
    ui.label(advisory.summary);
    section_gap(ui);
    for affected in advisory.affected {
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.y = 4.0;
            // Nothing here is as high as a button.
            ui.spacing_mut().interact_size.y = 0.0;
            ui.horizontal_wrapped(|ui| {
                badge(ui, affected.urgency.tone(), affected.urgency.label());
                item_title(ui, affected.name);
            });
            description(ui, affected.details);
        });
    }
    sentences(ui, "What they recommend", advisory.advice);
    sentences(ui, "What this means for your keys", advisory.for_your_keys);
    section_gap(ui);
    ui.horizontal_wrapped(|ui| {
        if ui.button("Check my keys").clicked() {
            shared.requested = Some(Page::Health);
        }
        ui.hyperlink_to("Read the statement", advisory.source);
    });
}

/// A part of a card with one line for each sentence.
fn sentences(ui: &mut Ui, title: &str, lines: &[&str]) {
    section_gap(ui);
    item_title(ui, title);
    for line in lines {
        ui.label(*line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::pages::testing::open;
    use egui_kittest::kittest::Queryable as _;
    use km_platform::paths::Paths;

    #[test]
    fn newest_advisory_and_most_urgent_algorithms_come_first() {
        assert!(ADVISORIES.is_sorted_by(|a, b| a.published >= b.published));
        for advisory in ADVISORIES {
            let urgent = |affected: &Affected| affected.urgency == Urgency::Now;
            assert!(advisory.affected.is_sorted_by_key(|a| !urgent(a)));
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
    fn entry_has_its_date_and_leads_to_key_health() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = open(Page::Advisories, Paths::below(dir.path()));
        harness.run_steps(2);
        harness.get_by_label_contains("30 December 2026");
        assert_eq!(harness.query_all_by_label("Replace now").count(), 3);
        assert_eq!(harness.query_all_by_label("Replace soon").count(), 1);
        harness.get_by_label("Check my keys").click();
        harness.run_steps(2);
        assert_eq!(harness.state().shared.requested, Some(Page::Health));
    }
}
