//! The stored certificates as entries of a list.

use crate::certificates::{Severity, sentence, state};
use crate::dates;
use crate::gui::browser::{Badge, Entry, Group};
use crate::gui::theme::Tone;
use crate::health::ends_soon;
use crate::messages::printable;
use km_x509::inspect::Algorithm;
use km_x509::issue::now;
use km_x509::manage::{Kind, Stored};
use km_x509::store::PrivatePart;

/// The certificates that match a search, by what they are.
pub fn groups(all: &[Stored], search: &str) -> [Group; 4] {
    [
        ("Authorities", Kind::Authority),
        ("Certificates", Kind::Certificate),
        ("Waiting requests", Kind::Request),
        ("Damaged", Kind::Unreadable),
    ]
    .map(|(title, kind)| {
        let entries = all.iter().filter(|stored| stored.kind == kind);
        let entries = entries.filter(|stored| matches(stored, search));
        Group {
            title: title.to_owned(),
            entries: entries.map(|stored| entry(stored, all)).collect(),
        }
    })
}

fn matches(stored: &Stored, search: &str) -> bool {
    let about = match (&stored.certificate, &stored.request) {
        (Some(info), _) => format!(
            "{} {} {} {}",
            info.subject,
            info.names.join(" "),
            info.serial,
            info.fingerprint
        ),
        (None, Some(info)) => format!("{} {}", info.subject, info.names.join(" ")),
        _ => String::new(),
    };
    let text = format!("{} {about}", stored.entry.name);
    text.to_lowercase().contains(search)
}

fn entry(stored: &Stored, all: &[Stored]) -> Entry {
    let mut about = Vec::new();
    if let Some(info) = &stored.certificate {
        about.extend((!info.names.is_empty()).then(|| info.names.join(", ")));
        about.push(format!("until {}", dates::format(info.not_after)));
    } else if let Some(info) = &stored.request {
        about.push(info.names.join(", "));
    }
    Entry {
        id: stored.entry.name.clone(),
        title: printable(&stored.entry.name),
        subtitle: printable(&about.join(" · ")),
        badges: badges(stored, all),
        action: None,
    }
}

/// The key that a certificate or a request is for.
pub fn key(stored: &Stored) -> Option<&Algorithm> {
    match (&stored.certificate, &stored.request) {
        (Some(info), _) => Some(&info.key),
        (None, Some(info)) => Some(&info.key),
        _ => None,
    }
}

/// What needs the attention of the user, with a whole sentence about it.
pub fn problem(stored: &Stored, all: &[Stored]) -> Option<Badge> {
    let state = state(stored, all);
    let tone = match state.severity {
        Severity::Fine => {
            let info = stored.certificate.as_ref()?;
            return ends_soon(info.not_before, info.not_after, now()).then(|| {
                let end = dates::format(info.not_after);
                let why = format!("Expires soon. Its last day is {end}.");
                Badge::new(Tone::Warning, "Expires soon", why)
            });
        }
        Severity::Attention => Tone::Warning,
        Severity::Bad => Tone::Error,
    };
    let text = sentence(&state.text);
    let why = match (&*state.text, &stored.certificate) {
        ("expired", Some(info)) => {
            format!(
                "Expired. Its last day was {}.",
                dates::format(info.not_after)
            )
        }
        ("not valid yet", Some(info)) => {
            let start = dates::format(info.not_before);
            format!("Not valid yet. Its first day is {start}.")
        }
        _ => format!("{text}."),
    };
    // The reason follows a colon.
    let short = text.split(':').next().unwrap_or_default();
    Some(Badge::new(tone, short, why))
}

fn badges(stored: &Stored, all: &[Stored]) -> Vec<Badge> {
    let mut badges: Vec<_> = problem(stored, all).into_iter().collect();
    badges.extend(key(stored).and_then(|key| key.strength).map(Badge::from));
    if let Some(info) = stored.certificate.as_ref().filter(|info| info.authority) {
        let (text, why) = if info.self_signed {
            ("Root", "An authority that nobody else vouches for")
        } else {
            ("Intermediate", "An authority below another one")
        };
        badges.push(Badge::new(Tone::Neutral, text, why));
    }
    if stored.kind == Kind::Unreadable {
        return badges;
    }
    badges.extend(match stored.entry.private {
        PrivatePart::Encrypted => None,
        PrivatePart::Unencrypted => Some(Badge::new(
            Tone::Warning,
            "No passphrase",
            "Anyone who copies the file can use the key",
        )),
        PrivatePart::Missing => Some(Badge::new(
            Tone::Neutral,
            "No private key",
            "Only the certificate is here",
        )),
    });
    badges
}
