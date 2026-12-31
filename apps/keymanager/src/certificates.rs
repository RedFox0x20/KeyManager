//! What the command line and the window have in common for certificates.

use crate::{dates, smime};
use km_core::outdated::Outdated;
use km_platform::paths::Paths;
use km_x509::acme::Client;
use km_x509::inspect::{Algorithm, CertificateInfo, RequestInfo, RevocationListInfo};
use km_x509::issue::now;
use km_x509::manage::{Kind, Stored};
use km_x509::store::{Store, describe_key};
use km_x509::tls;
use km_x509::trust::Vouchers;
use km_x509::verify::{Outcome, Report, Revocation};
use std::path::{Path, PathBuf};

/// Lifetime of a new root authority unless the user chooses another one.
pub const ROOT_LIFETIME: &str = "10y";
/// The same for an authority below another one.
pub const BELOW_ROOT_LIFETIME: &str = "5y";
/// The same for a certificate that is no authority.
pub const LIFETIME: &str = "1y";

/// Reads the last day of use. Unlike a key, a certificate has to end.
pub fn last_second(text: &str) -> Result<u64, String> {
    dates::parse_expiry(text)?
        .map(|end| end - 1)
        .ok_or_else(|| "a certificate has to end; use a lifetime such as 1y, or a date".to_owned())
}

/// Connects to a server and judges its certificate. Everyone counts whom the user or
/// the system trusts, as in other checks. With `authority`, a file or the name of a
/// stored certificate, only that one is trusted. `lists` are files with revocation
/// lists.
pub fn check_server(
    paths: &Paths,
    target: &tls::Target,
    authority: Option<&str>,
    lists: &[PathBuf],
    warn_days: u32,
) -> anyhow::Result<tls::Report> {
    let mut trusted = smime::revocations(paths, lists)?;
    let chosen = smime::authorities(paths);
    trusted.distrusted = chosen.distrusted()?;
    let mut problem = None;
    let mut system = false;
    if let Some(name) = authority {
        trusted.authorities = smime::find(paths, name)?;
        smime::excuse(&mut trusted.distrusted, &trusted.authorities);
    } else {
        trusted.authorities = Vouchers::read(&smime::store(paths), &chosen)?.roots();
        match smime::trusts_system(paths) {
            Ok(trusts) => system = trusts,
            Err(error) => problem = Some(smime::system_problem(&error.to_string())),
        }
    }
    // The system decides by itself, but does not say on whom it relies. It is also
    // the only one that knows the issuer of most lists.
    if !lists.is_empty() || system && !trusted.distrusted.is_empty() {
        let known = smime::all_system_authorities(paths).certificates;
        if system {
            trusted.system = known;
        } else {
            trusted.issuers.extend(known);
        }
    }
    let options = tls::Options {
        trusted: &trusted,
        system,
        warn_days,
        now: now(),
    };
    let mut report = tls::check(target, &options)?;
    report.notes.extend(problem);
    Ok(report)
}

/// Warns about the file from which a key was imported, if its format protects the
/// passphrase badly.
pub fn outdated_key_file(text: &str, file: &Path) -> Option<Outdated> {
    describe_key(text).filter(|key| key.weak).map(|_| {
        Outdated::imported_key_file(&crate::messages::printable(&file.display().to_string()))
    })
}

/// Orders certificates with the accounts of the user.
pub fn client(paths: &Paths) -> Client {
    let store = Store::new(paths.certificates());
    Client::new(paths.data().join("acme"), store)
}

/// Whether an ordered certificate should be renewed now. A new one also replaces one
/// that is damaged.
pub fn is_due(stored: &Stored) -> bool {
    let info = stored.certificate.as_ref();
    stored.order.is_some() && info.is_none_or(|info| km_x509::acme::is_due(info, now()))
}

/// How much something needs the attention of the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Fine,
    Attention,
    /// Others do not accept the certificate, or should not.
    Bad,
}

/// What matters most about a stored certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    /// A few words, or nothing for a request.
    pub text: String,
    pub severity: Severity,
}

/// Whether an authority above a certificate was revoked, going by the names.
/// Several authorities can have the same name, and one that is good is enough.
fn has_revoked_authority(stored: &Stored, all: &[Stored]) -> bool {
    let mut current = stored;
    // Authorities could name each other in a circle.
    for _ in 0..all.len() {
        let Some(info) = &current.certificate else {
            return false;
        };
        if info.self_signed {
            return false;
        }
        let is_above = |other: &&Stored| {
            let subject = other.certificate.as_ref().map(|info| &info.subject);
            other.kind == Kind::Authority && subject == Some(&info.issuer)
        };
        let mut above = all.iter().filter(is_above).peekable();
        if above.peek().is_none() {
            return false;
        }
        match above.find(|other| other.revoked.is_none()) {
            Some(next) => current = next,
            None => return true,
        }
    }
    false
}

/// Finds out what matters most. `all` are the stored certificates.
pub fn state(stored: &Stored, all: &[Stored]) -> State {
    let new = |text: &str, severity| State {
        text: text.to_owned(),
        severity,
    };
    if let Some(revoked) = &stored.revoked {
        let text = format!("revoked: {}", revoked.reason.label());
        return new(&text, Severity::Bad);
    }
    if stored.kind == Kind::Unreadable {
        return new("the files are damaged", Severity::Bad);
    }
    let Some(info) = &stored.certificate else {
        return new("", Severity::Fine);
    };
    let now = now();
    if has_revoked_authority(stored, all) {
        new("its authority was revoked", Severity::Bad)
    } else if info.not_after < now {
        new("expired", Severity::Bad)
    } else if info.not_before > now {
        new("not valid yet", Severity::Attention)
    } else if stored.order_problem.is_some() {
        new("cannot be renewed", Severity::Attention)
    } else if is_due(stored) {
        new("renewal is due", Severity::Attention)
    } else {
        new("valid", Severity::Fine)
    }
}

/// Tells what is lost when something stored is deleted.
pub const fn deletion(kind: Kind, has_key: bool) -> &'static str {
    match (kind, has_key) {
        (Kind::Authority, true) => {
            "This deletes the private key and the record of revoked certificates. The authority \
             can never issue or revoke anything again."
        }
        (Kind::Request, true) => {
            "This deletes the request and its private key permanently. A certificate for it would \
             be of no use."
        }
        (_, true) => "This deletes the certificate and its private key permanently.",
        _ => "This deletes the copy of the certificate that is stored here.",
    }
}

fn algorithm(algorithm: &Algorithm) -> String {
    let strength = algorithm.strength.map_or("Unknown", |s| s.label());
    format!("{} ({strength})", algorithm.name)
}

/// Labels and values that describe a certificate. Empty values can be left out.
pub fn certificate_parts(info: &CertificateInfo) -> Vec<(&'static str, String)> {
    let authority = match (info.authority, info.path_length) {
        (false, _) => String::new(),
        (true, None) => "yes".to_owned(),
        (true, Some(0)) => "yes, with no authorities below it".to_owned(),
        (true, Some(levels)) => format!("yes, with up to {levels} levels of authorities below it"),
    };
    let issuer = if info.self_signed {
        "itself".to_owned()
    } else {
        info.issuer.clone()
    };
    vec![
        ("Owner", info.subject.clone()),
        ("Valid for", info.names.join(", ")),
        ("Issuer", issuer),
        ("Authority", authority),
        ("Valid from", dates::format(info.not_before)),
        ("Valid until", dates::format(info.not_after)),
        ("Used for", info.usages.join(", ")),
        ("Key", algorithm(&info.key)),
        ("Signature", algorithm(&info.signature)),
        ("Serial", info.serial.clone()),
        ("SHA-256", info.fingerprint.clone()),
        ("Revocations", info.revocation_lists.join(", ")),
    ]
}

/// Labels and values that describe a request.
pub fn request_parts(info: &RequestInfo) -> Vec<(&'static str, String)> {
    let signature = if info.signature_valid {
        "valid, so the sender holds the private key"
    } else {
        "WRONG or of an unknown kind"
    };
    let authority = if info.authority { "asks to be one" } else { "" };
    vec![
        ("Owner", info.subject.clone()),
        ("Valid for", info.names.join(", ")),
        ("Authority", authority.to_owned()),
        ("Used for", info.usages.join(", ")),
        ("Key", algorithm(&info.key)),
        ("Signature", signature.to_owned()),
        ("SHA-256", info.fingerprint.clone()),
    ]
}

/// Labels and values that describe a revocation list, without its entries.
pub fn list_parts(info: &RevocationListInfo) -> Vec<(&'static str, String)> {
    vec![
        ("Issuer", info.issuer.clone()),
        ("Number", info.number.clone().unwrap_or_default()),
        ("Made on", dates::format(info.this_update)),
        (
            "Next one",
            info.next_update.map(dates::format).unwrap_or_default(),
        ),
        ("Signature", algorithm(&info.signature)),
        ("Revoked", info.revoked.len().to_string()),
    ]
}

/// Makes the first letter a capital one.
pub fn sentence(text: &str) -> String {
    let mut letters = text.chars();
    let first = letters.next().map(|c| c.to_ascii_uppercase());
    first.into_iter().chain(letters).collect()
}

/// The result of a check in one sentence.
pub fn verdict(report: &Report) -> String {
    match report.outcome() {
        Outcome::Trusted => match report.trusted_by {
            Some(by) => format!("{}.", sentence(by.label())),
            None => "Trusted.".to_owned(),
        },
        Outcome::Invalid => "NOT valid.".to_owned(),
        Outcome::UnknownAuthority if let Some(authority) = &report.distrusted => {
            format!("Not trusted. You chose not to trust {}.", authority.name)
        }
        Outcome::UnknownAuthority => match &report.missing_issuer {
            Some(issuer) => format!("Not trusted. The issuer is not known: {issuer}"),
            None => "Not trusted. You did not choose to trust its root.".to_owned(),
        },
    }
}

/// The result of a check and every certificate on the way, one per line.
pub fn report_lines(report: &Report) -> Vec<String> {
    let mut lines = vec![crate::messages::printable(&verdict(report))];
    for link in &report.links {
        let state = if link.problems.is_empty() {
            match link.revocation {
                Revocation::NotListed => "good, not revoked",
                Revocation::Unknown => "good, no revocation list to check",
                Revocation::NotApplicable | Revocation::Problem => "good",
            }
            .to_owned()
        } else {
            let problems: Vec<_> = link.problems.iter().map(ToString::to_string).collect();
            problems.join("; ")
        };
        let line = format!("  {}: {state}", link.subject);
        lines.push(crate::messages::printable(&line));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_has_to_end() {
        assert!(last_second("never").is_err());
        let end = last_second("2090-02-28").unwrap();
        assert_eq!(dates::format(end), "2090-02-28");
        assert_eq!(dates::format(end + 1), "2090-03-01");
    }
}
