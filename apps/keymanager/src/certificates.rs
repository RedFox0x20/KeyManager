//! What the command line and the window have in common for certificates.

use crate::dates;
use km_platform::paths::Paths;
use km_x509::acme::Client;
use km_x509::inspect::{Algorithm, CertificateInfo, RequestInfo, RevocationListInfo};
use km_x509::issue::now;
use km_x509::manage::{Kind, Stored};
use km_x509::store::Store;
use km_x509::verify::{Outcome, Report, Revocation};

/// Reads the last day of use. Unlike a key, a certificate has to end.
pub fn last_second(text: &str) -> Result<u64, String> {
    dates::parse_expiry(text)?
        .map(|end| end - 1)
        .ok_or_else(|| "a certificate has to end; use a lifetime such as 1y, or a date".to_owned())
}

/// Orders certificates with the accounts of the user.
pub fn client(paths: &Paths) -> Client {
    let store = Store::new(paths.certificates());
    Client::new(paths.data().join("acme"), store)
}

/// A few words about what matters most, or nothing if all is well.
pub fn state(stored: &Stored) -> String {
    if let Some(revoked) = &stored.revoked {
        return format!("revoked: {}", revoked.reason.label());
    }
    if stored.kind == Kind::Unreadable {
        return "the files are damaged".to_owned();
    }
    let Some(info) = &stored.certificate else {
        return String::new();
    };
    let now = now();
    if info.not_after < now {
        "expired".to_owned()
    } else if info.not_before > now {
        "not valid yet".to_owned()
    } else if stored.order.is_some() && km_x509::acme::is_due(info, now) {
        "renewal is due".to_owned()
    } else {
        "valid".to_owned()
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

/// The result of a check in one sentence.
pub fn verdict(report: &Report) -> String {
    match report.outcome() {
        Outcome::Trusted => "Trusted.".to_owned(),
        Outcome::Invalid => "NOT valid.".to_owned(),
        Outcome::UnknownAuthority => match &report.missing_issuer {
            Some(issuer) => format!("Not trusted. The issuer is not known: {issuer}"),
            None => "Not trusted. The root is not one of yours.".to_owned(),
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
