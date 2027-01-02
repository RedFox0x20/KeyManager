//! Names in certificates, and the limits of authorities on them.

use super::{TooMany, spend};
use crate::inspect::address;
use crate::name::Name;
use crate::verify::Problem;
use std::net::IpAddr;
use x509_parser::asn1_rs::{Any, Class, FromDer, Oid, Tag, oid};
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::{GeneralName, NameConstraints, ParsedExtension};

const ALTERNATIVE_NAMES: Oid<'static> = oid!(2.5.29.17);
/// What limits that cannot be checked are called in a [`Problem`].
pub(crate) const NAME_LIMITS: &str = "name constraints";

/// The names in a certificate that an authority above it can limit.
#[derive(Default)]
pub(crate) struct Names {
    /// Those that can be compared.
    list: Vec<Name>,
    /// The kinds of all names.
    kinds: Vec<u8>,
    /// The kinds of those that make no sense, so that no limit can be checked.
    unreadable: Vec<u8>,
    /// Whether there is a mail address outside of the subject. `webpki` refuses
    /// it below every limit on such addresses.
    pub has_mail: bool,
}

const MAIL: u8 = 1;
const HOST: u8 = 2;
const ADDRESS: u8 = 7;
const LAST_KIND: u8 = 8;

/// The number that the standard gives to a kind of name.
fn kind(name: &GeneralName<'_>) -> u8 {
    match name {
        GeneralName::OtherName(..) => 0,
        GeneralName::RFC822Name(_) => MAIL,
        GeneralName::DNSName(_) => HOST,
        GeneralName::X400Address(_) => 3,
        GeneralName::DirectoryName(_) => 4,
        GeneralName::EDIPartyName(_) => 5,
        GeneralName::URI(_) => 6,
        GeneralName::IPAddress(_) => ADDRESS,
        GeneralName::RegisteredID(_) => LAST_KIND,
        GeneralName::Invalid(tag, _) => u8::try_from(tag.0).unwrap_or(u8::MAX),
    }
}

impl Names {
    pub fn read(certificate: &X509Certificate<'_>) -> Self {
        // Every certificate has the name of its owner, which is a directory name.
        let mut names = Self {
            kinds: vec![4],
            ..Self::default()
        };
        for email in certificate.subject().iter_email() {
            names.note(MAIL);
            match email.as_str() {
                Ok(email) => names.add_mail(email),
                Err(_) => names.unreadable.push(MAIL),
            }
        }
        for extension in certificate.iter_extensions() {
            match extension.parsed_extension() {
                ParsedExtension::SubjectAlternativeName(list) => {
                    for name in &list.general_names {
                        names.add(name);
                    }
                }
                _ if extension.oid == ALTERNATIVE_NAMES => {
                    names.unreadable.extend(0..=LAST_KIND);
                    names.has_mail = true;
                }
                _ => {}
            }
        }
        names
    }

    fn note(&mut self, kind: u8) {
        if !self.kinds.contains(&kind) {
            self.kinds.push(kind);
        }
    }

    fn add(&mut self, name: &GeneralName<'_>) {
        self.note(kind(name));
        match name {
            GeneralName::DNSName(host) if is_host_name(host) => {
                self.list.push(Name::Dns((*host).to_owned()));
            }
            GeneralName::DNSName(_) => self.unreadable.push(HOST),
            GeneralName::RFC822Name(email) => {
                self.has_mail = true;
                self.add_mail(email);
            }
            GeneralName::IPAddress(bytes) => match address(bytes) {
                Some(address) => self.list.push(Name::Ip(address)),
                None => self.unreadable.push(ADDRESS),
            },
            GeneralName::Invalid(..) => {
                self.has_mail |= kind(name) == MAIL;
                self.unreadable.push(kind(name));
            }
            _ => {}
        }
    }

    fn add_mail(&mut self, email: &str) {
        if is_mail_address(email) {
            self.list.push(Name::Email(email.to_owned()));
        } else {
            self.unreadable.push(MAIL);
        }
    }
}

/// Whether a host name is well formed. Others may ignore a final dot, so a limit must
/// not be compared with such a name as it is written. The rules are those of `webpki`.
fn is_host(name: &str) -> bool {
    let is_label = |label: &str| {
        let is_known = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
        (1..=63).contains(&label.len())
            && label.bytes().all(is_known)
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    // A last label of digits only would be an IP address.
    let last = name.rsplit('.').next().unwrap_or_default();
    name.len() <= 253
        && name.split('.').all(is_label)
        && !last.bytes().all(|byte| byte.is_ascii_digit())
}

/// The same for a name in a certificate, which can stand for several hosts.
fn is_host_name(name: &str) -> bool {
    match name.strip_prefix("*.") {
        Some(parent) => name.len() <= 253 && parent.contains('.') && is_host(parent),
        None => is_host(name),
    }
}

fn is_mail_address(address: &str) -> bool {
    address.rsplit_once('@').is_some_and(|(mailbox, host)| {
        let is_known = |byte: u8| byte.is_ascii_graphic() && byte != b'@';
        (1..=255).contains(&mailbox.len()) && mailbox.bytes().all(is_known) && is_host(host)
    })
}

/// Whether it is clear which names of its kind a limit is about.
fn is_clear(rule: &GeneralName<'_>) -> bool {
    let is_domain = |rule: &str| rule.is_empty() || is_host(rule.strip_prefix('.').unwrap_or(rule));
    match rule {
        GeneralName::DNSName(rule) => is_domain(rule),
        GeneralName::RFC822Name(rule) => is_domain(rule) || is_mail_address(rule),
        // An address and its mask, which has all ones at the start.
        GeneralName::IPAddress(network) => {
            let mask = &network[network.len() / 2..];
            let ones: u32 = mask.iter().map(|byte| byte.leading_ones()).sum();
            let zeros: u32 = mask.iter().map(|byte| byte.trailing_zeros()).sum();
            let has_order = mask.is_sorted_by(|one, next| *one == u8::MAX || *next == 0);
            matches!(network.len(), 8 | 32)
                && usize::try_from(ones + zeros).is_ok_and(|bits| bits == mask.len() * 8)
                && has_order
        }
        _ => false,
    }
}

/// Whether limits consist of nothing but names. The usual library skips everything
/// else, such as a minimum or a second list, which would change what they mean.
pub(crate) fn has_only_names(extension: &[u8]) -> bool {
    fn read(der: &[u8]) -> Option<(&[u8], Any<'_>)> {
        Any::from_der(der).ok()
    }
    let is_list = |mut list: &[u8]| {
        while let Some((rest, limit)) = read(list) {
            let has_one = read(limit.data).is_some_and(|(more, _)| more.is_empty());
            if limit.tag() != Tag::Sequence || !has_one {
                return false;
            }
            list = rest;
        }
        list.is_empty()
    };
    let Some(([], limits)) = read(extension) else {
        return false;
    };
    let mut rest = limits.data;
    for number in 0..=1 {
        if let Some((more, list)) = read(rest)
            && list.class() == Class::ContextSpecific
            && list.tag() == Tag(number)
        {
            if !is_list(list.data) {
                return false;
            }
            rest = more;
        }
    }
    limits.tag() == Tag::Sequence && rest.is_empty()
}

/// All limits, the permitting ones first.
pub(crate) fn rules<'c>(
    limits: &'c NameConstraints<'_>,
) -> [impl Iterator<Item = &'c GeneralName<'c>>; 2] {
    [&limits.permitted_subtrees, &limits.excluded_subtrees]
        .map(|list| list.iter().flatten().map(|subtree| &subtree.base))
}

/// Checks the names in a certificate against the limits of an authority above it.
pub(crate) fn check_names(
    limits: &NameConstraints<'_>,
    below: &Names,
    left: &mut usize,
) -> Result<Vec<Problem>, TooMany> {
    let mut problems = Vec::new();
    let [permitted, excluded] = rules(limits).map(Iterator::collect::<Vec<_>>);
    let count = permitted.len() + excluded.len();
    let names = below.list.len() + below.kinds.len() + below.unreadable.len();
    spend(left, count.saturating_mul(names))?;
    let is_checked = |rule: &GeneralName<'_>| {
        // A limit on something that does not occur changes nothing.
        let kind = kind(rule);
        is_clear(rule) || kind <= LAST_KIND && !below.kinds.contains(&kind)
    };
    let all = || permitted.iter().chain(&excluded);
    if !all().all(|rule| is_checked(rule)) {
        problems.push(Problem::UnknownExtension(NAME_LIMITS.to_owned()));
    }
    // Nobody can tell what a name of an unknown kind stands for.
    let is_limited =
        |unreadable: &u8| all().any(|rule| *unreadable > LAST_KIND || kind(rule) == *unreadable);
    if below.unreadable.iter().any(is_limited) {
        problems.push(Problem::UnreadableName);
    }
    for name in &below.list {
        let is_excluded = excluded.iter().any(|rule| is_excluded(name, rule));
        let mut permits = permitted
            .iter()
            .filter_map(|rule| is_permitted(name, rule))
            .peekable();
        if is_excluded || permits.peek().is_some() && !permits.any(|permits| permits) {
            problems.push(Problem::ForbiddenName(name.to_string()));
        }
    }
    Ok(problems)
}

fn in_network(address: IpAddr, network: &[u8]) -> bool {
    let bytes = match address {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    };
    let (base, mask) = network.split_at(network.len() / 2);
    let matches = |((own, base), mask): ((&u8, &u8), &u8)| own & mask == base & mask;
    base.len() == bytes.len() && bytes.iter().zip(base).zip(mask).all(matches)
}

/// Whether a name is in a part of the name space. `None` means that the rule is
/// for names of another kind.
pub(crate) fn is_within(name: &Name, rule: &GeneralName) -> Option<bool> {
    let below = |host: &str, rule: &str| {
        let (host, rule) = (host.as_bytes(), rule.as_bytes());
        let suffix = rule.strip_prefix(b".").unwrap_or(rule);
        let Some((rest, end)) = host.split_at_checked(host.len().wrapping_sub(suffix.len())) else {
            return false;
        };
        rule.is_empty()
            || end.eq_ignore_ascii_case(suffix)
                && (rest.ends_with(b".") || rest.is_empty() && !rule.starts_with(b"."))
    };
    match (name, rule) {
        (Name::Dns(name), GeneralName::DNSName(rule)) => Some(below(name, rule)),
        (Name::Email(name), GeneralName::RFC822Name(rule)) => {
            let host = name.rsplit('@').next().unwrap_or_default();
            Some(if rule.contains('@') {
                name.eq_ignore_ascii_case(rule)
            } else if rule.starts_with('.') {
                below(host, rule)
            } else {
                host.eq_ignore_ascii_case(rule)
            })
        }
        (Name::Ip(name), GeneralName::IPAddress(rule)) => Some(in_network(*name, rule)),
        _ => None,
    }
}

/// Whether a rule permits a name. Others may tell apart mailboxes that differ only
/// in capital letters. `None` means that the rule is for names of another kind.
pub(crate) fn is_permitted(name: &Name, rule: &GeneralName) -> Option<bool> {
    match (name, rule) {
        (Name::Email(_), GeneralName::RFC822Name(rule)) if rule.contains('@') => {
            Some(Name::Email((*rule).to_owned()).covers(name))
        }
        _ => is_within(name, rule),
    }
}

/// Whether an exception is about a name, or about one that it covers.
pub(crate) fn is_excluded(name: &Name, rule: &GeneralName) -> bool {
    is_within(name, rule) == Some(true)
        // Some use this to exclude every address.
        || matches!((name, rule), (Name::Email(_), GeneralName::RFC822Name("")))
        || matches!(rule, GeneralName::DNSName(host) if name.covers(&Name::Dns((*host).to_owned())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::extensions::GeneralSubtree;

    fn name(text: &str) -> Name {
        text.parse().unwrap()
    }

    #[test]
    fn host_rules_cover_whole_labels() {
        let within = |host, rule| is_within(&name(host), &GeneralName::DNSName(rule));
        assert_eq!(within("www.example.org", "example.org"), Some(true));
        assert_eq!(within("example.org", "example.org"), Some(true));
        assert_eq!(within("example.org", ".example.org"), Some(false));
        assert_eq!(within("badexample.org", "example.org"), Some(false));
        assert_eq!(within("me@example.org", "example.org"), None);
    }

    #[test]
    fn network_rules_use_their_mask() {
        let rule = GeneralName::IPAddress(&[10, 0, 0, 0, 255, 0, 0, 0]);
        assert_eq!(is_within(&name("10.1.2.3"), &rule), Some(true));
        assert_eq!(is_within(&name("11.1.2.3"), &rule), Some(false));
        assert_eq!(is_within(&name("::1"), &rule), Some(false));
        let network = [192, 168, 1, 0, 255, 255, 255, 0];
        assert_eq!(address(&network), None);
    }

    #[test]
    fn email_rules_cover_a_mailbox_a_host_or_its_children() {
        let within = |rule| is_within(&name("me@mail.example.org"), &GeneralName::RFC822Name(rule));
        assert_eq!(within("me@mail.example.org"), Some(true));
        assert_eq!(within("mail.example.org"), Some(true));
        assert_eq!(within(".example.org"), Some(true));
        assert_eq!(within("example.org"), Some(false));
    }

    fn check(rules: [&[GeneralName<'_>]; 2], names: &[GeneralName<'_>]) -> Vec<Problem> {
        let [permitted, excluded] = rules.map(|rules| {
            let subtrees = rules.iter().cloned();
            Some(subtrees.map(|base| GeneralSubtree { base }).collect())
        });
        let limits = NameConstraints {
            permitted_subtrees: permitted,
            excluded_subtrees: excluded,
        };
        let mut below = Names::default();
        for name in names {
            below.add(name);
        }
        check_names(&limits, &below, &mut 100).unwrap()
    }

    #[test]
    fn mailboxes_are_permitted_only_as_they_are_written() {
        let rule = [GeneralName::RFC822Name("me@example.org")];
        let count = |rules, name| check(rules, &[GeneralName::RFC822Name(name)]).len();
        assert_eq!(count([&rule, &[]], "me@Example.org"), 0);
        assert_eq!(count([&rule, &[]], "Me@example.org"), 1);
        // Whoever forbids one means all ways to write it.
        assert_eq!(count([&[], &rule], "Me@example.org"), 1);
        let all = [GeneralName::RFC822Name("")];
        assert_eq!(count([&[], &all], "me@example.org"), 1);
        assert_eq!(count([&all, &[]], "me@example.org"), 1);
    }

    #[test]
    fn exceptions_apply_to_everything_that_a_name_covers() {
        let count = |own, excluded| {
            let rule = [GeneralName::DNSName(excluded)];
            check([&[], &rule], &[GeneralName::DNSName(own)]).len()
        };
        assert_eq!(count("*.example.org", "www.example.org"), 1);
        assert_eq!(count("*.example.org", "WWW.example.org"), 1);
        assert_eq!(count("a.example.org", "www.example.org"), 0);
        assert_eq!(count("*.example.org", "a.www.example.org"), 0);
        assert_eq!(count("*.example.org", "example.com"), 0);
    }

    #[test]
    fn addresses_that_make_no_sense_are_refused_only_below_a_limit_on_them() {
        let mail = [GeneralName::RFC822Name("example.org")];
        let host = [GeneralName::DNSName("example.org")];
        for name in [
            "example.org",
            "@example.org",
            "me@",
            "me\0@example.org",
            "ä@example.org",
        ] {
            let name = [GeneralName::RFC822Name(name)];
            assert_eq!(check([&mail, &[]], &name), [Problem::UnreadableName]);
            assert_eq!(check([&[], &mail], &name), [Problem::UnreadableName]);
            assert_eq!(check([&host, &[]], &name), []);
        }
        let network = [GeneralName::IPAddress(&[10, 0, 0, 0, 255, 0, 0, 0])];
        let address = [GeneralName::IPAddress(&[10, 0, 0])];
        assert_eq!(check([&network, &[]], &address), [Problem::UnreadableName]);
    }

    #[test]
    fn limits_of_other_kinds_matter_only_if_such_a_name_occurs() {
        let unknown = [Problem::UnknownExtension(NAME_LIMITS.to_owned())];
        let page = [GeneralName::URI("https://example.org/")];
        let mail = [GeneralName::RFC822Name("me@example.org")];
        assert_eq!(check([&page, &[]], &mail), []);
        assert_eq!(check([&page, &[]], &page), unknown);
        assert_eq!(check([&[], &page], &page), unknown);
        // Nobody can tell what such limits mean.
        let address = [GeneralName::IPAddress(&[192, 0, 2, 1])];
        for odd in [&[10, 0, 0, 0][..], &[10, 0, 0, 0, 255, 0, 255, 0]] {
            let odd = [GeneralName::IPAddress(odd)];
            assert_eq!(check([&[], &odd], &mail), []);
            assert_eq!(check([&[], &odd], &address), unknown);
        }
        for odd in [
            "example.org.",
            "a..org",
            "*.example.org",
            ".",
            "@example.org",
        ] {
            let odd = [GeneralName::RFC822Name(odd)];
            assert_eq!(check([&[], &odd], &mail), unknown);
        }
    }

    #[test]
    fn comparisons_are_limited() {
        let rules = vec![
            GeneralSubtree {
                base: GeneralName::DNSName("example.org")
            };
            11
        ];
        let limits = NameConstraints {
            permitted_subtrees: Some(rules),
            excluded_subtrees: None,
        };
        let mut below = Names::default();
        for _ in 0..10 {
            below.add(&GeneralName::DNSName("www.example.org"));
        }
        let mut left = 200;
        check_names(&limits, &below, &mut left).unwrap();
        assert_eq!(left, 79);
        let again = check_names(&limits, &below, &mut left);
        assert!(again.is_err());
    }
}
