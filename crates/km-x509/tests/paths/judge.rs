//! A second way to judge certificates, which is slow but simple. It knows how they were
//! made and reads none of them, so it shares no code with what it checks.

use km_x509::issue::now;
use km_x509::trust::TrustedBy;
use km_x509::weak::Weak;
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa,
    KeyUsagePurpose, SanType,
};

/// Most authorities between a certificate and a trusted one.
const MOST_BETWEEN: usize = 6;

/// How a certificate was made, and who knows it.
pub struct Fact {
    /// Numbers of those who signed it and whose key is in it.
    pub issuer: usize,
    pub owner: usize,
    pub params: CertificateParams,
    /// A mail address in the name of the owner.
    pub mail: Option<&'static str>,
    /// Whether its signature uses SHA-1, and whether the key in it is too short.
    pub weak: Weak,
    pub trusted_by: Option<TrustedBy>,
    /// Whether it came with the certificate in question.
    pub is_given: bool,
    pub is_distrusted: bool,
}

/// A revocation list that counts for certificates of its issuer.
pub struct List {
    pub issuer: usize,
    /// Places of the certificates in it.
    pub revoked: Vec<usize>,
    pub is_current: bool,
}

/// What the answer has to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expected {
    Trusted {
        by: TrustedBy,
        relies_on: Weak,
    },
    Expired,
    /// It would be trusted, or expired, if the user accepted this.
    Needs {
        weak: Weak,
        is_expired: bool,
    },
    Revoked,
    /// The only list is too old.
    Outdated,
    /// Nobody vouches for it, for any reason.
    Nobody,
}

/// A way without faults to somebody trusted.
struct Way {
    by: TrustedBy,
    weak: Weak,
    is_expired: bool,
}

pub struct Judge<'a> {
    pub facts: &'a [&'a Fact],
    pub lists: &'a [List],
    /// Of which one is enough. Nothing if the purpose does not matter.
    pub purposes: &'a [ExtendedKeyUsagePurpose],
}

fn dates(params: &CertificateParams) -> (i64, i64) {
    (
        params.not_before.unix_timestamp(),
        params.not_after.unix_timestamp(),
    )
}

/// Hosts and mail addresses, the latter with `true`.
fn names(fact: &Fact) -> Vec<(bool, &str)> {
    let all = fact.params.subject_alt_names.iter();
    let all = all.map(|name| match name {
        SanType::Rfc822Name(name) => (true, name.as_str()),
        SanType::DnsName(name) => (false, name.as_str()),
        other => panic!("{other:?}"),
    });
    all.chain(fact.mail.map(|mail| (true, mail))).collect()
}

/// Whether a rule is about a name. Nothing if it is about names of another kind.
fn matches(rule: &GeneralSubtree, (is_mail, name): (bool, &str)) -> Option<bool> {
    match (rule, is_mail) {
        (GeneralSubtree::Rfc822Name(host), true) => Some(name.split('@').nth(1) == Some(host)),
        (GeneralSubtree::DnsName(host), false) => {
            Some(name == host || name.ends_with(&format!(".{host}")))
        }
        _ => None,
    }
}

fn allows(above: &Fact, below: &Fact) -> bool {
    let Some(limits) = &above.params.name_constraints else {
        return true;
    };
    names(below).into_iter().all(|name| {
        let find = |rules: &[GeneralSubtree]| -> Vec<bool> {
            let found = rules.iter().filter_map(|rule| matches(rule, name));
            found.collect()
        };
        let permitted = find(&limits.permitted_subtrees);
        let is_permitted = permitted.is_empty() || permitted.contains(&true);
        is_permitted && !find(&limits.excluded_subtrees).contains(&true)
    })
}

impl Judge<'_> {
    /// Whether the last certificate fits those below it, except for the time.
    fn fits(&self, path: &[usize]) -> bool {
        let (last, below) = path.split_last().unwrap();
        let fact = self.facts[*last];
        let usages = &fact.params.extended_key_usages;
        let is_wanted = usages.is_empty()
            || self.purposes.is_empty()
            || usages.iter().any(|usage| self.purposes.contains(usage));
        let keys = &fact.params.key_usages;
        let may_issue = keys.is_empty() || keys.contains(&KeyUsagePurpose::KeyCertSign);
        let is_authority = below.is_empty()
            || may_issue
                && match fact.params.is_ca {
                    IsCa::Ca(BasicConstraints::Unconstrained) => true,
                    IsCa::Ca(BasicConstraints::Constrained(most)) => {
                        below.len() - 1 <= usize::from(most)
                    }
                    _ => false,
                };
        let allows = |index: &usize| allows(fact, self.facts[*index]);
        is_wanted && is_authority && !fact.is_distrusted && below.iter().all(allows)
    }

    /// Adds the end of a way that is complete.
    fn finish(&self, path: &[usize], by: TrustedBy, ways: &mut Vec<Way>) {
        let dates = path.iter().map(|index| dates(&self.facts[*index].params));
        let (start, end) = dates
            .reduce(|(start, end), next| (start.max(next.0), end.min(next.1)))
            .unwrap();
        let now = i64::try_from(now()).unwrap();
        if start > now || start > end {
            return;
        }
        let (_, issued) = path.split_last().unwrap();
        ways.push(Way {
            by,
            weak: Weak::new(
                issued.iter().any(|index| self.facts[*index].weak.sha1),
                path[1..]
                    .iter()
                    .any(|index| self.facts[*index].weak.short_rsa),
            ),
            is_expired: end < now,
        });
    }

    /// Finds every way without faults, whatever is weak about it.
    fn follow(&self, path: &mut Vec<usize>, ways: &mut Vec<Way>) {
        if !self.fits(path) {
            return;
        }
        let last = self.facts[*path.last().unwrap()];
        if let Some(by) = last.trusted_by {
            self.finish(path, by, ways);
        }
        for (index, next) in self.facts.iter().enumerate() {
            let is_loop = path.iter().any(|one| self.facts[*one].owner == next.owner);
            if last.issuer != next.owner || is_loop {
                continue;
            }
            // One that only the system knows is no link to somebody else.
            let is_link = next.is_given || next.trusted_by == Some(TrustedBy::You);
            path.push(index);
            if is_link && path.len() <= MOST_BETWEEN + 1 {
                self.follow(path, ways);
            } else if let Some(by) = next.trusted_by
                && self.fits(path)
            {
                self.finish(path, by, ways);
            }
            path.pop();
        }
    }

    /// What the lists say about everybody who can be reached from a certificate.
    fn ask_lists(&self, first: usize) -> Option<Expected> {
        let mut reached = vec![first];
        let mut position = 0;
        let mut is_outdated = false;
        while let Some(&index) = reached.get(position) {
            position += 1;
            let mut lists = Vec::new();
            for (issuer, above) in self.facts.iter().enumerate() {
                let is_known = above.is_given || above.trusted_by.is_some();
                if !is_known || issuer == index || above.owner != self.facts[index].issuer {
                    continue;
                }
                if !reached.contains(&issuer) {
                    reached.push(issuer);
                }
                let keys = &above.params.key_usages;
                if keys.is_empty() || keys.contains(&KeyUsagePurpose::CrlSign) {
                    lists.extend(self.lists.iter().filter(|list| list.issuer == above.owner));
                }
            }
            if lists.iter().any(|list| list.revoked.contains(&index)) {
                return Some(Expected::Revoked);
            }
            is_outdated |= !lists.is_empty() && !lists.iter().any(|list| list.is_current);
        }
        is_outdated.then_some(Expected::Outdated)
    }

    /// The answer about a certificate if the user accepts these weak signatures.
    pub fn judge(&self, first: usize, accepted: Weak) -> Expected {
        if let Some(answer) = self.ask_lists(first) {
            return answer;
        }
        let mut ways = Vec::new();
        self.follow(&mut vec![first], &mut ways);
        let is_within = |weak: Weak, limit: Weak| weak.without(limit).is_none();
        let mut choices = vec![Weak::SHA1, Weak::SHORT_RSA, Weak::BOTH];
        choices.sort_by_key(|weak| !is_within(*weak, accepted));
        choices.insert(0, Weak::NONE);
        for weak in choices {
            let mut ways: Vec<_> = ways
                .iter()
                .filter(|way| is_within(way.weak, weak))
                .collect();
            // The best way first.
            ways.sort_by_key(|way| (way.is_expired, way.by != TrustedBy::You));
            let Some(way) = ways.first() else {
                continue;
            };
            return match (is_within(weak, accepted), way.is_expired) {
                (false, is_expired) => Expected::Needs { weak, is_expired },
                (true, true) => Expected::Expired,
                (true, false) => Expected::Trusted {
                    by: way.by,
                    relies_on: weak,
                },
            };
        }
        Expected::Nobody
    }
}
