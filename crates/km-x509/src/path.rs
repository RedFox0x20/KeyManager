//! Follows a certificate to an authority that somebody trusts.
//!
//! This is the only place that searches. It tries every possible issuer, so that
//! an authority with several certificates is found through any of them. The callers
//! turn the result into their own words: [`crate::chain`] into one verdict, and
//! [`crate::verify`] into a report about every certificate.
//!
//! What was revoked is judged apart from the way, by [`Search::revocations`].
//! Otherwise trying every issuer would find a way around a revoked one.

pub(crate) mod names;

use self::names::{Names, check_names, has_only_names, rules};
use crate::chain::Certificate;
use crate::inspect::{SAFE_RSA, parse, rsa_bits, seconds};
use crate::revocation::Record;
use crate::trust::TrustedBy;
use crate::verify::{
    Lists, Problem, Revocation, SignatureError, check_issuer, check_revocation, levels_below,
    may_sign_lists,
};
use crate::weak::{Weak, algorithms, is_sha1};
use rustls::pki_types::{CertificateDer, SignatureVerificationAlgorithm, UnixTime};
use std::collections::{HashMap, HashSet, hash_map};
use std::rc::Rc;
use std::time::Duration;
use webpki::{EndEntityCert, ExtendedKeyUsageValidator, KeyPurposeIdIter, VerifiedPath};
use x509_parser::asn1_rs::{Any, FromDer, Oid, oid};
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::{ExtendedKeyUsage, GeneralName, NameConstraints, ParsedExtension};
use x509_parser::x509::X509Version;

/// More authorities than this between a certificate and a trusted one do not
/// occur in practice. `webpki` has the same limit.
const MOST_BETWEEN: usize = 6;
/// Most signatures for all questions about one certificate. This and the next two
/// numbers are those of `webpki`.
const MOST_SIGNATURES: usize = 100;
/// Most issuers that are looked at, counting those that were seen before.
const MOST_STEPS: usize = 200_000;
/// Most comparisons of a name with a limit.
const MOST_COMPARISONS: usize = 250_000;
/// Most issuers that are asked what they revoked.
const MOST_ISSUERS: usize = 100;

pub(crate) const SERVER: &[usize] = &[1, 3, 6, 1, 5, 5, 7, 3, 1];
pub(crate) const CLIENT: &[usize] = &[1, 3, 6, 1, 5, 5, 7, 3, 2];
pub(crate) const CODE: &[usize] = &[1, 3, 6, 1, 5, 5, 7, 3, 3];
pub(crate) const EMAIL: &[usize] = &[1, 3, 6, 1, 5, 5, 7, 3, 4];
pub(crate) const TIMESTAMP: &[usize] = &[1, 3, 6, 1, 5, 5, 7, 3, 8];
pub(crate) const DOCUMENT: &[usize] = &[1, 3, 6, 1, 5, 5, 7, 3, 36];
pub(crate) const ANY: &[usize] = &[2, 5, 29, 37, 0];
const DOCUMENT_SIGNING: Oid<'static> = oid!(1.3.6.1.5.5.7.3.36);

const KEY_USAGE: Oid<'static> = oid!(2.5.29.15);
const BASIC_CONSTRAINTS: Oid<'static> = oid!(2.5.29.19);
const NAME_CONSTRAINTS: Oid<'static> = oid!(2.5.29.30);
const EXTENDED_KEY_USAGE: Oid<'static> = oid!(2.5.29.37);

/// The purposes of which one is enough. `None` if the purpose does not matter.
/// Certificates that name no purpose are good for all of them.
pub(crate) type Purposes = Option<&'static [&'static [usize]]>;

/// Whether the purposes in a certificate include one of the wanted ones.
pub(crate) fn is_meant_for(usage: &ExtendedKeyUsage<'_>, wanted: Purposes) -> bool {
    let has = |purpose: &&[usize]| match *purpose {
        SERVER => usage.server_auth,
        CLIENT => usage.client_auth,
        CODE => usage.code_signing,
        EMAIL => usage.email_protection,
        TIMESTAMP => usage.time_stamping,
        DOCUMENT => usage.other.contains(&DOCUMENT_SIGNING),
        ANY => usage.any,
        _ => false,
    };
    wanted.is_none_or(|wanted| wanted.iter().any(has))
}

/// The same question for `webpki`.
struct AnyOf(Purposes);

impl ExtendedKeyUsageValidator for AnyOf {
    fn validate(&self, present: KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        let present = present
            .map(|id| id.map(|id| id.to_decoded_oid()))
            .collect::<Result<Vec<_>, _>>()?;
        let is_wanted = |id: &Vec<usize>| self.0.is_none_or(|wanted| wanted.contains(&&id[..]));
        if present.is_empty() || present.iter().any(is_wanted) {
            Ok(())
        } else {
            Err(webpki::Error::EmptyEkuExtension)
        }
    }
}

/// A certificate that came with the one in question, or that is known here.
pub(crate) struct Known<'a> {
    pub der: &'a [u8],
    /// Who trusts it. Nobody else than these can end a way.
    pub trusted_by: Option<TrustedBy>,
}

impl<'a> Known<'a> {
    /// A list of certificates with the same trust.
    pub fn all(
        list: &'a [impl AsRef<[u8]>],
        trusted_by: Option<TrustedBy>,
    ) -> impl Iterator<Item = Self> {
        list.iter().map(move |der| Self {
            der: der.as_ref(),
            trusted_by,
        })
    }
}

/// Finds rules that we do not know but must not ignore.
///
/// Those of a trusted certificate do not matter, because trusting it was a
/// decision of its own. Only what limits its use counts even there.
fn check_contents(certificate: &X509Certificate<'_>, is_trusted: bool) -> Vec<Problem> {
    let mut problems = Vec::new();
    if certificate.extensions_map().is_err() {
        problems.push(Problem::UnknownExtension("repeated".to_owned()));
    }
    let version = certificate.version();
    if version != X509Version::V3 && !is_trusted {
        problems.push(Problem::Version(version.0.saturating_add(1)));
    }
    for extension in certificate.extensions() {
        let is_known = match extension.parsed_extension() {
            ParsedExtension::KeyUsage(_)
            | ParsedExtension::BasicConstraints(_)
            | ParsedExtension::ExtendedKeyUsage(_)
            | ParsedExtension::SubjectAlternativeName(_) => true,
            ParsedExtension::NameConstraints(limits) => {
                let [permitted, excluded] = rules(limits);
                permitted.chain(excluded).next().is_some() && has_only_names(extension.value)
            }
            _ => false,
        };
        let is_limit = [
            KEY_USAGE,
            BASIC_CONSTRAINTS,
            NAME_CONSTRAINTS,
            EXTENDED_KEY_USAGE,
        ]
        .contains(&extension.oid);
        if !is_known && (is_limit || extension.critical && !is_trusted) {
            problems.push(Problem::UnknownExtension(extension.oid.to_id_string()));
        }
    }
    problems
}

/// A certificate, with everything that a step of the search needs. A hostile one
/// can be long, and is looked at often, so it is read only once.
struct Entry<'a> {
    parsed: X509Certificate<'a>,
    trusted_by: Option<TrustedBy>,
    /// Whether somebody gave it as a link between others.
    is_given: bool,
    is_distrusted: bool,
    /// Number for everyone with this name and this key.
    owner: usize,
    /// How often it is there.
    copies: usize,
    names: Names,
    /// What [`check_contents`] finds if nobody trusts it, and if somebody does, and
    /// whether it is meant for something else.
    contents: [Vec<Problem>; 2],
    /// How many authorities may be below it. Nothing if it may not issue others.
    levels: Option<usize>,
    /// Place of the extension that limits names.
    limits: Option<usize>,
    /// Numbers for the key identifiers of its own key and of that of its issuer.
    own_key: Option<usize>,
    issuer_key: Option<usize>,
    /// First and last second of its validity.
    validity: (u64, u64),
    has_sha1: bool,
    /// Length of its RSA key if that is too short.
    short_bits: Option<usize>,
}

/// Gives the same number to the same key identifier.
type Identifiers<'a> = HashMap<&'a [u8], usize>;

impl<'a> Entry<'a> {
    fn read(
        parsed: X509Certificate<'a>,
        purposes: Purposes,
        identifiers: &mut Identifiers<'a>,
    ) -> Self {
        let [mut own_key, mut issuer_key, mut limits] = [None; 3];
        for (place, extension) in parsed.extensions().iter().enumerate() {
            let next = identifiers.len();
            match extension.parsed_extension() {
                ParsedExtension::SubjectKeyIdentifier(id) if own_key.is_none() => {
                    own_key = Some(*identifiers.entry(id.0).or_insert(next));
                }
                ParsedExtension::AuthorityKeyIdentifier(id) if issuer_key.is_none() => {
                    let id = id.key_identifier.as_ref();
                    issuer_key = id.map(|id| *identifiers.entry(id.0).or_insert(next));
                }
                ParsedExtension::NameConstraints(_) if limits.is_none() => limits = Some(place),
                _ => {}
            }
        }
        // One that cannot be read is a problem already.
        let usage = parsed.extended_key_usage().ok().flatten();
        let is_wanted = usage.is_none_or(|usage| is_meant_for(usage.value, purposes));
        let contents = [false, true].map(|is_trusted| {
            let mut problems = check_contents(&parsed, is_trusted);
            problems.extend((!is_wanted).then_some(Problem::Usage));
            problems
        });
        let validity = parsed.validity();
        Self {
            names: Names::read(&parsed),
            contents,
            levels: levels_below(&parsed),
            limits,
            own_key,
            issuer_key,
            validity: (seconds(validity.not_before), seconds(validity.not_after)),
            has_sha1: is_sha1(&parsed.signature_algorithm.algorithm.to_id_string()),
            short_bits: rsa_bits(parsed.public_key()).filter(|bits| *bits < SAFE_RSA),
            parsed,
            trusted_by: None,
            is_given: false,
            is_distrusted: false,
            owner: 0,
            copies: 0,
        }
    }

    fn is_self_issued(&self) -> bool {
        self.parsed.subject().as_raw() == self.parsed.issuer().as_raw()
    }

    /// Why it may not issue others, with `below` authorities under it.
    fn check_authority(&self, below: usize) -> Option<Problem> {
        match self.levels {
            None => Some(Problem::NotAuthority),
            Some(levels) => (below > levels).then_some(Problem::PathTooLong),
        }
    }

    fn limits(&self) -> Option<&NameConstraints<'a>> {
        let extension = self.parsed.extensions().get(self.limits?)?;
        match extension.parsed_extension() {
            ParsedExtension::NameConstraints(limits) => Some(limits),
            _ => None,
        }
    }

    fn check_dates(&self, time: u64) -> Option<Problem> {
        let (start, end) = self.validity;
        if end < time {
            Some(Problem::Expired)
        } else {
            (start > time).then_some(Problem::NotYetValid)
        }
    }

    /// Whether it names another key of its issuer than the one that this issuer has.
    fn names_other_key(&self, issuer: &Self) -> bool {
        let both = self.issuer_key.zip(issuer.own_key);
        both.is_some_and(|(wanted, own)| wanted != own)
    }
}

/// There is so much to check that the search gave up.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TooMany;

/// What is left of the limits.
struct Effort {
    signatures: usize,
    steps: usize,
    comparisons: usize,
}

fn spend(left: &mut usize, amount: usize) -> Result<(), TooMany> {
    *left = left.checked_sub(amount).ok_or(TooMany)?;
    Ok(())
}

/// Where a way ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// With a certificate that somebody trusts.
    Trusted(TrustedBy),
    /// With an authority that the user chose not to trust.
    Distrusted,
    /// With a root that nobody chose to trust.
    Root,
    /// The next issuer is not here.
    Missing,
    /// The signature of the last one is wrong, or there are too many levels.
    Broken,
}

/// A certificate on a way.
#[derive(Debug, Clone)]
pub(crate) struct Step {
    /// Its number in the search.
    pub index: usize,
    /// What is wrong with it.
    pub problems: Vec<Problem>,
}

/// From the certificate to the last issuer that was found.
#[derive(Debug, Clone)]
pub(crate) struct Way {
    pub steps: Vec<Step>,
    pub end: End,
}

/// What the search found out.
#[derive(Debug)]
pub(crate) enum Answer {
    /// Somebody trusted vouches for the certificate, if the user accepts these weak
    /// signatures. All of them are on this way.
    Found {
        way: Way,
        weak: Weak,
        /// Whether that is over, because something on the way has expired.
        is_expired: bool,
    },
    /// Nobody does. This way comes closest.
    Nothing(Way),
}

/// A kind of way to look for.
#[derive(Clone, Copy)]
struct Goal {
    /// Whether only those count whom the user trusts.
    only_own: bool,
    is_expired: bool,
    weak: Weak,
    time: u64,
}

/// What an authority and those above it say about the revocation of one
/// certificate.
pub(crate) struct Revoked {
    pub index: usize,
    /// What each of its issuers knows whose signature fits.
    pub known: Vec<Revocation>,
    /// Why it was revoked.
    pub reason: Option<String>,
}

impl Revoked {
    /// Sums up what the issuers know. One with a current list is enough.
    pub fn state(&self) -> Revocation {
        let has = |state| self.known.contains(&state);
        if self.reason.is_some() {
            Revocation::Problem
        } else if has(Revocation::NotListed) {
            Revocation::NotListed
        } else if has(Revocation::Problem) {
            Revocation::Problem
        } else {
            Revocation::Unknown
        }
    }
}

/// Everyone who could be on the way from one certificate. Its number is 0.
///
/// Results of signatures are kept, so one search can answer for several times.
pub(crate) struct Search<'a> {
    entries: Vec<Entry<'a>>,
    by_subject: HashMap<&'a [u8], Vec<usize>>,
    purposes: Purposes,
    /// Whether the signature on the first one fits the key of the second one, and
    /// what is weak about it.
    signatures: HashMap<(usize, usize), Result<Weak, SignatureError>>,
    /// What is wrong with the names in the second one if the first one limits them.
    names: HashMap<(usize, usize), Vec<Problem>>,
    /// Possible issuers at a time, see [`Self::issuers`].
    issuers: HashMap<(usize, u64), Rc<[usize]>>,
    /// What `webpki` said about a way at a time.
    opinions: HashMap<(Vec<usize>, u64), Result<(), String>>,
    left: Effort,
}

impl<'a> Search<'a> {
    /// `known` are all others, in the order of preference. Those that cannot be read
    /// are ignored. Returns nothing if the certificate itself cannot be read.
    pub fn new(
        certificate: &'a [u8],
        known: impl IntoIterator<Item = Known<'a>>,
        distrusted: &[Certificate],
        purposes: Purposes,
    ) -> Option<Self> {
        let mut search = Self {
            entries: Vec::new(),
            by_subject: HashMap::new(),
            purposes,
            signatures: HashMap::new(),
            names: HashMap::new(),
            issuers: HashMap::new(),
            opinions: HashMap::new(),
            left: Effort {
                signatures: MOST_SIGNATURES,
                steps: MOST_STEPS,
                comparisons: MOST_COMPARISONS,
            },
        };
        let distrusted: Vec<_> = distrusted
            .iter()
            .filter_map(|other| parse(other.der()).ok())
            .collect();
        let distrusted: Vec<_> = distrusted
            .iter()
            .map(|other| (other.subject().as_raw(), other.public_key().raw))
            .collect();
        let mut numbers = HashMap::from([(certificate, 0)]);
        let mut owners = HashMap::new();
        let mut identifiers = Identifiers::new();
        let first = Known {
            der: certificate,
            trusted_by: None,
        };
        for (position, known) in std::iter::once(first).chain(known).enumerate() {
            let next = search.entries.len();
            let number = *numbers.entry(known.der).or_insert(next);
            if number == next {
                let Ok(parsed) = parse(known.der) else {
                    // Its copies cannot be read either, but they are not worth a list.
                    numbers.remove(known.der);
                    if position == 0 {
                        return None;
                    }
                    continue;
                };
                let subject = parsed.tbs_certificate.subject.as_raw();
                let owner = (subject, parsed.tbs_certificate.subject_pki.raw);
                let is_distrusted = distrusted.contains(&owner);
                let count = owners.len();
                let owner = *owners.entry(owner).or_insert(count);
                search.by_subject.entry(subject).or_default().push(number);
                let entry = Entry::read(parsed, purposes, &mut identifiers);
                search.entries.push(Entry {
                    is_distrusted,
                    owner,
                    ..entry
                });
            }
            if position == 0 {
                continue;
            }
            let entry = &mut search.entries[number];
            entry.copies += 1;
            entry.is_given |= known.trusted_by.is_none();
            entry.trusted_by = match (entry.trusted_by, known.trusted_by) {
                (Some(TrustedBy::You), _) | (_, Some(TrustedBy::You)) => Some(TrustedBy::You),
                (one, other) => one.or(other),
            };
        }
        Some(search)
    }

    /// The certificate with this number.
    pub fn certificate(&self, index: usize) -> &X509Certificate<'a> {
        &self.entries[index].parsed
    }

    /// Whether somebody trusts the certificate itself.
    pub fn is_trusted_itself(&self) -> bool {
        self.entries[0].trusted_by.is_some()
    }

    /// Whether the user does not trust the owner of the certificate.
    pub fn is_distrusted(&self) -> bool {
        self.entries[0].is_distrusted
    }

    /// Looks for the best way to somebody trusted at a time, in seconds since 1970.
    /// Valid ways come before expired ones, and those before ways with weak
    /// signatures. Among these, the ones that the user accepts come first.
    pub fn answer(&mut self, time: u64, accepted: Weak) -> Result<Answer, TooMany> {
        let present = Weak::new(
            self.entries.iter().any(|entry| entry.has_sha1),
            self.entries.iter().any(|entry| entry.short_bits.is_some()),
        );
        // Trying it is the only way to tell whether a weak signature is the reason,
        // and nobody should be asked to accept one for nothing.
        let mut choices = Weak::CHOICES.to_vec();
        choices.sort_by_key(|weak| !weak.is_covered_by(accepted));
        choices.retain(|weak| weak.is_covered_by(present));
        choices.insert(0, Weak::NONE);
        // The user comes before the system, because the result names who vouches.
        let is_system = |entry: &Entry<'_>| entry.trusted_by == Some(TrustedBy::System);
        let kinds: &[(bool, bool)] = if self.entries.iter().any(is_system) {
            &[(true, false), (false, false), (false, true)]
        } else {
            &[(true, false), (true, true)]
        };
        for weak in choices {
            for &(only_own, is_expired) in kinds {
                let goal = Goal {
                    only_own,
                    is_expired,
                    weak,
                    time,
                };
                if let Some(path) = self.find(goal)? {
                    let trusted_by = path.last().and_then(|top| self.entries[*top].trusted_by);
                    let end = trusted_by.map_or(End::Missing, End::Trusted);
                    let steps = self.describe(&path, time, accepted)?;
                    return Ok(Answer::Found {
                        way: Way { steps, end },
                        weak,
                        is_expired,
                    });
                }
            }
        }
        self.explain(time, accepted).map(Answer::Nothing)
    }

    fn is_end(&self, index: usize, goal: Goal) -> bool {
        match self.entries[index].trusted_by {
            Some(TrustedBy::You) => true,
            Some(TrustedBy::System) => !goal.only_own,
            None => false,
        }
    }

    /// Those who could have issued a certificate, going by the name. The most likely
    /// ones come first: those that are not distrusted, have the right key identifier,
    /// are trusted, and are valid. Someone who signed himself leads no further.
    fn issuers(&mut self, index: usize, time: u64) -> Rc<[usize]> {
        if let Some(issuers) = self.issuers.get(&(index, time)) {
            return Rc::clone(issuers);
        }
        let below = &self.entries[index];
        let issuers = self.by_subject.get(below.parsed.issuer().as_raw());
        let mut issuers = issuers.cloned().unwrap_or_default();
        issuers.sort_by_cached_key(|&issuer| {
            let entry = &self.entries[issuer];
            let (start, end) = entry.validity;
            (
                entry.is_distrusted,
                below.names_other_key(entry),
                entry.trusted_by.is_none(),
                !(start..=end).contains(&time),
                entry.is_self_issued(),
            )
        });
        let issuers: Rc<[usize]> = issuers.into();
        self.issuers.insert((index, time), Rc::clone(&issuers));
        issuers
    }

    /// Whether a certificate with the same name and key is on the way already. It
    /// leads nowhere else.
    fn is_loop(&self, path: &[usize], next: usize) -> bool {
        let owner = self.entries[next].owner;
        path.iter().any(|&index| self.entries[index].owner == owner)
    }

    /// Finds a way without any fault.
    fn find(&mut self, goal: Goal) -> Result<Option<Vec<usize>>, TooMany> {
        let mut path = vec![0];
        let is_possible =
            !self.entries[0].is_distrusted && self.is_fine(&path, self.is_end(0, goal));
        Ok((is_possible && self.extend(&mut path, goal)?).then_some(path))
    }

    /// Extends a way without faults until somebody trusted. If that is not possible,
    /// the way is the same as before.
    fn extend(&mut self, path: &mut Vec<usize>, goal: Goal) -> Result<bool, TooMany> {
        let Some(&last) = path.last() else {
            return Ok(false);
        };
        if self.is_end(last, goal) {
            return self.is_accepted(path, goal);
        }
        for &issuer in self.issuers(last, goal.time).iter() {
            spend(&mut self.left.steps, 1)?;
            let entry = &self.entries[issuer];
            let is_end = self.is_end(issuer, goal);
            // One that only the system knows is an end, not a link to someone else.
            let is_system = entry.trusted_by == Some(TrustedBy::System) && !entry.is_given;
            if entry.is_distrusted
                || self.is_loop(path, issuer)
                || !is_end && (is_system || path.len() > MOST_BETWEEN)
            {
                continue;
            }
            path.push(issuer);
            // Anybody can add a certificate with this name. Its limits on names must
            // not use up the comparisons, so the signature comes first.
            if self.is_fine(path, is_end)
                && self.window(path).is_some()
                && self
                    .signature(last, issuer)?
                    .is_ok_and(|weak| weak.is_covered_by(goal.weak))
                && self.allows_names(path)?
                && self.extend(path, goal)?
            {
                return Ok(true);
            }
            path.pop();
        }
        Ok(false)
    }

    /// The time in which everything on the way is valid.
    fn window(&self, path: &[usize]) -> Option<(u64, u64)> {
        let all = path.iter().map(|&index| self.entries[index].validity);
        all.reduce(|(start, end), (other_start, other_end)| {
            (start.max(other_start), end.min(other_end))
        })
        .filter(|(start, end)| start <= end)
    }

    /// Whether a complete way without faults has the right time, and `webpki` agrees.
    fn is_accepted(&mut self, path: &[usize], goal: Goal) -> Result<bool, TooMany> {
        let moment = match self.window(path) {
            Some((_, end)) if goal.is_expired && end < goal.time => end,
            Some((start, end)) if !goal.is_expired && (start..=end).contains(&goal.time) => {
                goal.time
            }
            _ => return Ok(false),
        };
        Ok(self.ask_webpki(path, moment)?.is_ok())
    }

    /// Whether the last certificate of a way has no fault of its own. Its time, the
    /// signatures and limits on names are other questions.
    fn is_fine(&self, path: &[usize], is_trusted: bool) -> bool {
        let Some((&last, below)) = path.split_last() else {
            return false;
        };
        let entry = &self.entries[last];
        let levels = below.len().checked_sub(1);
        entry.contents[usize::from(is_trusted)].is_empty()
            && levels.is_none_or(|levels| entry.check_authority(levels).is_none())
    }

    /// Whether the last certificate of a way allows all names below it.
    fn allows_names(&mut self, path: &[usize]) -> Result<bool, TooMany> {
        let Some((&last, below)) = path.split_last() else {
            return Ok(false);
        };
        for &index in below {
            if !self.name_problems(last, index)?.is_empty() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Compares the names in a certificate with the limits of an authority above it.
    fn name_problems(&mut self, authority: usize, below: usize) -> Result<&[Problem], TooMany> {
        let Some(limits) = self.entries[authority].limits() else {
            return Ok(&[]);
        };
        let problems = match self.names.entry((authority, below)) {
            hash_map::Entry::Occupied(known) => known.into_mut(),
            hash_map::Entry::Vacant(place) => {
                let names = &self.entries[below].names;
                place.insert(check_names(limits, names, &mut self.left.comparisons)?)
            }
        };
        Ok(problems)
    }

    /// Everything wrong with the last certificate of a way, except its time and the
    /// signatures.
    fn faults(&mut self, path: &[usize], is_trusted: bool) -> Result<Vec<Problem>, TooMany> {
        let Some((&last, below)) = path.split_last() else {
            return Ok(Vec::new());
        };
        let entry = &self.entries[last];
        let mut problems = entry.contents[usize::from(is_trusted)].clone();
        if !below.is_empty() {
            problems.extend(entry.check_authority(below.len() - 1));
        }
        for &index in below {
            for problem in self.name_problems(last, index)? {
                if !problems.contains(problem) {
                    problems.push(problem.clone());
                }
            }
        }
        Ok(problems)
    }

    /// Whether the signature on a certificate fits the key of an issuer, and what is
    /// weak about it. Does not count.
    fn compare_signature(&mut self, index: usize, issuer: usize) -> Result<Weak, SignatureError> {
        let entries = &self.entries;
        *self.signatures.entry((index, issuer)).or_insert_with(|| {
            let (below, issuer) = (&entries[index], &entries[issuer]);
            check_issuer(&below.parsed, &issuer.parsed, Weak::BOTH)?;
            if !is_known_algorithm(&below.parsed, &issuer.parsed) {
                return Err(SignatureError::Unsupported);
            }
            Ok(Weak::new(below.has_sha1, issuer.short_bits.is_some()))
        })
    }

    /// Like [`Self::compare_signature`], but only as often as allowed.
    fn signature(
        &mut self,
        index: usize,
        issuer: usize,
    ) -> Result<Result<Weak, SignatureError>, TooMany> {
        if !self.signatures.contains_key(&(index, issuer)) {
            spend(&mut self.left.signatures, 1)?;
        }
        Ok(self.compare_signature(index, issuer))
    }

    /// Asks `webpki` about a complete way without faults, as a second opinion. It
    /// gets nothing but this way. It cannot judge authorities, and a certificate that
    /// is trusted itself needs nobody else.
    fn ask_webpki(&mut self, path: &[usize], moment: u64) -> Result<Result<(), String>, TooMany> {
        if path.len() < 2 || self.entries[0].parsed.is_ca() {
            return Ok(Ok(()));
        }
        let question = (path.to_vec(), moment);
        if let Some(opinion) = self.opinions.get(&question) {
            return Ok(opinion.clone());
        }
        spend(&mut self.left.signatures, path.len() - 1)?;
        let mut weak = Weak::NONE;
        for pair in path.windows(2) {
            weak = weak.and(self.signature(pair[0], pair[1])?.unwrap_or(Weak::NONE));
        }
        let all: Vec<_> = path.iter().map(|&index| &self.entries[index]).collect();
        let opinion = match second_opinion(&all, self.purposes, weak, moment) {
            // It cannot compare mail addresses, so it refuses all of them below a limit.
            // It finds this after everything else, except more about names, and we
            // compared all of them before, at least as strictly.
            Err(webpki::Error::NameConstraintViolation) if has_limited_mail(&all) => Ok(()),
            // If two authorities have the same name, it also tries them in another order.
            // It then prefers to complain about a signature that does not fit there. We
            // checked all signatures on this way.
            Err(webpki::Error::InvalidSignatureForPublicKey)
                if has_limited_mail(&all) && has_namesakes(&all) =>
            {
                Ok(())
            }
            result => result.map_err(|error| error.to_string()),
        };
        self.opinions.insert(question, opinion.clone());
        Ok(opinion)
    }

    /// Names all problems on a way, except the end.
    fn describe(
        &mut self,
        path: &[usize],
        time: u64,
        accepted: Weak,
    ) -> Result<Vec<Step>, TooMany> {
        let mut steps = Vec::new();
        for (position, &index) in path.iter().enumerate() {
            let is_trusted = self.entries[index].trusted_by.is_some();
            let mut problems: Vec<_> = self.entries[index].check_dates(time).into_iter().collect();
            problems.extend(self.faults(&path[..=position], is_trusted)?);
            if let Some(&issuer) = path.get(position + 1)
                && let Ok(weak) = self.signature(index, issuer)?
            {
                let bits = self.entries[issuer].short_bits.unwrap_or_default();
                let refused = SignatureError::for_weak(weak.without(accepted), bits);
                problems.extend(refused.map(Problem::Signature));
            }
            steps.push(Step { index, problems });
        }
        Ok(steps)
    }

    /// Finds the way that says the most about why nobody vouches.
    fn explain(&mut self, time: u64, accepted: Weak) -> Result<Way, TooMany> {
        let mut explorer = Explorer {
            time,
            accepted,
            best: None,
        };
        let start = self.tally(&[0], &explorer)?;
        self.wander(&mut vec![0], start, &mut explorer)?;
        let Some(best) = explorer.best else {
            return Err(TooMany);
        };
        let mut steps = self.describe(&best.path, time, accepted)?;
        if let Some(last) = steps.last_mut() {
            last.problems.extend(best.problem);
        }
        if let Some(reason) = best.second_check {
            steps[0].problems.push(Problem::SecondCheck(reason));
        }
        Ok(Way {
            steps,
            end: best.end,
        })
    }

    /// Counts what is wrong with the last certificate of a way.
    fn tally(&mut self, path: &[usize], explorer: &Explorer) -> Result<Tally, TooMany> {
        let mut tally = Tally::default();
        let Some((&last, below)) = path.split_last() else {
            return Ok(tally);
        };
        let entry = &self.entries[last];
        match entry.check_dates(explorer.time) {
            Some(Problem::Expired) => tally.expired += 1,
            Some(_) => tally.faults += 1,
            None => {}
        }
        tally.faults += entry.contents[usize::from(entry.trusted_by.is_some())].len();
        if let Some(levels) = below.len().checked_sub(1) {
            tally.faults += usize::from(entry.check_authority(levels).is_some());
        }
        for &index in below {
            tally.faults += self.name_problems(last, index)?.len();
        }
        Ok(tally)
    }

    /// Follows every signature that fits, whatever else is wrong. The tally is that of
    /// the whole way.
    fn wander(
        &mut self,
        path: &mut Vec<usize>,
        tally: Tally,
        explorer: &mut Explorer,
    ) -> Result<(), TooMany> {
        let Some(&last) = path.last() else {
            return Ok(());
        };
        let entry = &self.entries[last];
        let end = if entry.is_distrusted {
            Some(End::Distrusted)
        } else {
            entry.trusted_by.map(End::Trusted)
        };
        if let Some(end) = end {
            return self.compare(path, end, None, tally, explorer);
        }
        let mut errors = Vec::new();
        let mut is_followed = false;
        for &issuer in self.issuers(last, explorer.time).iter() {
            spend(&mut self.left.steps, 1)?;
            if self.is_loop(path, issuer) {
                continue;
            }
            match self.signature(last, issuer)? {
                Ok(weak) => {
                    is_followed = true;
                    if path.len() > MOST_BETWEEN && self.entries[issuer].trusted_by.is_none() {
                        let problem = Some(Problem::TooManyLevels);
                        self.compare(path, End::Broken, problem, tally, explorer)?;
                        continue;
                    }
                    path.push(issuer);
                    let mut whole = tally.and(self.tally(path, explorer)?);
                    whole.weak += usize::from(!weak.is_covered_by(explorer.accepted));
                    self.wander(path, whole, explorer)?;
                    path.pop();
                }
                // Somebody else with the same name. The issuer itself is missing.
                Err(SignatureError::Wrong) if self.names_other_key(last, issuer) => {}
                Err(error) => errors.push(error),
            }
        }
        if is_followed {
            return Ok(());
        }
        // Nobody depends on the signature that a root puts on itself, but a wrong one
        // means that somebody changed it.
        if self.entries[last].is_self_issued() {
            match self.signature(last, last)? {
                Err(SignatureError::Wrong) if self.names_other_key(last, last) => {}
                Err(SignatureError::Wrong) => errors.push(SignatureError::Wrong),
                _ => return self.compare(path, End::Root, None, tally, explorer),
            }
        }
        // An issuer whose signature cannot be checked says more than a wrong one.
        errors.sort_by_key(|error| *error == SignatureError::Wrong);
        let problem = errors.first().copied().map(Problem::Signature);
        let end = if problem.is_some() {
            End::Broken
        } else {
            End::Missing
        };
        self.compare(path, end, problem, tally, explorer)
    }

    fn names_other_key(&self, index: usize, issuer: usize) -> bool {
        self.entries[index].names_other_key(&self.entries[issuer])
    }

    /// Keeps a way if it is better than the best one so far.
    fn compare(
        &mut self,
        path: &[usize],
        end: End,
        problem: Option<Problem>,
        mut tally: Tally,
        explorer: &mut Explorer,
    ) -> Result<(), TooMany> {
        match &problem {
            Some(problem) if is_weak(problem) => tally.weak += 1,
            Some(_) => tally.faults += 1,
            None => {}
        }
        let mut second_check = None;
        // Without a fault of its own, only `webpki` can be the reason.
        if matches!(end, End::Trusted(_))
            && tally.faults == 0
            && let Some((start, last)) = self.window(path)
            && start <= explorer.time
            && let Err(reason) = self.ask_webpki(path, last.min(explorer.time))?
        {
            second_check = Some(reason);
            tally.faults = 1;
        }
        let rank = (rank(end, tally.faults), tally);
        if explorer.best.as_ref().is_none_or(|best| rank < best.rank) {
            explorer.best = Some(Best {
                rank,
                path: path.to_vec(),
                end,
                problem,
                second_check,
            });
        }
        Ok(())
    }

    /// Whether somebody whom the user does not trust signed the certificate or one of
    /// its issuers, whatever else is wrong with them. Signatures that cannot be
    /// checked count too.
    pub fn leads_to_distrusted(&mut self) -> Result<bool, TooMany> {
        let mut left = MOST_ISSUERS;
        let mut seen = vec![0];
        let mut position = 0;
        while let Some(&index) = seen.get(position) {
            position += 1;
            if self.entries[index].is_distrusted {
                return Ok(true);
            }
            let name = self.entries[index].parsed.issuer().as_raw();
            for issuer in self.by_subject.get(name).cloned().unwrap_or_default() {
                if seen.contains(&issuer) {
                    continue;
                }
                spend(&mut left, 1)?;
                if self.compare_signature(index, issuer) != Err(SignatureError::Wrong) {
                    seen.push(issuer);
                }
            }
        }
        Ok(false)
    }

    /// Finds out what is known about the revocation of the certificate and of every
    /// issuer that can be reached from it, trusted or not. Otherwise another
    /// certificate of an authority could hide that one of them was revoked.
    ///
    /// The second value says whether there are too many issuers to ask them all.
    pub fn revocations(
        &mut self,
        records: &[(Vec<u8>, Record)],
        lists: &[Vec<u8>],
        time: u64,
    ) -> (Vec<Revoked>, bool) {
        let mut lists = Lists::read(lists);
        let mut found = Vec::new();
        let mut open = vec![0];
        let mut seen = vec![0];
        let mut asked = 0;
        while let Some(index) = open.pop() {
            let mut current = Revoked {
                index,
                known: Vec::new(),
                reason: None,
            };
            let mut answers = HashMap::new();
            let name = self.entries[index].parsed.issuer().as_raw();
            for issuer in self.by_subject.get(name).cloned().unwrap_or_default() {
                if issuer == index || self.entries[issuer].copies == 0 {
                    continue;
                }
                asked += self.entries[issuer].copies;
                if asked > MOST_ISSUERS {
                    found.push(current);
                    return (found, true);
                }
                let signature = self.compare_signature(index, issuer);
                if signature == Err(SignatureError::Wrong) {
                    continue;
                }
                let (below, above) = (&self.entries[index], &self.entries[issuer]);
                // All certificates of an issuer give the same answer.
                let kind = (above.owner, may_sign_lists(&above.parsed));
                let (state, problem) = answers
                    .entry(kind)
                    .or_insert_with(|| {
                        let above = (&above.parsed, above.owner);
                        check_revocation(&below.parsed, above, records, &mut lists, time)
                    })
                    .clone();
                if let Some(Problem::Revoked(reason)) = problem {
                    current.reason.get_or_insert(reason);
                }
                // If the signature cannot be checked, this may be somebody else with the
                // same name, who must not say that nothing was revoked.
                if signature.is_ok() {
                    current.known.push(state);
                }
                if !seen.contains(&issuer) {
                    seen.push(issuer);
                    open.push(issuer);
                }
            }
            found.push(current);
        }
        (found, false)
    }
}

/// How much is wrong with a way.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Tally {
    faults: usize,
    expired: usize,
    weak: usize,
}

impl Tally {
    const fn and(self, other: Self) -> Self {
        Self {
            faults: self.faults + other.faults,
            expired: self.expired + other.expired,
            weak: self.weak + other.weak,
        }
    }
}

/// First come ways that lead to somebody trusted, then those without faults, then
/// those to somebody whom the user does not trust.
const fn rank(end: End, faults: usize) -> u8 {
    match end {
        End::Trusted(_) => 0,
        _ if faults > 0 => 3,
        End::Distrusted => 2,
        _ => 1,
    }
}

/// Looks for the way that explains the most.
struct Explorer {
    time: u64,
    accepted: Weak,
    best: Option<Best>,
}

/// The best way so far. The smallest rank is the best.
struct Best {
    rank: (u8, Tally),
    path: Vec<usize>,
    end: End,
    /// What is wrong at the end.
    problem: Option<Problem>,
    /// Why `webpki` refused it.
    second_check: Option<String>,
}

/// Whether a problem is a signature that the user could accept.
pub(crate) const fn is_weak(problem: &Problem) -> bool {
    matches!(problem, Problem::Signature(error) if !error.reasons().is_none())
}

/// Whether a problem cannot be explained with time or old algorithms.
pub(crate) fn is_fault(problem: &Problem) -> bool {
    *problem != Problem::Expired && !is_weak(problem)
}

/// Whether an authority on the way limits mail addresses, and one below it has a
/// mail address that `webpki` sees.
fn has_limited_mail(path: &[&Entry<'_>]) -> bool {
    path.iter().enumerate().any(|(position, entry)| {
        let is_limited = entry.limits().is_some_and(|limits| {
            let [permitted, excluded] = rules(limits);
            permitted
                .chain(excluded)
                .any(|rule| matches!(rule, GeneralName::RFC822Name(_)))
        });
        is_limited && path[..position].iter().any(|below| below.names.has_mail)
    })
}

/// Whether two authorities on a way have the same name, such as after a change of the key.
fn has_namesakes(path: &[&Entry<'_>]) -> bool {
    let mut names = HashSet::new();
    let mut authorities = path.iter().skip(1);
    !authorities.all(|entry| names.insert(entry.parsed.subject().as_raw()))
}

/// The numbers and parameters of the algorithms of a signature and of a key, as
/// `webpki` compares them.
fn algorithm_bytes<'a>(
    certificate: &X509Certificate<'a>,
    issuer: &X509Certificate<'a>,
) -> Option<[&'a [u8]; 2]> {
    fn contents(der: &[u8]) -> Option<&[u8]> {
        Any::from_der(der).ok().map(|(_, value)| value.data)
    }
    let signed = certificate.tbs_certificate.as_ref().len();
    let signature = contents(certificate.as_raw())?.get(signed..)?;
    Some([
        contents(signature)?,
        contents(contents(issuer.tbs_certificate.subject_pki.raw)?)?,
    ])
}

/// Whether `webpki` knows how to check a signature. Two libraries have to agree, so
/// it is of no use otherwise.
fn is_known_algorithm(certificate: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> bool {
    algorithm_bytes(certificate, issuer).is_some_and(|[signature, key]| {
        let is_fitting = |known: &&dyn SignatureVerificationAlgorithm| {
            known.signature_alg_id().as_ref() == signature
                && known.public_key_alg_id().as_ref() == key
        };
        algorithms(Weak::BOTH).iter().any(is_fitting)
    })
}

/// Lets `webpki` check one way at a time.
fn second_opinion(
    path: &[&Entry<'_>],
    purposes: Purposes,
    weak: Weak,
    time: u64,
) -> Result<(), webpki::Error> {
    let path: Vec<_> = path
        .iter()
        .map(|entry| CertificateDer::from(entry.parsed.as_raw()))
        .collect();
    let [first, between @ .., top] = &path[..] else {
        return Err(webpki::Error::UnknownIssuer);
    };
    let is_same = |found: &VerifiedPath<'_>| {
        let found = found.intermediate_certificates().map(webpki::Cert::der);
        if found.eq(between.iter().cloned()) {
            Ok(())
        } else {
            Err(webpki::Error::UnknownIssuer)
        }
    };
    EndEntityCert::try_from(first)?
        .verify_for_usage(
            &algorithms(weak),
            &[webpki::anchor_from_trusted_cert(top)?],
            between,
            UnixTime::since_unix_epoch(Duration::from_secs(time)),
            AnyOf(purposes),
            None,
            Some(&is_same),
        )
        .map(|_| ())
}
