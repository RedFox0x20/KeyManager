//! Whom the user trusts, and which certificates were revoked.

use crate::ca::CertError;
use crate::chain::{Authorities, Certificate};
use crate::manage;
use crate::path::{Known, Purposes, Search};
use crate::revocation::Record;
use crate::store::{PrivatePart, Store};
use crate::text::one_line;
use crate::verify::Revocation as Entry;
use serde::Serialize;
use x509_parser::certificate::X509Certificate;

/// Whom to trust, and what is known about revoked certificates.
#[derive(Debug, Clone, Default)]
pub struct Trusted {
    /// The user trusts them. They vouch for others, or only for themselves if
    /// they are no authority.
    pub authorities: Vec<Certificate>,
    /// The system trusts them.
    pub system: Vec<Certificate>,
    /// The user does not trust them, no matter who else does.
    pub distrusted: Vec<Certificate>,
    /// Why the authorities of the system are missing.
    pub system_problem: Option<String>,
    /// Certificates that may be missing in a chain. They vouch for nobody.
    pub issuers: Vec<Certificate>,
    /// Authorities (DER) and what they revoked.
    pub records: Vec<(Vec<u8>, Record)>,
    /// Revocation lists (DER) of any authority. Lists without a correct
    /// signature of the issuer are ignored.
    pub lists: Vec<Vec<u8>>,
}

/// Who decided that an authority can vouch for others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustedBy {
    /// The user, by choosing it or by having its private key.
    You,
    /// This system.
    System,
}

impl TrustedBy {
    /// Words for the user.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::You => "trusted by you",
            Self::System => "trusted by this system",
        }
    }
}

/// The authority that vouches for a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Voucher {
    /// Its name.
    pub name: String,
    /// Who trusts it.
    pub by: TrustedBy,
}

/// The certificates that the user relies on. Everything else that is stored was
/// only imported, which is no reason to trust it.
#[derive(Debug, Clone, Default)]
pub struct Vouchers {
    /// Those that the user chose to trust.
    pub listed: Vec<Certificate>,
    /// Those whose private keys are here.
    pub own: Vec<Certificate>,
}

impl Vouchers {
    /// Reads the list of the user and the stored certificates.
    ///
    /// # Errors
    /// Fails when one of them cannot be read.
    pub fn read(store: &Store, list: &Authorities) -> Result<Self, CertError> {
        let own = manage::list(store)?.into_iter().filter(|stored| {
            stored.certificate.is_some() && stored.entry.private != PrivatePart::Missing
        });
        Ok(Self {
            listed: list.list()?,
            own: own
                .map(|stored| Ok(Certificate::from_der(&manage::first(&stored.entry)?)?))
                .collect::<Result<_, CertError>>()?,
        })
    }

    /// All of them. They vouch for whoever they signed, and for themselves.
    #[must_use]
    pub fn all(self) -> Vec<Certificate> {
        [self.listed, self.own].concat()
    }

    /// The ends of a way that has to lead to a root. An own certificate that
    /// somebody else signed is none, since it is only as good as its issuer.
    #[must_use]
    pub fn roots(self) -> Vec<Certificate> {
        let own = self.own.into_iter().filter(|own| own.is_self_issued);
        self.listed.into_iter().chain(own).collect()
    }
}

/// What is known about the revocation of a certificate and those above it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Revocation {
    /// One of them was revoked. The text says which one and why.
    Revoked(String),
    /// The only information is out of date.
    Outdated,
    /// There is information for each of them, and none was revoked.
    NotRevoked,
    /// Nothing is known about the certificate itself.
    Unknown,
    /// Nothing is known about this authority above it.
    UnknownAuthority(String),
    /// Nobody else signed it, so nobody could revoke it.
    NotApplicable,
    /// There are too many possible issuers to check them all.
    TooManyIssuers,
}

impl Trusted {
    /// Whether the user chose not to trust the authority of a certificate. That
    /// also applies to its other certificates with the same key.
    #[must_use]
    pub fn is_distrusted(&self, certificate: &Certificate) -> bool {
        self.distrusted
            .iter()
            .any(|other| certificate.is_same_owner(other))
    }

    /// Trusts nobody, but knows the stored authorities and what they revoked.
    ///
    /// # Errors
    /// Fails when the record of an authority is damaged, which must not look
    /// as if nothing was revoked.
    pub fn from_store(store: &Store) -> Result<Self, CertError> {
        let records = manage::records(store)?;
        let mut issuers = Vec::new();
        for der in manage::authorities(store)? {
            let read = Certificate::from_der(&der);
            issuers.push(read.map_err(|_| CertError::Unreadable("certificate".to_owned()))?);
        }
        Ok(Self {
            issuers,
            records,
            ..Self::default()
        })
    }

    /// Prepares a search from a certificate to whom the user or the system trusts.
    pub(crate) fn search<'a>(
        &'a self,
        certificate: &'a Certificate,
        others: &'a [Certificate],
        purposes: Purposes,
    ) -> Option<Search<'a>> {
        let all = Known::all(&self.authorities, Some(TrustedBy::You))
            .chain(Known::all(&self.system, Some(TrustedBy::System)))
            .chain(Known::all(&self.issuers, None))
            .chain(Known::all(others, None));
        Search::new(certificate.der(), all, &self.distrusted, purposes)
    }

    /// Finds out whether a certificate, or one of its issuers, was revoked.
    /// `others` came with the certificate, and `time` is in seconds since 1970.
    ///
    /// Every possible issuer counts, not only the way to a trusted authority.
    /// Otherwise another certificate of an authority could hide that one of
    /// them was revoked.
    #[must_use]
    pub fn revocation(
        &self,
        certificate: &Certificate,
        others: &[Certificate],
        time: u64,
    ) -> Revocation {
        // Without a readable certificate, nothing else accepts it either.
        self.search(certificate, others, None)
            .map_or(Revocation::Unknown, |mut search| {
                self.sum_up(&mut search, time)
            })
    }

    /// The same as [`Self::revocation`] for a search that exists already.
    pub(crate) fn sum_up(&self, search: &mut Search<'_>, time: u64) -> Revocation {
        let (all, too_many) = search.revocations(&self.records, &self.lists, time);
        let mut is_outdated = false;
        let mut is_covered = false;
        let mut unknown = None;
        for one in &all {
            let certificate = search.certificate(one.index);
            if let Some(reason) = &one.reason {
                return Revocation::Revoked(describe(certificate, one.index == 0, reason));
            }
            let is_root = certificate.subject().as_raw() == certificate.issuer().as_raw();
            match one.state() {
                Entry::NotListed => is_covered = true,
                Entry::Problem => is_outdated = true,
                _ if is_root && one.known.is_empty() => {}
                // What is missing about the certificate itself comes first.
                _ if one.index == 0 => unknown = Some(Revocation::Unknown),
                _ if unknown == Some(Revocation::Unknown) => {}
                _ => unknown = Some(Revocation::UnknownAuthority(name(certificate))),
            }
        }
        if too_many {
            Revocation::TooManyIssuers
        } else if is_outdated {
            Revocation::Outdated
        } else if let Some(unknown) = unknown {
            unknown
        } else if is_covered {
            Revocation::NotRevoked
        } else {
            Revocation::NotApplicable
        }
    }
}

fn name(certificate: &X509Certificate<'_>) -> String {
    Certificate::from_der(certificate.as_raw())
        .map_or_else(|_| certificate.subject().to_string(), |read| read.name)
}

/// Says which certificate was revoked. The first one is the one in question.
pub(crate) fn describe(certificate: &X509Certificate<'_>, is_first: bool, reason: &str) -> String {
    let kind = if is_first { "" } else { "the authority " };
    let name = one_line(&name(certificate));
    format!("the certificate of {kind}{name} was revoked ({reason})")
}
