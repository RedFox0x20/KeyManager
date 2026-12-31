//! New keys for certificates, and what can go wrong with certificates.

use crate::chain::ChainError;
use crate::name::InvalidName;
use crate::store::StoreError;
use km_core::algorithm::CertAlgorithm;
use rcgen::{KeyPair, SignatureAlgorithm};

/// A certificate operation failed.
#[derive(Debug, thiserror::Error)]
pub enum CertError {
    /// The library that builds certificates refused.
    #[error("certificate error: {0}")]
    Build(#[from] rcgen::Error),
    /// The stored files could not be used.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The list of trusted authorities could not be used.
    #[error(transparent)]
    Chain(#[from] ChainError),
    /// A name is not usable.
    #[error(transparent)]
    Name(#[from] InvalidName),
    /// The data is damaged or in another format.
    #[error("the {0} cannot be read")]
    Unreadable(String),
    /// The file holds other things.
    #[error("there is no {0} in this file")]
    Missing(&'static str),
    /// The file holds nothing known.
    #[error("there is no certificate, request or revocation list in this file")]
    NothingFound,
    /// A certificate without a name helps nobody.
    #[error("enter a name for the owner of the certificate")]
    NoSubject,
    /// A server or an email certificate is only accepted for its names.
    #[error("{0}")]
    MissingName(&'static str),
    /// Countries have codes of two letters.
    #[error("a country is written with two letters, such as DE")]
    Country,
    /// No date, or one that has passed.
    #[error("a certificate needs a last day of use in the future")]
    Expiry,
    /// The certificate cannot issue others.
    #[error("`{0}` is not a certificate authority")]
    NotAuthority(String),
    /// Nobody should accept what the authority issues.
    #[error("it cannot issue anything any more: {0}")]
    AuthorityRevoked(String),
    /// The time until the next list is not usable.
    #[error("the next revocation list has to follow after 1 to {0} days")]
    ListDays(u32),
    /// The authority is too old to issue.
    #[error("the certificate of the authority is not valid at this time")]
    AuthorityExpired,
    /// The authority does not allow more levels below.
    #[error("this authority allows {0} more levels of authorities below it")]
    PathLength(u8),
    /// An authority may vouch only for other names.
    #[error("{authority} may not vouch for {name}")]
    ForbiddenName {
        /// Name in the certificate of the authority with the limit.
        authority: String,
        /// The first name that it excludes.
        name: String,
    },
    /// An authority has limits that we do not understand completely.
    #[error(
        "{0} may vouch only for some names, and this kind of limit cannot be checked here. Key \
         Manager would not accept the certificate"
    )]
    UnknownLimit(String),
    /// An authority may vouch only for other purposes.
    #[error("{0} may not issue certificates for this purpose")]
    ForbiddenUsage(String),
    /// The name of the authority has a form that we would change.
    #[error("the name of this authority has a form that cannot be used for issuing")]
    UnsupportedIssuer,
    /// The key does not fit.
    #[error("the private key does not belong to the certificate")]
    KeyMismatch,
    /// The RSA key has this many bits, which is enough only for old messages.
    #[error(
        "an RSA key of only {0} bits can be broken. It is too short to sign or encrypt anything \
         new, so use a new certificate with a new key"
    )]
    ShortKey(usize),
    /// The RSA key has this many bits, which is not enough for anything.
    #[error("an RSA key of only {0} bits is too short for any use")]
    UselessKey(usize),
    /// The sender of a request does not hold the key.
    #[error("the signature of the request is wrong, so it may have been changed")]
    RequestSignature,
    /// The old certificate is for something that we do not issue.
    #[error("the old certificate has purposes that a new one from here cannot have")]
    OtherPurpose,
    /// The stored entry cannot be given a new key.
    #[error("`{name}` cannot be replaced: {reason}")]
    NotReplaceable {
        /// Where it is stored.
        name: String,
        /// Why not, and what to do instead.
        reason: &'static str,
    },
    /// None of our authorities issued it.
    #[error("no authority here issued this certificate")]
    NotIssuedHere,
    /// It is on the list already.
    #[error("the certificate is already revoked")]
    AlreadyRevoked,
    /// The notes beside a certificate are damaged.
    #[error("cannot read {0}: {1}")]
    Record(&'static str, serde_json::Error),
    /// The key would have to sign something, but it cannot.
    #[error(
        "a key of the kind {0} can only encrypt. It cannot sign, so it is not possible for \
         authorities, requests and self-signed certificates. One of your authorities has to issue \
         its certificate"
    )]
    CannotSign(&'static str),
    /// The certificate is for more than encryption.
    #[error(
        "a key of the kind {0} can only encrypt, so its certificate has to be for email and \
         nothing else"
    )]
    OnlyForEmail(&'static str),
    /// The system gave no random numbers.
    #[error("the system does not provide random numbers")]
    Random,
    /// A structure could not be written.
    #[error("the certificate cannot be encoded: {0}")]
    Encoding(#[from] der::Error),
    /// The certificate is for something that waits for another one.
    #[error("`{0}` is not waiting for a certificate")]
    NotWaiting(String),
}

/// Creates a key pair that can sign.
///
/// # Errors
/// Fails when key generation fails, or the algorithm can only encrypt.
pub fn generate_key(algorithm: CertAlgorithm) -> Result<KeyPair, CertError> {
    let algorithm: &'static SignatureAlgorithm = match algorithm {
        CertAlgorithm::MlDsa44 => &rcgen::PKCS_ML_DSA_44,
        CertAlgorithm::MlDsa65 => &rcgen::PKCS_ML_DSA_65,
        CertAlgorithm::MlDsa87 => &rcgen::PKCS_ML_DSA_87,
        CertAlgorithm::EcdsaP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
        CertAlgorithm::EcdsaP384 => &rcgen::PKCS_ECDSA_P384_SHA384,
        CertAlgorithm::MlKem768 | CertAlgorithm::MlKem1024 => {
            return Err(CertError::CannotSign(algorithm.label()));
        }
    };
    Ok(KeyPair::generate_for(algorithm)?)
}
