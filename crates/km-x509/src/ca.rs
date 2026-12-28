//! Private certificate authorities and the certificates they issue.

use crate::name::InvalidName;
use crate::store::StoreError;
use km_core::algorithm::CertAlgorithm;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SignatureAlgorithm,
};

/// A certificate operation failed.
#[derive(Debug, thiserror::Error)]
pub enum CertError {
    /// The library that builds certificates refused.
    #[error("certificate error: {0}")]
    Build(#[from] rcgen::Error),
    /// The stored files could not be used.
    #[error(transparent)]
    Store(#[from] StoreError),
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
    /// The name of the authority has a form that we would change.
    #[error("the name of this authority has a form that cannot be used for issuing")]
    UnsupportedIssuer,
    /// The key does not fit.
    #[error("the private key does not belong to the certificate")]
    KeyMismatch,
    /// The sender of a request does not hold the key.
    #[error("the signature of the request is wrong, so it may have been changed")]
    RequestSignature,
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

/// A certificate authority that can sign.
pub type Authority = CertifiedIssuer<'static, KeyPair>;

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

fn authority_params(name: &str, path_length: Option<u8>) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(path_length.map_or(
        BasicConstraints::Unconstrained,
        BasicConstraints::Constrained,
    ));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
}

/// Creates a self-signed root authority.
///
/// # Errors
/// Fails when key generation or signing fails.
pub fn create_root(algorithm: CertAlgorithm, name: &str) -> Result<Authority, CertError> {
    let params = authority_params(name, None);
    Ok(CertifiedIssuer::self_signed(
        params,
        generate_key(algorithm)?,
    )?)
}

/// Creates an authority below `parent` that can issue only end certificates.
///
/// # Errors
/// Fails when key generation or signing fails.
pub fn create_intermediate(
    parent: &Authority,
    algorithm: CertAlgorithm,
    name: &str,
) -> Result<Authority, CertError> {
    let mut params = authority_params(name, Some(0));
    params.use_authority_key_identifier_extension = true;
    Ok(CertifiedIssuer::signed_by(
        params,
        generate_key(algorithm)?,
        parent,
    )?)
}

/// Issues a certificate for a server with the given host names.
///
/// # Errors
/// Fails when a name is invalid, or key generation or signing fails.
pub fn issue_server(
    issuer: &Authority,
    algorithm: CertAlgorithm,
    names: &[String],
) -> Result<(rcgen::Certificate, KeyPair), CertError> {
    let key = generate_key(algorithm)?;
    let mut params = CertificateParams::new(names)?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    if let Some(name) = names.first() {
        params
            .distinguished_name
            .push(DnType::CommonName, name.as_str());
    }
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    let certificate = params.signed_by(&key, issuer)?;
    Ok((certificate, key))
}
