//! Private certificate authorities and the certificates they issue.

use km_core::algorithm::CertAlgorithm;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SignatureAlgorithm,
};

/// A certificate operation failed.
#[derive(Debug, thiserror::Error)]
#[error("certificate error: {0}")]
pub struct CertError(#[from] rcgen::Error);

/// A certificate authority that can sign.
pub type Authority = CertifiedIssuer<'static, KeyPair>;

/// Creates a key pair for a certificate.
///
/// # Errors
/// Fails when key generation fails.
pub fn generate_key(algorithm: CertAlgorithm) -> Result<KeyPair, CertError> {
    let algorithm: &'static SignatureAlgorithm = match algorithm {
        CertAlgorithm::MlDsa44 => &rcgen::PKCS_ML_DSA_44,
        CertAlgorithm::MlDsa65 => &rcgen::PKCS_ML_DSA_65,
        CertAlgorithm::MlDsa87 => &rcgen::PKCS_ML_DSA_87,
        CertAlgorithm::EcdsaP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
        CertAlgorithm::EcdsaP384 => &rcgen::PKCS_ECDSA_P384_SHA384,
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
