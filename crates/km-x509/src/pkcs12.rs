//! Exchange of a certificate with its private key as a PKCS#12 file, which
//! has names such as `me.p12` or `me.pfx`.

use crate::chain::{Certificate, ChainError};
use crate::cms::short_rsa;
use crate::inspect::SHORTEST_RSA;
use crate::issue::private_key_belongs;
use crate::store::{Store, StoreError};
use p12_keystore::{
    Certificate as FileCertificate, EncryptionAlgorithm, KeyStore, KeyStoreEntry, MacAlgorithm,
    Pkcs12Archive, PrivateKey, PrivateKeyChain,
};
use pkcs8::PrivateKeyInfoRef;
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

/// Rounds that slow down guessing the password.
const ROUNDS: u32 = 600_000;

/// A PKCS#12 file cannot be read or made.
#[derive(Debug, thiserror::Error)]
pub enum Pkcs12Error {
    /// The library cannot tell these apart in every case.
    #[error("the password is wrong, or the file is damaged")]
    WrongPassword,
    /// The data is something else.
    #[error("this is not a readable PKCS#12 file: {0}")]
    Unreadable(String),
    /// Nothing in the file can be stored.
    #[error("the file contains no private key with its certificate")]
    NoKey,
    /// Only one can be stored under a name.
    #[error("the file contains several private keys, which is not supported")]
    SeveralKeys,
    /// The RSA key has this many bits.
    #[error("the file contains an RSA key of only {0} bits, which is too short for any use")]
    UselessKey(usize),
    /// The file must not be open to everyone.
    #[error("the password of the file is empty")]
    EmptyPassword,
    /// A certificate in the file is damaged.
    #[error(transparent)]
    Certificate(#[from] ChainError),
    /// The stored certificate cannot be read or written.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The file could not be made.
    #[error("cannot make the file: {0}")]
    Write(String),
}

/// A private key with its certificates from a file.
pub struct Contents {
    /// The certificate of the key, followed by those of its issuers.
    pub chain: Vec<Certificate>,
    /// Name in the file.
    pub name: Option<String>,
    key: Zeroizing<Vec<u8>>,
}

/// Puts the certificate of the key first, then who signed it, and so on.
fn order(
    key: &[u8],
    mut certificates: Vec<Certificate>,
    linked: Option<usize>,
) -> Vec<Certificate> {
    let owner = linked.or_else(|| {
        certificates.iter().position(|certificate| {
            private_key_belongs(key, certificate.der()).is_ok_and(|own| own)
        })
    });
    let Some(owner) = owner else {
        return Vec::new();
    };
    let mut chain = vec![certificates.remove(owner)];
    while let Some(last) = chain.last()
        && !last.is_self_issued
        && let Some(next) = certificates.iter().position(|c| c.subject == last.issuer)
    {
        chain.push(certificates.remove(next));
    }
    chain
}

/// Reads a file.
///
/// # Errors
/// Fails when the password is wrong, or the file does not hold exactly one
/// private key with its certificate.
pub fn read(data: &[u8], password: &SecretString) -> Result<Contents, Pkcs12Error> {
    use p12_keystore::error::Error;
    let archive =
        Pkcs12Archive::from_pkcs12(data, password.expose_secret()).map_err(
            |error| match error {
                Error::MacError(_) | Error::UnpadError | Error::Pkcs5Error(_) => {
                    Pkcs12Error::WrongPassword
                }
                other => Pkcs12Error::Unreadable(other.to_string()),
            },
        )?;
    let bag = match &archive.keys[..] {
        [] => return Err(Pkcs12Error::NoKey),
        [bag] => bag,
        _ => return Err(Pkcs12Error::SeveralKeys),
    };
    let key = Zeroizing::new(bag.key.as_der().to_vec());
    if let Some(bits) = short_rsa::length(&key).filter(|bits| *bits < SHORTEST_RSA) {
        return Err(Pkcs12Error::UselessKey(bits));
    }
    let linked = bag.local_key_id.as_ref().and_then(|id| {
        archive
            .certs
            .iter()
            .position(|certificate| certificate.local_key_id.as_ref() == Some(&id.0))
    });
    let certificates: Result<Vec<_>, _> = archive
        .certs
        .iter()
        .map(|bag| Certificate::from_der(bag.cert.as_der()))
        .collect();
    let chain = order(&key, certificates?, linked);
    let Some(certificate) = chain.first() else {
        return Err(Pkcs12Error::NoKey);
    };
    // Rare kinds of keys cannot be compared.
    if matches!(private_key_belongs(&key, certificate.der()), Ok(false)) {
        return Err(Pkcs12Error::NoKey);
    }
    Ok(Contents {
        chain,
        name: bag.friendly_name.clone(),
        key,
    })
}

impl Contents {
    /// Stores the key under a new name, protected by `passphrase` from now on.
    ///
    /// # Errors
    /// Fails when the name is taken or unusable.
    pub fn store(
        &self,
        store: &Store,
        name: &str,
        passphrase: Option<&SecretString>,
    ) -> Result<(), Pkcs12Error> {
        let chain: String = self.chain.iter().map(Certificate::to_pem).collect();
        Ok(store.add(name, &chain, Some(&self.key), passphrase)?)
    }
}

/// Makes a file from a stored certificate and its private key, encrypted with
/// AES-256.
///
/// # Errors
/// Fails when there is no private key, its passphrase is wrong, or the
/// password for the file is empty.
pub fn export(
    store: &Store,
    name: &str,
    passphrase: Option<&SecretString>,
    password: &SecretString,
) -> Result<Vec<u8>, Pkcs12Error> {
    if password.expose_secret().is_empty() {
        return Err(Pkcs12Error::EmptyPassword);
    }
    let failed = |error: p12_keystore::error::Error| Pkcs12Error::Write(error.to_string());
    let key = store.load_key(name, passphrase)?;
    // Version 2 of the format is unknown to some of the programs that import it.
    PrivateKeyInfoRef::try_from(&key[..]).map_err(|error| Pkcs12Error::Write(error.to_string()))?;
    let chain = Certificate::read_all(store.get(name)?.chain.as_bytes())?;
    let certificates: Result<Vec<_>, _> = chain
        .iter()
        .map(|certificate| FileCertificate::from_der(certificate.der()))
        .collect();
    let key = PrivateKey::from_der(&key).map_err(failed)?;
    let mut file = KeyStore::new();
    let chain = PrivateKeyChain::new(vec![1], key, certificates.map_err(failed)?);
    file.add_entry(name, KeyStoreEntry::PrivateKeyChain(chain));
    file.writer(password.expose_secret())
        .encryption_algorithm(EncryptionAlgorithm::PbeWithHmacSha256AndAes256)
        .encryption_iterations(ROUNDS)
        .mac_algorithm(MacAlgorithm::HmacSha256)
        .mac_iterations(ROUNDS)
        .write()
        .map_err(failed)
}
