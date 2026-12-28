//! OpenPGP keys and messages.
#![deny(missing_docs)]

pub mod edit;
pub mod gnupg;
pub mod info;
pub mod key;
pub mod message;
pub mod store;
mod transfer;

/// A key without its secret half.
pub use pgp::composed::SignedPublicKey as PublicKey;
/// A key with its secret half.
pub use pgp::composed::SignedSecretKey as SecretKey;
/// A passphrase in the form that the OpenPGP library needs.
pub use pgp::types::Password;
