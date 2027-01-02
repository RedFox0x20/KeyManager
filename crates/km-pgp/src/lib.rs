//! OpenPGP keys and messages, and the exchange of keys with GnuPG.
#![deny(missing_docs)]

pub mod card;
pub mod certificate;
pub mod edit;
mod elgamal;
pub mod gnupg;
pub mod info;
pub mod key;
pub mod login;
pub mod message;
mod numbers;
pub mod raw;
pub mod remote;
pub mod store;
mod transfer;

/// The primary key or a subkey, together with its secret half.
pub use edit::SecretPacket;
/// A key without its secret half.
pub use pgp::composed::SignedPublicKey as PublicKey;
/// A key with its secret half.
pub use pgp::composed::SignedSecretKey as SecretKey;
/// A passphrase in the form that the OpenPGP library needs.
pub use pgp::types::Password;
