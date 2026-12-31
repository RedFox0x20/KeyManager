//! An agent that holds unlocked keys and works with them for other programs.
//!
//! It speaks the protocols of `ssh-agent` and `gpg-agent`, asks for approval and
//! passphrases, and forgets keys in time. It also uses OpenPGP cards, security keys
//! and PKCS#11 tokens, and passes on the keys of other agents. The setup of git to
//! sign with these keys is here too.
#![deny(missing_docs)]

mod access;
#[cfg(unix)]
mod assuan;
mod away;
pub mod cards;
pub mod client;
mod destination;
pub mod devices;
pub mod git;
#[cfg(unix)]
pub mod gnupg;
mod keys;
mod others;
pub mod policy;
#[cfg(unix)]
#[cfg(test)]
mod properties;
mod protocol;
pub mod server;
#[cfg(unix)]
mod session;
#[cfg(unix)]
mod sexp;
#[cfg(unix)]
mod socket;
mod wire;
