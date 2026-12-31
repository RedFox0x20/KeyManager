//! An agent that holds unlocked keys and signs for other programs, and the
//! setup of git to use it.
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
