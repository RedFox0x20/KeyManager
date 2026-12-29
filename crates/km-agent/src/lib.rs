//! An agent that holds unlocked keys and signs for other programs, and the
//! setup of git to use it.
#![deny(missing_docs)]

mod access;
mod away;
pub mod client;
mod destination;
pub mod git;
mod keys;
mod others;
pub mod policy;
mod protocol;
pub mod server;
mod wire;
