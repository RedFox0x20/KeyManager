//! What every part of the application shares: the catalogue of algorithms, the
//! settings, the activity log, the warnings about outdated keys and formats, and the
//! rule for the versions of stored files.
#![deny(missing_docs)]

pub mod activity;
pub mod algorithm;
pub mod outdated;
mod patch;
#[cfg(test)]
mod properties;
pub mod settings;
pub mod stored;
