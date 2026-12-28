//! Files in the formats of age and minisign, folders and releases.
#![deny(missing_docs)]

pub mod age;
mod error;
pub mod folder;
pub mod identities;
pub mod minisign;
pub mod progress;
pub mod release;
mod shelf;

pub use error::Error;
pub use shelf::{Damaged, Listing, PrivatePart, check_name};
