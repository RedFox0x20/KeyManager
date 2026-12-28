//! Keys on security keys and smart cards.
//!
//! Nothing here looks for a device by itself: every function that talks to one
//! is meant to follow a request of the user.
#![deny(missing_docs)]

pub mod card;
pub mod card_key;
pub mod fido;
#[cfg(feature = "simulation")]
pub mod simulation;
