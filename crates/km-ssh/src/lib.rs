//! SSH keys, hosts and the configuration of OpenSSH.
//!
//! Also here: a client for the SSH agent, certificates and their authorities,
//! signatures, host keys, installing and replacing keys on servers, and the devices
//! of a Tailscale network.
#![deny(missing_docs)]
// Programs that tests start belong in no log. The code itself is checked without `test`.
#![cfg_attr(
    test,
    allow(clippy::disallowed_methods, reason = "only tests are exempt")
)]

pub mod access;
pub mod agent_client;
pub mod authority;
pub mod authorized_keys;
pub mod config;
pub mod config_file;
pub mod config_tree;
pub mod health;
pub mod host_config;
pub mod key;
pub mod known_hosts;
pub mod login;
pub mod login_name;
pub mod rotation;
pub mod server;
pub mod session;
pub mod signature;
pub mod store;
pub mod tailscale;
pub mod way_back;

pub use ssh_key::{LineEnding, PrivateKey};
