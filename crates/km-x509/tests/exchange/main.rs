//! Exchanges messages, timestamps, key files and connections with OpenSSL, in
//! both directions.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

mod authority;
mod encrypted;
mod pkcs12;
mod revocation;
mod signed;
mod timestamps;
mod tls;
