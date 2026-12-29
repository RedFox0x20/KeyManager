//! Exchanges messages, timestamps, key files and connections with OpenSSL, in
//! both directions.
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

mod authority;
mod encrypted;
mod pkcs12;
mod revocation;
mod signed;
mod timestamps;
mod tls;
