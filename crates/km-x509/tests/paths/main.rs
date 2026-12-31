//! Compares how certificates are followed to an authority: for signatures and
//! servers, by `cert verify`, by the library `webpki`, and by OpenSSL.
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

mod hostile;
mod judge;
mod lists;
mod make;
mod names;
mod random;
mod table;
