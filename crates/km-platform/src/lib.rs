//! Operating system differences: private files, paths and external programs.
#![deny(missing_docs)]

pub mod batch;
pub mod fs;
pub mod http;
pub mod paths;
pub mod process;
pub mod terminal;
pub mod tools;
#[cfg(unix)]
pub mod tty;
