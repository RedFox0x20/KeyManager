//! Operating system differences: private files, paths and external programs.
#![deny(missing_docs)]

pub mod batch;
#[cfg(unix)]
pub mod descriptor;
pub mod fs;
pub mod http;
pub mod paths;
pub mod process;
pub mod temporary;
pub mod terminal;
pub mod tools;
#[cfg(unix)]
pub mod tty;
#[cfg(windows)]
pub mod windows;
