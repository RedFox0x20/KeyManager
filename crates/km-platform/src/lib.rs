//! What differs between operating systems, or reaches outside of the program: private
//! files and changes to several of them at once, paths, temporary folders, questions in
//! the terminal, web requests and external programs.
#![deny(missing_docs)]
// Programs that tests start belong in no log. The code itself is checked without `test`.
#![cfg_attr(
    test,
    allow(clippy::disallowed_methods, reason = "only tests are exempt")
)]

pub mod batch;
pub mod command;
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
