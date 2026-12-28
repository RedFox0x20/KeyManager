//! Key manager with a graphical interface and a command line for scripts.

mod cli;
mod dates;
#[cfg(feature = "gui")]
mod gui;
mod messages;
mod prompt;
mod signing_setup;

use std::process::ExitCode;

fn main() -> ExitCode {
    cli::run()
}
