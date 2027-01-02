//! Key manager with a graphical interface and a command line for scripts.

// These end the program if nobody reads the output. `messages` has functions for it.
#![warn(clippy::print_stderr, clippy::print_stdout)]
// Programs that tests start belong in no log. The code itself is checked without `test`.
#![cfg_attr(
    test,
    allow(clippy::disallowed_methods, reason = "only tests are exempt")
)]

mod activity;
mod agent_keys;
mod agent_process;
mod backups;
mod cards;
mod certificates;
mod cli;
mod contacts;
mod dates;
mod deploy;
mod files;
#[cfg(unix)]
mod gnupg_setup;
#[cfg(feature = "gui")]
mod gui;
mod health;
mod host_access;
mod messages;
mod new_keys;
mod outdated_pgp;
mod own;
mod pgp_import;
mod program;
mod prompt;
mod rotation;
mod signing_setup;
mod smime;
mod ssh_include;
mod ssh_keys;
mod tailnet;
mod through_gnupg;

use std::process::ExitCode;

fn main() -> ExitCode {
    program::remember();
    km_platform::temporary::remove_at_signals();
    // Without a home, the command itself says what is wrong.
    if let Ok(paths) = km_platform::paths::Paths::for_user() {
        km_core::activity::record_commands(paths);
    }
    cli::run()
}
