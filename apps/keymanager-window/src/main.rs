//! Opens the window of `keymanager.exe` next to this program.
//!
//! Windows opens a console for `keymanager.exe`, since it is also a command
//! line. This small program has none, and starts the other one without it.
#![cfg_attr(windows, windows_subsystem = "windows")]

use std::io;
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    match start() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            report(&error);
            ExitCode::FAILURE
        }
    }
}

/// There is no console that could show the error.
#[cfg(windows)]
fn report(error: &io::Error) {
    rfd::MessageDialog::new()
        .set_level(rfd::MessageLevel::Error)
        .set_title("Key Manager")
        .set_description(format!("keymanager.exe cannot be started: {error}"))
        .show();
}

#[cfg(not(windows))]
fn report(error: &io::Error) {
    eprintln!("keymanager cannot be started: {error}");
}

// Not in the activity log: the user did nothing else than to open the window, and that
// program writes down what it starts itself. So this one can stay this small.
#[expect(
    clippy::disallowed_methods,
    reason = "opening the window needs no entry"
)]
fn start() -> io::Result<()> {
    let name = format!("keymanager{}", std::env::consts::EXE_SUFFIX);
    let mut command = Command::new(std::env::current_exe()?.with_file_name(name));
    command.arg("gui");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        /// The program runs with a console that nobody sees.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command.spawn().map(drop)
}
