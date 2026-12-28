//! Opens a program in a terminal window.

use std::ffi::OsString;
use std::io;
use std::process::{Command, Stdio};

/// No terminal could be opened.
#[derive(Debug, thiserror::Error)]
pub enum TerminalError {
    /// None of the known terminals is installed.
    #[error("no terminal was found; choose one in the settings")]
    NotFound,
    /// The terminal could not be started.
    #[error("cannot start the terminal `{program}`: {source}")]
    Start {
        /// The terminal program.
        program: String,
        /// The underlying error.
        source: io::Error,
    },
}

/// Terminals with the arguments that precede the program to run.
#[cfg(not(any(windows, target_os = "macos")))]
const KNOWN: [(&str, &[&str]); 10] = [
    ("xdg-terminal-exec", &[]),
    ("kitty", &[]),
    ("foot", &[]),
    ("ghostty", &["-e"]),
    ("alacritty", &["-e"]),
    ("wezterm", &["start", "--"]),
    ("gnome-terminal", &["--"]),
    ("konsole", &["-e"]),
    ("xfce4-terminal", &["-x"]),
    ("xterm", &["-e"]),
];

/// Runs a program in a new terminal window.
///
/// `preferred` is a terminal command from the settings. The program and its
/// arguments are appended to it.
///
/// # Errors
/// Fails when no terminal can be started.
pub fn open(preferred: Option<&str>, program: &[OsString]) -> Result<(), TerminalError> {
    let preferred = preferred.map(str::split_whitespace).map(Vec::from_iter);
    if let Some([terminal, arguments @ ..]) = preferred.as_deref() {
        return start(
            terminal,
            Command::new(terminal).args(arguments).args(program),
        );
    }
    open_default(program)
}

fn start(name: &str, command: &mut Command) -> Result<(), TerminalError> {
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    match child {
        Ok(mut child) => {
            // Collects the exit status, which would otherwise leave a zombie.
            std::thread::spawn(move || child.wait());
            Ok(())
        }
        Err(source) => Err(TerminalError::Start {
            program: name.to_owned(),
            source,
        }),
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn open_default(program: &[OsString]) -> Result<(), TerminalError> {
    let user_choice = std::env::var("TERMINAL").ok();
    let choice = user_choice
        .as_deref()
        .and_then(|choice| KNOWN.iter().find(|(name, _)| choice.ends_with(name)));
    for (name, arguments) in choice.into_iter().chain(&KNOWN) {
        match start(name, Command::new(name).args(*arguments).args(program)) {
            Err(TerminalError::Start { source, .. })
                if source.kind() == io::ErrorKind::NotFound => {}
            result => return result,
        }
    }
    Err(TerminalError::NotFound)
}

/// Passes the program as one quoted command, which is all Terminal accepts.
#[cfg(target_os = "macos")]
fn open_default(program: &[OsString]) -> Result<(), TerminalError> {
    let quoted: Vec<_> = program
        .iter()
        .map(|part| format!("'{}'", part.to_string_lossy().replace('\'', r"'\''")))
        .collect();
    let mut command = Command::new("osascript");
    command
        .args(["-e", "on run argv"])
        .args(["-e", "tell application \"Terminal\""])
        .args(["-e", "activate"])
        .args(["-e", "do script (item 1 of argv)"])
        .args(["-e", "end tell", "-e", "end run"])
        .arg(quoted.join(" "));
    start("Terminal", &mut command)
}

/// Windows opens a console window for the program itself.
#[cfg(windows)]
fn open_default(program: &[OsString]) -> Result<(), TerminalError> {
    use std::os::windows::process::CommandExt;
    const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
    let [name, arguments @ ..] = program else {
        return Err(TerminalError::NotFound);
    };
    // The standard streams stay unset, so they belong to the new console.
    let child = Command::new(name)
        .args(arguments)
        .creation_flags(CREATE_NEW_CONSOLE)
        .spawn();
    child.map(drop).map_err(|source| TerminalError::Start {
        program: name.to_string_lossy().into_owned(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_reports_a_preferred_terminal_that_is_missing() {
        let error = open(Some("km-no-such-terminal -e"), &["true".into()]).unwrap_err();
        assert!(error.to_string().contains("km-no-such-terminal"), "{error}");
    }
}
