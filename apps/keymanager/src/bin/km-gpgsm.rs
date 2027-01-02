//! The program that git calls for signatures with certificates. It only starts
//! the real one next to it, because git cannot pass a command of its own.

use km_core::activity::record_commands;
use km_platform::command::Logged as _;
use km_platform::paths::Paths;
use std::path::Path;
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    // Without a place for the log, the program itself reports what is wrong.
    if let Ok(paths) = Paths::for_user() {
        record_commands(paths);
    }
    let next_to = |own: &Path| {
        let name = format!("keymanager{}", std::env::consts::EXE_SUFFIX);
        own.with_file_name(name)
    };
    let program = std::env::current_exe().map(|own| {
        let program = next_to(&own);
        // On macOS, this can be the path of a link, such as one with the name `gpg`.
        match own.canonicalize() {
            Ok(real) if !program.exists() => next_to(&real),
            _ => program,
        }
    });
    let error = match program {
        Ok(program) => {
            let mut command = Command::new(program);
            command
                .arg("gpgsm-program")
                .args(std::env::args_os().skip(1));
            match run(&mut command) {
                Ok(code) => return code,
                Err(error) => error,
            }
        }
        Err(error) => error,
    };
    eprintln!("km-gpgsm: cannot start keymanager: {error}");
    ExitCode::from(2)
}

/// Takes the place of this process, so that all open files are kept.
#[cfg(unix)]
fn run(command: &mut Command) -> std::io::Result<ExitCode> {
    Err(command.logged().foreign().exec())
}

#[cfg(not(unix))]
fn run(command: &mut Command) -> std::io::Result<ExitCode> {
    let code = command.logged().foreign().status()?.code();
    Ok(ExitCode::from(
        code.and_then(|code| code.try_into().ok()).unwrap_or(2),
    ))
}
