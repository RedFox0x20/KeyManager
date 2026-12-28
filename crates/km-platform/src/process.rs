//! The place of this program among the running ones.

use std::io;

/// Leaves the terminal, so that neither closing it nor Ctrl+C ends this program.
///
/// Does nothing on Windows, where a program gets its own console when it is
/// started.
///
/// # Errors
/// Fails when a shell with job control started this program directly.
pub fn leave_terminal() -> io::Result<()> {
    #[cfg(unix)]
    rustix::process::setsid()?;
    Ok(())
}
