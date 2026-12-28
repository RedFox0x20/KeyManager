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

/// Keeps the memory of this program out of crash reports. On Linux, other
/// programs of the user cannot read it either.
///
/// Programs that this one starts are not protected from being read.
///
/// # Errors
/// Fails when the system does not allow it.
pub fn protect_memory() -> io::Result<()> {
    #[cfg(unix)]
    {
        use rustix::process::{Resource, Rlimit, setrlimit};
        let none = Rlimit {
            current: Some(0),
            maximum: Some(0),
        };
        setrlimit(Resource::Core, none)?;
    }
    // systemd-coredump receives the memory in spite of the limit.
    #[cfg(target_os = "linux")]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;
    Ok(())
}
