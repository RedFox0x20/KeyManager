//! Where this program is, for starting it again.
//!
//! An update can replace the file while the program runs, for example in the agent.
//! Linux then calls the running one "… (deleted)", which nobody can start. So the path
//! is remembered at the start.

use anyhow::{Context as _, Result};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

static PATH: OnceLock<Option<PathBuf>> = OnceLock::new();

/// Remembers the path. The first thing that the program does.
pub fn remember() {
    path_or_none();
}

fn path_or_none() -> Option<&'static Path> {
    let find = || Some(existing(std::env::current_exe().ok()?));
    PATH.get_or_init(find).as_deref()
}

/// The path of the program that took the place of a deleted one, if there is one.
fn existing(path: PathBuf) -> PathBuf {
    let successor = path
        .to_str()
        .and_then(|path| path.strip_suffix(" (deleted)"))
        .map(PathBuf::from);
    match successor {
        Some(successor) if !path.exists() && successor.exists() => successor,
        _ => path,
    }
}

/// The path of this program, for others who start it: a terminal, `ssh`, or this
/// program with a life of its own. After an update, that is the new version.
pub fn path() -> Result<&'static Path> {
    path_or_none().context("cannot find out where this program is")
}

/// Starts this same program again. That works even if its file was deleted, and both
/// always are the same version.
pub fn again() -> Result<Command> {
    // Means the new process itself, so it is of no use to anyone else.
    let own = Path::new("/proc/self/exe");
    if cfg!(target_os = "linux") && own.exists() {
        return Ok(Command::new(own));
    }
    path().map(Command::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deleted_program_leads_to_its_successor() {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("program");
        let deleted = dir.path().join("program (deleted)");
        // Nothing took its place.
        assert_eq!(existing(deleted.clone()), deleted);
        std::fs::write(&program, "").unwrap();
        assert_eq!(existing(deleted.clone()), program);
        // This is its real name.
        std::fs::write(&deleted, "").unwrap();
        assert_eq!(existing(deleted.clone()), deleted);
    }

    #[test]
    fn program_can_start_itself() {
        let output = again().unwrap().arg("--list").output().unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(text.contains("program_can_start_itself"), "{text}");
        assert!(path().unwrap().is_absolute());
    }
}
