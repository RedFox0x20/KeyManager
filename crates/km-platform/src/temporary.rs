//! Removes our temporary files when Ctrl+C or the system ends this program.
//!
//! Otherwise they disappear by themselves, but a signal ends a program at once. An
//! end by force still leaves them behind.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

/// The temporary files and folders of this program.
struct Files {
    paths: BTreeSet<PathBuf>,
    /// New folders of an unfinished change, the outer ones first.
    folders: Vec<PathBuf>,
    /// How many paths there may be before those that are gone are looked for.
    limit: usize,
    /// Whether signals are to be handled, and nothing does that yet.
    wants_signals: bool,
}

static FILES: Mutex<Files> = Mutex::new(Files {
    paths: BTreeSet::new(),
    folders: Vec::new(),
    limit: 0,
    wants_signals: false,
});

/// While this is held, no temporary file is removed because of a signal. So a change
/// of several files, for example, is finished first.
pub(crate) struct Kept {
    files: MutexGuard<'static, Files>,
}

pub(crate) fn keep() -> Kept {
    let files = FILES.lock().unwrap_or_else(PoisonError::into_inner);
    Kept { files }
}

impl Kept {
    /// Remembers a new folder, which goes at a signal if nothing else is in it.
    pub fn add_folder(&mut self, path: &Path) {
        self.files.watch();
        self.files.folders.push(path.to_owned());
    }

    /// The folder stays from now on, or is gone already.
    pub fn forget_folder(&mut self, path: &Path) {
        self.files.folders.retain(|folder| folder != path);
    }
}

impl Files {
    /// Starts to wait for signals, if that is wanted.
    fn watch(&mut self) {
        if std::mem::take(&mut self.wants_signals) {
            // Without it, files can stay behind, as after an end by force.
            let _ = on_signal::watch();
        }
    }
}

/// Makes a file or folder with a random name, and remembers it.
pub(crate) fn make<T>(
    make: impl FnOnce() -> io::Result<T>,
    path: impl FnOnce(&T) -> &Path,
) -> io::Result<T> {
    // Held meanwhile, so that no signal comes between the two steps.
    let mut files = keep().files;
    files.watch();
    let new = make()?;
    // Nobody tells when a file has got its final name or was removed.
    if files.paths.len() >= files.limit {
        files.paths.retain(|path| path.symlink_metadata().is_ok());
        files.limit = 2 * files.paths.len() + 16;
    }
    files.paths.insert(path(&new).to_owned());
    Ok(new)
}

/// Lets Ctrl+C, SIGTERM and SIGHUP remove the temporary files before they end this
/// program. Signals that are ignored now stay so, for example after `nohup`. On
/// Windows, this is for Ctrl+C, Ctrl+Break, and the end of the terminal or session.
pub fn remove_at_signals() {
    // The thread for this starts only with the first temporary file.
    keep().files.wants_signals = true;
}

/// For a program that reacts to signals in its own way. Call this before the first
/// temporary file, and [`remove_all`] at the end.
pub fn leave_signals_alone() {
    keep().files.wants_signals = false;
}

/// Removes all temporary files of this program, right before its end.
pub fn remove_all() {
    remove(&mut keep().files);
}

fn remove(files: &mut Files) {
    for path in std::mem::take(&mut files.paths) {
        let Ok(metadata) = path.symlink_metadata() else {
            continue;
        };
        if metadata.is_dir() {
            // Another thread or program may be adding files until now.
            let _ = (0..3).any(|_| std::fs::remove_dir_all(&path).is_ok());
        } else {
            let _ = std::fs::remove_file(&path);
        }
    }
    // The inner ones first. Fails for those that someone else uses by now.
    for folder in std::mem::take(&mut files.folders).into_iter().rev() {
        let _ = std::fs::remove_dir(folder);
    }
}

/// How long the end waits for a change of files that has begun.
const PATIENCE: Duration = Duration::from_secs(5);

/// Removes everything because of a signal, and ends the program with `end`.
fn finish(end: impl FnOnce()) {
    let start = Instant::now();
    let mut files = loop {
        match FILES.try_lock().map_err(|error| match error {
            TryLockError::Poisoned(error) => Some(PoisonError::into_inner(error)),
            TryLockError::WouldBlock => None,
        }) {
            Ok(files) | Err(Some(files)) => break Some(files),
            // For example, a network drive does not answer.
            Err(None) if start.elapsed() > PATIENCE => break None,
            Err(None) => std::thread::sleep(Duration::from_millis(10)),
        }
    };
    // Held until the end, so that no new file appears and no old one is missed.
    if let Some(files) = &mut files {
        remove(files);
    }
    end();
}

#[cfg(windows)]
mod on_signal {
    use std::io;

    /// What Windows itself reports for a program that Ctrl+C ended:
    /// `STATUS_CONTROL_C_EXIT`, 0xC000013A.
    const ENDED: i32 = -0x3FFF_FEC6;

    pub fn watch() -> io::Result<()> {
        ctrlc::try_set_handler(|| super::finish(|| std::process::exit(ENDED)))
            .map_err(io::Error::other)
    }
}

#[cfg(unix)]
mod on_signal {
    use super::finish;
    use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
    use signal_hook::iterator::Signals;
    use signal_hook::low_level::emulate_default_handler;
    use std::io;

    pub fn watch() -> io::Result<()> {
        let signals = [SIGINT, SIGTERM, SIGHUP].into_iter();
        let mut signals = Signals::new(signals.filter(|signal| !is_ignored(*signal)))?;
        std::thread::Builder::new()
            .name("signals".to_owned())
            .spawn(move || {
                if let Some(signal) = signals.forever().next() {
                    end(signal);
                }
            })?;
        Ok(())
    }

    fn end(signal: i32) {
        finish(|| {
            if emulate_default_handler(signal).is_err() {
                std::process::exit(128 + signal);
            }
        });
    }

    /// Whether whoever started this program wants it to survive a signal.
    #[cfg(target_os = "linux")]
    fn is_ignored(signal: i32) -> bool {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let mask = status.lines().find_map(|l| l.strip_prefix("SigIgn:"));
        let mask = mask.and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok());
        mask.is_some_and(|mask| mask >> (signal - 1) & 1 == 1)
    }

    /// Other systems do not tell. There, `nohup` has to keep its effect.
    #[cfg(not(target_os = "linux"))]
    const fn is_ignored(signal: i32) -> bool {
        signal == SIGHUP
    }
}

#[cfg(unix)]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::batch::Batch;
    use crate::fs::{Access, Existing, Staged, private_temp_dir_in};
    use rustix::process::{Pid, Signal, kill_process};
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::{Child, Command, Stdio};

    const FOLDER: &str = "KM_TEST_TEMPORARY";
    const READY: &str = "the files are there";

    /// Runs only as the program that the tests below start and end.
    #[test]
    fn program_with_temporary_files() {
        let Some(folder) = std::env::var_os(FOLDER).map(PathBuf::from) else {
            return;
        };
        remove_at_signals();
        let mut staged =
            Staged::new(&folder.join("file"), Existing::Keep, Access::Private).unwrap();
        staged.write_all(b"secret").unwrap();
        let work = private_temp_dir_in(&folder, "work-").unwrap();
        std::fs::write(work.path().join("key"), "secret").unwrap();
        let mut batch = Batch::default();
        let old = folder.join("old");
        batch.write(&old, b"new", Existing::Replace, None).unwrap();
        // Folders that this change creates, and one that is finished.
        batch.create_dir(&folder.join("outer/inner"), None).unwrap();
        let file = folder.join("outer/inner/file");
        batch.write(&file, b"new", Existing::Keep, None).unwrap();
        let mut finished = Batch::default();
        finished.create_dir(&folder.join("done"), None).unwrap();
        finished.commit().unwrap();
        println!("\n{READY}");
        std::thread::sleep(Duration::from_secs(60));
    }

    fn start(folder: &Path, line: &str) -> Child {
        let mut shell = Command::new("sh");
        let mut program = shell
            .args(["-c", line])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "temporary::tests::program_with_temporary_files"])
            .arg("--nocapture")
            .env(FOLDER, folder)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(program.stdout.take().unwrap()).lines();
        assert!(lines.any(|line| line.unwrap() == READY));
        program
    }

    fn send(program: &Child, signal: Signal) {
        kill_process(Pid::from_child(program), signal).unwrap();
    }

    /// Shells start programs in the background so that they ignore Ctrl+C, and the
    /// programs that those start do the same.
    fn ignores_interrupts() -> bool {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let mask = status.lines().find_map(|line| line.strip_prefix("SigIgn:"));
        let mask = mask.and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok());
        mask.is_some_and(|mask| mask & (1 << (Signal::INT.as_raw() - 1)) != 0)
    }

    #[test]
    fn signal_removes_temporary_files_only() {
        let signals = [Signal::INT, Signal::TERM];
        let skipped = usize::from(ignores_interrupts());
        for &signal in &signals[skipped..] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("old"), "old").unwrap();
            let mut program = start(dir.path(), "exec \"$0\" \"$@\"");
            assert_eq!(dir.path().read_dir().unwrap().count(), 6);
            send(&program, signal);
            // The shell learns that a signal ended it, and stops a script too.
            let status = program.wait().unwrap();
            assert_eq!(status.signal(), Some(signal.as_raw()));
            let left: Vec<_> = dir.path().read_dir().unwrap().collect();
            assert_eq!(left.len(), 2, "{left:?}");
            assert!(dir.path().join("done").is_dir());
            assert_eq!(std::fs::read(dir.path().join("old")).unwrap(), b"old");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ignored_signal_stays_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let mut program = start(dir.path(), "trap '' HUP; exec \"$0\" \"$@\"");
        send(&program, Signal::HUP);
        std::thread::sleep(Duration::from_millis(300));
        assert!(program.try_wait().unwrap().is_none());
        assert_eq!(dir.path().read_dir().unwrap().count(), 5);
        send(&program, Signal::TERM);
        assert_eq!(
            program.wait().unwrap().signal(),
            Some(Signal::TERM.as_raw())
        );
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    }
}
