//! The sockets of the agent: opened here, or taken over from a service manager
//! that starts the agent at the first connection.

use crate::server::ServeError;
use km_platform::fs::create_private_dir;
use std::fs::{File, Metadata, OpenOptions, TryLockError};
use std::io;
use std::os::unix::fs::{
    FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::os::unix::net::UnixListener as Passed;
use std::path::{Path, PathBuf};
use tokio::net::{UnixListener, UnixStream};

pub struct Socket {
    pub listener: UnixListener,
    pub path: PathBuf,
    /// Without this, the service manager listens there, and the file of the socket
    /// stays when the agent ends.
    own: Option<Own>,
}

/// What shows that a socket belongs to this agent.
struct Own {
    /// Held for as long as the agent runs.
    lock: File,
    /// The file of the socket, as another agent can have one of the same name.
    socket: FileId,
}

/// The disk of a file and its number there. The number is not used again while
/// the file is open.
type FileId = (u64, u64);

fn file_id(metadata: &Metadata) -> FileId {
    (metadata.dev(), metadata.ino())
}

impl Socket {
    /// Uses the socket that the service manager `passed`, if there is one.
    ///
    /// # Errors
    /// Fails when others can reach the socket, or another agent listens there.
    pub async fn open(path: &Path, passed: Option<Passed>) -> Result<Self, ServeError> {
        match passed {
            Some(passed) => adopt(path, passed),
            None => bind(path).await,
        }
    }

    /// Removes the files of the socket, unless another agent took the place.
    pub fn remove(&self) {
        let Some(own) = &self.own else { return };
        // An agent that starts right now waits until both files are gone.
        let Ok(_starting) = Starting::wait(&self.path) else {
            return;
        };
        let remove = |path: &Path, id: FileId| {
            if path.symlink_metadata().is_ok_and(|now| file_id(&now) == id) {
                let _ = std::fs::remove_file(path);
            }
        };
        remove(&self.path, own.socket);
        if let Ok(lock) = own.lock.metadata() {
            remove(&lock_path(&self.path), file_id(&lock));
        }
    }
}

fn failure(path: &Path) -> impl Fn(io::Error) -> ServeError {
    let path = path.to_owned();
    move |source| ServeError::Io {
        path: path.clone(),
        source,
    }
}

/// A file next to the socket `path`.
fn beside(path: &Path, ending: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(ending);
    name.into()
}

/// Where the agent at the socket `path` shows that it still runs.
fn lock_path(path: &Path) -> PathBuf {
    beside(path, ".lock")
}

/// Opens a file only to lock it. NFS locks only files that can be written, and
/// no folders.
fn lockable() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).mode(0o600);
    options
}

/// The turn to open or remove a socket. Others wait until this is dropped.
struct Starting {
    path: PathBuf,
    /// Keeps the lock.
    _file: File,
}

impl Starting {
    fn wait(socket: &Path) -> io::Result<Self> {
        let path = beside(socket, ".start");
        loop {
            let file = lockable().create(true).truncate(false).open(&path)?;
            file.lock()?;
            // Whoever had the turn before has removed the file.
            let id = file_id(&file.metadata()?);
            if path.symlink_metadata().is_ok_and(|now| file_id(&now) == id) {
                return Ok(Self { path, _file: file });
            }
        }
    }
}

impl Drop for Starting {
    fn drop(&mut self) {
        // Before the lock ends, or else it could be the file of the next one.
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Whether the agent at the socket `path` still runs. Agents of earlier versions
/// have no lock, and count as dead.
fn is_alive(path: &Path) -> io::Result<bool> {
    let file = match lockable().open(lock_path(path)) {
        Ok(file) => file,
        Err(missing) if missing.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(other) => return Err(other),
    };
    match file.try_lock() {
        Ok(()) => Ok(false),
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(TryLockError::Error(error)) => Err(error),
    }
}

/// Shows others that the agent at the socket `path` runs, until the file is
/// closed, which also happens when the agent is killed.
fn hold(path: &Path) -> io::Result<File> {
    let path = lock_path(path);
    // A new file, as an agent whose socket was deleted may still hold the old one.
    match std::fs::remove_file(&path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let file = lockable().create_new(true).open(path)?;
    file.lock()?;
    Ok(file)
}

/// Only the user may enter the directory of a socket.
fn check_directory(directory: &Path) -> Result<(), ServeError> {
    let metadata = directory.metadata().map_err(failure(directory))?;
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(ServeError::Exposed(directory.to_owned()));
    }
    Ok(())
}

fn adopt(path: &Path, passed: Passed) -> Result<Socket, ServeError> {
    // It may be at another place than the usual one.
    let address = passed.local_addr().map_err(failure(path))?;
    let path = address.as_pathname().unwrap_or(path).to_owned();
    check_directory(path.parent().unwrap_or(Path::new("/")))?;
    passed.set_nonblocking(true).map_err(failure(&path))?;
    Ok(Socket {
        listener: UnixListener::from_std(passed).map_err(failure(&path))?,
        path,
        own: None,
    })
}

/// Opens a socket, in a directory that only the user can enter.
async fn bind(path: &Path) -> Result<Socket, ServeError> {
    let error = failure(path);
    let directory = path.parent().unwrap_or(Path::new("/"));
    create_private_dir(directory).map_err(&error)?;
    check_directory(directory)?;
    // Two agents that start together would both find the socket of a dead one,
    // and the second would remove what the first has just opened. The lock ends
    // with this function.
    let _starting = Starting::wait(path).map_err(&error)?;
    if let Ok(metadata) = path.symlink_metadata() {
        if !metadata.file_type().is_socket() {
            return Err(error(io::ErrorKind::AlreadyExists.into()));
        }
        match UnixStream::connect(path).await {
            // Left behind by an agent that was killed, or, on macOS, so many
            // programs wait for the agent that no other one can.
            Err(refused) if refused.kind() == io::ErrorKind::ConnectionRefused => {
                if is_alive(path).map_err(&error)? {
                    return Err(ServeError::AlreadyRunning);
                }
                std::fs::remove_file(path).map_err(&error)?;
            }
            // It was removed in the meantime.
            Err(gone) if gone.kind() == io::ErrorKind::NotFound => {}
            // The same on Linux.
            Err(busy) if busy.kind() == io::ErrorKind::WouldBlock => {
                return Err(ServeError::AlreadyRunning);
            }
            Err(other) => return Err(error(other)),
            Ok(_) => return Err(ServeError::AlreadyRunning),
        }
    }
    let lock = hold(path).map_err(&error)?;
    let listener = UnixListener::bind(path).map_err(&error)?;
    let socket = file_id(&path.symlink_metadata().map_err(error)?);
    Ok(Socket {
        listener,
        path: path.to_owned(),
        own: Some(Own { lock, socket }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn socket_of_a_busy_agent_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("run/agent.sock");
        create_private_dir(path.parent().unwrap()).unwrap();
        let socket = tokio::net::UnixSocket::new_stream().unwrap();
        socket.bind(&path).unwrap();
        let _lock = hold(&path).unwrap();
        // It accepts nothing, so its queue gets full.
        let _busy = socket.listen(1).unwrap();
        let mut waiting = Vec::new();
        while let Ok(stream) = UnixStream::connect(&path).await {
            waiting.push(stream);
        }
        let refused = Socket::open(&path, None).await.err();
        assert!(
            matches!(refused, Some(ServeError::AlreadyRunning)),
            "{refused:?}"
        );
        assert!(path.exists());
    }

    /// What macOS answers for a busy agent is what Linux answers for a dead one.
    #[tokio::test]
    async fn refused_connection_of_a_running_agent_is_no_reason_to_replace_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("run/agent.sock");
        let Socket { listener, own, .. } = Socket::open(&path, None).await.unwrap();
        drop(listener);
        let refused = Socket::open(&path, None).await.err();
        assert!(
            matches!(refused, Some(ServeError::AlreadyRunning)),
            "{refused:?}"
        );
        // It was killed, so the next one takes over. A program that another test
        // starts can have a copy of the lock for a moment.
        drop(own);
        let takes_over = async {
            loop {
                match Socket::open(&path, None).await {
                    Err(ServeError::AlreadyRunning) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    other => return other.unwrap(),
                }
            }
        };
        let limit = Duration::from_secs(20);
        let next = tokio::time::timeout(limit, takes_over).await.unwrap();
        UnixStream::connect(&path).await.unwrap();
        next.remove();
        let left = path.parent().unwrap().read_dir().unwrap().count();
        assert_eq!(left, 0);
    }
    #[tokio::test]
    async fn ending_agent_leaves_the_socket_of_another_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("run/agent.sock");
        let first = Socket::open(&path, None).await.unwrap();
        // For example, someone cleaned up the folder.
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        let second = Socket::open(&path, None).await.unwrap();
        first.remove();
        UnixStream::connect(&path).await.unwrap();
        assert!(is_alive(&path).unwrap());
        second.remove();
        let left = path.parent().unwrap().read_dir().unwrap().count();
        assert_eq!(left, 0);
    }

    #[test]
    fn only_one_agent_at_a_time_opens_a_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        let busy = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..200 {
                        let _turn = Starting::wait(&path).unwrap();
                        assert!(!busy.swap(true, std::sync::atomic::Ordering::SeqCst));
                        busy.store(false, std::sync::atomic::Ordering::SeqCst);
                    }
                });
            }
        });
        assert_eq!(dir.path().read_dir().unwrap().count(), 0);
    }
}
