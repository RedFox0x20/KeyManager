//! The sockets of the agent: opened here, or taken over from a service manager
//! that starts the agent at the first connection.

use crate::server::ServeError;
use km_platform::fs::create_private_dir;
use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::os::unix::fs::{FileTypeExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::os::unix::net::UnixListener as Passed;
use std::path::{Path, PathBuf};
use tokio::net::{UnixListener, UnixStream};

pub struct Socket {
    pub listener: UnixListener,
    pub path: PathBuf,
    /// Held for as long as the agent runs. Without one, the service manager
    /// listens there, and the file of the socket stays when the agent ends.
    lock: Option<File>,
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

    pub fn remove(&self) {
        if self.lock.is_none() {
            return;
        }
        // An agent that starts right now waits until both files are gone.
        let _starting = self.path.parent().and_then(|dir| lock_directory(dir).ok());
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_file(lock_path(&self.path));
    }
}

fn failure(path: &Path) -> impl Fn(io::Error) -> ServeError {
    let path = path.to_owned();
    move |source| ServeError::Io {
        path: path.clone(),
        source,
    }
}

/// Where the agent at the socket `path` shows that it still runs.
fn lock_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    name.into()
}

/// Waits for other agents that start or end. The lock ends with the file.
fn lock_directory(directory: &Path) -> io::Result<File> {
    let file = File::open(directory)?;
    file.lock()?;
    Ok(file)
}

/// Whether the agent at the socket `path` still runs. Agents of earlier versions
/// have no lock, and count as dead.
fn is_alive(path: &Path) -> io::Result<bool> {
    let file = match File::open(lock_path(path)) {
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
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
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
        lock: None,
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
    let _starting = lock_directory(directory).map_err(&error)?;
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
    Ok(Socket {
        listener: UnixListener::bind(path).map_err(error)?,
        path: path.to_owned(),
        lock: Some(lock),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let Socket { listener, lock, .. } = Socket::open(&path, None).await.unwrap();
        drop(listener);
        let refused = Socket::open(&path, None).await.err();
        assert!(
            matches!(refused, Some(ServeError::AlreadyRunning)),
            "{refused:?}"
        );
        // It was killed, so the next one takes over.
        drop(lock);
        let next = Socket::open(&path, None).await.unwrap();
        UnixStream::connect(&path).await.unwrap();
        next.remove();
        let left = path.parent().unwrap().read_dir().unwrap().count();
        assert_eq!(left, 0);
    }
}
