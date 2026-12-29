//! The sockets of the agent: opened here, or taken over from a service manager
//! that starts the agent at the first connection.

use crate::server::ServeError;
use km_platform::fs::create_private_dir;
use std::io;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::os::unix::net::UnixListener as Passed;
use std::path::{Path, PathBuf};
use tokio::net::{UnixListener, UnixStream};

pub struct Socket {
    pub listener: UnixListener,
    pub path: PathBuf,
    /// Whether its file goes away with the agent. Otherwise, the service manager
    /// still listens there.
    is_ours: bool,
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
        if self.is_ours {
            let _ = std::fs::remove_file(&self.path);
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
        is_ours: false,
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
    let lock = std::fs::File::open(directory).map_err(&error)?;
    lock.lock().map_err(&error)?;
    if let Ok(metadata) = path.symlink_metadata() {
        if !metadata.file_type().is_socket() {
            return Err(error(io::ErrorKind::AlreadyExists.into()));
        }
        match UnixStream::connect(path).await {
            // Left behind by an agent that was killed.
            Err(refused) if refused.kind() == io::ErrorKind::ConnectionRefused => {
                std::fs::remove_file(path).map_err(&error)?;
            }
            // It was removed in the meantime.
            Err(gone) if gone.kind() == io::ErrorKind::NotFound => {}
            // So many programs wait for the agent that no other one can.
            Err(busy) if busy.kind() == io::ErrorKind::WouldBlock => {
                return Err(ServeError::AlreadyRunning);
            }
            Err(other) => return Err(error(other)),
            Ok(_) => return Err(ServeError::AlreadyRunning),
        }
    }
    Ok(Socket {
        listener: UnixListener::bind(path).map_err(error)?,
        path: path.to_owned(),
        is_ours: true,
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
}
