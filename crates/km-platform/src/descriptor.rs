//! Open files that another program passes on by their number, as with the option
//! `--status-fd` of `gpg`.

use std::fs::File;
use std::io;

/// A copy of an open file for reading.
///
/// The copy shares its position with the original. So whatever was read through one
/// of them is gone for the other.
///
/// # Errors
/// Fails when no file with this number is open.
pub fn reader(number: u32) -> io::Result<File> {
    copy(number).or_else(|_| File::open(name(number)))
}

/// A copy of an open file for writing, at the place where the original is.
///
/// # Errors
/// Fails when no file with this number is open.
pub fn writer(number: u32) -> io::Result<File> {
    // Opening a file by its name starts at its beginning on Linux.
    copy(number).or_else(|_| File::options().append(true).open(name(number)))
}

fn name(number: u32) -> String {
    format!("/dev/fd/{number}")
}

/// Asks the kernel for a copy. This also works for sockets, which cannot be opened by
/// their name on Linux. Older kernels do not know it, and some containers forbid it.
#[cfg(target_os = "linux")]
fn copy(number: u32) -> io::Result<File> {
    use rustix::process::{PidfdFlags, PidfdGetfdFlags, getpid, pidfd_getfd, pidfd_open};
    let number = number
        .try_into()
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let own = pidfd_open(getpid(), PidfdFlags::empty())?;
    let copy = pidfd_getfd(own, number, PidfdGetfdFlags::empty())?;
    Ok(copy.into())
}

/// The name leads to a copy on other systems, also for a socket.
#[cfg(not(target_os = "linux"))]
fn copy(_number: u32) -> io::Result<File> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Seek as _, Write as _};
    use std::os::fd::AsRawFd as _;
    use std::os::unix::net::UnixStream;

    fn number(file: &impl std::os::fd::AsRawFd) -> u32 {
        file.as_raw_fd().try_into().unwrap()
    }

    #[test]
    fn socket_can_be_read_and_written() {
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        ours.write_all(b"secret\n").unwrap();
        let mut text = [0; 7];
        reader(number(&theirs))
            .unwrap()
            .read_exact(&mut text)
            .unwrap();
        assert_eq!(&text, b"secret\n");
        writer(number(&theirs)).unwrap().write_all(b"done").unwrap();
        let mut answer = [0; 4];
        ours.read_exact(&mut answer).unwrap();
        assert_eq!(&answer, b"done");
    }

    #[test]
    fn text_is_added_where_the_other_program_stopped() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(b"first ").unwrap();
        writer(number(&file)).unwrap().write_all(b"second").unwrap();
        file.rewind().unwrap();
        let mut text = String::new();
        file.read_to_string(&mut text).unwrap();
        assert_eq!(text, "first second");
    }

    #[test]
    fn closed_number_is_an_error() {
        let file = tempfile::tempfile().unwrap();
        // Far above what this process has open.
        let unused = u32::try_from(file.as_raw_fd()).unwrap() + 100_000;
        assert!(reader(unused).is_err());
        assert!(writer(unused).is_err());
        assert!(reader(u32::MAX).is_err());
    }
}
