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

/// Keeps the memory of this program out of the swap space, if the user may lock
/// so much of it.
///
/// Most systems allow only a few megabytes. That is not enough, and with such a
/// limit the program could get no more memory once it is reached. A service
/// manager can keep a program out of the swap space, too.
///
/// # Errors
/// Fails when the system does not allow it in spite of its limit.
pub fn lock_memory() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use rustix::mm::{MlockAllFlags, mlockall};
        use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
        // `None` stands for no limit.
        if getrlimit(Resource::Memlock).maximum.is_none() {
            let unlimited = Rlimit {
                current: None,
                maximum: None,
            };
            setrlimit(Resource::Memlock, unlimited)?;
            // Only what is in use, not everything that is reserved.
            let flags = MlockAllFlags::CURRENT | MlockAllFlags::FUTURE | MlockAllFlags::ONFAULT;
            mlockall(flags)?;
        }
    }
    Ok(())
}

/// Whether the memory of this program can get into a swap space that is not
/// encrypted. Only Linux tells.
#[must_use]
pub fn can_be_swapped() -> bool {
    #[cfg(target_os = "linux")]
    return swap::is_open() && !swap::is_memory_locked() && !swap::is_forbidden();
    #[cfg(not(target_os = "linux"))]
    false
}

#[cfg(target_os = "linux")]
mod swap {
    use std::fs::read_to_string;
    use std::path::Path;

    /// Whether some swap space would keep data as it is.
    pub fn is_open() -> bool {
        let is_encrypted = |device: &str| {
            let name = device.strip_prefix("/dev/").unwrap_or_default();
            let kind = read_to_string(format!("/sys/block/{name}/dm/uuid"));
            kind.is_ok_and(|kind| kind.starts_with("CRYPT-"))
        };
        let list = read_to_string("/proc/swaps").unwrap_or_default();
        devices(&list).any(|device| !is_encrypted(device))
    }

    /// The swap spaces on a disk.
    pub fn devices(list: &str) -> impl Iterator<Item = &str> {
        let names = list.lines().skip(1);
        let names = names.filter_map(|line| line.split_whitespace().next());
        // That one is compressed memory.
        names.filter(|name| !name.starts_with("/dev/zram"))
    }

    pub fn is_memory_locked() -> bool {
        let status = read_to_string("/proc/self/status").unwrap_or_default();
        locked(&status) > 0
    }

    /// Kilobytes of memory that stay where they are.
    pub fn locked(status: &str) -> u64 {
        let line = status.lines().find_map(|line| line.strip_prefix("VmLck:"));
        let number = line.and_then(|line| line.split_whitespace().next());
        number
            .and_then(|number| number.parse().ok())
            .unwrap_or_default()
    }

    /// Whether the service manager set this limit for us.
    pub fn is_forbidden() -> bool {
        let groups = read_to_string("/proc/self/cgroup").unwrap_or_default();
        let group = groups.lines().find_map(|line| line.strip_prefix("0::/"));
        group.is_some_and(|group| {
            let root = Path::new("/sys/fs/cgroup");
            let place = root.join(group);
            let mut places = place
                .ancestors()
                .take_while(|place| place.starts_with(root));
            places.any(|place| {
                let limit = read_to_string(place.join("memory.swap.max"));
                limit.is_ok_and(|limit| limit.trim() == "0")
            })
        })
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::swap::{devices, locked};

    #[test]
    fn compressed_memory_is_no_disk() {
        let list = "Filename Type Size Used Priority\n\
                    /dev/zram0 partition 16377340 3240084 5\n\
                    /dev/dm-1 partition 36036724 0 -1\n";
        assert_eq!(devices(list).collect::<Vec<_>>(), ["/dev/dm-1"]);
    }

    #[test]
    fn locked_memory_is_read_from_the_status() {
        assert_eq!(locked("VmPeak:\t  90 kB\nVmLck:\t  8120 kB\n"), 8120);
        assert_eq!(locked("VmLck:\t     0 kB\n"), 0);
        assert_eq!(locked(""), 0);
    }
}
