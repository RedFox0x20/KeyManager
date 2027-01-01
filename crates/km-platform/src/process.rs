//! The place of this program among the running ones.

use std::io;

/// The name of this computer in its network, if it has one.
#[must_use]
pub fn computer_name() -> Option<String> {
    #[cfg(unix)]
    let name = rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .into_owned();
    #[cfg(not(unix))]
    let name = std::env::var("COMPUTERNAME").ok()?;
    (!name.is_empty()).then_some(name)
}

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
    use std::fs::{read_link, read_to_string};
    use std::os::unix::fs::MetadataExt as _;
    use std::path::Path;

    /// Whether some swap space would keep data as it is.
    pub fn is_open() -> bool {
        let list = read_to_string("/proc/swaps").unwrap_or_default();
        devices(&list).any(|place| {
            let name = match place.strip_prefix("/dev/") {
                Some(name) => name.to_owned(),
                None => disk_of(&unescape(place)).unwrap_or_default(),
            };
            !is_encrypted(Path::new("/sys/class/block"), &name, DEPTH)
        })
    }

    /// The device with the file system of a swap file. Some file systems, such as
    /// btrfs, do not tell.
    fn disk_of(file: &str) -> Option<String> {
        let device = std::fs::metadata(file).ok()?.dev();
        let (major, minor) = (rustix::fs::major(device), rustix::fs::minor(device));
        let link = read_link(format!("/sys/dev/block/{major}:{minor}")).ok()?;
        Some(link.file_name()?.to_str()?.to_owned())
    }

    /// The kernel writes white space and backslashes in paths as octal numbers.
    pub fn unescape(path: &str) -> String {
        let codes = [
            ("\\040", " "),
            ("\\011", "\t"),
            ("\\012", "\n"),
            ("\\134", "\\"),
        ];
        codes.iter().fold(path.to_owned(), |path, (code, text)| {
            path.replace(code, text)
        })
    }

    /// So many layers can lie between a swap space and its disk.
    pub const DEPTH: u8 = 8;

    /// Whether everything on this device is encrypted, by itself or because all
    /// devices below it are, such as an LVM volume on a LUKS partition.
    pub fn is_encrypted(devices: &Path, name: &str, depth: u8) -> bool {
        // These only check the data.
        const CHECKS: [&str; 3] = ["CRYPT-VERITY", "CRYPT-INTEGRITY", "CRYPT-SUBDEV"];
        // Such a name is not one of a device.
        if name.is_empty() || name.contains('/') {
            return false;
        }
        let device = devices.join(name);
        let kind = read_to_string(device.join("dm/uuid")).unwrap_or_default();
        if kind.starts_with("CRYPT-") && !CHECKS.iter().any(|check| kind.starts_with(check)) {
            return true;
        }
        let Some(depth) = depth.checked_sub(1) else {
            return false;
        };
        let Ok(below) = device.join("slaves").read_dir() else {
            return false;
        };
        let mut below = below.peekable();
        below.peek().is_some()
            && below.all(|entry| {
                let name = entry
                    .ok()
                    .and_then(|entry| entry.file_name().into_string().ok());
                name.is_some_and(|name| is_encrypted(devices, &name, depth))
            })
    }

    /// The swap spaces on a disk, which are devices or files.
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
    use super::swap::{DEPTH, devices, is_encrypted, locked, unescape};

    #[test]
    fn volumes_on_an_encrypted_disk_are_encrypted() {
        let dir = tempfile::tempdir().unwrap();
        let device = |name: &str, kind: &str, below: &[&str]| {
            let path = dir.path().join(name);
            std::fs::create_dir_all(path.join("dm")).unwrap();
            std::fs::write(path.join("dm/uuid"), format!("{kind}\n")).unwrap();
            for name in below {
                std::fs::create_dir_all(path.join("slaves").join(name)).unwrap();
            }
        };
        std::fs::create_dir_all(dir.path().join("sda2/slaves")).unwrap();
        device("dm-0", "CRYPT-LUKS2-0123-root", &["sda2"]);
        device("dm-1", "LVM-abc", &["dm-0"]);
        device("dm-2", "LVM-def", &["dm-0", "sda2"]);
        device("dm-3", "LVM-ghi", &["sda2"]);
        device("dm-4", "CRYPT-VERITY-0123-usr", &["sda2"]);
        device("dm-5", "LVM-loop", &["dm-5"]);
        let encrypted = |name| is_encrypted(dir.path(), name, DEPTH);
        assert!(encrypted("dm-0"));
        assert!(encrypted("dm-1"));
        // A part of them is on an open disk.
        for open in ["dm-2", "dm-3", "dm-4", "dm-5", "sda2", "missing", ""] {
            assert!(!encrypted(open), "{open}");
        }
    }

    #[test]
    fn compressed_memory_is_no_disk() {
        let list = "Filename Type Size Used Priority\n\
                    /dev/zram0 partition 16377340 3240084 5\n\
                    /dev/dm-1 partition 36036724 0 -1\n";
        assert_eq!(devices(list).collect::<Vec<_>>(), ["/dev/dm-1"]);
    }

    #[test]
    fn swap_file_can_have_an_unusual_name() {
        assert_eq!(unescape(r"/my\040swap\134file"), r"/my swap\file");
    }

    #[test]
    fn locked_memory_is_read_from_the_status() {
        assert_eq!(locked("VmPeak:\t  90 kB\nVmLck:\t  8120 kB\n"), 8120);
        assert_eq!(locked("VmLck:\t     0 kB\n"), 0);
        assert_eq!(locked(""), 0);
    }
}
