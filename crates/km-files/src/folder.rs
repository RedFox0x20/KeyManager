//! Folders as one stream, in the format of tar.
//!
//! Archives can come from anyone, so unpacking trusts nothing in them: all
//! files go to a private folder first, and move to their place only when the
//! whole input has been read without an error.

use crate::age::{Audience, Opener, Sealed, encrypt_with};
use crate::error::{Error, at};
use crate::progress::{Progress, copy};
use km_platform::fs::{Existing, TEMPORARY, WriteError, private_temp_dir_in};
use std::ffi::OsString;
use std::fs::{self, File, Metadata};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};
use tar::{Archive, Builder, EntryType, Header, PaxExtensions};

/// Bytes in a header about the whole archive. Git needs 52.
const MAX_GLOBAL_HEADER: u64 = 64 * 1024;
/// Folders within folders, more than any sensible archive has.
const MAX_DEPTH: usize = 200;

/// Something in a folder, with its path relative to the folder.
#[derive(Debug, Clone)]
pub(crate) struct Item {
    pub path: PathBuf,
    pub metadata: Metadata,
}

/// Everything in a folder, sorted, each folder before its contents. Links are
/// not followed.
pub(crate) fn walk(folder: &Path) -> Result<Vec<Item>, Error> {
    fn visit(folder: &Path, inside: &Path, items: &mut Vec<Item>) -> Result<(), Error> {
        let path = folder.join(inside);
        let entries: io::Result<Vec<_>> = fs::read_dir(&path).map_err(at(&path))?.collect();
        let mut entries = entries.map_err(at(&path))?;
        entries.sort_by_key(fs::DirEntry::file_name);
        for entry in entries {
            let path = inside.join(entry.file_name());
            let metadata = entry.metadata().map_err(at(&entry.path()))?;
            let is_dir = metadata.is_dir();
            items.push(Item {
                path: path.clone(),
                metadata,
            });
            if is_dir {
                visit(folder, &path, items)?;
            }
        }
        Ok(())
    }
    let mut items = Vec::new();
    visit(folder, Path::new(""), &mut items)?;
    Ok(items)
}

/// The names in a path that stays below the place where it starts.
pub(crate) fn names(path: &Path) -> Option<Vec<OsString>> {
    let mut names = Vec::new();
    for component in path.components() {
        match component {
            // On Windows a colon would lead to a hidden stream of a file.
            Component::Normal(name) if !(cfg!(windows) && name.to_string_lossy().contains(':')) => {
                names.push(name.to_owned());
            }
            Component::CurDir => {}
            _ => return None,
        }
    }
    (names.len() <= MAX_DEPTH).then_some(names)
}

/// Whether a link stays inside the outermost folder of its path.
///
/// `..` is accepted only at the beginning, where it leaves real folders. After
/// a name it could leave the target of another link.
fn link_stays_inside(link: &[OsString], target: &Path) -> bool {
    // Folders between the link and the outermost one.
    let Some(mut above) = link.len().checked_sub(2) else {
        return false;
    };
    let mut named = false;
    for component in target.components() {
        match component {
            Component::ParentDir if named || above == 0 => return false,
            Component::ParentDir => above -= 1,
            Component::Normal(_) => named = true,
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    named || target.components().next().is_some()
}

const LINK_REASON: &str = "this link leads out of the folder";

fn refuse(path: &Path, reason: &'static str) -> Error {
    // The name may come from a stranger.
    let path = path.to_string_lossy();
    Error::Unsafe {
        path: path.chars().filter(|c| !c.is_control()).collect(),
        reason,
    }
}

#[cfg(unix)]
fn mode(metadata: &Metadata) -> u32 {
    std::os::unix::fs::PermissionsExt::mode(&metadata.permissions()) & 0o777
}

#[cfg(not(unix))]
fn mode(metadata: &Metadata) -> u32 {
    if metadata.is_dir() { 0o755 } else { 0o644 }
}

/// Names and times, but not the owner, who would be a stranger elsewhere.
fn header(kind: EntryType, metadata: &Metadata) -> Header {
    let mut header = Header::new_gnu();
    header.set_entry_type(kind);
    header.set_mode(mode(metadata));
    let modified = metadata.modified().ok();
    let modified = modified.and_then(|time| time.duration_since(UNIX_EPOCH).ok());
    header.set_mtime(modified.map_or(0, |time| time.as_secs()));
    header.set_size(if kind.is_file() { metadata.len() } else { 0 });
    header
}

/// Writes a folder, with everything in it, as an archive.
///
/// # Errors
/// Fails when something cannot be read, or cannot be packed safely: links that
/// lead out of the folder, devices, pipes and sockets.
pub fn pack(folder: &Path, output: impl Write, progress: &Progress) -> Result<(), Error> {
    let full = fs::canonicalize(folder).map_err(at(folder))?;
    let root = fs::metadata(&full).map_err(at(folder))?;
    if !root.is_dir() {
        return Err(refuse(folder, "this is not a folder"));
    }
    let name = PathBuf::from(full.file_name().unwrap_or("folder".as_ref()));
    let items = walk(&full)?;
    progress.expect(
        items
            .iter()
            .filter(|item| item.metadata.is_file())
            .map(|item| item.metadata.len())
            .sum(),
    );
    let mut archive = Builder::new(output);
    archive
        .append_data(&mut header(EntryType::Directory, &root), &name, io::empty())
        .map_err(Error::Output)?;
    for item in &items {
        let (source, path) = (full.join(&item.path), name.join(&item.path));
        let kind = item.metadata.file_type();
        if names(&path).is_none() {
            return Err(refuse(&path, "this name cannot be packed"));
        }
        if kind.is_dir() {
            let mut header = header(EntryType::Directory, &item.metadata);
            archive.append_data(&mut header, &path, io::empty())
        } else if kind.is_file() {
            let file = File::open(&source).map_err(at(&source))?;
            let mut header = header(EntryType::Regular, &item.metadata);
            // A file that grows meanwhile must not spoil the archive.
            let size = item.metadata.len();
            let mut data = progress.reader(file.take(size));
            archive
                .append_data(&mut header, &path, &mut data)
                .map_err(at(&source))?;
            if data.into_inner().limit() > 0 {
                return Err(refuse(&path, "this file changed while it was read"));
            }
            Ok(())
        } else if kind.is_symlink() {
            let target = fs::read_link(&source).map_err(at(&source))?;
            if !names(&path).is_some_and(|path| link_stays_inside(&path, &target)) {
                return Err(refuse(&path, LINK_REASON));
            }
            let mut header = header(EntryType::Symlink, &item.metadata);
            archive.append_link(&mut header, &path, &target)
        } else {
            let reason = "devices, pipes and sockets are not supported";
            return Err(refuse(&path, reason));
        }
        .map_err(Error::Output)?;
    }
    archive
        .into_inner()
        .and_then(|mut output| output.flush())
        .map_err(Error::Output)
}

const SPARSE_REASON: &str = "files that are stored with holes are not supported";

/// Reads a header about the whole archive, as `git archive` writes it to name the
/// commit. Some programs would take names or sizes from there and so see other
/// files than we do.
fn check_global_header(path: &Path, header: impl Read) -> Result<(), Error> {
    let refused = || refuse(path, "a setting for all files is not supported");
    let mut data = Vec::new();
    header
        .take(MAX_GLOBAL_HEADER + 1)
        .read_to_end(&mut data)
        .map_err(Error::Archive)?;
    if u64::try_from(data.len()).map_or(true, |size| size > MAX_GLOBAL_HEADER) {
        return Err(refused());
    }
    for setting in PaxExtensions::new(&data) {
        let key = setting.map_err(Error::Archive)?.key_bytes().to_vec();
        if matches!(&key[..], b"path" | b"linkpath" | b"size" | b"hdrcharset") || is_sparse(&key) {
            return Err(refused());
        }
    }
    Ok(())
}

/// Whether a setting of a file says that its data has a list of holes in front.
fn is_sparse(key: &[u8]) -> bool {
    key.starts_with(b"GNU.sparse.")
}

/// Creates a file that only the owner can read, whatever its final permissions are.
fn create_file(path: &Path) -> io::Result<File> {
    let mut options = File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

/// Files that were unpacked into a private folder.
struct Staging {
    folder: tempfile::TempDir,
    /// Created last, so that nothing can be written through them.
    links: Vec<(PathBuf, PathBuf)>,
}

impl Staging {
    fn add(&mut self, entry: &mut tar::Entry<'_, impl Read>) -> Result<(), Error> {
        let path = entry.path().map_err(Error::Archive)?.into_owned();
        let kind = entry.header().entry_type();
        if kind.is_pax_global_extensions() {
            return check_global_header(&path, entry);
        }
        let names =
            names(&path).ok_or_else(|| refuse(&path, "this name leads out of the folder"))?;
        // A few bytes could claim a file that fills the disk. There is an old and a
        // new way to write this.
        let settings = entry.pax_extensions().map_err(Error::Archive)?;
        let has_holes = settings
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .any(|setting| is_sparse(setting.key_bytes()));
        if has_holes || kind.is_gnu_sparse() {
            return Err(refuse(&path, SPARSE_REASON));
        }
        let Some((_, parents)) = names.split_last() else {
            // The folder itself, as in archives of `tar -c .`
            return if kind.is_dir() {
                Ok(())
            } else {
                Err(refuse(&path, "this file has no name"))
            };
        };
        let target = self.folder.path().join(names.iter().collect::<PathBuf>());
        let parent = self.folder.path().join(parents.iter().collect::<PathBuf>());
        // Only folders and files exist here so far, so this follows no link.
        fs::create_dir_all(&parent).map_err(at(&parent))?;
        let mode = entry.header().mode().unwrap_or(0o600);
        if kind.is_dir() {
            fs::create_dir_all(&target).map_err(at(&target))?;
            restrict(&target, mode | 0o700)
        } else if kind.is_file() || kind.is_contiguous() {
            let mut file = create_file(&target).map_err(|error| {
                if error.kind() == io::ErrorKind::AlreadyExists {
                    refuse(&path, "this name occurs twice")
                } else {
                    at(&target)(error)
                }
            })?;
            let modified = entry.header().mtime().unwrap_or(0);
            copy(entry, &mut file, Error::Archive, Error::Output)?;
            let modified = UNIX_EPOCH.checked_add(Duration::from_secs(modified));
            if let Some(modified) = modified {
                // Not worth failing for, such as for times that the system
                // does not know.
                let _ = file.set_modified(modified);
            }
            restrict(&target, mode | 0o600)
        } else if kind.is_symlink() {
            let to = entry.link_name().map_err(Error::Archive)?;
            let to = to.ok_or_else(|| refuse(&path, "this link has no target"))?;
            if !link_stays_inside(&names, &to) {
                return Err(refuse(&path, LINK_REASON));
            }
            self.links.push((target, to.into_owned()));
            Ok(())
        } else if kind.is_hard_link() {
            Err(refuse(&path, "hard links are not supported"))
        } else {
            Err(refuse(&path, "devices and pipes are not supported"))
        }
    }

    fn create_links(&mut self) -> Result<(), Error> {
        for (path, target) in std::mem::take(&mut self.links) {
            symlink(&target, &path).map_err(at(&path))?;
        }
        Ok(())
    }
}

/// Sets the permissions of the owner as given, and never lets others write.
#[cfg(unix)]
fn restrict(path: &Path, mode: u32) -> Result<(), Error> {
    let permissions = std::os::unix::fs::PermissionsExt::from_mode(mode & 0o755);
    fs::set_permissions(path, permissions).map_err(at(path))
}

#[cfg(not(unix))]
// The caller is the same on all systems, so both versions need this signature. It
// only looks like a failure that cannot happen here.
#[expect(clippy::unnecessary_wraps, reason = "the Unix version can fail")]
fn restrict(_path: &Path, _mode: u32) -> Result<(), Error> {
    Ok(())
}

#[cfg(unix)]
fn symlink(target: &Path, path: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(target, path)
}

#[cfg(not(unix))]
fn symlink(_target: &Path, _path: &Path) -> io::Result<()> {
    Err(io::Error::other("links are not supported on this system"))
}

/// Moves files to their place, or only checks whether that is possible.
///
/// Folders that exist are kept, with everything in them that is not replaced.
fn place(from: &Path, to: &Path, existing: Existing, act: bool) -> Result<(), Error> {
    let new = fs::symlink_metadata(from).map_err(at(from))?;
    let old = match fs::symlink_metadata(to) {
        Ok(old) => old,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return if act {
                fs::rename(from, to).map_err(at(to))
            } else {
                Ok(())
            };
        }
        Err(error) => return Err(at(to)(error)),
    };
    if existing == Existing::Keep {
        return Err(WriteError::Exists(to.to_owned()).into());
    }
    match (new.is_dir(), old.is_dir()) {
        (true, true) => {
            for entry in fs::read_dir(from).map_err(at(from))? {
                let name = entry.map_err(at(from))?.file_name();
                place(&from.join(&name), &to.join(&name), existing, act)?;
            }
            Ok(())
        }
        (false, false) if act => fs::rename(from, to).map_err(at(to)),
        (false, false) => Ok(()),
        _ => Err(refuse(
            to,
            "a file cannot replace a folder, or a folder a file",
        )),
    }
}

/// Unpacks an archive into the folder `target`, which must exist. Returns what
/// was created directly in it.
///
/// `input` must fail when it turns out not to be genuine. It is read to the
/// end before anything appears in `target`. With [`Existing::Replace`], files
/// that exist are replaced, and other files in the same folders stay.
///
/// # Errors
/// Fails when the input fails, when the archive contains anything that would
/// not stay in `target` or is neither file, folder nor link, or when something
/// exists already.
pub fn unpack(input: impl Read, target: &Path, existing: Existing) -> Result<Vec<PathBuf>, Error> {
    let folder = private_temp_dir_in(target, TEMPORARY).map_err(at(target))?;
    let mut staging = Staging {
        folder,
        links: Vec::new(),
    };
    let mut archive = Archive::new(input);
    for entry in archive.entries().map_err(Error::Archive)? {
        staging.add(&mut entry.map_err(Error::Archive)?)?;
    }
    // Until its end, nobody knows whether the input is genuine.
    let mut rest = archive.into_inner();
    copy(&mut rest, &mut io::sink(), Error::Archive, Error::Output)?;
    staging.create_links()?;

    let root = staging.folder.path();
    let entries: io::Result<Vec<_>> = fs::read_dir(root)
        .map_err(at(root))?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect();
    let mut names = entries.map_err(at(root))?;
    names.sort_unstable();
    if names.is_empty() {
        let empty = io::Error::new(io::ErrorKind::InvalidData, "it is empty");
        return Err(Error::Archive(empty));
    }
    for act in [false, true] {
        for name in &names {
            place(&root.join(name), &target.join(name), existing, act)?;
        }
    }
    Ok(names.iter().map(|name| target.join(name)).collect())
}

/// Packs and encrypts a folder. The output must be discarded when this fails.
///
/// # Errors
/// See [`pack`] and [`encrypt_with`].
pub fn encrypt(
    folder: &Path,
    audience: &Audience,
    armor: bool,
    output: impl Write,
    progress: &Progress,
) -> Result<(), Error> {
    encrypt_with(audience, armor, output, |writer| {
        pack(folder, writer, progress)
    })
}

/// Remembers whether reading failed, since the archive hides the reason.
struct Watched<'a, R> {
    inner: R,
    failed: &'a mut bool,
}

impl<R: Read> Read for Watched<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let result = self.inner.read(buffer);
        *self.failed |= result
            .as_ref()
            .is_err_and(|error| error.kind() != io::ErrorKind::Interrupted);
        result
    }
}

/// Decrypts and unpacks a folder. See [`unpack`].
///
/// # Errors
/// Fails when `opener` does not open the file, when any part of it was changed
/// or is missing, and for the same reasons as [`unpack`].
pub fn decrypt(
    sealed: Sealed<impl Read>,
    opener: &Opener,
    target: &Path,
    existing: Existing,
) -> Result<Vec<PathBuf>, Error> {
    let mut failed = false;
    let input = Watched {
        inner: sealed.contents(opener)?,
        failed: &mut failed,
    };
    let result = unpack(input, target, existing);
    if failed { Err(Error::Damaged) } else { result }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::age::{Algorithm, Identity};

    /// A folder with files of different kinds.
    fn sample(dir: &Path) -> PathBuf {
        let folder = dir.join("photos");
        fs::create_dir_all(folder.join("sub/empty")).unwrap();
        fs::write(folder.join("a.txt"), "hello").unwrap();
        fs::write(folder.join("sub").join("n".repeat(150)), vec![1; 100_000]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            fs::set_permissions(folder.join("a.txt"), PermissionsExt::from_mode(0o750)).unwrap();
            symlink("../a.txt", folder.join("sub/link")).unwrap();
        }
        folder
    }

    fn packed(folder: &Path) -> Vec<u8> {
        let mut archive = Vec::new();
        pack(folder, &mut archive, &Progress::default()).unwrap();
        archive
    }

    fn is_empty(folder: &Path) -> bool {
        fs::read_dir(folder).unwrap().next().is_none()
    }

    /// An archive with one hostile entry, after a harmless one.
    fn hostile(name: &str, kind: EntryType, link: &str) -> Vec<u8> {
        let mut archive = Builder::new(Vec::new());
        let mut add = |name: &str, kind, link: &str, data: &[u8]| {
            let mut header = Header::new_gnu();
            // Written directly, because the library refuses such names.
            header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
            header.as_old_mut().linkname[..link.len()].copy_from_slice(link.as_bytes());
            header.set_entry_type(kind);
            header.set_mode(0o4777);
            header.set_size(data.len() as u64);
            header.set_cksum();
            archive.append(&header, data).unwrap();
        };
        add("photos/fine", EntryType::Regular, "", b"fine");
        let data: &[u8] = if kind.is_file() { b"evil" } else { b"" };
        add(name, kind, link, data);
        archive.into_inner().unwrap()
    }

    #[test]
    fn folder_returns_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let folder = sample(dir.path());
        let target = dir.path().join("target");
        fs::create_dir(&target).unwrap();
        let created = unpack(&packed(&folder)[..], &target, Existing::Keep).unwrap();
        assert_eq!(created, [target.join("photos")]);
        let (old, new) = (walk(&folder).unwrap(), walk(&created[0]).unwrap());
        assert_eq!(old.len(), new.len());
        for (old, new) in old.iter().zip(&new) {
            assert_eq!(old.path, new.path);
            assert_eq!(old.metadata.file_type(), new.metadata.file_type());
            if old.metadata.is_file() {
                assert_eq!(mode(&old.metadata) & 0o755, mode(&new.metadata));
                assert_eq!(
                    fs::read(folder.join(&old.path)).unwrap(),
                    fs::read(created[0].join(&new.path)).unwrap()
                );
            }
        }
        #[cfg(unix)]
        assert_eq!(fs::read(created[0].join("sub/link")).unwrap(), b"hello");
    }

    #[test]
    fn hostile_archives_leave_nothing_behind() {
        use EntryType::{Block, Char, Directory, Fifo, Link, Regular, Symlink};
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("target");
        fs::create_dir(&target).unwrap();
        let absolute = outside.path().join("evil").display().to_string();
        for (name, kind, link) in [
            ("../evil", Regular, ""),
            ("photos/../../evil", Regular, ""),
            ("photos/../evil", Regular, ""),
            (&absolute, Regular, ""),
            ("../evil", Directory, ""),
            ("photos/fine", Regular, ""),
            ("photos/fine/x", Regular, ""),
            ("photos/x", Symlink, "/etc/passwd"),
            ("photos/x", Symlink, "../evil"),
            ("photos/sub/x", Symlink, "../../evil"),
            ("photos/sub/x", Symlink, "y/../../../evil"),
            ("photos/sub/x", Symlink, ""),
            ("x", Symlink, "photos"),
            ("photos/x", Link, "photos/fine"),
            ("photos/x", Link, "/etc/passwd"),
            ("photos/x", Char, ""),
            ("photos/x", Block, ""),
            ("photos/x", Fifo, ""),
        ] {
            let archive = hostile(name, kind, link);
            let result = unpack(&archive[..], &target, Existing::Replace);
            assert!(result.is_err(), "{name} {kind:?} {link}: {result:?}");
            assert!(is_empty(&target), "{name} {kind:?} {link}");
            assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 1, "{name}");
        }
    }

    /// An archive with one file that has these settings in front, of this kind.
    fn with_settings(kind: EntryType, settings: &[(&str, &str)]) -> Vec<u8> {
        let mut records = Vec::new();
        for (key, value) in settings {
            let rest = format!(" {key}={value}\n");
            let mut length = rest.len();
            while length != rest.len() + length.to_string().len() {
                length = rest.len() + length.to_string().len();
            }
            records.extend_from_slice(format!("{length}{rest}").as_bytes());
        }
        let mut archive = Builder::new(Vec::new());
        for (name, kind, data) in [
            ("settings", kind, &records[..]),
            ("photos/file", EntryType::Regular, b"data"),
        ] {
            let mut header = Header::new_ustar();
            header.set_path(name).unwrap();
            header.set_entry_type(kind);
            header.set_mode(0o600);
            header.set_size(data.len() as u64);
            header.set_cksum();
            archive.append(&header, data).unwrap();
        }
        archive.into_inner().unwrap()
    }

    #[test]
    fn files_with_holes_are_refused_without_creating_them() {
        let target = tempfile::tempdir().unwrap();
        // The old way: a header that claims 2 GiB, with nothing behind it.
        let mut header = Header::new_gnu();
        header.set_path("photos/huge").unwrap();
        header.set_entry_type(EntryType::GNUSparse);
        header.set_mode(0o600);
        header.set_size(0);
        let gnu = header.as_gnu_mut().unwrap();
        gnu.sparse[0].offset.copy_from_slice(b"20000000000\0");
        gnu.sparse[0].numbytes.copy_from_slice(b"00000000000\0");
        gnu.realsize.copy_from_slice(b"20000000000\0");
        header.set_cksum();
        let mut archive = Builder::new(Vec::new());
        archive.append(&header, io::empty()).unwrap();
        let old = archive.into_inner().unwrap();
        // The new way, where a program that knows nothing of it writes the list of
        // holes into the file.
        let new = with_settings(
            EntryType::XHeader,
            &[("GNU.sparse.major", "1"), ("GNU.sparse.realsize", "9999")],
        );
        for archive in [old, new] {
            let start = std::time::Instant::now();
            let error = unpack(&archive[..], target.path(), Existing::Keep).unwrap_err();
            assert!(error.to_string().contains("holes"), "{error}");
            assert!(is_empty(target.path()));
            assert!(start.elapsed() < Duration::from_secs(5));
        }
    }

    #[test]
    fn header_about_the_whole_archive_must_not_change_files() {
        let target = tempfile::tempdir().unwrap();
        let global = |settings: &[_]| with_settings(EntryType::XGlobalHeader, settings);
        let long = "x".repeat(70_000);
        for (setting, value) in [
            ("path", "photos/other"),
            ("linkpath", "/etc/passwd"),
            ("size", "0"),
            ("GNU.sparse.major", "1"),
            ("comment", &long),
        ] {
            let archive = global(&[("comment", "harmless"), (setting, value)]);
            let result = unpack(&archive[..], target.path(), Existing::Keep);
            assert!(result.is_err(), "{setting}");
            assert!(is_empty(target.path()), "{setting}");
        }
        let archive = global(&[("comment", "0123456789012345678901234567890123456789")]);
        unpack(&archive[..], target.path(), Existing::Keep).unwrap();
        assert_eq!(
            fs::read(target.path().join("photos/file")).unwrap(),
            b"data"
        );
        assert!(!target.path().join("settings").exists());
    }

    /// Others may be able to open the folder that the user chose.
    #[cfg(unix)]
    #[test]
    fn nobody_else_can_look_at_files_while_they_are_unpacked() {
        use std::os::unix::fs::PermissionsExt;
        /// Looks at what exists so far whenever more of the archive is read.
        struct Watcher<'a> {
            archive: &'a [u8],
            target: &'a Path,
            seen: usize,
        }
        impl Read for Watcher<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                for item in walk(self.target).unwrap() {
                    let mode = item.metadata.permissions().mode();
                    let is_growing = item.path.ends_with("open") && item.metadata.len() < 300_000;
                    if item.path.components().count() == 1 || is_growing {
                        assert_eq!(mode & 0o077, 0, "{}", item.path.display());
                        self.seen += 1;
                    }
                }
                let size = buffer.len().min(1000);
                self.archive.read(&mut buffer[..size])
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("photos");
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("open"), vec![1; 300_000]).unwrap();
        fs::set_permissions(folder.join("open"), PermissionsExt::from_mode(0o755)).unwrap();
        let archive = packed(&folder);
        let target = tempfile::tempdir().unwrap();
        fs::set_permissions(target.path(), PermissionsExt::from_mode(0o755)).unwrap();
        let mut input = Watcher {
            archive: &archive,
            target: target.path(),
            seen: 0,
        };
        unpack(&mut input, target.path(), Existing::Keep).unwrap();
        assert!(input.seen > 100, "{}", input.seen);
        assert_eq!(
            mode(&fs::metadata(target.path().join("photos/open")).unwrap()),
            0o755
        );
    }

    #[cfg(unix)]
    #[test]
    fn nothing_is_written_through_a_link() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let (outside, target) = (dir.path().join("outside"), dir.path().join("target"));
        fs::create_dir(&outside).unwrap();
        fs::create_dir(&target).unwrap();
        // A link in the archive, and then a file below it.
        let mut archive = Builder::new(Vec::new());
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Symlink);
        header.set_size(0);
        archive
            .append_link(&mut header, "photos/a/link", "../b")
            .unwrap();
        let mut header = Header::new_gnu();
        header.set_size(0);
        archive
            .append_data(&mut header, "photos/a/link/x", io::empty())
            .unwrap();
        let archive = archive.into_inner().unwrap();
        assert!(unpack(&archive[..], &target, Existing::Keep).is_err());
        assert!(is_empty(&target));
        // A link that is in the way already.
        symlink(&outside, target.join("photos")).unwrap();
        let archive = hostile("photos/other", EntryType::Regular, "");
        assert!(unpack(&archive[..], &target, Existing::Replace).is_err());
        assert!(is_empty(&outside));
    }

    #[cfg(unix)]
    #[test]
    fn special_permissions_are_dropped() {
        let target = tempfile::tempdir().unwrap();
        let archive = hostile("photos/x", EntryType::Regular, "");
        unpack(&archive[..], target.path(), Existing::Keep).unwrap();
        let permissions = fs::metadata(target.path().join("photos/x")).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::mode(&permissions.permissions());
        assert_eq!(mode & 0o7777, 0o755);
    }

    #[test]
    fn existing_files_are_replaced_only_on_request() {
        let dir = tempfile::tempdir().unwrap();
        let folder = sample(dir.path());
        let archive = packed(&folder);
        fs::write(folder.join("a.txt"), "newer").unwrap();
        fs::write(folder.join("mine"), "mine").unwrap();
        let error = unpack(&archive[..], dir.path(), Existing::Keep).unwrap_err();
        assert!(matches!(error, Error::Write(WriteError::Exists(_))));
        assert_eq!(fs::read(folder.join("a.txt")).unwrap(), b"newer");
        unpack(&archive[..], dir.path(), Existing::Replace).unwrap();
        assert_eq!(fs::read(folder.join("a.txt")).unwrap(), b"hello");
        assert_eq!(fs::read(folder.join("mine")).unwrap(), b"mine");
        // Checked before the first file moves.
        fs::write(folder.join("a.txt"), "newer").unwrap();
        fs::remove_dir_all(folder.join("sub")).unwrap();
        fs::write(folder.join("sub"), "a file").unwrap();
        assert!(unpack(&archive[..], dir.path(), Existing::Replace).is_err());
        assert_eq!(fs::read(folder.join("a.txt")).unwrap(), b"newer");
    }

    #[cfg(unix)]
    #[test]
    fn links_out_of_the_folder_and_sockets_are_not_packed() {
        use std::os::unix::fs::symlink;
        for target in ["/etc/passwd", "../other", "sub/../../other"] {
            let dir = tempfile::tempdir().unwrap();
            let folder = sample(dir.path());
            symlink(target, folder.join("bad")).unwrap();
            let error = pack(&folder, io::sink(), &Progress::default()).unwrap_err();
            assert!(error.to_string().contains("photos/bad"), "{error}");
        }
        let dir = tempfile::tempdir().unwrap();
        let folder = sample(dir.path());
        let _socket = std::os::unix::net::UnixListener::bind(folder.join("socket")).unwrap();
        assert!(pack(&folder, io::sink(), &Progress::default()).is_err());
    }

    #[test]
    fn damaged_file_unpacks_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let folder = sample(dir.path());
        let target = dir.path().join("target");
        fs::create_dir(&target).unwrap();
        let key = Identity::generate(Algorithm::default());
        let audience = Audience::Recipients(vec![key.recipient()]);
        let opener = Opener::Identity(key);
        let mut file = Vec::new();
        encrypt(&folder, &audience, false, &mut file, &Progress::default()).unwrap();
        let open = |file: &[u8]| {
            let sealed = Sealed::read(file)?;
            decrypt(sealed, &opener, &target, Existing::Keep)
        };
        // The last bytes come after the end of the archive.
        for place in [file.len() - 1, file.len() / 2, 2500] {
            let mut changed = file.clone();
            changed[place] ^= 1;
            let error = open(&changed).unwrap_err();
            assert!(matches!(error, Error::Damaged), "{place}: {error}");
            assert!(is_empty(&target));
        }
        assert!(matches!(open(&file[..70_000]), Err(Error::Damaged)));
        assert!(is_empty(&target));
        open(&file).unwrap();
        assert_eq!(fs::read(target.join("photos/a.txt")).unwrap(), b"hello");
    }
}
