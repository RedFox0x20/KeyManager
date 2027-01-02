//! Archives from strangers, tried with random entries: nothing may leave the folder.
#![cfg(unix)]
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed step should fail the test")]

use km_files::folder::unpack;
use km_platform::fs::Existing;
use proptest::collection::vec;
use proptest::prelude::*;
use std::fs;
use std::path::Path;
use tar::{Builder, EntryType, Header};

#[derive(Debug, Clone)]
struct Entry {
    kind: EntryType,
    path: String,
    link: String,
}

/// Paths from few names, so that entries often meet.
fn path() -> impl Strategy<Value = String> {
    let name = prop_oneof![
        4 => Just("a"), 4 => Just("b"), 2 => Just("c"), 2 => Just(".."), 1 => Just("."), 1 => Just("")
    ];
    vec(name, 1..5).prop_map(|names| names.join("/"))
}

fn entries() -> impl Strategy<Value = Vec<Entry>> {
    let kind = prop_oneof![
        4 => Just(EntryType::Regular),
        2 => Just(EntryType::Directory),
        4 => Just(EntryType::Symlink),
        1 => Just(EntryType::Link),
        1 => Just(EntryType::Fifo),
    ];
    let entry = (kind, path(), path()).prop_map(|(kind, path, link)| Entry { kind, path, link });
    vec(entry, 1..6)
}

/// Like [`entries`], but without what is always refused.
fn harmless_entries() -> impl Strategy<Value = Vec<Entry>> {
    let kind = prop_oneof![
        Just(EntryType::Regular),
        Just(EntryType::Directory),
        Just(EntryType::Symlink)
    ];
    let path = || vec("[abc]", 1..4).prop_map(|names| names.join("/"));
    let link = (0_usize..3, path()).prop_map(|(up, path)| "../".repeat(up) + &path);
    let entry = (kind, path(), link).prop_map(|(kind, path, link)| Entry { kind, path, link });
    vec(entry, 1..6)
}

fn archive(entries: &[Entry]) -> Vec<u8> {
    let mut archive = Builder::new(Vec::new());
    for entry in entries {
        let data: &[u8] = if entry.kind.is_file() { b"new" } else { b"" };
        let mut header = Header::new_gnu();
        // Written directly, because the library refuses such names.
        let old = header.as_old_mut();
        old.name[..entry.path.len()].copy_from_slice(entry.path.as_bytes());
        if entry.kind.is_symlink() || entry.kind.is_hard_link() {
            old.linkname[..entry.link.len()].copy_from_slice(entry.link.as_bytes());
        }
        header.set_entry_type(entry.kind);
        header.set_mode(0o6777);
        header.set_size(data.len() as u64);
        header.set_cksum();
        archive.append(&header, data).unwrap();
    }
    archive.into_inner().unwrap()
}

/// Checks that everything below stays inside of `root`, also through links.
fn check(folder: &Path, root: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    for entry in fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        let metadata = path.symlink_metadata().unwrap();
        if metadata.is_symlink() {
            // A link may lead nowhere, or in a circle.
            if let Ok(target) = path.canonicalize() {
                assert!(
                    target.starts_with(root),
                    "{} leaves the folder",
                    path.display()
                );
            }
            continue;
        }
        let mode = metadata.permissions().mode();
        assert_eq!(mode & 0o7022, 0, "{} has the mode {mode:o}", path.display());
        if metadata.is_dir() {
            check(&path, root);
        }
    }
}

/// Unpacks archives into one folder, one after the other.
fn try_archives(archives: &[Vec<u8>]) {
    let outside = tempfile::tempdir().unwrap();
    let outside = outside.path().canonicalize().unwrap();
    for name in ["a", "b", "c"] {
        fs::write(outside.join(name), "old").unwrap();
    }
    let target = outside.join("target");
    fs::create_dir(&target).unwrap();
    for archive in archives {
        let before = fs::read_dir(&target).unwrap().count();
        let result = unpack(&archive[..], &target, Existing::Replace);
        check(&target, &target);
        let after = fs::read_dir(&target).unwrap().count();
        assert!(result.is_ok() || before == after, "a part was unpacked");
    }
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 4);
    for name in ["a", "b", "c"] {
        assert_eq!(fs::read(outside.join(name)).unwrap(), b"old");
    }
}

proptest! {
    #[test]
    fn nothing_leaves_the_folder(first in entries(), second in entries()) {
        try_archives(&[archive(&first), archive(&second)]);
    }

    #[test]
    fn nothing_leaves_the_folder_through_links(
        first in harmless_entries(),
        second in harmless_entries(),
    ) {
        try_archives(&[archive(&first), archive(&second)]);
    }

    #[test]
    fn damaged_archive_does_no_harm(
        entries in harmless_entries(),
        changes in vec((any::<prop::sample::Index>(), any::<u8>()), 1..4),
        cut in any::<prop::sample::Index>(),
    ) {
        let mut archive = archive(&entries);
        for (position, new) in changes {
            let position = position.index(archive.len());
            archive[position] = new;
        }
        let part = archive[..cut.index(archive.len())].to_vec();
        try_archives(&[archive, part]);
    }
}
