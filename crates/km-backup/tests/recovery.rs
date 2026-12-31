//! A backup must be complete, private, and readable without our own code.
#![cfg(unix)]
// Clippy allows this by itself only in test functions and modules, and this
// whole file is for tests. A panic there is a failed test and harms nothing.
#![expect(clippy::unwrap_used, reason = "a failed step should fail the test")]

use km_backup::archive::{Backup, BackupError, Places, State, create};
use km_platform::fs::Existing;
use km_platform::paths::Paths;
use km_testkit::{Sandbox, have_tools};
use secrecy::SecretString;
use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

/// Files and folders below a folder, with permissions and contents.
fn tree(root: &Path) -> BTreeMap<String, (u32, Option<Vec<u8>>)> {
    fn visit(root: &Path, path: &Path, found: &mut BTreeMap<String, (u32, Option<Vec<u8>>)>) {
        for entry in fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            let metadata = path.symlink_metadata().unwrap();
            let name = path.strip_prefix(root).unwrap().display().to_string();
            let mode = metadata.permissions().mode() & 0o777;
            if metadata.is_dir() {
                found.insert(name, (mode, None));
                visit(root, &path, found);
            } else {
                found.insert(name, (mode, Some(fs::read(&path).unwrap())));
            }
        }
    }
    let mut found = BTreeMap::new();
    visit(root, root, &mut found);
    found
}

fn write(home: &Path, name: &str, contents: &[u8], mode: u32) {
    let path = home.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, contents).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
}

/// A home with files as other parts of the application make them.
fn fill(home: &Path) {
    let long = format!("data/future/{}/{}", "a".repeat(120), "b".repeat(130));
    let large: Vec<u8> = (0..300_000_u32).map(|i| (i * 7 % 251) as u8).collect();
    for (name, contents, mode) in [
        ("ssh/id_a", &b"private"[..], 0o600),
        ("ssh/id_a.pub", b"public", 0o644),
        ("ssh/config", b"Host a\n", 0o600),
        ("config/settings.toml", b"[appearance]\n", 0o600),
        ("data/openpgp/A.key.asc", b"key", 0o600),
        ("data/openpgp/revocation/A.asc", b"", 0o400),
        ("data/certificates/ca \u{e9}/key.pem", b"pem", 0o600),
        (&long, &large, 0o600),
    ] {
        write(home, name, contents, mode);
    }
    for (folder, mode) in [("ssh", 0o700), ("data", 0o700), ("data/openpgp", 0o500)] {
        fs::set_permissions(home.join(folder), Permissions::from_mode(mode)).unwrap();
    }
}

fn password() -> SecretString {
    SecretString::from("correct horse")
}

fn places(home: &Path) -> Places {
    Places::of(&Paths::below(home))
}

#[test]
fn everything_returns_in_another_home_with_its_permissions() {
    let sandbox = Sandbox::new();
    let (old, new) = (sandbox.path().join("old"), sandbox.path().join("new"));
    fill(&old);
    let expected = tree(&old);
    // None of these belong into a backup.
    let _socket = std::os::unix::net::UnixListener::bind(old.join("ssh/socket")).unwrap();
    write(&old, "ssh/.keymanager-abc", b"half", 0o600);
    write(&old, "run/agent", b"", 0o600);
    symlink("/no/such/file", old.join("ssh/nowhere")).unwrap();

    let file = sandbox.path().join("backup");
    let created = create(&places(&old), &password(), &file, Existing::Keep).unwrap();
    assert_eq!(created.files, 8);
    assert_eq!(created.skipped.len(), 1, "{:?}", created.skipped);
    assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);

    let backup = Backup::open(&file, &password()).unwrap();
    let restored = backup.restore(&places(&new), &[], Existing::Keep).unwrap();
    assert_eq!(restored.written.len(), 8);
    assert_eq!(tree(&new), expected);
    let comparison = backup.compare(&places(&new)).unwrap();
    assert!(comparison.files.iter().all(|(_, s)| *s == State::Same));
    assert_eq!(comparison.not_in_backup, [] as [String; 0]);
}

#[test]
fn linked_file_is_stored_with_its_contents() {
    let sandbox = Sandbox::new();
    let home = sandbox.path().join("home");
    write(&home, "ssh/id", b"key", 0o600);
    write(sandbox.path(), "store/config", b"Host linked\n", 0o444);
    symlink(sandbox.path().join("store/config"), home.join("ssh/config")).unwrap();
    symlink(sandbox.path().join("store"), home.join("ssh/more")).unwrap();
    let file = sandbox.path().join("backup");
    let created = create(&places(&home), &password(), &file, Existing::Keep).unwrap();
    assert!(created.skipped[0].path.ends_with("ssh/more"));
    let backup = Backup::open(&file, &password()).unwrap();
    let target = sandbox.path().join("target");
    backup
        .restore(&Places::below(&target), &[], Existing::Keep)
        .unwrap();
    let config = target.join("ssh/config");
    assert!(config.symlink_metadata().unwrap().is_file());
    assert_eq!(fs::read(config).unwrap(), b"Host linked\n");
}

/// A backup of a home with settings, and what `home-manager` or a user with
/// linked files has instead: a folder `store` behind the links.
fn linked_home(sandbox: &Sandbox, store_mode: u32) -> (Backup, std::path::PathBuf) {
    let old = sandbox.path().join("old");
    fill(&old);
    let file = sandbox.path().join("backup");
    create(&places(&old), &password(), &file, Existing::Keep).unwrap();
    let home = sandbox.path().join("home");
    let store = sandbox.path().join("store");
    write(&store, "settings", b"managed", 0o444);
    fs::create_dir_all(home.join("config")).unwrap();
    symlink(store.join("settings"), home.join("config/settings.toml")).unwrap();
    fs::set_permissions(&store, Permissions::from_mode(store_mode)).unwrap();
    (Backup::open(&file, &password()).unwrap(), home)
}

#[test]
fn link_to_a_file_that_cannot_be_written_is_skipped() {
    for existing in [Existing::Keep, Existing::Replace] {
        let sandbox = Sandbox::new();
        let (backup, home) = linked_home(&sandbox, 0o555);
        let restored = backup.restore(&places(&home), &[], existing).unwrap();
        let link = home.join("config/settings.toml");
        assert_eq!(restored.skipped.len(), 1, "{:?}", restored.skipped);
        assert_eq!(restored.skipped[0].path, link);
        assert_eq!(fs::read(&link).unwrap(), b"managed");
        // What comes after the settings was restored too.
        assert_eq!(restored.written.len(), 7);
        assert!(home.join("data/openpgp/A.key.asc").exists());
        // Lets the sandbox be deleted.
        let store = sandbox.path().join("store");
        fs::set_permissions(store, Permissions::from_mode(0o755)).unwrap();
    }
}

#[test]
fn link_to_a_file_in_a_writable_folder_is_followed() {
    let sandbox = Sandbox::new();
    let (backup, home) = linked_home(&sandbox, 0o755);
    // Without permission to replace, it is a conflict and nothing is written.
    let error = backup.restore(&places(&home), &[], Existing::Keep);
    assert!(
        matches!(&error, Err(BackupError::Exists(files)) if files == &["config/settings.toml"])
    );
    assert!(!home.join("ssh").exists());
    let restored = backup.restore(&places(&home), &[], Existing::Replace);
    let restored = restored.unwrap();
    assert!(restored.skipped.is_empty(), "{:?}", restored.skipped);
    let link = home.join("config/settings.toml");
    assert!(link.symlink_metadata().unwrap().is_symlink());
    let changed = fs::read(sandbox.path().join("store/settings")).unwrap();
    assert_eq!(changed, b"[appearance]\n");
    // Trying leaves no temporary file behind.
    let store = fs::read_dir(sandbox.path().join("store")).unwrap();
    assert_eq!(store.count(), 1);
}

#[test]
fn public_half_stays_when_its_secret_half_is_skipped() {
    let sandbox = Sandbox::new();
    let (backup, home) = linked_home(&sandbox, 0o755);
    write(&home, "ssh/id_a.pub", b"other public", 0o644);
    let store = sandbox.path().join("store");
    write(&store, "id", b"other private", 0o400);
    symlink(store.join("id"), home.join("ssh/id_a")).unwrap();
    fs::set_permissions(&store, Permissions::from_mode(0o555)).unwrap();
    let restored = backup.restore(&places(&home), &[], Existing::Replace);
    let restored = restored.unwrap();
    fs::set_permissions(&store, Permissions::from_mode(0o755)).unwrap();
    assert_eq!(restored.kept, ["ssh/id_a.pub"]);
    assert_eq!(
        fs::read(home.join("ssh/id_a.pub")).unwrap(),
        b"other public"
    );
}

#[test]
fn provided_settings_are_not_in_a_backup() {
    let sandbox = Sandbox::new();
    let home = sandbox.path().join("home");
    fill(&home);
    write(&home, "config/defaults.toml", b"provided", 0o444);
    let file = sandbox.path().join("backup");
    let created = create(&places(&home), &password(), &file, Existing::Keep).unwrap();
    assert_eq!((created.files, created.skipped.len()), (8, 0));
    let backup = Backup::open(&file, &password()).unwrap();
    let comparison = backup.compare(&places(&home)).unwrap();
    assert_eq!(comparison.not_in_backup, [] as [String; 0]);
}

#[test]
fn sequoia_and_tar_open_a_backup() {
    if !have_tools(&["sq", "tar"]) {
        return;
    }
    let sandbox = Sandbox::new();
    let home = sandbox.path().join("home");
    fill(&home);
    let file = sandbox.path().join("backup.tar.pgp");
    create(&places(&home), &password(), &file, Existing::Keep).unwrap();
    sandbox.write("password", "correct horse");
    let args = "decrypt --password-file password --output backup.tar backup.tar.pgp";
    let args: Vec<_> = args.split(' ').collect();
    sandbox.run_ok("sq", &args, b"");
    fs::create_dir(sandbox.path().join("out")).unwrap();
    let args = ["--extract", "--preserve-permissions", "-f", "backup.tar"];
    sandbox.run_ok("tar", &[&args[..], &["-C", "out"]].concat(), b"");
    let mut found = tree(&sandbox.path().join("out"));
    assert!(found.remove("README.txt").is_some());
    let (_, manifest) = found.remove("manifest.json").unwrap();
    assert_eq!(found, tree(&home));

    // The hashes in the manifest are what `sha256sum` prints.
    let manifest: serde_json::Value = serde_json::from_slice(&manifest.unwrap()).unwrap();
    let sums: String = manifest["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| {
            Some(format!(
                "{}  out/{}\n",
                e["sha256"].as_str()?,
                e["path"].as_str()?
            ))
        })
        .collect();
    assert_eq!(sums.lines().count(), 8);
    if have_tools(&["sha256sum"]) {
        sandbox.run_ok("sha256sum", &["--check", "-"], sums.as_bytes());
    }
}

#[test]
fn changed_backup_and_other_files_are_refused() {
    let sandbox = Sandbox::new();
    let home = sandbox.path().join("home");
    fill(&home);
    let file = sandbox.path().join("backup");
    create(&places(&home), &password(), &file, Existing::Keep).unwrap();
    let error = create(&places(&home), &password(), &file, Existing::Keep).unwrap_err();
    assert!(matches!(error, BackupError::Write(_)), "{error}");
    let open = |data: &[u8]| {
        let path = sandbox.write("changed", data);
        Backup::open(&path, &password()).err().unwrap()
    };
    let good = fs::read(&file).unwrap();
    for position in [good.len() / 3, good.len() - 100, good.len() - 1] {
        let mut data = good.clone();
        data[position] ^= 1;
        let error = open(&data);
        assert!(matches!(error, BackupError::Damaged(_)), "{error}");
    }
    let error = open(&good[..good.len() / 2]);
    assert!(matches!(error, BackupError::Damaged(_)), "{error}");
    let error = open(b"something else");
    assert!(matches!(error, BackupError::NotABackup(_)), "{error}");
    let wrong = Backup::open(&file, &SecretString::from("wrong"));
    assert!(matches!(wrong, Err(BackupError::WrongPassphrase)));
}

#[test]
fn empty_home_is_not_backed_up() {
    let sandbox = Sandbox::new();
    let home = sandbox.path().join("home");
    let file = sandbox.path().join("backup");
    let error = create(&places(&home), &password(), &file, Existing::Keep).unwrap_err();
    assert!(matches!(error, BackupError::Empty), "{error}");
    assert!(!file.exists());
}

/// A filled home, and a backup of it.
fn saved(sandbox: &Path) -> (Backup, Places) {
    let home = sandbox.join("home");
    fill(&home);
    // Closed folders have a test of their own.
    fs::set_permissions(home.join("data/openpgp"), Permissions::from_mode(0o700)).unwrap();
    let file = sandbox.join("backup");
    create(&places(&home), &password(), &file, Existing::Keep).unwrap();
    let backup = Backup::open(&file, &password()).unwrap();
    (backup, places(&home))
}

/// Replaces some files, so that restoring has something to do everywhere.
fn change(home: &Path) {
    for (name, contents) in [
        ("ssh/id_a", "changed"),
        ("ssh/config", "Host changed\n"),
        ("data/certificates/ca \u{e9}/key.pem", "changed"),
    ] {
        write(home, name, contents.as_bytes(), 0o600);
    }
    fs::remove_file(home.join("ssh/id_a.pub")).unwrap();
    fs::remove_dir_all(home.join("config")).unwrap();
}

#[test]
fn failed_restore_changes_nothing() {
    let sandbox = Sandbox::new();
    let (backup, places) = saved(sandbox.path());
    let home = sandbox.path().join("home");
    change(&home);
    // The last folder of all, so everything else is written before.
    let closed = home.join("data/certificates/ca \u{e9}");
    fs::set_permissions(&closed, Permissions::from_mode(0o500)).unwrap();
    let before = tree(&home);
    let error = backup.restore(&places, &[], Existing::Replace).unwrap_err();
    assert!(matches!(error, BackupError::Restore(_)), "{error}");
    assert!(error.to_string().contains("nothing was changed"), "{error}");
    assert_eq!(tree(&home), before);
    fs::set_permissions(&closed, Permissions::from_mode(0o700)).unwrap();
    backup.restore(&places, &[], Existing::Replace).unwrap();
    let states = backup.compare(&places).unwrap().files;
    assert!(states.iter().all(|(_, state)| *state == State::Same));
}

#[test]
fn restoring_again_finishes_an_interrupted_restore() {
    let sandbox = Sandbox::new();
    let (backup, places) = saved(sandbox.path());
    let home = sandbox.path().join("home");
    change(&home);
    // As after a crash: some files are new, and temporary ones are left over.
    write(&home, "ssh/id_a", b"private", 0o600);
    write(&home, "ssh/.keymanager-old", b"changed", 0o600);
    write(&home, "data/.keymanager-new", b"pem", 0o600);
    backup.restore(&places, &[], Existing::Replace).unwrap();
    let states = backup.compare(&places).unwrap().files;
    assert!(states.iter().all(|(_, state)| *state == State::Same));
}
