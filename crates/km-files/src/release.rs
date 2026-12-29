//! The files of a release, and the list with their hashes that gets signed.
//!
//! The list has the format of `sha256sum`, so that everyone can check it.

use crate::error::{Error, at};
use crate::folder::{names, walk};
use crate::progress::Progress;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Usual name of the list.
pub const MANIFEST: &str = "SHA256SUMS";

/// Extensions of the signatures next to the list.
pub const SIGNATURES: &[&str] = &["sig", "asc", "minisig", "minisig2"];

/// The list of files with their hashes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Hashes by path, with `/` between folders.
    files: BTreeMap<String, String>,
}

/// What became of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Exactly the file that was listed.
    Intact,
    /// Its contents are different.
    Changed,
    /// It is listed, but not here.
    Missing,
    /// It is here, but not listed, so nothing vouches for it.
    Additional,
}

impl State {
    /// Stable name for JSON output.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Intact => "intact",
            Self::Changed => "changed",
            Self::Missing => "missing",
            Self::Additional => "additional",
        }
    }
}

/// The result of checking one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// Path below the folder of the release.
    pub path: String,
    /// What became of it.
    pub state: State,
}

/// Whether a file next to the release is the list itself or a signature of it.
fn belongs_to_manifest(path: &str, manifest: &str) -> bool {
    path.strip_prefix(manifest).is_some_and(|rest| {
        rest.is_empty()
            || rest
                .strip_prefix('.')
                .is_some_and(|extension| SIGNATURES.contains(&extension))
    })
}

/// Path with `/` between folders, or `None` if it cannot be written that way.
fn portable(path: &Path) -> Option<String> {
    let names = names(path)?;
    let names: Option<Vec<_>> = names.iter().map(|name| name.to_str()).collect();
    Some(names?.join("/"))
}

fn hash(path: &Path, progress: &Progress) -> Result<String, Error> {
    let mut file = progress.reader(File::open(path).map_err(at(path))?);
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(size) => hasher.update(&buffer[..size]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(at(path)(error)),
        }
    }
    let mut text = String::with_capacity(64);
    for byte in hasher.finalize() {
        // Writing to a string cannot fail.
        let _ = write!(text, "{byte:02x}");
    }
    Ok(text)
}

/// Reads a name in which `sha256sum` replaced special characters.
fn unescape(name: &str) -> Option<String> {
    let mut plain = String::new();
    let mut rest = name.chars();
    while let Some(c) = rest.next() {
        plain.push(match c {
            '\\' => match rest.next()? {
                'n' => '\n',
                'r' => '\r',
                '\\' => '\\',
                _ => return None,
            },
            c => c,
        });
    }
    Some(plain)
}

fn parse_line(line: &str) -> Result<(String, String), &'static str> {
    let (escaped, line) = match line.strip_prefix('\\') {
        Some(line) => (true, line),
        None => (false, line),
    };
    let (hash, name) = line
        .split_at_checked(64)
        .filter(|(hash, _)| hash.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or("it does not start with a SHA-256 hash")?;
    let name = name
        .strip_prefix("  ")
        .or_else(|| name.strip_prefix(" *"))
        .ok_or("there is no file name after the hash")?;
    let name = if escaped {
        unescape(name).ok_or("the file name is written wrongly")?
    } else {
        name.to_owned()
    };
    let path = names(Path::new(&name))
        .filter(|names| !names.is_empty())
        .ok_or("the file name leads out of the folder")?;
    let path: Vec<_> = path.iter().filter_map(|name| name.to_str()).collect();
    Ok((path.join("/"), hash.to_ascii_lowercase()))
}

impl Manifest {
    /// Lists files with their hashes.
    ///
    /// `paths` are files and folders below `base`. The list itself, which has
    /// the name `manifest`, and its signatures are left out.
    ///
    /// # Errors
    /// Fails when a file cannot be read, is outside of `base`, or is a link or
    /// device, and when there are no files.
    pub fn create(
        base: &Path,
        paths: &[PathBuf],
        manifest: &str,
        progress: &Progress,
    ) -> Result<Self, Error> {
        let root = fs::canonicalize(base).map_err(at(base))?;
        let mut found: BTreeMap<PathBuf, Metadata> = BTreeMap::new();
        for path in paths {
            let metadata = fs::symlink_metadata(path).map_err(at(path))?;
            if metadata.is_symlink() {
                return Err(unsuitable(path));
            }
            let full = fs::canonicalize(path).map_err(at(path))?;
            let inside = full.strip_prefix(&root).map_err(|_| Error::Outside {
                file: path.clone(),
                base: base.to_owned(),
            })?;
            if metadata.is_dir() {
                for item in walk(&full)? {
                    found.insert(inside.join(item.path), item.metadata);
                }
            } else {
                found.insert(inside.to_owned(), metadata);
            }
        }
        let mut chosen = Vec::new();
        for (path, metadata) in found {
            if metadata.is_dir() {
                continue;
            }
            let name = portable(&path)
                .filter(|_| metadata.is_file())
                .ok_or_else(|| unsuitable(&path))?;
            if !belongs_to_manifest(&name, manifest) {
                progress.expect(metadata.len());
                chosen.push((name, root.join(path)));
            }
        }
        if chosen.is_empty() {
            return Err(Error::NoFiles);
        }
        let files = chosen
            .into_iter()
            .map(|(name, path)| Ok((name, hash(&path, progress)?)));
        Ok(Self {
            files: files.collect::<Result<_, Error>>()?,
        })
    }

    /// Reads a list as `sha256sum` writes it.
    ///
    /// # Errors
    /// Fails when a line is not understood, leads out of the folder, or names
    /// a file again.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let mut files = BTreeMap::new();
        for (index, line) in text.lines().enumerate() {
            let wrong = |reason| Error::Manifest {
                line: index + 1,
                reason,
            };
            let (path, hash) = parse_line(line).map_err(wrong)?;
            if files.insert(path, hash).is_some() {
                return Err(wrong("this file is listed twice"));
            }
        }
        if files.is_empty() {
            return Err(Error::Manifest {
                line: 1,
                reason: "it is empty",
            });
        }
        Ok(Self { files })
    }

    /// Number of listed files.
    #[must_use]
    pub fn len(&self) -> usize {
        self.files.len()
    }

    /// Whether no file is listed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// Compares the list with the files in `base`. The list has the name
    /// `manifest`; it and its signatures are not reported.
    ///
    /// # Errors
    /// Fails when the folder or a file cannot be read.
    pub fn check(
        &self,
        base: &Path,
        manifest: &str,
        progress: &Progress,
    ) -> Result<Vec<Checked>, Error> {
        let mut results = BTreeMap::new();
        let (mut listed, mut odd) = (Vec::new(), Vec::new());
        for item in walk(base)? {
            if item.metadata.is_dir() {
                continue;
            }
            let Some(name) = portable(&item.path) else {
                // The list cannot name it. As text, it may look like a file that
                // is listed, whose result must stay.
                odd.push(item.path.to_string_lossy().into_owned());
                continue;
            };
            if belongs_to_manifest(&name, manifest) {
                continue;
            }
            match self.files.get(&name) {
                None => {
                    results.insert(name, State::Additional);
                }
                Some(expected) if item.metadata.is_file() => {
                    progress.expect(item.metadata.len());
                    listed.push((name, base.join(&item.path), expected));
                }
                // Something else took the place of the file.
                Some(_) => {
                    results.insert(name, State::Changed);
                }
            }
        }
        for (name, path, expected) in listed {
            let same = hash(&path, progress)? == *expected;
            results.insert(name, if same { State::Intact } else { State::Changed });
        }
        for name in self.files.keys() {
            results.entry(name.clone()).or_insert(State::Missing);
        }
        let odd = odd.into_iter().map(|path| (path, State::Additional));
        Ok(results
            .into_iter()
            .chain(odd)
            .map(|(path, state)| Checked { path, state })
            .collect())
    }
}

fn unsuitable(path: &Path) -> Error {
    Error::Unsafe {
        path: path.display().to_string(),
        reason: "a release can only have files with ordinary names, no links or devices",
    }
}

impl std::fmt::Display for Manifest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (path, hash) in &self.files {
            if path.contains(['\\', '\n', '\r']) {
                let path = path.replace('\\', "\\\\");
                let path = path.replace('\n', "\\n").replace('\r', "\\r");
                writeln!(f, "\\{hash}  {path}")?;
            } else {
                writeln!(f, "{hash}  {path}")?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("sub")).unwrap();
        fs::write(dir.path().join("app"), "app").unwrap();
        fs::write(dir.path().join("sub/lib"), "lib").unwrap();
        fs::write(dir.path().join("SHA256SUMS.asc"), "old").unwrap();
        dir
    }

    fn create(base: &Path, paths: &[PathBuf]) -> Result<Manifest, Error> {
        Manifest::create(base, paths, MANIFEST, &Progress::default())
    }

    fn states(manifest: &Manifest, base: &Path) -> Vec<(String, State)> {
        let checked = manifest.check(base, MANIFEST, &Progress::default());
        let checked = checked.unwrap().into_iter();
        checked.map(|c| (c.path, c.state)).collect()
    }

    #[test]
    fn each_kind_of_difference_is_told_apart() {
        use State::{Additional, Changed, Intact, Missing};
        let dir = release();
        let base = dir.path();
        let manifest = create(base, &[base.to_owned()]).unwrap();
        assert_eq!(Manifest::parse(&manifest.to_string()).unwrap(), manifest);
        let found = states(&manifest, base);
        assert_eq!(
            found,
            [("app".to_owned(), Intact), ("sub/lib".to_owned(), Intact)]
        );
        fs::write(base.join("app"), "apP").unwrap();
        fs::remove_file(base.join("sub/lib")).unwrap();
        fs::write(base.join("sub/new"), "").unwrap();
        let found = states(&manifest, base);
        assert_eq!(
            found,
            [
                ("app".to_owned(), Changed),
                ("sub/lib".to_owned(), Missing),
                ("sub/new".to_owned(), Additional)
            ]
        );
    }

    #[test]
    fn only_chosen_files_are_listed() {
        let dir = release();
        let base = dir.path();
        let manifest = create(base, &[base.join("sub")]).unwrap();
        assert_eq!(manifest.files.keys().collect::<Vec<_>>(), ["sub/lib"]);
        let outside = tempfile::NamedTempFile::new().unwrap();
        let error = create(base, &[outside.path().to_owned()]).unwrap_err();
        assert!(matches!(error, Error::Outside { .. }), "{error}");
        let error = create(base, &[base.join("SHA256SUMS.asc")]).unwrap_err();
        assert!(matches!(error, Error::NoFiles), "{error}");
    }

    #[test]
    fn wrong_lists_are_refused() {
        let hash = "a".repeat(64);
        let error = |line: &str| Manifest::parse(&line.replace("HASH", &hash));
        for line in [
            "",
            "HASH",
            "HASH app",
            "HASHa  app",
            "aaaa  app",
            "HASH  ",
            "HASH  ../app",
            "HASH  /app",
            "HASH  sub/../../app",
            "\\HASH  a\\x",
            "HASH  app\nHASH  ./app",
            "HASH  app\n\nHASH  lib",
        ] {
            assert!(error(line).is_err(), "{line}");
        }
        assert!(error("HASH *app\nHASH  ./sub/lib").is_ok());
        let escaped = error("\\HASH  a\\nb\\\\c").unwrap();
        // Windows has no names with a backslash; there it separates folders.
        let name = if cfg!(windows) { "a\nb/c" } else { "a\nb\\c" };
        assert!(escaped.files.contains_key(name), "{escaped:?}");
    }

    #[cfg(unix)]
    #[test]
    fn links_are_neither_listed_nor_accepted() {
        let dir = release();
        let base = dir.path();
        let manifest = create(base, &[base.to_owned()]).unwrap();
        fs::rename(base.join("app"), base.join("real")).unwrap();
        std::os::unix::fs::symlink("real", base.join("app")).unwrap();
        assert!(create(base, &[base.to_owned()]).is_err());
        assert_eq!(
            states(&manifest, base)[0],
            ("app".to_owned(), State::Changed)
        );
    }

    /// Shown as text, both names look the same.
    #[cfg(unix)]
    #[test]
    fn a_file_with_an_odd_name_does_not_hide_a_changed_one() {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        fs::write(base.join("a\u{fffd}"), "app").unwrap();
        let manifest = create(base, &[base.to_owned()]).unwrap();
        fs::write(base.join("a\u{fffd}"), "changed").unwrap();
        let odd = base.join(std::ffi::OsStr::from_bytes(b"a\xff"));
        if fs::write(odd, "app").is_err() {
            // This disk stores only names that are text.
            return;
        }
        let found = states(&manifest, base);
        assert!(found.contains(&("a\u{fffd}".to_owned(), State::Changed)));
        assert!(found.iter().any(|(_, state)| *state == State::Additional));
    }
}
