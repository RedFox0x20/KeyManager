//! The authorities that this system trusts, such as those for public web sites.

use crate::chain::Certificate;
use std::io;
use std::path::{Path, PathBuf};

/// Where the authorities of the system are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// The store of the operating system, or what the usual variables of the
    /// environment name instead.
    System,
    /// All files in this folder. It need not exist.
    Folder(PathBuf),
}

/// The authorities of the system, as far as they can be read.
#[derive(Debug, Clone, Default)]
pub struct SystemAuthorities {
    /// Their certificates.
    pub certificates: Vec<Certificate>,
    /// Why some or all of them are missing.
    pub problem: Option<String>,
}

/// Reads the authorities of the system. This takes a moment, so it should only
/// happen when somebody needs them.
#[must_use]
pub fn load(place: &Place) -> SystemAuthorities {
    let mut found = match place {
        Place::System => load_native(),
        Place::Folder(folder) => load_folder(folder).unwrap_or_else(|error| SystemAuthorities {
            certificates: Vec::new(),
            problem: Some(format!("cannot read {}: {error}", folder.display())),
        }),
    };
    // Nobody else can vouch for others.
    found.certificates.retain(|found| found.is_authority);
    found
}

fn load_native() -> SystemAuthorities {
    let found = rustls_native_certs::load_native_certs();
    let read = found.certs.iter();
    // The system itself does not use a damaged one either.
    let certificates: Vec<_> = read
        .filter_map(|der| Certificate::from_der(der).ok())
        .collect();
    let first = found.errors.first().map(ToString::to_string);
    SystemAuthorities {
        problem: certificates
            .is_empty()
            .then(|| first.unwrap_or_else(|| "there are none".to_owned())),
        certificates,
    }
}

fn load_folder(folder: &Path) -> io::Result<SystemAuthorities> {
    let entries = match std::fs::read_dir(folder) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(SystemAuthorities::default());
        }
        entries => entries?,
    };
    let mut files = entries
        .map(|entry| Ok(entry?.path()))
        .collect::<io::Result<Vec<_>>>()?;
    files.sort_unstable();
    let mut all = SystemAuthorities::default();
    for file in files {
        match Certificate::read_all(&std::fs::read(&file)?) {
            Ok(found) => all.certificates.extend(found),
            Err(error) => {
                all.problem = Some(format!("cannot use {}: {error}", file.display()));
            }
        }
    }
    Ok(all)
}
