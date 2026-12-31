//! Owners and access rules, which Windows has in place of Unix modes.

use std::io;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use windows_permissions::constants::{SeObjectType, SecurityInformation};
use windows_permissions::utilities::current_process_sid;
use windows_permissions::wrappers::{GetSecurityInfo, SetNamedSecurityInfo};
use windows_permissions::{LocalBox, SecurityDescriptor, Sid};

/// The administrators and the system. They can read the memory and the files of all
/// users anyway, and services belong to them.
const POWERFUL: [&str; 2] = ["S-1-5-32-544", "S-1-5-18"];

/// For [`OpenOptionsExt::security_qos_flags`]: the program at the other end of a pipe
/// learns who we are, but cannot act in our name.
///
/// [`OpenOptionsExt::security_qos_flags`]: std::os::windows::fs::OpenOptionsExt::security_qos_flags
pub const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

/// Makes sure that a pipe that we have opened belongs to the user, or to the
/// administrators or the system. Every user can create a pipe with a name that is
/// free, and would get what we send there.
///
/// # Errors
/// Fails when it belongs to someone else, or its owner is not known.
pub fn check_owner(pipe: &impl AsRawHandle) -> io::Result<()> {
    let kind = SeObjectType::SE_KERNEL_OBJECT;
    let descriptor = GetSecurityInfo(pipe, kind, SecurityInformation::Owner)?;
    let owner = descriptor.owner();
    let owner = owner.ok_or_else(|| io::Error::other("the owner of the pipe is unknown"))?;
    if *owner == *current_process_sid()? {
        return Ok(());
    }
    for powerful in POWERFUL {
        if *owner == *powerful.parse::<LocalBox<Sid>>()? {
            return Ok(());
        }
    }
    let text = "the pipe belongs to another user";
    Err(io::Error::new(io::ErrorKind::PermissionDenied, text))
}

/// Gives a file or folder one single rule, which allows its use to the current user.
/// OpenSSH for Windows requires this for private keys. New files in a folder take the
/// rule over.
pub(crate) fn restrict_to_owner(path: &Path) -> io::Result<()> {
    let user = current_process_sid()?;
    let inherited = if path.is_dir() { "OICI" } else { "" };
    // "P" keeps the rules of the folder above from being added.
    let rules = format!("D:P(A;{inherited};FA;;;{})", &*user);
    let rules: LocalBox<SecurityDescriptor> = rules.parse()?;
    // Without a list of rules, everybody could open the file.
    let list = rules.dacl().ok_or(io::ErrorKind::InvalidData)?;
    SetNamedSecurityInfo(
        path.as_os_str(),
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Dacl | SecurityInformation::ProtectedDacl,
        None,
        None,
        Some(list),
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::{Existing, create_private_dir, write_private};
    use std::process::Command;
    use windows_permissions::wrappers::{
        ConvertSecurityDescriptorToStringSecurityDescriptor, GetNamedSecurityInfo,
    };

    /// The access rules of a file, in the notation of Windows.
    fn rules(path: &Path) -> String {
        let (kind, wanted) = (SeObjectType::SE_FILE_OBJECT, SecurityInformation::Dacl);
        let found = GetNamedSecurityInfo(path.as_os_str(), kind, wanted).unwrap();
        let text = ConvertSecurityDescriptorToStringSecurityDescriptor(&found, wanted);
        text.unwrap().into_string().unwrap()
    }

    fn is_private(path: &Path) -> bool {
        let rules = rules(path);
        rules.starts_with("D:P") && rules.matches('(').count() == 1
    }

    #[test]
    fn pipe_of_another_user_is_refused() {
        let (ours, _writer) = std::io::pipe().unwrap();
        check_owner(&ours).unwrap();
        // Belongs to an account of its own, which stands in for another user.
        let system = std::env::var_os("SystemRoot").unwrap();
        let file = Path::new(&system).join("System32").join("kernel32.dll");
        let error = check_owner(&std::fs::File::open(file).unwrap()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
    }

    #[test]
    fn only_the_user_can_open_private_files_and_all_new_folders() {
        let dir = tempfile::tempdir().unwrap();
        let outer = dir.path().join("outer");
        let inner = outer.join("inner");
        create_private_dir(&inner).unwrap();
        for folder in [&outer, &inner] {
            assert!(is_private(folder), "{}", rules(folder));
        }
        let file = dir.path().join("key");
        write_private(&file, b"secret", Existing::Keep).unwrap();
        assert!(is_private(&file), "{}", rules(&file));
        assert_eq!(std::fs::read(&file).unwrap(), b"secret");
    }

    #[test]
    fn rules_for_others_disappear() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("key");
        std::fs::write(&file, "secret").unwrap();
        // The group of all users, whose name depends on the language.
        let grant = ["/grant", "*S-1-1-0:R"];
        let granted = Command::new("icacls").arg(&file).args(grant).output();
        assert!(granted.unwrap().status.success());
        assert!(rules(&file).contains(";WD)"), "{}", rules(&file));
        restrict_to_owner(&file).unwrap();
        assert!(is_private(&file), "{}", rules(&file));
    }
}
