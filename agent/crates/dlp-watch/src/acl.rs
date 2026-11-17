//! Who may open the folder of recordings: the system, the administrators of the computer and the account the
//! agent runs under — whatever the folder above it allows. Frames wait there for the server; nobody else at the
//! computer has any business with them.

use std::io;
use std::path::Path;

#[cfg(windows)]
mod imp {
    use std::io;
    use std::path::Path;

    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{LocalFree, ERROR_ALREADY_EXISTS, HANDLE, HLOCAL};
    use windows::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows::Win32::Security::{GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER};
    use windows::Win32::Storage::FileSystem::CreateDirectoryW;
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use crate::win::{os_error, wide, Handle};

    /// The security identifier of the account this process runs under («S-1-5-18» for the service).
    pub fn own_sid() -> io::Result<String> {
        let mut token = HANDLE::default();
        // SAFETY: the token handle is owned by `Handle` below; the buffer is aligned for TOKEN_USER and valid for
        // the size passed; the text Windows allocates is freed with LocalFree.
        unsafe {
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).map_err(os_error)?;
            let token = Handle(token);
            let mut buffer = [0u64; 32];
            let mut size = 0u32;
            GetTokenInformation(token.0, TokenUser, Some(buffer.as_mut_ptr().cast()), std::mem::size_of_val(&buffer) as u32, &mut size).map_err(os_error)?;
            let user = &*(buffer.as_ptr() as *const TOKEN_USER);
            let mut text = PWSTR::null();
            ConvertSidToStringSidW(user.User.Sid, &mut text).map_err(os_error)?;
            let sid = text.to_string().unwrap_or_default();
            let _ = LocalFree(Some(HLOCAL(text.0.cast())));
            Ok(sid)
        }
    }

    pub fn create_closed(path: &Path) -> io::Result<()> {
        // Inheritance from the parent is cut (P); full access, passed on to folders and files inside, for the
        // system (SY), the administrators (BA) and the account of this process when it is neither.
        let mut rules = String::from("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        let own = own_sid()?;
        if own != "S-1-5-18" && own != "S-1-5-32-544" {
            rules.push_str(&format!("(A;OICI;FA;;;{own})"));
        }
        let rules = wide(&rules);
        let name = wide(path);
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: both texts end with a zero and outlive the calls; the descriptor Windows allocates is freed
        // with LocalFree after the folder is made.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(rules.as_ptr()), SDDL_REVISION_1, &mut descriptor, None).map_err(os_error)?;
            let attributes =
                SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: descriptor.0, bInheritHandle: false.into() };
            let made = CreateDirectoryW(PCWSTR(name.as_ptr()), Some(&attributes));
            let _ = LocalFree(Some(HLOCAL(descriptor.0)));
            match made {
                // The helper and the agent start at the same moment: the folder of the other is the same folder.
                Err(error) if error.code() != ERROR_ALREADY_EXISTS.to_hresult() => Err(os_error(error)),
                _ => Ok(()),
            }
        }
    }

    /// The access rules of a folder: whether inheritance is cut and whom the rules name.
    #[cfg(test)]
    pub fn access(path: &Path) -> (bool, Vec<String>) {
        use windows::Win32::Foundation::ERROR_SUCCESS;
        use windows::Win32::Security::Authorization::{ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW, SE_FILE_OBJECT};
        use windows::Win32::Security::DACL_SECURITY_INFORMATION;

        let name = wide(path);
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        let mut text = PWSTR::null();
        // SAFETY: the name ends with a zero; both results are allocated by Windows and freed with LocalFree.
        let rules = unsafe {
            let status = GetNamedSecurityInfoW(PCWSTR(name.as_ptr()), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, None, None, None, None, &mut descriptor);
            assert_eq!(status, ERROR_SUCCESS);
            ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &mut text, None).unwrap();
            let rules = text.to_string().unwrap();
            let _ = LocalFree(Some(HLOCAL(text.0.cast())));
            let _ = LocalFree(Some(HLOCAL(descriptor.0)));
            rules
        };
        let (flags, entries) = rules.split_once('(').unwrap_or((&rules, ""));
        let trustees = entries.split('(').filter_map(|entry| entry.trim_end_matches(')').rsplit(';').next()).map(str::to_string).collect();
        (flags.trim_start_matches("D:").contains('P'), trustees)
    }
}

#[cfg(all(test, windows))]
pub(crate) use imp::{access, own_sid};

/// Makes the folder, closed to everybody but the agent and the administrators of the computer.
#[cfg(windows)]
pub(crate) fn create_closed(path: &Path) -> io::Result<()> {
    imp::create_closed(path)
}

/// Makes the folder, closed to everybody but the account of the agent.
#[cfg(not(windows))]
pub(crate) fn create_closed(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(path)
}
