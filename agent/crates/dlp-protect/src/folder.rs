//! The data folder of the agent belongs to the computer, not to whoever made it first (AG-04, SP-01).
//!
//! `%ProgramData%` lets any user make a folder. A folder made there before the agent was installed is owned by
//! that user, and an owner may rewrite the access rules whatever they say: read the registration of the agent,
//! put files of their own beside it, or turn a subfolder into a link that leads the quarantine somewhere else.
//! An installer sets the rules of the folder but leaves its owner and what is inside as they were.
//!
//! So the service takes its data folder over at every start. When the folder is not already closed — owned by the
//! system or the administrators, nothing inherited from above, access for these two only — the owner becomes the
//! administrators, the rules are replaced, and everything inside loses owners and rules of its own; links found
//! inside are removed (the link, never what it points to). An agent started by hand as an ordinary program leaves
//! the folder alone: it has no right to give it away, and its user is the one it works for.

use std::io;
use std::path::Path;

/// The administrators own the folder; the system and the administrators have full access, passed on to the
/// folders and files inside; nothing is inherited from the folder above (SDDL).
pub const CLOSED: &str = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// The key of the registry where the installer writes the settings of the agent (the enrolment token is among them
/// until the computer has registered), as Windows names it for security calls.
pub const SETTINGS_KEY: &str = r"MACHINE\SOFTWARE\UniversityDlp\Agent";

/// LocalSystem owns and configures the installed settings. Administrators may inspect them.
pub const KEY_CLOSED: &str = "O:SYD:P(A;CI;KA;;;SY)(A;CI;KR;;;BA)";

/// The accounts a closed folder may name: the system and the administrators, by the short names of SDDL and by
/// their identifiers.
const COMPUTER: [&str; 4] = ["SY", "BA", "S-1-5-18", "S-1-5-32-544"];
const SYSTEM: [&str; 2] = ["SY", "S-1-5-18"];
#[cfg(not(test))]
const SYSTEM_ONLY: &str = "O:SYD:P(A;OICI;FA;;;SY)";

/// The most entries inside the folder that are put right at one start; a longer tail is left for the next one.
const MOST: usize = 50_000;

/// What became of the folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Taken {
    /// It was closed already; nothing was changed.
    Nothing,
    /// It was taken over.
    Over {
        /// Who owned it before (an identifier or a short name of SDDL).
        owner: String,
        /// Entries inside that were given the owner and the rules of the folder.
        inside: usize,
        /// Links inside that were removed.
        links: usize,
        /// Entries that could not be put right.
        failed: usize,
    },
}

/// Whether a descriptor (SDDL with the owner and the rules) is one of a closed folder: the owner is one of
/// `accounts`, nothing is inherited from above, and every rule allows access to one of `accounts` and to nobody else.
pub fn closed_for(sddl: &str, accounts: &[&str]) -> bool {
    let Some(rest) = sddl.strip_prefix("O:") else { return false };
    let Some(rules_at) = rest.find("D:") else { return false };
    let owner = &rest[..rest.find("G:").unwrap_or(rules_at).min(rules_at)];
    if !accounts.contains(&owner) {
        return false;
    }
    let rules = &rest[rules_at + 2..];
    // A system list (auditing) may follow the rules; it gives nobody access.
    let rules = rules.find("S:").map_or(rules, |at| &rules[..at]);
    let (flags, entries) = rules.split_at(rules.find('(').unwrap_or(rules.len()));
    if !flags.contains('P') || entries.is_empty() {
        return false;
    }
    entries.split_terminator(')').all(|entry| {
        let Some(entry) = entry.strip_prefix('(') else { return false };
        let fields: Vec<&str> = entry.split(';').collect();
        fields.len() == 6 && fields[0] == "A" && accounts.contains(&fields[5])
    })
}

/// [`closed_for`] the system and the administrators.
pub fn closed(sddl: &str) -> bool {
    closed_for(sddl, &COMPUTER)
}

/// Takes the data folder over for the computer; see the head of this file. `Err`: the folder could not be closed.
pub fn take(root: &Path) -> io::Result<Taken> {
    take_as(root, CLOSED, &COMPUTER)
}

/// A dedicated folder where only LocalSystem can create stop grants.
#[cfg(not(test))]
pub(crate) fn system_authority(path: &Path, create: bool) -> io::Result<()> {
    if create {
        match std::fs::create_dir(path) {
            Ok(()) => {
                imp::privileges();
                imp::close(path, SYSTEM_ONLY)?;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    if is_link(path) || !closed_for(&imp::describe(path)?, &SYSTEM) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "stop authority is not owned exclusively by LocalSystem"));
    }
    Ok(())
}

#[cfg(all(not(test), windows))]
pub(crate) fn read_authority_file(path: &Path) -> io::Result<Vec<u8>> {
    use std::io::Read;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT};

    let file = std::fs::OpenOptions::new().read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0).open(path)?;
    let info = file.metadata()?;
    // Verify the open file and consume it through that same handle.
    if !info.is_file() || info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 || !closed_for(&imp::describe_file(&file)?, &SYSTEM) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "stop authority file is not owned exclusively by LocalSystem"));
    }
    const MAX_GRANT_BYTES: usize = 16 * 1024;
    let mut bytes = Vec::new();
    file.take((MAX_GRANT_BYTES + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_GRANT_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "stop authority file is too large"));
    }
    Ok(bytes)
}

#[cfg(all(not(test), not(windows)))]
pub(crate) fn read_authority_file(_path: &Path) -> io::Result<Vec<u8>> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "stop authority requires Windows"))
}

#[cfg(not(test))]
pub(crate) fn seal_authority_file(path: &Path) -> io::Result<()> {
    imp::close(path, "O:SYD:P(A;;FA;;;SY)")
}

/// [`take`] with the descriptor and the accounts given (the checks close a folder for the account they run under).
pub(crate) fn take_as(root: &Path, descriptor: &str, accounts: &[&str]) -> io::Result<Taken> {
    // A link in place of the folder would lead every file of the agent somewhere else: the link goes, a folder
    // comes in its place.
    let mut replaced = false;
    if is_link(root) {
        std::fs::remove_dir(root).or_else(|_| std::fs::remove_file(root))?;
        std::fs::create_dir_all(root)?;
        replaced = true;
    }
    let before = imp::describe(root).unwrap_or_default();
    if !replaced && closed_for(&before, accounts) {
        return Ok(Taken::Nothing);
    }
    let owner = if replaced { "link".to_string() } else { owner_of(&before) };
    imp::privileges();
    imp::close(root, descriptor)?;

    let (mut inside, mut links, mut failed) = (0usize, 0usize, 0usize);
    let mut folders = vec![root.to_path_buf()];
    'walk: while let Some(folder) = folders.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            failed += 1;
            continue;
        };
        for entry in entries.flatten() {
            if inside + links + failed >= MOST {
                log::warn!("The data folder holds more than {MOST} entries: the rest is put right at the next start");
                break 'walk;
            }
            let path = entry.path();
            if is_link(&path) {
                match std::fs::remove_dir(&path).or_else(|_| std::fs::remove_file(&path)) {
                    Ok(()) => links += 1,
                    Err(_) => failed += 1,
                }
                continue;
            }
            match imp::inherit(&path, descriptor) {
                Ok(()) => inside += 1,
                Err(_) => failed += 1,
            }
            if path.is_dir() {
                folders.push(path);
            }
        }
    }
    Ok(Taken::Over { owner, inside, links, failed })
}

/// Closes the key of the settings to the ordinary users of the computer, when it is not closed already: the
/// installer asks Windows Installer for that, the service makes sure of it. `Ok(true)`: the key was changed.
/// An error also when there is no such key (an agent started without the installer).
pub fn take_key(name: &str) -> io::Result<bool> {
    if managed_settings(&imp::describe_key(name)?) {
        return Ok(false);
    }
    imp::privileges();
    imp::close_key(name, KEY_CLOSED)?;
    Ok(true)
}

pub fn settings_are_managed() -> bool {
    imp::describe_key(SETTINGS_KEY).is_ok_and(|sddl| managed_settings(&sddl))
}

fn managed_settings(sddl: &str) -> bool {
    if !closed(sddl) || !SYSTEM.contains(&owner_of(sddl).as_str()) {
        return false;
    }
    let rules = &sddl[sddl.find("D:").unwrap_or(sddl.len())..];
    rules.split_terminator(')').filter_map(|rule| rule.split_once('(').map(|(_, rule)| rule)).all(|rule| {
        let fields: Vec<_> = rule.split(';').collect();
        fields.len() == 6
            && match fields[5] {
                "SY" | "S-1-5-18" => fields[2] == "KA" || fields[2] == "0xf003f",
                "BA" | "S-1-5-32-544" => fields[2] == "KR" || fields[2] == "0x20019",
                _ => false,
            }
    })
}

/// [`take_key`] with the descriptor and the accounts given.
#[cfg(all(test, windows))]
pub(crate) fn take_key_as(name: &str, descriptor: &str, accounts: &[&str]) -> io::Result<bool> {
    if closed_for(&imp::describe_key(name)?, accounts) {
        return Ok(false);
    }
    imp::privileges();
    imp::close_key(name, descriptor)?;
    Ok(true)
}

/// The owner named in a descriptor; empty when it names none.
fn owner_of(sddl: &str) -> String {
    let Some(rest) = sddl.strip_prefix("O:") else { return String::new() };
    let end = [rest.find("G:"), rest.find("D:")].into_iter().flatten().min().unwrap_or(rest.len());
    rest[..end].to_string()
}

/// A junction, a symbolic link or any other entry Windows resolves to somewhere else.
fn is_link(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const REPARSE_POINT: u32 = 0x400;
        std::fs::symlink_metadata(path).is_ok_and(|entry| entry.file_attributes() & REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        std::fs::symlink_metadata(path).is_ok_and(|entry| entry.file_type().is_symlink())
    }
}

#[cfg(windows)]
mod imp {
    use std::io;
    use std::path::Path;

    use windows::core::{w, BOOL, HSTRING, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE, HLOCAL, LUID, WIN32_ERROR};
    use windows::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
        SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT, SE_OBJECT_TYPE, SE_REGISTRY_KEY,
    };
    use windows::Win32::Security::{
        AdjustTokenPrivileges, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, InitializeAcl, LookupPrivilegeValueW, ACL, ACL_REVISION,
        DACL_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY, UNPROTECTED_DACL_SECURITY_INFORMATION,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    fn failed(status: WIN32_ERROR) -> io::Error {
        io::Error::from_raw_os_error(status.0 as i32)
    }

    fn os(error: windows::core::Error) -> io::Error {
        io::Error::from_raw_os_error(error.code().0 & 0xFFFF)
    }

    /// The owner and the rules of a file or folder, in SDDL.
    pub fn describe(path: &Path) -> io::Result<String> {
        describe_named(&HSTRING::from(path.as_os_str()), SE_FILE_OBJECT)
    }

    /// The owner and the rules of a key of the registry («MACHINE\SOFTWARE\…»), in SDDL.
    pub fn describe_key(name: &str) -> io::Result<String> {
        describe_named(&HSTRING::from(name), SE_REGISTRY_KEY)
    }

    #[cfg(not(test))]
    pub fn describe_file(file: &std::fs::File) -> io::Result<String> {
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::Security::Authorization::GetSecurityInfo;

        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        let asked = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        // SAFETY: the open file handle and descriptor output argument live
        // through the call, and Windows allocated the returned descriptor.
        unsafe {
            let status = GetSecurityInfo(HANDLE(file.as_raw_handle()), SE_FILE_OBJECT, asked, None, None, None, None, Some(&mut descriptor));
            if status != ERROR_SUCCESS {
                return Err(failed(status));
            }
            descriptor_text(descriptor)
        }
    }

    fn describe_named(name: &HSTRING, kind: SE_OBJECT_TYPE) -> io::Result<String> {
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        let asked = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        // SAFETY: the name ends with a zero and lives through the call; Windows allocates the descriptor and the
        // text, both are freed with LocalFree after the text was copied.
        unsafe {
            let status = GetNamedSecurityInfoW(name, kind, asked, None, None, None, None, &mut descriptor);
            if status != ERROR_SUCCESS {
                return Err(failed(status));
            }
            descriptor_text(descriptor)
        }
    }

    unsafe fn descriptor_text(descriptor: PSECURITY_DESCRIPTOR) -> io::Result<String> {
        let mut text = PWSTR::null();
        let asked = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let converted = ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, SDDL_REVISION_1, asked, &mut text, None);
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
        converted.map_err(os)?;
        let sddl = text.to_string().unwrap_or_default();
        let _ = LocalFree(Some(HLOCAL(text.0.cast())));
        Ok(sddl)
    }

    /// Lets this process give a file to another owner and take one that shuts it out. The system account holds
    /// both rights switched off; a process that does not hold them loses nothing by asking.
    pub fn privileges() {
        for name in [w!("SeTakeOwnershipPrivilege"), w!("SeRestorePrivilege")] {
            // SAFETY: the token handle is closed below; the structures live through the calls.
            unsafe {
                let mut token = HANDLE::default();
                if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token).is_err() {
                    return;
                }
                let mut value = LUID::default();
                if LookupPrivilegeValueW(PCWSTR::null(), name, &mut value).is_ok() {
                    let state = TOKEN_PRIVILEGES { PrivilegeCount: 1, Privileges: [LUID_AND_ATTRIBUTES { Luid: value, Attributes: SE_PRIVILEGE_ENABLED }] };
                    let _ = AdjustTokenPrivileges(token, false, Some(&state), 0, None, None);
                }
                let _ = CloseHandle(token);
            }
        }
    }

    /// A descriptor made from SDDL, with its owner and its list of rules; freed when it goes out of scope.
    struct Parsed {
        descriptor: PSECURITY_DESCRIPTOR,
        owner: PSID,
        rules: *mut ACL,
    }

    impl Parsed {
        fn new(sddl: &str) -> io::Result<Parsed> {
            let mut descriptor = PSECURITY_DESCRIPTOR::default();
            let (mut present, mut defaulted) = (BOOL::default(), BOOL::default());
            // SAFETY: the conversion allocates the descriptor, freed when `parsed` is dropped — also on the
            // early returns; the owner and the list point into it and are used only while `Parsed` lives.
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(sddl), SDDL_REVISION_1, &mut descriptor, None).map_err(os)?;
                let mut parsed = Parsed { descriptor, owner: PSID::default(), rules: std::ptr::null_mut() };
                GetSecurityDescriptorOwner(descriptor, &mut parsed.owner, &mut defaulted).map_err(os)?;
                GetSecurityDescriptorDacl(descriptor, &mut present, &mut parsed.rules, &mut defaulted).map_err(os)?;
                if parsed.owner.0.is_null() || parsed.rules.is_null() {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "the descriptor names no owner or no rules"));
                }
                Ok(parsed)
            }
        }
    }

    impl Drop for Parsed {
        fn drop(&mut self) {
            // SAFETY: the descriptor was allocated by the conversion and is freed once.
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.descriptor.0)));
            }
        }
    }

    /// The folder itself: the owner of the descriptor, its rules, nothing inherited from above. The owner is set
    /// first: a folder whose rules shut this process out can be given new rules only by its owner.
    pub fn close(path: &Path, sddl: &str) -> io::Result<()> {
        close_named(&HSTRING::from(path.as_os_str()), SE_FILE_OBJECT, sddl)
    }

    /// The same for a key of the registry.
    pub fn close_key(name: &str, sddl: &str) -> io::Result<()> {
        close_named(&HSTRING::from(name), SE_REGISTRY_KEY, sddl)
    }

    fn close_named(name: &HSTRING, kind: SE_OBJECT_TYPE, sddl: &str) -> io::Result<()> {
        let parsed = Parsed::new(sddl)?;
        // SAFETY: the name ends with a zero; the owner and the list live as long as `parsed`.
        unsafe {
            let owned = SetNamedSecurityInfoW(name, kind, OWNER_SECURITY_INFORMATION, Some(parsed.owner), None, None, None);
            if owned != ERROR_SUCCESS {
                return Err(failed(owned));
            }
            let ruled = SetNamedSecurityInfoW(
                name,
                kind,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(parsed.rules.cast_const()),
                None,
            );
            if ruled != ERROR_SUCCESS {
                return Err(failed(ruled));
            }
        }
        Ok(())
    }

    /// An entry inside the folder: the owner of the descriptor and no rules of its own, so that only what the
    /// folder passes on applies. The list is empty, not absent: an absent list would let everybody in.
    pub fn inherit(path: &Path, sddl: &str) -> io::Result<()> {
        let parsed = Parsed::new(sddl)?;
        let name = HSTRING::from(path.as_os_str());
        let mut empty = ACL::default();
        // SAFETY: the list is initialised for exactly its own size; the name ends with a zero; the owner lives
        // as long as `parsed`.
        unsafe {
            InitializeAcl(&mut empty, std::mem::size_of::<ACL>() as u32, ACL_REVISION).map_err(os)?;
            let owned = SetNamedSecurityInfoW(&name, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, Some(parsed.owner), None, None, None);
            if owned != ERROR_SUCCESS {
                return Err(failed(owned));
            }
            let ruled = SetNamedSecurityInfoW(
                &name,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(&empty as *const ACL),
                None,
            );
            if ruled != ERROR_SUCCESS {
                return Err(failed(ruled));
            }
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    use std::io;
    use std::path::Path;

    /// Stage 2 (Linux, macOS) brings the owners and modes of those systems; until then nothing is described.
    pub fn describe(_path: &Path) -> io::Result<String> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "not implemented for this system"))
    }

    pub fn describe_key(_name: &str) -> io::Result<String> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "not implemented for this system"))
    }

    pub fn privileges() {}

    pub fn close(_path: &Path, _sddl: &str) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "not implemented for this system"))
    }

    pub fn close_key(_name: &str, _sddl: &str) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "not implemented for this system"))
    }

    pub fn inherit(_path: &Path, _sddl: &str) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "not implemented for this system"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_is_closed_only_when_the_computer_owns_it_and_nobody_else_is_let_in() {
        // As the installer and the agent leave it.
        assert!(closed("O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
        assert!(closed("O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
        assert!(closed("O:S-1-5-32-544G:S-1-5-18D:PAI(A;OICI;FA;;;S-1-5-18)(A;OICI;FA;;;S-1-5-32-544)"));
        // The rules are right, but an ordinary account owns the folder and may rewrite them (a folder made in
        // ProgramData before the agent was installed).
        assert!(!closed("O:S-1-5-21-1004336348-1177238915-682003330-1001G:S-1-5-21-1004336348-1177238915-682003330-1001D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
        // The users of the computer may read, as everywhere in ProgramData.
        assert!(!closed("O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"));
        // Rules of the folder above still apply.
        assert!(!closed("O:BAD:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)"));
        // A refusal for somebody is a rule about somebody else all the same.
        assert!(!closed("O:BAD:P(D;;FA;;;WD)(A;OICI;FA;;;SY)"));
        // No rules at all, no owner, not a descriptor.
        assert!(!closed("O:BAD:P"));
        assert!(!closed("D:P(A;OICI;FA;;;SY)"));
        assert!(!closed(""));
        assert!(!closed("O:BA"));
    }

    #[test]
    fn installed_settings_require_system_ownership_and_read_only_local_administrators() {
        assert!(managed_settings(KEY_CLOSED));
        assert!(!managed_settings("O:BAD:P(A;CI;KA;;;SY)(A;CI;KR;;;BA)"));
        assert!(!managed_settings("O:SYD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)"));
        assert!(!managed_settings("O:SYD:P(A;CI;KA;;;SY)(A;CI;KR;;;AU)"));
    }

    #[test]
    fn the_owner_is_read_from_a_descriptor() {
        assert_eq!(owner_of("O:BAG:SYD:P(A;;FA;;;SY)"), "BA");
        assert_eq!(owner_of("O:S-1-5-21-1-2-3-1001D:P(A;;FA;;;SY)"), "S-1-5-21-1-2-3-1001");
        assert_eq!(owner_of("D:P(A;;FA;;;SY)"), "");
    }

    #[cfg(windows)]
    mod on_windows {
        use super::super::*;
        use std::path::PathBuf;
        use std::process::Command;

        /// The identifier of the account the checks run under: an ordinary process may give files only to itself.
        fn me() -> String {
            let out = Command::new("whoami").args(["/user", "/fo", "csv", "/nh"]).output().expect("whoami");
            let line = String::from_utf8_lossy(&out.stdout).trim().to_string();
            line.rsplit(',').next().unwrap_or_default().trim_matches('"').to_string()
        }

        fn scratch(name: &str) -> PathBuf {
            let folder = std::env::temp_dir().join(format!("dlp-protect-folder-{name}-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&folder).unwrap();
            folder
        }

        fn icacls(path: &Path, arguments: &[&str]) {
            let done = Command::new("icacls").arg(path).args(arguments).output().expect("icacls");
            assert!(done.status.success(), "icacls {arguments:?}: {}", String::from_utf8_lossy(&done.stdout));
        }

        #[test]
        fn a_folder_somebody_else_prepared_is_taken_over_with_everything_inside() {
            let me = me();
            assert!(me.starts_with("S-1-5-"), "the account of the checks: {me}");
            let descriptor = format!("O:{me}D:PAI(A;OICI;FA;;;{me})");
            let accounts = [me.as_str()];

            let root = scratch("root");
            let outside = scratch("outside");
            std::fs::write(outside.join("kept.txt"), "outside").unwrap();
            // As ProgramData leaves a folder: the rules of the folder above, everybody may read.
            assert!(!closed_for(&imp::describe(&root).unwrap(), &accounts));
            std::fs::create_dir_all(root.join("quarantine").join("deep")).unwrap();
            std::fs::write(root.join("identity.bin"), "registration").unwrap();
            std::fs::write(root.join("quarantine").join("deep").join("file.bin"), "kept").unwrap();
            // A file with rules of its own, cut off from the folder: everybody may write it.
            icacls(&root.join("identity.bin"), &["/inheritance:r", "/grant", "*S-1-1-0:(F)", &format!("*{me}:(F)")]);
            // A link that would lead the quarantine out of the folder.
            let link = root.join("leak");
            let made = Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&link).arg(&outside).output().expect("mklink");
            assert!(made.status.success(), "mklink: {}", String::from_utf8_lossy(&made.stderr));

            let taken = take_as(&root, &descriptor, &accounts).unwrap();
            assert_eq!(taken, Taken::Over { owner: me.clone(), inside: 4, links: 1, failed: 0 }, "{taken:?}");

            // The folder: closed. The file inside: only what the folder passes on, nothing of its own.
            assert!(closed_for(&imp::describe(&root).unwrap(), &accounts), "{}", imp::describe(&root).unwrap());
            let file = imp::describe(&root.join("identity.bin")).unwrap();
            assert!(!file.contains(";;;WD)"), "everybody is still let in: {file}");
            assert!(file.contains("ID;FA;;;"), "the rule of the folder did not reach the file: {file}");
            let deep = imp::describe(&root.join("quarantine").join("deep").join("file.bin")).unwrap();
            assert!(deep.contains("ID;FA;;;") && !deep.contains(";;;BU)"), "{deep}");
            assert_eq!(std::fs::read_to_string(root.join("identity.bin")).unwrap(), "registration");
            // The link is gone, what it led to is not.
            assert!(!link.exists() && std::fs::symlink_metadata(&link).is_err());
            assert_eq!(std::fs::read_to_string(outside.join("kept.txt")).unwrap(), "outside");

            // A second start finds nothing to do.
            assert_eq!(take_as(&root, &descriptor, &accounts).unwrap(), Taken::Nothing);
            let _ = std::fs::remove_dir_all(&root);
            let _ = std::fs::remove_dir_all(&outside);
        }

        #[test]
        fn a_key_of_the_registry_open_to_others_is_closed() {
            use winreg::enums::HKEY_CURRENT_USER;
            use winreg::RegKey;

            let me = me();
            let descriptor = format!("O:{me}D:PAI(A;CI;KA;;;{me})");
            let accounts = [me.as_str()];
            let path = format!(r"Software\UniversityDlpChecks\{}", uuid::Uuid::new_v4());
            let name = format!(r"CURRENT_USER\{path}");
            // No such key: an error, nothing is made.
            assert!(take_key_as(&name, &descriptor, &accounts).is_err());

            // A new key takes the rules of the key above: the system and the administrators are named too.
            let (key, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(&path).unwrap();
            key.set_value("DLP_ENROLLMENT_TOKEN", &"token").unwrap();
            assert!(!closed_for(&imp::describe_key(&name).unwrap(), &accounts));

            assert!(take_key_as(&name, &descriptor, &accounts).unwrap(), "the key was changed");
            let after = imp::describe_key(&name).unwrap();
            assert!(closed_for(&after, &accounts), "{after}");
            assert_eq!(key.get_value::<String, _>("DLP_ENROLLMENT_TOKEN").unwrap(), "token");
            // A second start finds nothing to do.
            assert!(!take_key_as(&name, &descriptor, &accounts).unwrap());

            drop(key);
            RegKey::predef(HKEY_CURRENT_USER).delete_subkey_all(r"Software\UniversityDlpChecks").unwrap();
        }

        #[test]
        fn a_link_in_place_of_the_folder_is_replaced_by_a_folder() {
            let me = me();
            let descriptor = format!("O:{me}D:PAI(A;OICI;FA;;;{me})");
            let base = scratch("base");
            let elsewhere = scratch("elsewhere");
            std::fs::write(elsewhere.join("theirs.txt"), "theirs").unwrap();
            let root = base.join("UniversityDlp");
            let made = Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&root).arg(&elsewhere).output().expect("mklink");
            assert!(made.status.success());

            let taken = take_as(&root, &descriptor, &[me.as_str()]).unwrap();
            assert_eq!(taken, Taken::Over { owner: "link".into(), inside: 0, links: 0, failed: 0 });
            assert!(!is_link(&root) && root.is_dir());
            assert!(std::fs::read_dir(&root).unwrap().next().is_none(), "the new folder is empty");
            assert_eq!(std::fs::read_to_string(elsewhere.join("theirs.txt")).unwrap(), "theirs");
            let _ = std::fs::remove_dir_all(&base);
            let _ = std::fs::remove_dir_all(&elsewhere);
        }
    }
}
