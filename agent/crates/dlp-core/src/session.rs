//! Who is at the computer: the session of the console and its user. The agent runs as a service in session 0;
//! events carry the person logged on, never the service account.

/// The account name without its domain, in lower case: «KAZTBU\Student», «student@kaztbu.edu.kz» → «student».
pub fn account_name(value: &str) -> String {
    let mut value = value.trim();
    if let Some(slash) = value.rfind(['\\', '/']) {
        value = &value[slash + 1..];
    }
    if let Some(at) = value.find('@') {
        if at > 0 {
            value = &value[..at];
        }
    }
    value.to_lowercase()
}

#[cfg(windows)]
mod imp {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::{
        GetTokenInformation, IsWellKnownSid, LookupAccountNameW, LookupAccountSidW, TokenGroups, TokenUser, WinLocalSystemSid, PSID, SID_NAME_USE,
        TOKEN_GROUPS, TOKEN_QUERY, TOKEN_USER,
    };
    use windows::Win32::System::RemoteDesktop::{
        ProcessIdToSessionId, WTSDomainName, WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSQuerySessionInformationW, WTSQueryUserToken,
        WTSUserName, WTS_CURRENT_SERVER_HANDLE, WTS_INFO_CLASS,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentProcessId, OpenProcessToken};

    pub fn console_session() -> Option<u32> {
        // SAFETY: no arguments, no pointers.
        let session = unsafe { WTSGetActiveConsoleSessionId() };
        (session != 0xFFFF_FFFF).then_some(session)
    }

    pub fn current_session() -> u32 {
        let mut session = 0u32;
        // SAFETY: session is a valid out pointer.
        unsafe {
            let _ = ProcessIdToSessionId(GetCurrentProcessId(), &mut session);
        }
        session
    }

    fn session_text(session: u32, class: WTS_INFO_CLASS) -> String {
        let mut buffer = PWSTR::null();
        let mut bytes = 0u32;
        // SAFETY: the API allocates the buffer, which is freed with WTSFreeMemory below.
        unsafe {
            if WTSQuerySessionInformationW(Some(WTS_CURRENT_SERVER_HANDLE), session, class, &mut buffer, &mut bytes).is_err() || buffer.is_null() {
                return String::new();
            }
            let text = buffer.to_string().unwrap_or_default();
            WTSFreeMemory(buffer.0.cast());
            text
        }
    }

    pub fn session_user(session: u32) -> String {
        let user = session_text(session, WTSUserName);
        if user.is_empty() {
            return String::new();
        }
        let domain = session_text(session, WTSDomainName);
        if domain.is_empty() {
            user
        } else {
            format!("{domain}\\{user}")
        }
    }

    pub fn account_sid(account: &str) -> Option<String> {
        let name: Vec<u16> = account.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sid = vec![0u8; 256];
        let mut sid_size = sid.len() as u32;
        let mut domain = vec![0u16; 256];
        let mut domain_size = domain.len() as u32;
        let mut kind = SID_NAME_USE::default();
        // SAFETY: every buffer is valid for the size passed with it.
        unsafe {
            LookupAccountNameW(
                PCWSTR::null(),
                PCWSTR(name.as_ptr()),
                Some(PSID(sid.as_mut_ptr().cast())),
                &mut sid_size,
                Some(PWSTR(domain.as_mut_ptr())),
                &mut domain_size,
                &mut kind,
            )
            .ok()?;
            let mut text = PWSTR::null();
            ConvertSidToStringSidW(PSID(sid.as_mut_ptr().cast()), &mut text).ok()?;
            let value = text.to_string().ok();
            let _ = LocalFree(Some(HLOCAL(text.0.cast())));
            value
        }
    }

    fn sid_text(sid: PSID) -> Option<String> {
        let mut text = PWSTR::null();
        // SAFETY: the string the API allocates is freed with LocalFree.
        unsafe {
            ConvertSidToStringSidW(sid, &mut text).ok()?;
            let value = text.to_string().ok();
            let _ = LocalFree(Some(HLOCAL(text.0.cast())));
            value
        }
    }

    fn sid_name(sid: PSID) -> Option<String> {
        let mut name = vec![0u16; 256];
        let mut name_size = name.len() as u32;
        let mut domain = vec![0u16; 256];
        let mut domain_size = domain.len() as u32;
        let mut kind = SID_NAME_USE::default();
        // SAFETY: every buffer is valid for the size passed with it.
        unsafe {
            LookupAccountSidW(PCWSTR::null(), sid, Some(PWSTR(name.as_mut_ptr())), &mut name_size, Some(PWSTR(domain.as_mut_ptr())), &mut domain_size, &mut kind)
                .ok()?;
        }
        let name = String::from_utf16_lossy(&name[..name_size as usize]);
        let domain = String::from_utf16_lossy(&domain[..domain_size as usize]);
        Some(if domain.is_empty() { name } else { format!("{domain}\\{name}") })
    }

    /// The token of the person of a session: a service of the system may take it; a plain process reads its own
    /// when it runs in that session.
    fn session_token(session: u32) -> Option<HANDLE> {
        let mut token = HANDLE::default();
        // SAFETY: token is a valid out pointer; the caller closes the handle.
        unsafe {
            if WTSQueryUserToken(session, &mut token).is_ok() {
                return Some(token);
            }
            if current_session() == session && OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_ok() {
                return Some(token);
            }
        }
        None
    }

    pub fn session_groups(session: u32) -> Vec<String> {
        let Some(token) = session_token(session) else { return Vec::new() };
        let mut size = 0u32;
        // SAFETY: the first call asks for the size; the buffer (8-byte aligned) holds what the second one writes;
        // the token handle is closed before the groups are read.
        unsafe {
            let _ = GetTokenInformation(token, TokenGroups, None, 0, &mut size);
            let mut buffer = vec![0u64; (size as usize).div_ceil(8) + 1];
            let read = size > 0 && GetTokenInformation(token, TokenGroups, Some(buffer.as_mut_ptr().cast()), (buffer.len() * 8) as u32, &mut size).is_ok();
            let _ = CloseHandle(token);
            if !read {
                return Vec::new();
            }
            let groups = &*(buffer.as_ptr() as *const TOKEN_GROUPS);
            let entries = std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize);
            // Groups of a domain and of this computer only (S-1-5-21-…): not «Everyone», «Users», the logon of the
            // session or other groups every account has.
            let mut names: Vec<String> =
                entries.iter().filter(|entry| sid_text(entry.Sid).is_some_and(|text| text.starts_with("S-1-5-21-"))).filter_map(|entry| sid_name(entry.Sid)).collect();
            names.sort();
            names.dedup();
            names
        }
    }

    /// The folders screenshots are saved in for the person of this session: «Снимки экрана» (Win+PrintScreen, the
    /// snipping tool), wherever the person moved it (OneDrive keeps it there too), and «Изображения\\Screenshots».
    pub fn screenshot_folders() -> Vec<std::path::PathBuf> {
        use windows::Win32::System::Com::CoTaskMemFree;
        use windows::Win32::UI::Shell::{FOLDERID_Pictures, FOLDERID_Screenshots, SHGetKnownFolderPath, KNOWN_FOLDER_FLAG};
        let token = session_token(current_session());
        let mut out: Vec<std::path::PathBuf> = Vec::new();
        for (folder, inside) in [(&FOLDERID_Screenshots, None), (&FOLDERID_Pictures, Some("Screenshots"))] {
            // SAFETY: the path the call allocates is freed with CoTaskMemFree; the token stays open until below.
            let found = unsafe {
                SHGetKnownFolderPath(folder, KNOWN_FOLDER_FLAG(0), token).ok().map(|path| {
                    let text = path.to_string().ok();
                    CoTaskMemFree(Some(path.0 as *const _));
                    text
                })
            };
            if let Some(Some(text)) = found {
                let mut path = std::path::PathBuf::from(text);
                if let Some(inside) = inside {
                    path.push(inside);
                }
                if !out.contains(&path) {
                    out.push(path);
                }
            }
        }
        if let Some(token) = token {
            // SAFETY: the token was opened above and is closed once.
            unsafe {
                let _ = CloseHandle(token);
            }
        }
        out
    }

    pub fn is_system() -> bool {
        let mut token = HANDLE::default();
        // SAFETY: the token handle is closed below; the buffer is valid for its size.
        unsafe {
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
                return false;
            }
            let mut buffer = vec![0u8; 256];
            let mut size = 0u32;
            let read = GetTokenInformation(token, TokenUser, Some(buffer.as_mut_ptr().cast()), buffer.len() as u32, &mut size).is_ok();
            let _ = CloseHandle(token);
            if !read {
                return false;
            }
            let user = &*(buffer.as_ptr() as *const TOKEN_USER);
            IsWellKnownSid(user.User.Sid, WinLocalSystemSid).as_bool()
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn console_session() -> Option<u32> {
        None
    }
    pub fn current_session() -> u32 {
        0
    }
    pub fn session_user(_session: u32) -> String {
        String::new()
    }
    pub fn account_sid(_account: &str) -> Option<String> {
        None
    }
    pub fn session_groups(_session: u32) -> Vec<String> {
        Vec::new()
    }
    pub fn screenshot_folders() -> Vec<std::path::PathBuf> {
        Vec::new()
    }

    pub fn is_system() -> bool {
        false
    }
}

/// The session at the console (keyboard and screen of the computer), when somebody is logged on there.
pub fn console_session() -> Option<u32> {
    imp::console_session()
}

/// The session this process runs in: 0 for a service.
pub fn current_session() -> u32 {
    imp::current_session()
}

/// «DOMAIN\user» of a session; "" when nobody is logged on in it.
pub fn session_user(session: u32) -> String {
    imp::session_user(session)
}

/// «DOMAIN\user» of the person at the console; "" when nobody is logged on.
pub fn interactive_user() -> String {
    console_session().map(session_user).unwrap_or_default()
}

/// Who is at the computer, asked at the very moment it matters — an event, a file taken into quarantine — and never
/// remembered: right after a logon a remembered name would be the previous person's.
pub type Who = std::sync::Arc<dyn Fn() -> String + Send + Sync>;

/// The person at the console, as a [`Who`].
pub fn at_the_console() -> Who {
    std::sync::Arc::new(interactive_user)
}

/// The security identifier («S-1-5-21-…») of an account.
pub fn account_sid(account: &str) -> Option<String> {
    imp::account_sid(account)
}

/// The groups of the person of a session (PL-02): «DOMAIN\group» of the domain and of this computer, from the token of
/// the session, sorted. Empty when nobody is logged on or the token cannot be read.
pub fn session_groups(session: u32) -> Vec<String> {
    imp::session_groups(session)
}

/// The groups of the person at the console.
pub fn interactive_groups() -> Vec<String> {
    console_session().map(session_groups).unwrap_or_default()
}

/// Whether the agent runs as the service account of the system (installed as a service), not as a person.
pub fn is_system() -> bool {
    imp::is_system()
}

/// The folders screenshots of the person of this session are saved in (Windows: «Снимки экрана»); none elsewhere.
pub fn screenshot_folders() -> Vec<std::path::PathBuf> {
    imp::screenshot_folders()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The groups of the person running the tests, read from the token of their own session: names with a domain
    /// (the computer's or the domain's), none of the groups every account has.
    #[cfg(windows)]
    #[test]
    fn the_groups_of_a_session_are_named_with_their_domain() {
        let groups = session_groups(current_session());
        assert!(groups.iter().all(|group| group.contains('\\')), "{groups:?}");
        assert!(groups.iter().all(|group| !group.ends_with("\\Everyone") && !group.starts_with("BUILTIN\\")), "{groups:?}");
        let mut sorted = groups.clone();
        sorted.sort();
        assert_eq!(groups, sorted);
    }

    #[test]
    fn the_account_name_loses_its_domain() {
        assert_eq!(account_name(r"KAZTBU\Student"), "student");
        assert_eq!(account_name("student@kaztbu.edu.kz"), "student");
        assert_eq!(account_name(" DESKTOP/ib.Aigerim "), "ib.aigerim");
        assert_eq!(account_name("@odd"), "@odd");
        assert_eq!(account_name(""), "");
    }

    #[cfg(windows)]
    #[test]
    fn this_process_knows_its_session_and_is_not_the_system_in_tests() {
        assert!(!is_system());
        // A person runs the tests: their session has a user, and that account has an identifier.
        let user = session_user(current_session());
        if !user.is_empty() {
            assert!(account_sid(&user).is_some_and(|sid| sid.starts_with("S-1-5-")));
        }
    }
}
