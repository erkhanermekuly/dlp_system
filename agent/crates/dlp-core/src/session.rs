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
        GetTokenInformation, IsWellKnownSid, LookupAccountNameW, TokenUser, WinLocalSystemSid, PSID, SID_NAME_USE, TOKEN_QUERY, TOKEN_USER,
    };
    use windows::Win32::System::RemoteDesktop::{
        ProcessIdToSessionId, WTSDomainName, WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSQuerySessionInformationW, WTSUserName,
        WTS_CURRENT_SERVER_HANDLE, WTS_INFO_CLASS,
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

/// The security identifier («S-1-5-21-…») of an account.
pub fn account_sid(account: &str) -> Option<String> {
    imp::account_sid(account)
}

/// Whether the agent runs as the service account of the system (installed as a service), not as a person.
pub fn is_system() -> bool {
    imp::is_system()
}

#[cfg(test)]
mod tests {
    use super::*;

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
