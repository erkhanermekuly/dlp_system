//! The logon sessions of this computer as Terminal Services know them: who is logged on where, from which
//! computer, since when. Read by polling; the agent as a service sees every session, an agent started by a
//! person only the session it runs in.

use dlp_core::session;

use crate::sessions::LogonSession;

#[cfg(windows)]
mod imp {
    use windows::core::PWSTR;
    use windows::Win32::System::RemoteDesktop::{
        WTSActive, WTSClientAddress, WTSClientName, WTSClientProtocolType, WTSConnectState, WTSDomainName, WTSEnumerateSessionsW, WTSFreeMemory,
        WTSQuerySessionInformationW, WTSSessionInfo, WTSUserName, WTSINFOW, WTS_CLIENT_ADDRESS, WTS_CONNECTSTATE_CLASS, WTS_CURRENT_SERVER_HANDLE,
        WTS_INFO_CLASS, WTS_SESSION_INFOW,
    };

    /// An answer of Terminal Services, freed when it goes out of use.
    struct Answer {
        buffer: PWSTR,
        bytes: usize,
    }

    impl Answer {
        fn of(session: u32, class: WTS_INFO_CLASS) -> Option<Answer> {
            let mut buffer = PWSTR::null();
            let mut bytes = 0u32;
            // SAFETY: the API allocates the buffer; `Drop` frees it.
            unsafe { WTSQuerySessionInformationW(Some(WTS_CURRENT_SERVER_HANDLE), session, class, &mut buffer, &mut bytes) }.ok()?;
            (!buffer.is_null()).then_some(Answer { buffer, bytes: bytes as usize })
        }

        /// The answer as a value of a fixed layout; `None` when the system gave fewer bytes than that.
        fn value<T: Copy>(&self) -> Option<T> {
            // SAFETY: the buffer holds at least `bytes` bytes; an unaligned read copies them out.
            (self.bytes >= std::mem::size_of::<T>()).then(|| unsafe { std::ptr::read_unaligned(self.buffer.0 as *const T) })
        }

        fn text(&self) -> String {
            // SAFETY: a text answer ends with a zero.
            unsafe { self.buffer.to_string() }.unwrap_or_default()
        }
    }

    impl Drop for Answer {
        fn drop(&mut self) {
            // SAFETY: the buffer came from WTSQuerySessionInformationW and is freed once.
            unsafe { WTSFreeMemory(self.buffer.0.cast()) }
        }
    }

    fn text(session: u32, class: WTS_INFO_CLASS) -> String {
        Answer::of(session, class).map(|answer| answer.text()).unwrap_or_default()
    }

    pub fn user(session: u32) -> String {
        text(session, WTSUserName)
    }

    pub fn full_name(session: u32, user: &str) -> String {
        let domain = text(session, WTSDomainName);
        if domain.is_empty() {
            user.to_string()
        } else {
            format!("{domain}\\{user}")
        }
    }

    pub fn client_name(session: u32) -> String {
        text(session, WTSClientName)
    }

    pub fn active(session: u32) -> bool {
        Answer::of(session, WTSConnectState).and_then(|answer| answer.value::<WTS_CONNECTSTATE_CLASS>()) == Some(WTSActive)
    }

    /// The type of the protocol: 0 is the console; a remote stack is «rdp».
    pub fn protocol(session: u32) -> &'static str {
        match Answer::of(session, WTSClientProtocolType).and_then(|answer| answer.value::<u16>()) {
            Some(0) | None => "console",
            Some(_) => "rdp",
        }
    }

    pub fn client_address(session: u32) -> String {
        let Some(address) = Answer::of(session, WTSClientAddress).and_then(|answer| answer.value::<WTS_CLIENT_ADDRESS>()) else { return String::new() };
        let bytes = address.Address;
        match address.AddressFamily {
            // AF_INET: the four bytes of the address follow two bytes of the port.
            2 => format!("{}.{}.{}.{}", bytes[2], bytes[3], bytes[4], bytes[5]),
            // AF_INET6
            23 => (0..8).map(|group| format!("{:x}", u16::from(bytes[2 + group * 2]) << 8 | u16::from(bytes[3 + group * 2]))).collect::<Vec<_>>().join(":"),
            _ => String::new(),
        }
    }

    pub fn logon_ticks(session: u32) -> i64 {
        Answer::of(session, WTSSessionInfo).and_then(|answer| answer.value::<WTSINFOW>()).map_or(0, |info| info.LogonTime)
    }

    pub fn all() -> Option<Vec<(u32, bool)>> {
        let mut list: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
        let mut count = 0u32;
        // SAFETY: the API allocates `count` entries, which are copied out and freed.
        unsafe {
            if WTSEnumerateSessionsW(Some(WTS_CURRENT_SERVER_HANDLE), 0, 1, &mut list, &mut count).is_err() || list.is_null() {
                return None;
            }
            let ids = std::slice::from_raw_parts(list, count as usize).iter().map(|entry| (entry.SessionId, entry.State == WTSActive)).collect();
            WTSFreeMemory(list.cast());
            Some(ids)
        }
    }

    pub fn active_users() -> Option<Vec<u32>> {
        let mut sessions = Vec::new();
        for (id, active) in all()? {
            if id != 0 && active && !Answer::of(id, WTSUserName)?.text().is_empty() {
                sessions.push(id);
            }
        }
        Some(sessions)
    }
}

#[cfg(not(windows))]
mod imp {
    // Stage 2 (Linux, macOS) records terminals, not screens: there is no session to read here yet.
    pub fn user(_session: u32) -> String {
        String::new()
    }
    pub fn full_name(_session: u32, user: &str) -> String {
        user.to_string()
    }
    pub fn client_name(_session: u32) -> String {
        String::new()
    }
    pub fn active(_session: u32) -> bool {
        false
    }
    pub fn protocol(_session: u32) -> &'static str {
        "console"
    }
    pub fn client_address(_session: u32) -> String {
        String::new()
    }
    pub fn logon_ticks(_session: u32) -> i64 {
        0
    }
    pub fn all() -> Option<Vec<(u32, bool)>> {
        Some(Vec::new())
    }
    pub fn active_users() -> Option<Vec<u32>> {
        Some(Vec::new())
    }
}

/// Whether the agent sees every session of the computer: it does as a service (session 0); started by a person
/// it sees the session it runs in.
pub fn every_session() -> bool {
    session::current_session() == 0
}

/// The session this process runs in.
pub fn current() -> u32 {
    session::current_session()
}

/// The session at the keyboard and screen of the computer; `None` while there is none (a switch in progress).
pub fn console() -> Option<u32> {
    session::console_session()
}

/// The account logged on to a session, without its domain; empty when nobody is.
pub fn user(session: u32) -> String {
    imp::user(session)
}

/// Whether the session is the one its person works in right now (not disconnected, not switched away from).
pub fn active(session: u32) -> bool {
    imp::active(session)
}

/// The moment of the logon as a FILETIME: tells a new logon from a restart of the agent in a session whose
/// number was used again. 0 when unknown.
pub fn logon_ticks(session: u32) -> i64 {
    imp::logon_ticks(session)
}

/// The logon sessions with a person in them, with what is needed to record and report them.
pub fn enumerate(every_session: bool) -> Vec<LogonSession> {
    let ids = if every_session { imp::all().unwrap_or_default().into_iter().map(|(id, _)| id).collect() } else { vec![current()] };
    ids.into_iter()
        .filter_map(|id| {
            let user = imp::user(id);
            (!user.is_empty()).then(|| LogonSession {
                wts: id,
                logon_ticks: imp::logon_ticks(id),
                active: imp::active(id),
                username: imp::full_name(id, &user),
                protocol: imp::protocol(id).to_string(),
                client_address: imp::client_address(id),
                client_name: imp::client_name(id),
            })
        })
        .collect()
}

/// The sessions the agent may see right now.
pub fn visible() -> Vec<LogonSession> {
    enumerate(every_session())
}

/// Interactive, signed-in Windows sessions. `None` means the active sessions could not be determined.
pub fn active_sessions() -> Option<Vec<u32>> {
    if every_session() {
        imp::active_users()
    } else {
        Some(vec![current()].into_iter().filter(|id| imp::active(*id) && !imp::user(*id).is_empty()).collect())
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn the_session_of_this_process_is_read_the_way_the_helper_reads_it() {
        assert!(!every_session(), "a check runs in the session of a person, not as a service");
        let sessions = enumerate(false);
        // A person runs the checks: the session has a user, a logon time and a protocol. Without one (a build
        // machine) the list is empty and nothing more can be said.
        for session in &sessions {
            assert_eq!(session.wts, current());
            assert!(!user(session.wts).is_empty());
            assert!(session.username.ends_with(&user(session.wts)));
            assert_eq!(session.logon_ticks, logon_ticks(session.wts));
            assert!(session.logon_ticks > 0, "the logon time tells logons apart");
            assert_eq!(session.active, active(session.wts));
            assert!(session.protocol == "console" || session.protocol == "rdp");
            assert_eq!(session.key(), format!("{}:{}", session.wts, session.logon_ticks));
        }
        assert!(sessions.len() <= 1);
        assert_eq!(visible(), sessions);
    }
}
