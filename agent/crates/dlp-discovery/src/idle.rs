//! The person at the computer (DS-03): how long they have not touched the keyboard or the mouse.

use std::time::Duration;

#[cfg(windows)]
mod imp {
    use std::time::Duration;

    use dlp_core::session;
    use windows::core::PWSTR;
    use windows::Win32::System::RemoteDesktop::{WTSFreeMemory, WTSQuerySessionInformationW, WTSSessionInfoEx, WTS_CURRENT_SERVER_HANDLE};
    use windows::Win32::System::SystemInformation::GetTickCount;
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

    /// Where the last input and the current time of a session lie in what Remote Desktop Services answer
    /// (`WTSINFOEXW`, level 1), and how long the answer must be to hold them.
    pub(super) const LAST_INPUT_AT: usize = 192;
    pub(super) const CURRENT_TIME_AT: usize = 200;
    pub(super) const ANSWER_BYTES: usize = 208;

    pub fn user_idle() -> Option<Duration> {
        if session::current_session() != 0 {
            own_session_idle()
        } else {
            console_session_idle()
        }
    }

    /// In the session of the person Windows tells the time of the last input directly.
    fn own_session_idle() -> Option<Duration> {
        let mut info = LASTINPUTINFO { cbSize: size_of::<LASTINPUTINFO>() as u32, dwTime: 0 };
        // SAFETY: info is a valid structure of the size written into it.
        if !unsafe { GetLastInputInfo(&mut info) }.as_bool() {
            return None;
        }
        // Both counts are milliseconds since the start of the system and wrap together.
        // SAFETY: no arguments, no pointers.
        let now = unsafe { GetTickCount() };
        Some(Duration::from_millis(u64::from(now.wrapping_sub(info.dwTime))))
    }

    /// A service (session 0) sees no input of its own: it asks Remote Desktop Services about the session at the
    /// console, as the C# agent did. Windows leaves the time of the last input empty for some sessions; then it
    /// cannot be told. Windows keeps that time current for Remote Desktop sessions; for a person at the computer
    /// itself it was seen to stay at the moment the session was connected, so a service takes such a person for
    /// away. A process in the session of the person knows better; the main program can give the scanner its
    /// answer (`DiscoveryScanner::with_user_idle`).
    pub(super) fn console_session_idle() -> Option<Duration> {
        let session = session::console_session()?;
        let mut buffer = PWSTR::null();
        let mut bytes = 0u32;
        // SAFETY: the API allocates the buffer, of `bytes` bytes, which is freed with WTSFreeMemory below; the two
        // times are read inside it only when it is long enough, without assuming an alignment.
        let (last_input, current) = unsafe {
            WTSQuerySessionInformationW(Some(WTS_CURRENT_SERVER_HANDLE), session, WTSSessionInfoEx, &mut buffer, &mut bytes).ok()?;
            if buffer.is_null() {
                return None;
            }
            let start = buffer.0.cast::<u8>();
            let times = (bytes as usize >= ANSWER_BYTES)
                .then(|| (start.add(LAST_INPUT_AT).cast::<i64>().read_unaligned(), start.add(CURRENT_TIME_AT).cast::<i64>().read_unaligned()));
            WTSFreeMemory(buffer.0.cast());
            times?
        };
        if last_input <= 0 || current <= 0 {
            return None;
        }
        // Both are counts of 100 nanoseconds.
        Some(Duration::from_nanos((current - last_input).max(0) as u64 * 100))
    }
}

#[cfg(not(windows))]
mod imp {
    use std::time::Duration;

    // Stage 2 (Linux, macOS) asks the session of the desktop; until then it cannot be told and a scan does not wait.
    pub fn user_idle() -> Option<Duration> {
        None
    }
}

/// How long the person has not touched the keyboard or the mouse; `None` when it cannot be told. In the session
/// of the person (the agent as a plain process) Windows says it directly; the service asks Remote Desktop
/// Services about the console session (last input and current time of that session).
pub fn user_idle() -> Option<Duration> {
    imp::user_idle()
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::mem::offset_of;
    use windows::Win32::System::RemoteDesktop::{WTSINFOEXW, WTSINFOEX_LEVEL1_W};

    #[test]
    fn the_times_of_a_session_are_read_where_windows_keeps_them() {
        let level = offset_of!(WTSINFOEXW, Data);
        assert_eq!(level + offset_of!(WTSINFOEX_LEVEL1_W, LastInputTime), imp::LAST_INPUT_AT);
        assert_eq!(level + offset_of!(WTSINFOEX_LEVEL1_W, CurrentTime), imp::CURRENT_TIME_AT);
        assert_eq!(imp::CURRENT_TIME_AT + size_of::<i64>(), imp::ANSWER_BYTES);
        assert!(size_of::<WTSINFOEXW>() >= imp::ANSWER_BYTES);
    }

    #[test]
    fn the_time_since_the_last_input_is_told_in_the_session_of_the_person() {
        // The tests run in the session of a person, not as a service: the direct question is the one answered.
        if dlp_core::session::current_session() != 0 {
            let idle = user_idle().expect("the session of a person tells its last input");
            assert!(idle < Duration::from_secs(60 * 60 * 24 * 50), "{idle:?}");
        }
        // The question a service asks about the console session may be asked by anybody. Its answer is a time
        // that passed, or none: never a failure.
        if let Some(idle) = imp::console_session_idle() {
            assert!(idle < Duration::from_secs(60 * 60 * 24 * 365), "{idle:?}");
        }
    }
}
