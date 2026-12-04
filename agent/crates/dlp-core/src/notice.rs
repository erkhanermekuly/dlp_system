//! Visible notices to the person at the computer (AG-09, AG-10: monitoring is never hidden). Shown through the
//! message service of Windows in the session of the console, which works from a service in session 0. Routine
//! notices are off unless `DLP_USER_NOTICES_ENABLED=true` was chosen at installation; what the person must act on
//! (a medium taken away, a program closed) is always told. Remote Desktop sessions other than the console are not
//! addressed.

use std::sync::Mutex;

use crate::clock;

const DEFAULT_TITLE: &str = "University DLP";

static LAST_SHOWN: Mutex<Option<u64>> = Mutex::new(None);

/// Whether routine notices were switched on at installation.
pub fn enabled() -> bool {
    std::env::var("DLP_USER_NOTICES_ENABLED").is_ok_and(|value| value == "true")
}

/// At most `length` characters (UTF-16 units, as the message box counts them).
pub fn clip(value: &str, length: usize) -> String {
    let mut units = 0;
    let mut end = value.len();
    for (at, character) in value.char_indices() {
        // A character outside the basic plane takes two units; it is kept whole or left out.
        if units + character.len_utf16() > length {
            end = at;
            break;
        }
        units += character.len_utf16();
    }
    value[..end].to_string()
}

fn caption(title: &str) -> String {
    clip(if title.trim().is_empty() { DEFAULT_TITLE } else { title }, 80)
}

#[cfg(windows)]
mod imp {
    use windows::core::PCWSTR;
    use windows::Win32::System::RemoteDesktop::{WTSSendMessageW, WTS_CURRENT_SERVER_HANDLE};
    use windows::Win32::UI::WindowsAndMessaging::{MESSAGEBOX_RESULT, MESSAGEBOX_STYLE};

    /// Hands a message box to the session; `Some(answer)` when it was handed over (answer 0 when not waited for).
    pub fn send(session: u32, title: &str, text: &str, style: u32, timeout_seconds: u32, wait: bool) -> Option<i32> {
        let title: Vec<u16> = title.encode_utf16().collect();
        let text: Vec<u16> = text.encode_utf16().collect();
        let mut response = MESSAGEBOX_RESULT(0);
        // SAFETY: both buffers are valid for the byte lengths passed; the API copies them before it returns.
        let sent = unsafe {
            WTSSendMessageW(
                Some(WTS_CURRENT_SERVER_HANDLE),
                session,
                PCWSTR(title.as_ptr()),
                (title.len() * 2) as u32,
                PCWSTR(text.as_ptr()),
                (text.len() * 2) as u32,
                MESSAGEBOX_STYLE(style),
                timeout_seconds,
                &mut response,
                wait,
            )
        };
        sent.is_ok().then_some(response.0)
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn send(_session: u32, _title: &str, _text: &str, _style: u32, _timeout_seconds: u32, _wait: bool) -> Option<i32> {
        None
    }
}

const INFORMATION: u32 = 0x40; // MB_OK | MB_ICONINFORMATION
const TOPMOST: u32 = 0x40000;
const YES_NO_QUESTION: u32 = 0x4 | 0x30 | 0x1000 | TOPMOST; // MB_YESNO | MB_ICONWARNING | MB_SYSTEMMODAL | MB_TOPMOST

/// Asks the person at the console a yes/no question and waits for the answer: `Some(true)`, `Some(false)`, or
/// `None` when nobody answered in time or nobody is logged on. Not behind the opt-in of notices: it is used only
/// where the agent has just taken something away and the person must learn why and what to do.
pub fn ask(title: &str, text: &str, timeout_seconds: u32) -> Option<bool> {
    let session = crate::session::console_session()?;
    match imp::send(session, &caption(title), &clip(text, 800), YES_NO_QUESTION, timeout_seconds, true)? {
        6 => Some(true),  // IDYES
        7 => Some(false), // IDNO
        _ => None,        // a timeout
    }
}

/// Tells the person something they need to act on (as [`ask`]: not behind the opt-in); does not wait.
pub fn tell(title: &str, text: &str, timeout_seconds: u32) {
    if let Some(session) = crate::session::console_session() {
        tell_session(session, title, text, timeout_seconds);
    }
}

/// Sends a notice to the Windows session where the operation happened.
pub fn tell_session(session: u32, title: &str, text: &str, timeout_seconds: u32) {
    if session != 0 {
        imp::send(session, &caption(title), &clip(text, 800), INFORMATION | TOPMOST, timeout_seconds, false);
    }
}

/// A routine notice; true when it was handed to the session. At most one per 30 seconds, and only where notices
/// were switched on.
pub fn show(title: &str, text: &str, timeout_seconds: u32) -> bool {
    if !enabled() || text.trim().is_empty() {
        return false;
    }
    let mut last = LAST_SHOWN.lock().unwrap_or_else(|e| e.into_inner());
    let now = clock::ticks();
    if last.is_some_and(|shown| now.saturating_sub(shown) < 30_000) {
        return false;
    }
    let Some(session) = crate::session::console_session() else { return false };
    // The agent never blocks on the person; the box closes by itself after the timeout.
    if imp::send(session, &caption(title), &clip(text, 500), INFORMATION, timeout_seconds, false).is_none() {
        return false;
    }
    *last = Some(now);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_texts_are_cut_and_an_empty_title_gets_the_name_of_the_product() {
        assert_eq!(clip("короткий", 80), "короткий");
        assert_eq!(clip("абвгд", 3), "абв");
        assert_eq!(clip("аб😀в", 3), "аб");
        assert_eq!(clip("аб😀в", 4), "аб😀");
        assert_eq!(caption("  "), "University DLP");
        assert_eq!(caption("Своё"), "Своё");
    }

    #[test]
    fn routine_notices_stay_off_until_chosen_at_installation() {
        std::env::remove_var("DLP_USER_NOTICES_ENABLED");
        assert!(!enabled());
        assert!(!show("University DLP", "текст", 1));
    }
}
