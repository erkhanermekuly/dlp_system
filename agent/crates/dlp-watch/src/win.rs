//! Small things every call into Windows of this crate needs.

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;

use windows::Win32::Foundation::{CloseHandle, HANDLE};

/// A text as Windows takes it: UTF-16 with the closing zero.
pub(crate) fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

/// A text Windows wrote into a buffer, up to its closing zero.
pub(crate) fn text(buffer: &[u16]) -> String {
    let end = buffer.iter().position(|unit| *unit == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}

/// The error of a call as the rest of the agent reads it: with the code of the system, which the events of the
/// supervisor carry («capture_helper_start», code 5).
pub(crate) fn os_error(error: windows::core::Error) -> io::Error {
    let code = error.code().0;
    if (code as u32) & 0xFFFF_0000 == 0x8007_0000 {
        io::Error::from_raw_os_error(code & 0xFFFF)
    } else {
        io::Error::other(format!("0x{:08X}", code as u32))
    }
}

/// The error the last call of this thread left.
pub(crate) fn last_error() -> io::Error {
    io::Error::last_os_error()
}

/// A handle that is closed when it goes out of use.
pub(crate) struct Handle(pub HANDLE);

// SAFETY: a kernel handle is a number valid in the whole process; the calls made on it here are thread-safe.
unsafe impl Send for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: the handle is owned by this value and closed once.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}
