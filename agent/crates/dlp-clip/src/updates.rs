//! Windows posts clipboard changes to a message-only window in the session being watched.

use std::time::Duration;

use windows::core::w;
use windows::Win32::Foundation::{HWND, WAIT_FAILED};
use windows::Win32::System::DataExchange::{AddClipboardFormatListener, RemoveClipboardFormatListener};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DestroyWindow, MsgWaitForMultipleObjectsEx, PeekMessageW, HWND_MESSAGE, MSG, MWMO_INPUTAVAILABLE, PM_REMOVE, QS_POSTMESSAGE,
    WINDOW_EX_STYLE, WINDOW_STYLE, WM_CLIPBOARDUPDATE,
};

/// Lives on the copy worker's thread. The window takes no focus and holds no clipboard data.
pub(crate) struct Listener(HWND);

impl Listener {
    pub(crate) fn new() -> Option<Self> {
        // SAFETY: the system class needs no registration, and this thread owns and destroys the window.
        let window = unsafe {
            CreateWindowExW(WINDOW_EX_STYLE(0), w!("STATIC"), w!(""), WINDOW_STYLE(0), 0, 0, 0, 0, Some(HWND_MESSAGE), None, None, None)
        }.ok()?;
        let listener = Self(window);
        // SAFETY: the window remains alive until the listener is dropped.
        unsafe { AddClipboardFormatListener(window) }.ok()?;
        Some(listener)
    }

    /// Waits for a change, with a timeout for retries and for sequence polling. Coalesces queued notices.
    pub(crate) fn wait(&self, timeout: Duration) -> bool {
        let mut message = MSG::default();
        let mut updated = false;
        // SAFETY: the queue belongs to this thread, which is the owner of `self.0`.
        unsafe {
            let millis = timeout.as_millis().min(u128::from(u32::MAX - 1)) as u32;
            if MsgWaitForMultipleObjectsEx(None, millis, QS_POSTMESSAGE, MWMO_INPUTAVAILABLE) == WAIT_FAILED {
                std::thread::sleep(timeout);
            }
            while PeekMessageW(&mut message, Some(self.0), 0, 0, PM_REMOVE).as_bool() {
                updated |= message.message == WM_CLIPBOARDUPDATE;
            }
        }
        updated
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        // SAFETY: the listener is removed and its window destroyed on their owning thread.
        unsafe {
            let _ = RemoveClipboardFormatListener(self.0);
            let _ = DestroyWindow(self.0);
        }
    }
}
