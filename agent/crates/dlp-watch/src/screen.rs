//! The screen of the session this process runs in (WT-03): still pictures of every monitor, the window in front
//! and whether the desktop of the person is the one shown. Everything is read by polling with the plain calls of
//! Windows (GDI); nothing is hooked or injected.

use std::io;
use std::sync::Mutex;
use std::time::Duration;

use windows::core::{BOOL, PWSTR};
use windows::Win32::Foundation::{HANDLE, HWND, LPARAM, RECT};
use windows::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, EnumDisplayMonitors, GdiFlush, GetDC, GetMonitorInfoW, MonitorFromWindow, ReleaseDC,
    SelectObject, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS, HBITMAP, HDC, HGDIOBJ, HMONITOR, MONITORINFO, MONITOR_DEFAULTTONEAREST, SRCCOPY,
};
use windows::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS};
use windows::Win32::System::StationsAndDesktops::{CloseDesktop, GetUserObjectInformationW, OpenInputDesktop, DESKTOP_CONTROL_FLAGS, DESKTOP_READOBJECTS, UOI_NAME};
use windows::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION};
use windows::Win32::UI::HiDpi::{SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2};
use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowTextW, GetWindowThreadProcessId};

use crate::capture_session::{ActiveWindow, Desktop};
use crate::picture::{self, CapturedFrame, Pixels};
use crate::win::{last_error, os_error, text, Handle};

/// The server numbers monitors 0..15.
const MAX_MONITORS: usize = 16;

/// Where a monitor lies on the desktop, in points of the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl Bounds {
    pub fn width(&self) -> i32 {
        self.right - self.left
    }

    pub fn height(&self) -> i32 {
        self.bottom - self.top
    }

    fn contains(&self, x: i32, y: i32) -> bool {
        (self.left..self.right).contains(&x) && (self.top..self.bottom).contains(&y)
    }

    fn of(bounds: RECT) -> Bounds {
        Bounds { left: bounds.left, top: bounds.top, right: bounds.right, bottom: bounds.bottom }
    }
}

/// Without this a scaled display (125 %, 150 %…) is seen through the compatibility scaling of Windows and the
/// picture comes out blurred and smaller than the screen. Called before the process makes a window; a process
/// that has chosen already keeps its choice.
pub fn use_physical_pixels() {
    // SAFETY: a constant in, nothing kept.
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

unsafe extern "system" fn collect(_monitor: HMONITOR, _context: HDC, bounds: *mut RECT, found: LPARAM) -> BOOL {
    // SAFETY: Windows passes the rectangle of the monitor and the pointer given to EnumDisplayMonitors below,
    // which points at a list that outlives the enumeration.
    unsafe {
        let found = &mut *(found.0 as *mut Vec<Bounds>);
        found.push(Bounds::of(*bounds));
    }
    true.into()
}

/// The monitors in a stable order: the primary one is number 0, the others follow from left to right, top to
/// bottom.
pub fn monitors() -> io::Result<Vec<Bounds>> {
    let mut found: Vec<Bounds> = Vec::new();
    // SAFETY: the callback only runs during the call and writes into `found`.
    if !unsafe { EnumDisplayMonitors(None, None, Some(collect), LPARAM(&raw mut found as isize)) }.as_bool() {
        return Err(last_error());
    }
    found.sort_by_key(|monitor| (i32::from(monitor.left != 0 || monitor.top != 0), monitor.left, monitor.top));
    found.truncate(MAX_MONITORS);
    Ok(found)
}

/// A picture in memory that Windows draws into: four bytes a point, rows from the top.
pub(crate) struct Canvas {
    pub context: HDC,
    bitmap: HBITMAP,
    previous: HGDIOBJ,
    bits: *const u8,
    width: usize,
    height: usize,
}

impl Canvas {
    pub fn new(width: i32, height: i32) -> io::Result<Canvas> {
        if width <= 0 || height <= 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "a picture without a size"));
        }
        let header = BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: width,
            // A negative height: the rows come from the top, as a picture is read.
            biHeight: -height,
            biPlanes: 1,
            biBitCount: 32,
            ..Default::default()
        };
        let layout = BITMAPINFO { bmiHeader: header, ..Default::default() };
        // SAFETY: the context and the bitmap are owned by the canvas and released when it goes.
        unsafe {
            let context = CreateCompatibleDC(None);
            if context.is_invalid() {
                return Err(last_error());
            }
            let mut canvas = Canvas { context, bitmap: HBITMAP::default(), previous: HGDIOBJ::default(), bits: std::ptr::null(), width: width as usize, height: height as usize };
            let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
            canvas.bitmap = CreateDIBSection(Some(context), &layout, DIB_RGB_COLORS, &mut bits, None, 0).map_err(os_error)?;
            if bits.is_null() {
                return Err(last_error());
            }
            canvas.bits = bits as *const u8;
            canvas.previous = SelectObject(context, canvas.bitmap.into());
            Ok(canvas)
        }
    }

    /// What has been drawn so far.
    pub fn pixels(&self) -> Pixels {
        // SAFETY: the bits belong to the bitmap, which lives as long as the canvas; their size is that of the
        // layout asked for. Windows is told to finish drawing before they are read.
        let bgra = unsafe {
            let _ = GdiFlush();
            std::slice::from_raw_parts(self.bits, self.width * self.height * 4).to_vec()
        };
        Pixels { width: self.width, height: self.height, bgra }
    }
}

impl Drop for Canvas {
    fn drop(&mut self) {
        // SAFETY: each object was made by this canvas and is released once, in the reverse order of its making.
        unsafe {
            if !self.previous.is_invalid() {
                SelectObject(self.context, self.previous);
            }
            if !self.bitmap.is_invalid() {
                let _ = DeleteObject(self.bitmap.into());
            }
            let _ = DeleteDC(self.context);
        }
    }
}

/// The pixels of one monitor as they are on screen now. An error when the session has no desktop that can be read.
pub fn grab(monitor: &Bounds) -> io::Result<Pixels> {
    let canvas = Canvas::new(monitor.width(), monitor.height())?;
    // SAFETY: the context of the screen is released before anything else happens.
    unsafe {
        let screen = GetDC(None);
        if screen.is_invalid() {
            return Err(last_error());
        }
        let copied = BitBlt(canvas.context, 0, 0, monitor.width(), monitor.height(), Some(screen), monitor.left, monitor.top, SRCCOPY);
        ReleaseDC(None, screen);
        copied.map_err(os_error)?;
    }
    Ok(canvas.pixels())
}

/// A picture of every monitor. A monitor whose picture cannot be made small enough for the server is left out.
pub fn capture_all() -> io::Result<Vec<CapturedFrame>> {
    let monitors = monitors()?;
    let mut frames = Vec::new();
    for (number, monitor) in monitors.iter().enumerate() {
        if let Some((width, height, jpeg)) = picture::to_jpeg(&grab(monitor)?, &picture::QUALITIES) {
            frames.push(CapturedFrame { monitor: number as i32, monitors: monitors.len() as i32, width, height, jpeg });
        }
    }
    Ok(frames)
}

/// The monitor a window is on.
fn monitor_of(window: isize) -> Option<Bounds> {
    let mut info = MONITORINFO { cbSize: std::mem::size_of::<MONITORINFO>() as u32, ..Default::default() };
    // SAFETY: a window handle that is no longer valid gives the nearest monitor or none; `info` is a valid place.
    unsafe { GetMonitorInfoW(MonitorFromWindow(HWND(window as *mut core::ffi::c_void), MONITOR_DEFAULTTONEAREST), &mut info) }.as_bool().then(|| Bounds::of(info.rcMonitor))
}

/// Live control: the monitor the person works on (the one that holds the window in front; the primary one when
/// there is none), encoded a little coarser than a recorded frame. Several monitors side by side in one picture
/// would be too small to read.
pub fn capture_live(window: isize) -> io::Result<CapturedFrame> {
    let monitors = monitors()?;
    if monitors.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no monitors"));
    }
    let on = if window == 0 { None } else { monitor_of(window) };
    let number = on
        .and_then(|bounds| {
            let centre = (bounds.left + bounds.width() / 2, bounds.top + bounds.height() / 2);
            monitors.iter().position(|monitor| *monitor == bounds).or_else(|| monitors.iter().position(|monitor| monitor.contains(centre.0, centre.1)))
        })
        .unwrap_or(0);
    let (width, height, jpeg) =
        picture::to_jpeg(&grab(&monitors[number])?, &picture::LIVE_QUALITIES).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "picture too large"))?;
    Ok(CapturedFrame { monitor: number as i32, monitors: monitors.len() as i32, width, height, jpeg })
}

/// The program of the window last seen in front: asked of Windows once, not at every look.
static KNOWN_PROGRAM: Mutex<(u32, String)> = Mutex::new((0, String::new()));

fn file_name(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_lowercase()
}

fn program_name(process: u32) -> String {
    // SAFETY: the handle is owned by `Handle`; the buffer is valid for the length passed with it.
    unsafe {
        if let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, process) {
            let handle = Handle(handle);
            let mut path = [0u16; 1024];
            let mut length = path.len() as u32;
            if QueryFullProcessImageNameW(handle.0, PROCESS_NAME_WIN32, PWSTR(path.as_mut_ptr()), &mut length).is_ok() {
                return file_name(&String::from_utf16_lossy(&path[..length as usize]));
            }
        }
        // A program of another account may refuse the question; the list of processes still knows its name.
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else { return String::new() };
        let snapshot = Handle(snapshot);
        let mut entry = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut listed = Process32FirstW(snapshot.0, &mut entry);
        while listed.is_ok() {
            if entry.th32ProcessID == process {
                return file_name(&text(&entry.szExeFile));
            }
            listed = Process32NextW(snapshot.0, &mut entry);
        }
    }
    String::new()
}

/// WT-04, WT-06: which program and window are in front.
pub fn probe() -> ActiveWindow {
    // SAFETY: the handle of the window is only passed back to Windows; the buffers are valid for their lengths.
    unsafe {
        let window = GetForegroundWindow();
        if window.0.is_null() {
            return ActiveWindow::default();
        }
        let mut title = [0u16; 512];
        let length = GetWindowTextW(window, &mut title).clamp(0, title.len() as i32) as usize;
        let mut process = 0u32;
        GetWindowThreadProcessId(window, Some(&mut process));
        let mut known = KNOWN_PROGRAM.lock().unwrap_or_else(|e| e.into_inner());
        if known.0 != process {
            *known = (process, program_name(process));
        }
        ActiveWindow { handle: window.0 as isize, process: known.1.clone(), title: String::from_utf16_lossy(&title[..length]), site: String::new() }
    }
}

/// False while another desktop has the input: the lock screen, a UAC prompt, a screen saver.
pub fn user_desktop_shown() -> bool {
    // SAFETY: the desktop handle is closed below; the buffer is valid for the size passed.
    unsafe {
        let Ok(desktop) = OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_READOBJECTS) else { return false };
        let mut name = [0u16; 64];
        let named = GetUserObjectInformationW(HANDLE(desktop.0), UOI_NAME, Some(name.as_mut_ptr().cast()), std::mem::size_of_val(&name) as u32, None).is_ok();
        let _ = CloseDesktop(desktop);
        named && text(&name).eq_ignore_ascii_case("Default")
    }
}

/// The desktop of the session this process runs in.
pub struct SystemDesktop {
    session: u32,
}

impl SystemDesktop {
    pub fn new(session: u32) -> SystemDesktop {
        SystemDesktop { session }
    }
}

impl Desktop for SystemDesktop {
    fn session_active(&mut self) -> bool {
        crate::wts::active(self.session)
    }

    fn probe(&mut self) -> ActiveWindow {
        probe()
    }

    fn user_desktop_shown(&mut self) -> bool {
        user_desktop_shown()
    }

    fn capture_all(&mut self) -> io::Result<Vec<CapturedFrame>> {
        capture_all()
    }

    fn capture_live(&mut self, window: isize) -> io::Result<CapturedFrame> {
        capture_live(window)
    }

    fn processor_time(&mut self) -> Duration {
        crate::process::own_processor_time()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::picture::tests::{is_jpeg, measure};

    /// The one real picture of the screen the checks take stays in memory: it is measured and dropped; nothing of
    /// it is written to disk or printed.
    #[test]
    fn every_monitor_is_captured_as_a_jpeg_of_the_expected_size() {
        use_physical_pixels();
        let monitors = monitors().unwrap();
        let frames = match capture_all() {
            Ok(frames) => frames,
            // A session without a desktop that can be read (a build machine, a locked remote session): nothing
            // can be checked there.
            Err(_) => {
                println!("screen capture NOT checked (this session has no readable desktop)");
                return;
            }
        };
        println!("real screen capture of {} monitor(s) checked in memory: {:?} bytes", frames.len(), frames.iter().map(|frame| (frame.width, frame.height, frame.jpeg.len())).collect::<Vec<_>>());
        assert!(!frames.is_empty() && frames.len() == monitors.len(), "not every monitor was captured");
        assert!(monitors[0].left == 0 && monitors[0].top == 0, "the primary monitor is not number 0");
        for frame in &frames {
            let monitor = monitors[frame.monitor as usize];
            let expected = picture::fit(monitor.width(), monitor.height());
            assert_eq!(frame.monitors as usize, monitors.len());
            assert_eq!((frame.width, frame.height), expected);
            assert!(frame.jpeg.len() <= picture::MAX_FRAME_BYTES && is_jpeg(&frame.jpeg));
            assert_eq!(measure(&frame.jpeg), Some(expected));
        }
        // The picture for the officer who watches: the monitor of the window in front, or the primary one.
        let live = capture_live(0).unwrap();
        assert_eq!((live.monitor, live.monitors as usize), (0, monitors.len()));
        assert!(is_jpeg(&live.jpeg) && measure(&live.jpeg) == Some((live.width, live.height)));
        let window = probe();
        let front = capture_live(window.handle).unwrap();
        assert!((front.monitor as usize) < monitors.len());
    }

    #[test]
    fn the_calls_the_helper_makes_at_every_look_work_in_this_session() {
        // What they return depends on what the person at this computer is doing: only their form is checked.
        let window = probe();
        if window.handle != 0 {
            assert_eq!(window.process, window.process.to_lowercase());
            assert!(!window.process.contains('\\'));
            assert!(window.title.encode_utf16().count() < 512);
        } else {
            assert!(window.process.is_empty() && window.title.is_empty());
        }
        let _ = user_desktop_shown();
        let mut desktop = SystemDesktop::new(crate::wts::current());
        assert_eq!(desktop.session_active(), crate::wts::active(crate::wts::current()));
        let used = desktop.processor_time();
        assert!(desktop.processor_time() >= used);
        // The name of a program is found for this very process, with its extension, in lower case.
        let own = program_name(std::process::id());
        assert!(own.ends_with(".exe") && own == own.to_lowercase(), "{own}");
        assert_eq!(program_name(u32::MAX - 3), "");
    }
}
