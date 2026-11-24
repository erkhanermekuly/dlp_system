//! The watermark over the screen («Устройства → Настройки агента → Водяной знак»): a grid of a short text — the
//! person, the computer, its address, the date and the time — over every window, faint enough not to hinder work and
//! plain on a photo of the screen. A photo of a list taken with a telephone then names who showed it and when.
//!
//! It is a window of its own over the whole of the screens: always on top, transparent for the mouse, no button on
//! the taskbar, never taking the focus. Nothing of the screen is read or kept: the window only draws. The service
//! keeps a helper (`--watermark`) in the session of the person at the console, as it does for the clipboard; an agent
//! started by a person draws in its own session.

use std::net::UdpSocket;
use std::path::Path;

use dlp_core::look::Watermark;
use dlp_core::session;

/// The argument of the helper mode, followed by the number of the agent process.
pub const HELPER_ARGUMENT: &str = "--watermark";

/// The address of this computer in its network (the one a connection outward would leave from); "" without a network.
fn address() -> String {
    // No packet leaves: connecting a UDP socket only chooses the route.
    UdpSocket::bind("0.0.0.0:0")
        .and_then(|socket| socket.connect("10.254.254.254:9").map(|()| socket))
        .and_then(|socket| socket.local_addr())
        .map(|local| local.ip())
        .ok()
        .filter(|ip| !ip.is_unspecified() && !ip.is_loopback())
        .map(|ip| ip.to_string())
        .unwrap_or_default()
}

/// The facts the text is filled with, as of now.
pub fn facts() -> Vec<(&'static str, String)> {
    let user = session::session_user(session::current_session());
    let user = if user.is_empty() { std::env::var("USERNAME").unwrap_or_default() } else { user };
    let domain = user.split_once('\\').map(|(domain, _)| domain.to_string()).unwrap_or_else(|| std::env::var("USERDOMAIN").unwrap_or_default());
    let now = dlp_core::clock::now();
    let local = now.to_offset(time::UtcOffset::current_local_offset().unwrap_or(time::UtcOffset::UTC));
    vec![
        ("user", user),
        ("computer", std::env::var("COMPUTERNAME").unwrap_or_default()),
        ("ip", address()),
        ("domain", domain),
        ("date", format!("{:02}.{:02}.{}", local.day(), u8::from(local.month()), local.year())),
        ("time", format!("{:02}:{:02}", local.hour(), local.minute())),
    ]
}

/// The lines of the watermark: the text filled with the facts, blank lines left out, each at most 120 characters.
pub fn lines(mark: &Watermark, facts: &[(&str, String)]) -> Vec<String> {
    let facts: Vec<(&str, &str)> = facts.iter().map(|(name, value)| (*name, value.as_str())).collect();
    mark.fill(&facts).lines().map(|line| line.trim().chars().take(120).collect::<String>()).filter(|line| !line.is_empty()).take(6).collect()
}

/// The settings of the watermark kept by the agent.
fn wanted(root: &Path) -> Watermark {
    dlp_core::look::load(root).watermark
}

#[cfg(windows)]
pub use imp::{follow, paint};
#[cfg(all(windows, test))]
use imp::KEY;

#[cfg(windows)]
mod imp {
    use std::cell::RefCell;
    use std::path::Path;
    use std::time::{Duration, Instant};

    use dlp_core::look::Watermark;
    use dlp_core::stop::StopToken;
    use windows::core::{w, PCWSTR};
    use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows::Win32::Graphics::Gdi::{
        BeginPaint, CreateFontW, CreateSolidBrush, DeleteObject, EndPaint, FillRect, InvalidateRect, SelectObject, SetBkMode, SetTextColor, TextOutW,
        CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, FF_DONTCARE, FW_NORMAL, HDC, NONANTIALIASED_QUALITY, OUT_DEFAULT_PRECIS, PAINTSTRUCT, TRANSPARENT,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::HiDpi::{SetThreadDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2};
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetSystemMetrics, PeekMessageW, RegisterClassW, SetLayeredWindowAttributes,
        SetWindowPos, ShowWindow, TranslateMessage, HWND_TOPMOST, LWA_ALPHA, LWA_COLORKEY, MSG, PM_REMOVE, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN,
        SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SW_SHOWNOACTIVATE, WM_ERASEBKGND, WM_PAINT, WNDCLASSW, WS_EX_LAYERED,
        WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_EX_TRANSPARENT, WS_POPUP,
    };

    use super::{facts, lines, wanted};

    /// The colour the window treats as see-through: everything but the text.
    pub const KEY: (u8, u8, u8) = (255, 0, 255);

    fn colorref((red, green, blue): (u8, u8, u8)) -> COLORREF {
        COLORREF(u32::from(red) | (u32::from(green) << 8) | (u32::from(blue) << 16))
    }

    thread_local! {
        /// What the window of this thread draws.
        static SHOWN: RefCell<(Watermark, Vec<String>)> = RefCell::new((Watermark::default(), Vec::new()));
    }

    /// Draws the grid of the text over `width` × `height` on the see-through colour. Used by the window and by the tests.
    pub fn paint(dc: HDC, width: i32, height: i32, mark: &Watermark, lines: &[String]) {
        // SAFETY: GDI calls on a device context the caller holds; every object made here is deleted here.
        unsafe {
            let brush = CreateSolidBrush(colorref(KEY));
            FillRect(dc, &RECT { left: 0, top: 0, right: width, bottom: height }, brush);
            let _ = DeleteObject(brush.into());
            if lines.is_empty() {
                return;
            }
            let size = mark.font_size.clamp(8, 72) as i32;
            let angle = mark.angle.clamp(-90, 90);
            let face: Vec<u16> = mark.font.encode_utf16().take(31).chain(Some(0)).collect();
            let font = CreateFontW(
                -size, 0, angle * 10, angle * 10, FW_NORMAL.0 as i32, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                // Without smoothing: smoothed edges would mix with the see-through colour into a coloured fringe.
                NONANTIALIASED_QUALITY, FF_DONTCARE.0 as u32, PCWSTR(face.as_ptr()),
            );
            let before = SelectObject(dc, font.into());
            SetBkMode(dc, TRANSPARENT);
            let color = if mark.rgb() == KEY { (254, 0, 254) } else { mark.rgb() };
            SetTextColor(dc, colorref(color));
            let (sine, cosine) = (f64::from(angle).to_radians().sin(), f64::from(angle).to_radians().cos());
            let line_height = f64::from(size) * 1.35;
            let (step_x, step_y) = (mark.step_x.clamp(100, 3000) as i32, mark.step_y.clamp(60, 3000) as i32);
            // A text turned by the angle reaches beyond its start: the grid starts before the screen and ends after it.
            let mut row = 0;
            let mut y = -height / 2;
            while y < height + height / 2 {
                let shift = if row % 2 == 1 { step_x / 2 } else { 0 };
                let mut x = -width / 2 + shift;
                while x < width + width / 2 {
                    for (index, line) in lines.iter().enumerate() {
                        let offset = line_height * index as f64;
                        let text: Vec<u16> = line.encode_utf16().collect();
                        let _ = TextOutW(dc, x + (sine * offset) as i32, y + (cosine * offset) as i32, &text);
                    }
                    x += step_x;
                }
                y += step_y;
                row += 1;
            }
            SelectObject(dc, before);
            let _ = DeleteObject(font.into());
        }
    }

    unsafe extern "system" fn window_procedure(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        match message {
            WM_ERASEBKGND => LRESULT(1),
            WM_PAINT => {
                let mut paint_struct = PAINTSTRUCT::default();
                // SAFETY: the window is this thread's; BeginPaint and EndPaint pair up.
                unsafe {
                    let dc = BeginPaint(window, &mut paint_struct);
                    let (width, height) = (GetSystemMetrics(SM_CXVIRTUALSCREEN), GetSystemMetrics(SM_CYVIRTUALSCREEN));
                    SHOWN.with(|shown| {
                        let shown = shown.borrow();
                        super::paint(dc, width, height, &shown.0, &shown.1);
                    });
                    let _ = EndPaint(window, &paint_struct);
                }
                LRESULT(0)
            }
            // SAFETY: what this window does not handle goes to Windows.
            _ => unsafe { DefWindowProcW(window, message, wparam, lparam) },
        }
    }

    struct Overlay {
        window: HWND,
        place: (i32, i32, i32, i32),
        opacity: u32,
    }

    impl Overlay {
        fn screens() -> (i32, i32, i32, i32) {
            // SAFETY: plain queries of the system.
            unsafe { (GetSystemMetrics(SM_XVIRTUALSCREEN), GetSystemMetrics(SM_YVIRTUALSCREEN), GetSystemMetrics(SM_CXVIRTUALSCREEN), GetSystemMetrics(SM_CYVIRTUALSCREEN)) }
        }

        fn open(opacity: u32) -> Option<Overlay> {
            let place = Self::screens();
            // SAFETY: a class registered once per thread (a second registration fails harmlessly); the window is
            // destroyed by `close`.
            unsafe {
                let instance = GetModuleHandleW(None).ok()?;
                let class = WNDCLASSW { lpfnWndProc: Some(window_procedure), hInstance: instance.into(), lpszClassName: w!("UniversityDlpWatermark"), ..WNDCLASSW::default() };
                RegisterClassW(&class);
                let window = CreateWindowExW(
                    WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                    w!("UniversityDlpWatermark"),
                    w!("University DLP"),
                    WS_POPUP,
                    place.0,
                    place.1,
                    place.2,
                    place.3,
                    None,
                    None,
                    Some(instance.into()),
                    None,
                )
                .ok()?;
                let overlay = Overlay { window, place, opacity };
                overlay.set_opacity(opacity);
                let _ = ShowWindow(window, SW_SHOWNOACTIVATE);
                Some(overlay)
            }
        }

        fn set_opacity(&self, opacity: u32) {
            let alpha = (opacity.clamp(1, 100) * 255 / 100) as u8;
            // SAFETY: the window is alive.
            unsafe {
                let _ = SetLayeredWindowAttributes(self.window, super::imp::colorref(KEY), alpha, LWA_COLORKEY | LWA_ALPHA);
            }
        }

        fn repaint(&self) {
            // SAFETY: the window is alive.
            unsafe {
                let _ = InvalidateRect(Some(self.window), None, true);
            }
        }

        fn keep_on_top(&self) {
            // SAFETY: the window is alive.
            unsafe {
                let _ = SetWindowPos(self.window, Some(HWND_TOPMOST), 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            }
        }

        fn close(self) {
            // SAFETY: the window is this thread's.
            unsafe {
                let _ = DestroyWindow(self.window);
            }
        }
    }

    fn pump() {
        let mut message = MSG::default();
        // SAFETY: the messages of this thread's windows.
        unsafe {
            while PeekMessageW(&mut message, None, 0, 0, PM_REMOVE).as_bool() {
                let _ = TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
    }

    /// Draws the watermark while the console asks for it, until `stop`; `ends` says when to end besides (the agent
    /// of a helper is gone, a helper whose watermark was switched off).
    pub fn follow(root: &Path, stop: &StopToken, ends: &dyn Fn(bool) -> bool) {
        // Real pixels on every screen, whatever its scale.
        // SAFETY: a setting of this thread only.
        unsafe {
            let _ = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        }
        let mut overlay: Option<Overlay> = None;
        let mut looked = Instant::now() - Duration::from_secs(60);
        let mut topped = Instant::now();
        loop {
            pump();
            if looked.elapsed() >= Duration::from_secs(5) {
                looked = Instant::now();
                let mark = wanted(root);
                if ends(mark.enabled) {
                    break;
                }
                if mark.enabled {
                    let shown = lines(&mark, &facts());
                    let changed = SHOWN.with(|now| {
                        let mut now = now.borrow_mut();
                        let changed = now.0 != mark || now.1 != shown;
                        *now = (mark.clone(), shown);
                        changed
                    });
                    // The screens changed (a monitor came or went): the window is made anew over all of them.
                    if overlay.as_ref().is_some_and(|open| open.place != Overlay::screens()) {
                        if let Some(open) = overlay.take() {
                            open.close();
                        }
                    }
                    match &mut overlay {
                        None => overlay = Overlay::open(mark.opacity),
                        Some(open) => {
                            if open.opacity != mark.opacity {
                                open.set_opacity(mark.opacity);
                                open.opacity = mark.opacity;
                            }
                            if changed {
                                open.repaint();
                            }
                        }
                    }
                } else if let Some(open) = overlay.take() {
                    open.close();
                }
            }
            // A window put on top later (a video player, a presentation) does not hide the watermark for long.
            if topped.elapsed() >= Duration::from_secs(2) {
                topped = Instant::now();
                if let Some(open) = &overlay {
                    open.keep_on_top();
                }
            }
            if stop.wait(Duration::from_millis(100)) {
                break;
            }
        }
        if let Some(open) = overlay.take() {
            open.close();
        }
    }
}

/// An agent started by a person: the watermark of its own session, until the agent stops.
#[cfg(windows)]
pub fn run_here(root: &Path, stop: &dlp_core::stop::StopToken) {
    follow(root, stop, &|_| false);
}

/// The service: a helper in the session of the console while the watermark is switched on. A helper ends by itself
/// when the agent ends, its session does, or the watermark is switched off; one that ended otherwise is started again.
#[cfg(windows)]
pub fn supervise(root: std::path::PathBuf, stop: &dlp_core::stop::StopToken) {
    let mut helpers: std::collections::BTreeMap<u32, dlp_watch::Process> = std::collections::BTreeMap::new();
    let mut refused = false;
    while !stop.wait(std::time::Duration::from_secs(5)) {
        helpers.retain(|_, helper| !helper.exited());
        if !wanted(&root).enabled {
            continue;
        }
        let Some(console) = session::console_session().filter(|console| *console != 0 && !session::session_user(*console).is_empty()) else { continue };
        if helpers.contains_key(&console) {
            continue;
        }
        match dlp_watch::start_in_session(console, &format!("{HELPER_ARGUMENT} {}", std::process::id()), Some(&root)) {
            Ok(helper) => {
                log::info!("The watermark was started in session {console}");
                helpers.insert(console, helper);
                refused = false;
            }
            Err(error) if !refused => {
                log::warn!("The watermark could not be started in session {console} ({})", error.kind());
                refused = true;
            }
            Err(_) => {}
        }
    }
}

/// The whole of the `--watermark` mode: the watermark inside the session of a person, for the service that started
/// it. Ends with the agent, or when the watermark is switched off.
#[cfg(windows)]
pub fn helper(agent: u32) -> i32 {
    let root = dlp_core::fsx::data_root();
    dlp_core::logging::start(Some(&root), "watermark.log", false);
    let Ok(agent) = dlp_watch::Process::open(agent) else {
        log::error!("The agent this watermark belongs to does not run");
        return 1;
    };
    log::info!("The watermark starts in session {}", session::current_session());
    let stop = dlp_core::stop::StopToken::new();
    follow(&root, &stop, &|enabled| !enabled || agent.exited());
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lines_are_the_text_filled_with_the_facts() {
        let mark = Watermark { text: "{user}\\n{computer} {ip}\\n\\n{date} {time}".into(), ..Watermark::default() };
        let given = vec![("user", "KAZTBU\\aigerim".to_string()), ("computer", "BUH-01".into()), ("ip", "10.0.1.5".into()), ("date", "24.11.2026".into()), ("time", "11:30".into())];
        assert_eq!(lines(&mark, &given), ["KAZTBU\\aigerim", "BUH-01 10.0.1.5", "24.11.2026 11:30"]);
        // The facts of this computer are there: the person of the session and the computer.
        let here = facts();
        assert!(here.iter().any(|(name, value)| *name == "computer" && !value.is_empty()), "{here:?}");
        assert!(here.iter().any(|(name, value)| *name == "date" && value.len() == 10), "{here:?}");
    }

    /// The grid is drawn into memory (nothing of the screen is touched): the text is there, the rest is see-through.
    #[cfg(windows)]
    #[test]
    fn the_watermark_is_drawn_as_a_grid_of_text_on_the_see_through_colour() {
        use windows::Win32::Graphics::Gdi::{CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, SelectObject, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS};
        let (width, height) = (800, 600);
        let draw = |lines: &[String]| -> (usize, usize) {
            // SAFETY: a memory context and a section of 32-bit pixels made, read and deleted here.
            unsafe {
                let dc = CreateCompatibleDC(None);
                let info = BITMAPINFO {
                    bmiHeader: BITMAPINFOHEADER { biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32, biWidth: width, biHeight: -height, biPlanes: 1, biBitCount: 32, ..Default::default() },
                    ..Default::default()
                };
                let mut bits = std::ptr::null_mut();
                let bitmap = CreateDIBSection(Some(dc), &info, DIB_RGB_COLORS, &mut bits, None, 0).unwrap();
                let before = SelectObject(dc, bitmap.into());
                paint(dc, width, height, &Watermark { enabled: true, color: "#336699".into(), ..Watermark::default() }, lines);
                let pixels = std::slice::from_raw_parts(bits as *const u32, (width * height) as usize);
                let key = u32::from(KEY.2) | (u32::from(KEY.1) << 8) | (u32::from(KEY.0) << 16);
                let text = 0x0033_6699u32;
                let counts = (pixels.iter().filter(|pixel| **pixel & 0xFF_FFFF == text).count(), pixels.iter().filter(|pixel| **pixel & 0xFF_FFFF != key && **pixel & 0xFF_FFFF != text).count());
                SelectObject(dc, before);
                let _ = DeleteObject(bitmap.into());
                let _ = DeleteDC(dc);
                counts
            }
        };
        let (text, other) = draw(&["KAZTBU\\aigerim".to_string(), "BUH-01 10.0.1.5".to_string(), "24.11.2026 11:30".to_string()]);
        // Several copies of the text over the screen, and no pixel of any other colour (no fringe of smoothing).
        assert!(text > 2000, "pixels of the text: {text}");
        assert_eq!(other, 0);
        assert_eq!(draw(&[]), (0, 0));
    }

    /// The real window in the session of whoever runs the test, for two seconds: over every window, over all screens,
    /// letting the mouse through, never taking the focus; gone when switched off. Nothing of the screen is read.
    /// By hand: `cargo test -p dlp-agent -- --ignored the_watermark_window`.
    #[cfg(windows)]
    #[test]
    #[ignore = "draws over the screen of the person who runs it"]
    fn the_watermark_window_stands_over_every_window_and_lets_the_mouse_through() {
        use windows::core::w;
        use windows::Win32::Foundation::RECT;
        use windows::Win32::UI::HiDpi::{SetThreadDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2};
        use windows::Win32::UI::WindowsAndMessaging::{
            FindWindowW, GetSystemMetrics, GetWindowLongW, GetWindowRect, IsWindowVisible, GWL_EXSTYLE, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
            SM_YVIRTUALSCREEN, WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_EX_TOPMOST, WS_EX_TRANSPARENT,
        };
        let root = std::env::temp_dir().join(format!("dlp-agent-watermark-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let switch = |enabled: bool| {
            let answer = serde_json::json!({"watermark": {"enabled": enabled, "text": "University DLP · проверка водяного знака\n{computer} {date} {time}", "opacity": 12}});
            dlp_core::look::apply(&answer, &root).unwrap();
        };
        switch(true);
        let stop = dlp_core::stop::StopToken::new();
        let drawing = std::thread::spawn({
            let (root, stop) = (root.clone(), stop.clone());
            move || follow(&root, &stop, &|_| false)
        });
        let find = || {
            // SAFETY: looks up a window by its class and title.
            unsafe { FindWindowW(w!("UniversityDlpWatermark"), w!("University DLP")) }.ok()
        };
        std::thread::sleep(std::time::Duration::from_secs(2));
        let window = find().expect("no watermark window");
        // SAFETY: queries of a live window and of the system, in the same pixels as the window (per-monitor DPI).
        let (visible, style, place, screens) = unsafe {
            let _ = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
            let mut place = RECT::default();
            GetWindowRect(window, &mut place).unwrap();
            let screens = (GetSystemMetrics(SM_XVIRTUALSCREEN), GetSystemMetrics(SM_YVIRTUALSCREEN), GetSystemMetrics(SM_CXVIRTUALSCREEN), GetSystemMetrics(SM_CYVIRTUALSCREEN));
            (IsWindowVisible(window).as_bool(), GetWindowLongW(window, GWL_EXSTYLE) as u32, place, screens)
        };
        assert!(visible);
        for wanted in [WS_EX_LAYERED, WS_EX_TRANSPARENT, WS_EX_TOPMOST, WS_EX_NOACTIVATE] {
            assert_eq!(style & wanted.0, wanted.0, "style {style:#x} lacks {:#x}", wanted.0);
        }
        assert_eq!((place.left, place.top, place.right - place.left, place.bottom - place.top), screens);
        // Switched off in the console: the window goes within the next look (five seconds).
        switch(false);
        std::thread::sleep(std::time::Duration::from_secs(6));
        assert!(find().is_none(), "the watermark stayed after it was switched off");
        stop.stop();
        drawing.join().unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }
}
