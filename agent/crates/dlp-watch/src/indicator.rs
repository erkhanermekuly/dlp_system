//! WT-12: the small sign, always on top, shown to the person while the screen of the session is being recorded,
//! or watched live by the information security officer (the «Контроль» page; nothing is recorded then). It takes
//! no input and never gets the focus: clicks go through it to the window underneath. The helper may run as the
//! system, so the sign offers nothing a person could operate.

use std::io;
use std::sync::{mpsc, Mutex};

use windows::core::PCWSTR;
use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, RECT, SIZE, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontW, CreateSolidBrush, DeleteObject, Ellipse, EndPaint, FillRect, GetDC, GetStockObject, GetTextExtentPoint32W, InvalidateRect, ReleaseDC,
    SelectObject, SetBkMode, SetTextColor, TextOutW, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, FW_BOLD, HDC, NULL_PEN, OUT_DEFAULT_PRECIS, PAINTSTRUCT,
    TRANSPARENT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::GetDpiForWindow;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetClientRect, GetMessageW, GetSystemMetrics, PostMessageW, RegisterClassW, SetLayeredWindowAttributes, SetWindowPos,
    SetWindowTextW, ShowWindow, TranslateMessage, HTTRANSPARENT, HWND_TOPMOST, LWA_ALPHA, MSG, SM_CXSCREEN, SWP_NOACTIVATE, SWP_SHOWWINDOW, SW_HIDE, WM_APP, WM_ERASEBKGND,
    WM_NCHITTEST, WM_PAINT, WNDCLASSW, WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_EX_TRANSPARENT, WS_POPUP,
};

use crate::capture_session::Sign;
use crate::win::{os_error, wide};

/// The thread of the window is told to show what [`SHOWN`] holds.
const DISPLAY: u32 = WM_APP + 1;
const BACKGROUND: COLORREF = COLORREF(0x001E_1F20);
const DOT: COLORREF = COLORREF(0x0023_11E8);
const WHITE: COLORREF = COLORREF(0x00FF_FFFF);
/// Nine tenths opaque.
const OPACITY: u8 = 230;

/// What the sign says, and whether it is up. Written by the helper, read by the thread of the window.
static SHOWN: Mutex<(bool, String)> = Mutex::new((false, String::new()));

/// Where the parts of the sign go: the red dot and the margins are half a line of text high, so the sign scales
/// with the display.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Layout {
    width: i32,
    height: i32,
    unit: i32,
}

impl Layout {
    fn of(text: SIZE) -> Layout {
        let unit = text.cy / 2;
        Layout { width: text.cx + unit * 4, height: text.cy + unit, unit }
    }
}

/// Runs `work` with the font of the sign («Segoe UI», 9 points, bold) selected into the context.
fn with_font<T>(context: HDC, dpi: u32, work: impl FnOnce() -> T) -> T {
    let face = wide("Segoe UI");
    // SAFETY: the font is made, selected, put back and deleted here; the name ends with a zero.
    unsafe {
        let height = -(9 * dpi.max(72) as i32 + 36) / 72;
        let font = CreateFontW(height, 0, 0, 0, FW_BOLD.0 as i32, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, 0, PCWSTR(face.as_ptr()));
        let previous = SelectObject(context, font.into());
        let done = work();
        SelectObject(context, previous);
        let _ = DeleteObject(font.into());
        done
    }
}

fn measure(context: HDC, text: &str, dpi: u32) -> Layout {
    let units: Vec<u16> = text.encode_utf16().collect();
    let mut size = SIZE::default();
    // SAFETY: the text is passed with its length; `size` is a valid place for the answer.
    with_font(context, dpi, || unsafe {
        let _ = GetTextExtentPoint32W(context, &units, &mut size);
    });
    Layout::of(size)
}

/// Draws the sign: a dark band, a red dot, the text in white.
fn draw(context: HDC, area: RECT, text: &str, dpi: u32) {
    let layout = measure(context, text, dpi);
    let units: Vec<u16> = text.encode_utf16().collect();
    let (unit, height) = (layout.unit, area.bottom - area.top);
    // SAFETY: the brushes are made and deleted here; the pen is one Windows keeps; the text is passed with its length.
    unsafe {
        let band = CreateSolidBrush(BACKGROUND);
        FillRect(context, &area, band);
        let _ = DeleteObject(band.into());
        let dot = CreateSolidBrush(DOT);
        let (brush, pen) = (SelectObject(context, dot.into()), SelectObject(context, GetStockObject(NULL_PEN)));
        let top = (height - unit) / 2;
        let _ = Ellipse(context, unit, top, unit * 2 + 1, top + unit + 1);
        SelectObject(context, brush);
        SelectObject(context, pen);
        let _ = DeleteObject(dot.into());
        SetBkMode(context, TRANSPARENT);
        SetTextColor(context, WHITE);
        with_font(context, dpi, || {
            let _ = TextOutW(context, unit * 3, unit / 2, &units);
        });
    }
}

/// Shows or hides the sign as [`SHOWN`] says. Placed anew each time: the resolution or the primary monitor may
/// have changed since the last showing.
fn display(window: HWND) {
    let (show, text) = SHOWN.lock().unwrap_or_else(|e| e.into_inner()).clone();
    // SAFETY: the window belongs to this thread; the context taken is released; the title ends with a zero.
    unsafe {
        if !show {
            let _ = ShowWindow(window, SW_HIDE);
            return;
        }
        let title = wide(&text);
        let _ = SetWindowTextW(window, PCWSTR(title.as_ptr()));
        let context = GetDC(Some(window));
        let layout = measure(context, &text, GetDpiForWindow(window));
        ReleaseDC(Some(window), context);
        let left = (GetSystemMetrics(SM_CXSCREEN) - layout.width) / 2;
        let _ = SetWindowPos(window, Some(HWND_TOPMOST), left, 0, layout.width, layout.height, SWP_NOACTIVATE | SWP_SHOWWINDOW);
        let _ = InvalidateRect(Some(window), None, true);
    }
}

unsafe extern "system" fn serve(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match message {
        DISPLAY => {
            display(window);
            LRESULT(0)
        }
        WM_PAINT => {
            let text = SHOWN.lock().unwrap_or_else(|e| e.into_inner()).1.clone();
            // SAFETY: painting begins and ends here, in the thread of the window.
            unsafe {
                let mut paint = PAINTSTRUCT::default();
                let context = BeginPaint(window, &mut paint);
                let mut area = RECT::default();
                let _ = GetClientRect(window, &mut area);
                draw(context, area, &text, GetDpiForWindow(window));
                let _ = EndPaint(window, &paint);
            }
            LRESULT(0)
        }
        // The whole sign is painted at once: nothing to erase first.
        WM_ERASEBKGND => LRESULT(1),
        // Clicks belong to the window underneath.
        WM_NCHITTEST => LRESULT(HTTRANSPARENT as isize),
        // SAFETY: every other message goes on to Windows as it came.
        _ => unsafe { DefWindowProcW(window, message, wparam, lparam) },
    }
}

/// Makes the window of the sign, hidden: without a frame or a button on the taskbar, above every other window,
/// never active.
fn make_window(opacity: u8) -> io::Result<HWND> {
    let class = wide("UniversityDlpRecordingIndicator");
    // SAFETY: the class and its name live for the rest of the process; the procedure is the one above.
    unsafe {
        let module = GetModuleHandleW(None).map_err(os_error)?;
        let kind = WNDCLASSW { lpfnWndProc: Some(serve), hInstance: module.into(), lpszClassName: PCWSTR(class.as_ptr()), ..Default::default() };
        // A class registered before (a second sign in one process) is the same class.
        RegisterClassW(&kind);
        let window = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED,
            PCWSTR(class.as_ptr()),
            PCWSTR::null(),
            WS_POPUP,
            0,
            0,
            1,
            1,
            None,
            None,
            Some(module.into()),
            None,
        )
        .map_err(os_error)?;
        SetLayeredWindowAttributes(window, COLORREF(0), opacity, LWA_ALPHA).map_err(os_error)?;
        Ok(window)
    }
}

/// The window of the sign, as a number another thread may hold.
#[derive(Clone, Copy)]
struct Banner(isize);

impl Banner {
    /// Starts the thread that serves the window. If that thread ends, the process ends with it: recording must
    /// not go on without the sign.
    fn start(opacity: u8) -> io::Result<Banner> {
        let (ready, made) = mpsc::channel::<io::Result<isize>>();
        std::thread::Builder::new().name("dlp-indicator".into()).spawn(move || {
            let window = match make_window(opacity) {
                Ok(window) => window,
                Err(error) => {
                    let _ = ready.send(Err(error));
                    return;
                }
            };
            let _ = ready.send(Ok(window.0 as isize));
            let mut message = MSG::default();
            // SAFETY: the loop of the thread that owns the window; `message` is a valid place.
            unsafe {
                while GetMessageW(&mut message, None, 0, 0).0 > 0 {
                    let _ = TranslateMessage(&message);
                    DispatchMessageW(&message);
                }
            }
            std::process::exit(3);
        })?;
        let window = made.recv().map_err(|_| io::Error::other("indicator_unavailable"))??;
        Ok(Banner(window))
    }

    fn tell(self) -> io::Result<()> {
        // SAFETY: a message to a window of this process; the window lives as long as its thread.
        unsafe { PostMessageW(Some(HWND(self.0 as *mut core::ffi::c_void)), DISPLAY, WPARAM(0), LPARAM(0)) }.map_err(os_error)
    }
}

/// The sign of the capture helper.
pub struct RecordingIndicator {
    banner: Option<Banner>,
    shown: bool,
    text: String,
    opacity: u8,
}

impl RecordingIndicator {
    pub fn new() -> RecordingIndicator {
        RecordingIndicator { banner: None, shown: false, text: String::new(), opacity: OPACITY }
    }
}

impl Default for RecordingIndicator {
    fn default() -> Self {
        Self::new()
    }
}

impl Sign for RecordingIndicator {
    fn set(&mut self, show: bool, text: &str) -> io::Result<()> {
        if show == self.shown && (!show || text == self.text) {
            return Ok(());
        }
        // The window is made when the sign is first needed: a helper that only watches for a session that asks
        // for no sign never makes one.
        let banner = match self.banner {
            Some(banner) => banner,
            None => *self.banner.insert(Banner::start(self.opacity)?),
        };
        *SHOWN.lock().unwrap_or_else(|e| e.into_inner()) = (show, text.to_string());
        banner.tell()?;
        self.shown = show;
        self.text = text.to_string();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::Canvas;
    use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowLongW, GetWindowRect, IsWindowVisible, GWL_EXSTYLE};

    const CAPTION: &str = "Ведётся запись экрана (особый контроль)";

    /// The sign is drawn into memory, never on the screen of the person who runs the checks.
    #[test]
    fn the_sign_is_a_dark_band_with_a_red_dot_and_white_text() {
        let canvas = Canvas::new(8, 8).unwrap();
        let layout = measure(canvas.context, CAPTION, 96);
        assert!(layout.unit >= 4 && (layout.height == layout.unit * 3 || layout.height == layout.unit * 3 + 1), "{layout:?}");
        assert!(layout.width > layout.unit * 4 + CAPTION.chars().count() as i32 * 3, "the text has no width: {layout:?}");
        // Twice the points on a display scaled to 200 %.
        let scaled = measure(canvas.context, CAPTION, 192);
        assert!(scaled.height > layout.height * 3 / 2 && scaled.width > layout.width * 3 / 2);
        // A longer text makes a wider sign of the same height.
        let longer = measure(canvas.context, "Экран просматривается службой ИБ (контроль) — и ещё немного", 96);
        assert!(longer.width > layout.width && longer.height == layout.height);

        let canvas = Canvas::new(layout.width, layout.height).unwrap();
        draw(canvas.context, RECT { left: 0, top: 0, right: layout.width, bottom: layout.height }, CAPTION, 96);
        let picture = canvas.pixels();
        let at = |x: i32, y: i32| -> [u8; 3] {
            let offset = (y as usize * picture.width + x as usize) * 4;
            [picture.bgra[offset + 2], picture.bgra[offset + 1], picture.bgra[offset]]
        };
        assert_eq!(at(0, 0), [32, 31, 30]);
        assert_eq!(at(layout.width - 1, layout.height - 1), [32, 31, 30]);
        assert_eq!(at(layout.unit + layout.unit / 2, layout.height / 2), [232, 17, 35], "the red dot is not where it belongs");
        let lit = |x: i32| (0..layout.height).any(|y| at(x, y).iter().all(|channel| *channel > 150));
        assert!((layout.unit * 3..layout.width - layout.unit).filter(|x| lit(*x)).count() > CAPTION.chars().count() / 2, "the text was not drawn");
        assert!((0..layout.unit).all(|x| !lit(x)), "something is drawn left of the dot");
    }

    fn visible(window: HWND) -> bool {
        // SAFETY: a question about a window of this process.
        unsafe { IsWindowVisible(window).as_bool() }
    }

    fn place(window: HWND) -> RECT {
        let mut place = RECT::default();
        // SAFETY: a question about a window of this process; `place` is a valid place for the answer.
        unsafe { GetWindowRect(window, &mut place) }.unwrap();
        place
    }

    fn wait_for(what: &str, condition: impl Fn() -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while !condition() {
            assert!(std::time::Instant::now() < deadline, "waited in vain for {what}");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// The real window of the sign, served by its real thread — made fully transparent for this check, so the
    /// person who runs the checks is not shown a sign that their screen is being recorded.
    #[test]
    fn the_window_of_the_sign_stays_on_top_takes_no_input_and_is_shown_only_while_asked_for() {
        // As in the helper: the sizes of the screen are settled before the window is made (another check that
        // settles them meanwhile would otherwise move the middle of the screen under this one).
        crate::screen::use_physical_pixels();
        let mut sign = RecordingIndicator { opacity: 0, ..RecordingIndicator::new() };
        // A sign that was never shown is not made at all.
        sign.set(false, "").unwrap();
        assert!(sign.banner.is_none());
        sign.set(true, CAPTION).unwrap();
        let window = HWND(sign.banner.unwrap().0 as *mut core::ffi::c_void);
        wait_for("the sign", || visible(window));
        // SAFETY: a question about a window of this process.
        let style = unsafe { GetWindowLongW(window, GWL_EXSTYLE) } as u32;
        for wanted in [WS_EX_TOPMOST, WS_EX_TRANSPARENT, WS_EX_TOOLWINDOW, WS_EX_NOACTIVATE, WS_EX_LAYERED] {
            assert_eq!(style & wanted.0, wanted.0, "the window lacks the style {:#x}", wanted.0);
        }
        // SAFETY: questions with no arguments but the window.
        let (front, screen) = unsafe { (GetForegroundWindow(), GetSystemMetrics(SM_CXSCREEN)) };
        assert!(front != window, "the sign took the focus");
        // At the top of the primary monitor, in the middle, as large as its text asks.
        let first = place(window);
        assert_eq!(first.top, 0);
        assert!((first.left + first.right - screen).abs() <= 1, "the sign is not in the middle: {first:?}");
        assert!(first.bottom > 8 && first.right - first.left > (first.bottom - first.top) * 4, "{first:?}");
        // Asked for again with the same text, nothing changes; another text makes it as wide as that text.
        sign.set(true, CAPTION).unwrap();
        sign.set(true, "Экран просматривается службой ИБ (контроль) — и ещё немного").unwrap();
        wait_for("the other text", || place(window).right - place(window).left > first.right - first.left);
        assert!(visible(window));
        assert_eq!((place(window).top, place(window).bottom), (first.top, first.bottom));
        sign.set(false, "").unwrap();
        wait_for("the sign to go", || !visible(window));
        sign.set(false, "").unwrap();
        assert!(!visible(window));
    }
}
