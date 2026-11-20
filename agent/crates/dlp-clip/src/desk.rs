//! The desktop of Windows for the watch: the program of the window in front, the clipboard of the session.
//!
//! Nothing is hooked and no window is made: the window in front and the number of the clipboard are asked a few
//! dozen times a second, which costs next to nothing, and the clipboard is opened only when an AI application is
//! in front and its content is new. What is put back is marked so that Windows keeps it neither in the history
//! of the clipboard nor for other devices: it was there once already.

use std::time::Duration;

use windows::core::{w, BOOL};
use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL, HWND, LPARAM};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber, IsClipboardFormatAvailable, OpenClipboard, RegisterClipboardFormatW,
    SetClipboardData,
};
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE};
use windows::Win32::UI::WindowsAndMessaging::{EnumChildWindows, GetForegroundWindow, GetWindowThreadProcessId};

use dlp_protect::programs;

use crate::apps::{self, Extras, Front};
use crate::clip::{self, Clip, FILES, PICTURE, TEXT};
use crate::guard::Desk;

/// The longest text that is read off the clipboard, in bytes; the rules read its beginning.
const MAX_TEXT: usize = 8 << 20;
/// The largest list of files.
const MAX_FILES: usize = 4 << 20;
/// The largest picture: a screenshot of several large screens is a few dozen megabytes.
const MAX_PICTURE: usize = 256 << 20;
/// How often, and how long apart, a clipboard held by another program is asked for again within one look.
const ATTEMPTS: usize = 4;
const PAUSE: Duration = Duration::from_millis(4);
/// The frame Windows shows applications of the older Store kind in: the program is the one of the window inside.
const FRAME_HOST: &str = "applicationframehost.exe";

/// The clipboard, open; closed when this goes out of scope.
struct Open;

impl Open {
    fn new() -> Option<Open> {
        for attempt in 0..ATTEMPTS {
            // SAFETY: no window owns the clipboard for the agent; it is closed in `Drop`.
            if unsafe { OpenClipboard(None) }.is_ok() {
                return Some(Open);
            }
            if attempt + 1 < ATTEMPTS {
                std::thread::sleep(PAUSE);
            }
        }
        None
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        // SAFETY: the clipboard was opened by this thread.
        unsafe {
            let _ = CloseClipboard();
        }
    }
}

/// One form of the open clipboard as bytes; `None` when it is not there or larger than `most`.
fn block(_open: &Open, format: u32, most: usize) -> Option<Vec<u8>> {
    // SAFETY: the clipboard is open; the handle belongs to the clipboard and is only read while locked.
    unsafe {
        IsClipboardFormatAvailable(format).ok()?;
        let memory = HGLOBAL(GetClipboardData(format).ok()?.0);
        let size = GlobalSize(memory);
        if size == 0 || size > most {
            return None;
        }
        let bytes = GlobalLock(memory);
        if bytes.is_null() {
            return None;
        }
        let copy = std::slice::from_raw_parts(bytes.cast::<u8>(), size).to_vec();
        let _ = GlobalUnlock(memory);
        Some(copy)
    }
}

/// Puts one form on the open clipboard; the clipboard owns the memory from then on.
fn place(_open: &Open, format: u32, bytes: &[u8]) -> bool {
    // SAFETY: the memory is allocated here, filled while locked, and handed to the clipboard or freed.
    unsafe {
        let Ok(memory) = GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1)) else { return false };
        let target = GlobalLock(memory);
        if target.is_null() {
            let _ = GlobalFree(Some(memory));
            return false;
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), target.cast::<u8>(), bytes.len());
        let _ = GlobalUnlock(memory);
        if SetClipboardData(format, Some(HANDLE(memory.0))).is_err() {
            let _ = GlobalFree(Some(memory));
            return false;
        }
        true
    }
}

/// The program of the window inside a frame of Windows: the first child window of another process.
fn hosted(frame: HWND, frame_process: u32) -> Option<u32> {
    struct Search {
        frame_process: u32,
        found: u32,
    }
    unsafe extern "system" fn look(window: HWND, parameter: LPARAM) -> BOOL {
        // SAFETY: the parameter is the `Search` of the caller, alive for the whole enumeration.
        let search = unsafe { &mut *(parameter.0 as *mut Search) };
        let mut process = 0u32;
        // SAFETY: a valid place for the answer.
        unsafe { GetWindowThreadProcessId(window, Some(&mut process)) };
        if process != 0 && process != search.frame_process {
            search.found = process;
            return BOOL(0);
        }
        BOOL(1)
    }
    let mut search = Search { frame_process, found: 0 };
    // SAFETY: the callback is called only during this call, with the pointer given here.
    unsafe {
        let _ = EnumChildWindows(Some(frame), Some(look), LPARAM(std::ptr::from_mut(&mut search) as isize));
    }
    (search.found != 0).then_some(search.found)
}

pub struct WindowsDesk {
    extras: Extras,
    /// Whether what was refused is taken out of the history of the clipboard.
    history: bool,
    /// The window last seen in front, its process and what it is: asked of Windows once per window.
    seen: Option<(isize, u32, Front)>,
    /// The mark that keeps a content out of the history of the clipboard and off other devices.
    private_mark: u32,
}

impl WindowsDesk {
    /// `history`: clear the history of the clipboard when a content is refused (it would hold a copy of it).
    pub fn new(extras: Extras, history: bool) -> WindowsDesk {
        // SAFETY: a constant name; the number is the same for every program of the session.
        let private_mark = unsafe { RegisterClipboardFormatW(w!("ExcludeClipboardContentFromMonitorProcessing")) };
        WindowsDesk { extras, history, seen: None, private_mark }
    }
}

impl Desk for WindowsDesk {
    fn front(&mut self) -> Front {
        // SAFETY: plain calls; a null window means nothing is in front at this moment.
        let (window, process) = unsafe {
            let window = GetForegroundWindow();
            if window.0.is_null() {
                return Front::Passing;
            }
            let mut process = 0u32;
            GetWindowThreadProcessId(window, Some(&mut process));
            (window, process)
        };
        if process == 0 || process == std::process::id() {
            return Front::Passing;
        }
        if let Some((seen_window, seen_process, front)) = &self.seen {
            if *seen_window == window.0 as isize && *seen_process == process {
                return front.clone();
            }
        }
        let mut described = programs::describe(process);
        let mut settled = true;
        if described.as_ref().is_some_and(|program| program.program.eq_ignore_ascii_case(FRAME_HOST)) {
            match hosted(window, process) {
                Some(inner) => described = programs::describe(inner),
                // The window inside is not there yet: looked at again at the next look.
                None => settled = false,
            }
        }
        let front = apps::classify(described.as_ref(), &self.extras);
        self.seen = settled.then(|| (window.0 as isize, process, front.clone()));
        front
    }

    fn sequence(&mut self) -> u32 {
        // SAFETY: no arguments.
        unsafe { GetClipboardSequenceNumber() }
    }

    fn read(&mut self) -> Option<(u32, Clip)> {
        let open = Open::new()?;
        // The number is read with the clipboard open: nobody changes it meanwhile.
        let sequence = self.sequence();
        let text = block(&open, TEXT, MAX_TEXT).map(|bytes| clip::parse_text(&bytes)).unwrap_or_default();
        let files = block(&open, FILES, MAX_FILES).map(|bytes| clip::parse_files(&bytes)).unwrap_or_default();
        // A picture beside a text or files is their rendering; asking for it would make the program that copied
        // them draw it for nothing.
        let image = if text.trim().is_empty() && files.is_empty() { block(&open, PICTURE, MAX_PICTURE).unwrap_or_default() } else { Vec::new() };
        Some((sequence, Clip { text, files, image }))
    }

    fn empty(&mut self, sequence: u32) -> bool {
        let Some(_open) = Open::new() else { return false };
        if self.sequence() != sequence {
            return false;
        }
        // SAFETY: the clipboard is open.
        unsafe { EmptyClipboard() }.is_ok()
    }

    fn put(&mut self, clip: &Clip, sequence: u32) -> bool {
        let Some(open) = Open::new() else { return false };
        if self.sequence() != sequence {
            return true;
        }
        // SAFETY: the clipboard is open.
        if unsafe { EmptyClipboard() }.is_err() {
            return false;
        }
        if self.private_mark != 0 {
            place(&open, self.private_mark, &[0u8; 4]);
        }
        let mut whole = true;
        if !clip.text.is_empty() {
            whole &= place(&open, TEXT, &clip::text_block(&clip.text));
        }
        if !clip.files.is_empty() {
            whole &= place(&open, FILES, &clip::files_block(&clip.files));
        }
        if !clip.image.is_empty() {
            whole &= place(&open, PICTURE, &clip.image);
        }
        if !whole {
            log::warn!("A content taken off the clipboard was not put back whole");
        }
        true
    }

    fn forget(&mut self) {
        if !self.history {
            return;
        }
        // The history of the clipboard (Win+V) keeps a copy of what was copied, and pastes it at once when it is
        // picked: faster than any look. So it is cleared when a content is refused. Where the agent may not do
        // that (it runs as the system, the history is the person's), the history is switched off by group policy.
        match windows::ApplicationModel::DataTransfer::Clipboard::ClearHistory() {
            Ok(true) => {}
            Ok(false) => log::debug!("The history of the clipboard was not cleared: it is switched off or not the agent's to clear"),
            Err(error) => log::debug!("The history of the clipboard was not cleared ({:#x})", error.code().0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::Guard;
    use crate::judge::ContentJudge;
    use dlp_core::content::{ContentAnalysis, Counts, Inspection};
    use dlp_core::policy::Policies;
    use dlp_core::stop::StopToken;
    use dlp_core::Emit;
    use dlp_gate::Decider;
    use serde_json::{json, Value};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;
    use windows::core::PCWSTR;
    use windows::Win32::System::StationsAndDesktops::{
        CreateDesktopW, CreateWindowStationW, GetProcessWindowStation, GetUserObjectInformationW, SetProcessWindowStation, SetThreadDesktop, DESKTOP_CONTROL_FLAGS,
        UOI_NAME,
    };

    /// The name of the check that works on a clipboard of its own, and the mark by which it knows it was started
    /// for that.
    const APART: &str = "desk::tests::the_real_clipboard_of_a_window_station_of_its_own";
    const APART_MARK: &str = "DLP_CLIP_APART";
    const IIN: &str = "900515300018";

    /// The checks below empty and fill a real clipboard. They must never do that
    /// to the person at this computer: the check starts itself again as a process of its own, which moves to a
    /// window station made for it — with its own clipboard and its own desktop — before it touches either.
    #[test]
    fn the_real_clipboard_of_a_window_station_of_its_own() {
        if std::env::var_os(APART_MARK).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([APART, "--exact", "--nocapture", "--test-threads=1"])
                .env(APART_MARK, "1")
                .output()
                .unwrap();
            let said = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
            assert!(output.status.success(), "the check on a clipboard of its own failed:\n{said}");
            assert!(said.contains("clipboard of its own: done"), "the check did not run:\n{said}");
            return;
        }
        apart();
        println!("clipboard of its own: done");
    }

    /// Finds an IIN where the text holds its digits.
    struct Digits;

    impl ContentAnalysis for Digits {
        fn inspect(&self, file: &Path, _low_priority: bool, _stop: &StopToken) -> std::io::Result<Inspection> {
            let text = String::from_utf8_lossy(&std::fs::read(file)?).into_owned();
            let counts = self.counts(&text);
            Ok(Inspection { status: "inspected".into(), format: "text".into(), text, counts, answer: json!({"format": "text"}), ..Inspection::default() })
        }
        fn counts(&self, text: &str) -> Counts {
            let mut counts = Counts::new();
            if text.contains(IIN) {
                counts.insert("kz_iin".into(), 1);
            }
            counts
        }
        fn add_set_matches(&self, _text: &str, _counts: &mut Counts) {}
        fn set_finding(&self, _classification: &str) -> Option<String> {
            None
        }
    }

    fn apart() {
        const ALL: u32 = 0x1000_0000; // GENERIC_ALL
        // SAFETY: the station and the desktop live as long as this process. Without a name (only an administrator
        // may give one) Windows names the station after the logon session: it is not the one of the person's screen.
        unsafe {
            let station = CreateWindowStationW(PCWSTR::null(), 0, ALL, None).expect("a window station of its own");
            SetProcessWindowStation(station).expect("moving to the window station");
            let desktop = CreateDesktopW(w!("check"), PCWSTR::null(), None, DESKTOP_CONTROL_FLAGS(0), ALL, None).expect("a desktop of its own");
            SetThreadDesktop(desktop).expect("moving to the desktop");
            // Before anything is touched: this is not the window station of the person's screen and clipboard.
            let mut name = [0u16; 128];
            let mut needed = 0u32;
            GetUserObjectInformationW(HANDLE(GetProcessWindowStation().expect("the window station of this process").0), UOI_NAME, Some(name.as_mut_ptr().cast()), 256, Some(&mut needed))
                .expect("the name of the window station");
            let name = String::from_utf16_lossy(&name[..name.iter().position(|unit| *unit == 0).unwrap_or(0)]);
            println!("window station of the check: {name}");
            assert!(!name.is_empty() && !name.eq_ignore_ascii_case("WinSta0"), "the check would touch the clipboard of the person");
        }
        let mut desk = WindowsDesk::new(Extras::default(), false);

        // The forms of the clipboard, written and read back.
        let start = desk.sequence();
        let folder = std::env::temp_dir().join(format!("dlp-clip-apart-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("список.txt");
        std::fs::write(&file, format!("Иванов, ИИН {IIN}")).unwrap();
        let text = Clip { text: format!("Студент Иванов, ИИН {IIN} 😀"), ..Clip::default() };
        assert!(desk.put(&text, start));
        let (written, read) = desk.read().expect("the clipboard is free");
        assert_ne!(written, start, "writing to the clipboard changes its number");
        assert_eq!(read, text);
        let files = Clip { files: vec![file.clone(), PathBuf::from(r"C:\нет\такого.pdf")], ..Clip::default() };
        assert!(desk.put(&files, written));
        let (written, read) = desk.read().unwrap();
        assert_eq!(read, files);
        let picture = Clip { image: crate::clip::tests::bitmap(16, 8), ..Clip::default() };
        assert!(desk.put(&picture, written));
        let (written, read) = desk.read().unwrap();
        assert_eq!(read.image, picture.image, "a picture came back otherwise than it was put");
        assert!(read.text.is_empty() && read.files.is_empty());
        // A content is put, or the clipboard emptied, only while nothing was copied since.
        assert!(desk.put(&text, written.wrapping_sub(1)));
        assert_eq!(desk.read().unwrap().1.image, picture.image, "an older content was put over a newer one");
        assert!(!desk.empty(written.wrapping_sub(1)));
        assert!(desk.empty(written));
        let (emptied, read) = desk.read().unwrap();
        assert!(read.is_empty() && emptied != written);

        // No window can be brought to the front in a window station without a keyboard: the program in front is
        // staged, the clipboard is the real one.
        struct Staged(WindowsDesk, Front);
        impl Desk for Staged {
            fn front(&mut self) -> Front {
                self.1.clone()
            }
            fn sequence(&mut self) -> u32 {
                self.0.sequence()
            }
            fn read(&mut self) -> Option<(u32, Clip)> {
                self.0.read()
            }
            fn empty(&mut self, sequence: u32) -> bool {
                self.0.empty(sequence)
            }
            fn put(&mut self, clip: &Clip, sequence: u32) -> bool {
                self.0.put(clip, sequence)
            }
        }
        // Nothing is in front here, and the desk concludes nothing from that.
        assert_eq!(desk.front(), Front::Passing);
        let chatgpt = crate::apps::Application { id: "chatgpt".into(), name: "ChatGPT".into(), site: "chatgpt.com".into() };
        let mut staged = Staged(WindowsDesk::new(Extras::default(), false), Front::Ai(chatgpt));

        // The whole watch on the real clipboard: the rules, the content module of the check, the events.
        dlp_core::texts::force(Some("ru"));
        let events: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let emit: Emit = {
            let events = events.clone();
            Arc::new(move |kind: &str, details: Value, _| events.lock().unwrap().push((kind.to_string(), details)))
        };
        let policies = Policies::new();
        policies.set(vec![json!({"id": "w-ai", "name": "ИИН в ИИ-сервисах", "version": 1, "channel": "web", "mode": "block", "condition": "classifier",
            "value": "kz_iin", "minimum_matches": 1, "inspect_content": true, "site_domains": ["chatgpt.com"]})]);
        let judge = ContentJudge::new(Decider::new(policies, emit, Arc::new(Digits)), &folder, StopToken::new());
        let told = Arc::new(Mutex::new(Vec::new()));
        let said = told.clone();
        let sequence = staged.sequence();
        assert!(staged.put(&text, sequence));
        let mut guard = Guard::new(staged, judge, move |message: &str| said.lock().unwrap().push(message.to_string()));
        let now = Instant::now();
        guard.step(now);
        assert!(guard.holds());
        assert!(desk.read().unwrap().1.is_empty(), "forbidden text stayed on the clipboard");
        assert_eq!(told.lock().unwrap().len(), 1);
        assert!(told.lock().unwrap()[0].contains("ChatGPT") && told.lock().unwrap()[0].contains("ИИН в ИИ-сервисах"));
        guard.step(now);
        assert_eq!(events.lock().unwrap().len(), 1);
        assert_eq!(events.lock().unwrap()[0].1["enforcement_mechanism"], "agent.clipboard");
        // The agent stops, or another program comes to the front: the text is on the clipboard again.
        guard.release();
        assert_eq!(desk.read().unwrap().1, text);
        // A copied file with personal data, then a clean text.
        let sequence = desk.sequence();
        assert!(desk.put(&Clip { files: vec![file.clone()], ..Clip::default() }, sequence));
        guard.step(now);
        assert!(guard.holds() && desk.read().unwrap().1.is_empty(), "a forbidden file stayed on the clipboard");
        assert_eq!(events.lock().unwrap()[1].0, "web.upload");
        let sequence = desk.sequence();
        let clean = Clip { text: "Подготовь план занятия".into(), ..Clip::default() };
        assert!(desk.put(&clean, sequence));
        let before = desk.sequence();
        guard.step(now);
        assert!(!guard.holds());
        assert_eq!(desk.read().unwrap().1, clean);
        assert_eq!(desk.sequence(), before, "a clean text was written to the clipboard anew");
        assert_eq!(events.lock().unwrap().len(), 2);
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
