//! The desktop of Windows for the watch: the program of the window in front, the clipboard of the session.
//!
//! Nothing is hooked and no window is made: the window in front and the number of the clipboard are asked a few
//! dozen times a second, which costs next to nothing, and the clipboard is opened only when an AI application is
//! in front and its content is new. What is put back is marked so that Windows keeps it neither in the history
//! of the clipboard nor for other devices: it was there once already.
//!
//! Emptying the clipboard destroys every form of its content. So before it is emptied, the forms a person would
//! miss and that were not read are kept beside what was: the formatting of a text (RTF, HTML), the mark of files
//! cut in Explorer, the whole of a text longer than is read. They are put back with it.

use std::time::Duration;

use windows::core::{w, BOOL};
use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL, HWND, LPARAM};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardOwner, GetClipboardSequenceNumber, IsClipboardFormatAvailable, OpenClipboard,
    RegisterClipboardFormatW, SetClipboardData,
};
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE};
use windows::Win32::UI::WindowsAndMessaging::{EnumChildWindows, GetForegroundWindow, GetWindowThreadProcessId};

use dlp_protect::programs;

use crate::apps::{self, Extras, Front};
use crate::clip::{self, Clip, FILES, PICTURE, TEXT};
use crate::guard::{Desk, Put};

/// The longest beginning of a text that is read off the clipboard, in bytes; a longer text is judged by it, as
/// a long letter is (the detectors read the first hundred thousand characters of any text).
const MAX_TEXT: usize = 8 << 20;
/// The longest text kept whole to be put back when it was taken away.
const MAX_KEPT_TEXT: usize = 256 << 20;
/// The largest list of files.
const MAX_FILES: usize = 4 << 20;
/// The largest picture: a screenshot of several large screens is a few dozen megabytes.
const MAX_PICTURE: usize = 256 << 20;
/// The largest of the other forms kept to be put back (the HTML of a large table is a few megabytes).
const MAX_FORM: usize = 64 << 20;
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

/// One form of the open clipboard, handed to `take` while its memory is locked; `None` when it is not there.
fn locked<T>(_open: &Open, format: u32, take: impl FnOnce(&[u8]) -> T) -> Option<T> {
    // SAFETY: the clipboard is open; the handle belongs to the clipboard and is only read while locked.
    unsafe {
        IsClipboardFormatAvailable(format).ok()?;
        let memory = HGLOBAL(GetClipboardData(format).ok()?.0);
        let size = GlobalSize(memory);
        if size == 0 {
            return None;
        }
        let bytes = GlobalLock(memory);
        if bytes.is_null() {
            return None;
        }
        let taken = take(std::slice::from_raw_parts(bytes.cast::<u8>(), size));
        let _ = GlobalUnlock(memory);
        Some(taken)
    }
}

/// One form of the open clipboard as bytes; `None` when it is not there or larger than `most`.
fn block(open: &Open, format: u32, most: usize) -> Option<Vec<u8>> {
    locked(open, format, |bytes| (bytes.len() <= most).then(|| bytes.to_vec())).flatten()
}

/// The first `most` bytes of one form of the open clipboard, and whether it goes on beyond them.
fn beginning(open: &Open, format: u32, most: usize) -> Option<(Vec<u8>, bool)> {
    locked(open, format, |bytes| (bytes[..bytes.len().min(most)].to_vec(), bytes.len() > most))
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
    /// The forms kept to be put back beside what is read: «Rich Text Format» and «HTML Format» (the formatting of
    /// a text), «Preferred DropEffect» (files cut in Explorer are moved where they are pasted, copied ones copied).
    kept_forms: Vec<u32>,
}

impl WindowsDesk {
    /// `history`: clear the history of the clipboard when a content is refused (it would hold a copy of it).
    pub fn new(extras: Extras, history: bool) -> WindowsDesk {
        // SAFETY: constant names; the numbers are the same for every program of the session.
        let (private_mark, kept_forms) = unsafe {
            let kept = [RegisterClipboardFormatW(w!("Rich Text Format")), RegisterClipboardFormatW(w!("HTML Format")), RegisterClipboardFormatW(w!("Preferred DropEffect"))];
            (RegisterClipboardFormatW(w!("ExcludeClipboardContentFromMonitorProcessing")), kept.into_iter().filter(|form| *form != 0).collect())
        };
        WindowsDesk { extras, history, seen: None, private_mark, kept_forms }
    }

    /// What of the content of the open clipboard is kept to be put back and was not read: the other forms a person
    /// would miss, and the whole of a text that was read by its beginning.
    fn kept(&self, open: &Open, cut: bool) -> Vec<(u32, Vec<u8>)> {
        let mut forms = Vec::new();
        if cut {
            match block(open, TEXT, MAX_KEPT_TEXT) {
                Some(whole) => forms.push((TEXT, whole)),
                None => log::warn!("A text too long to be kept whole was taken off the clipboard: only its beginning can be put back"),
            }
        }
        for &form in &self.kept_forms {
            match locked(open, form, |bytes| (bytes.len() <= MAX_FORM).then(|| bytes.to_vec())) {
                Some(Some(bytes)) => forms.push((form, bytes)),
                Some(None) => log::warn!("A form of a content taken off the clipboard was too large to be kept and will not be put back"),
                None => {}
            }
        }
        forms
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

    fn picture(&mut self) -> bool {
        // SAFETY: plain questions, the clipboard is not opened: a bitmap of any kind (Windows offers the others from it).
        unsafe { IsClipboardFormatAvailable(PICTURE).is_ok() || IsClipboardFormatAvailable(2).is_ok() || IsClipboardFormatAvailable(17).is_ok() }
    }

    fn owner(&mut self) -> String {
        // SAFETY: a plain question; a window that is gone gives the process 0.
        let process = unsafe {
            let Ok(window) = GetClipboardOwner() else { return String::new() };
            if window.0.is_null() {
                return String::new();
            }
            let mut process = 0u32;
            GetWindowThreadProcessId(window, Some(&mut process));
            process
        };
        if process == 0 {
            return String::new();
        }
        programs::describe(process).map(|program| program.program).unwrap_or_default()
    }

    fn read(&mut self) -> Option<(u32, Clip)> {
        let open = Open::new()?;
        // The number is read with the clipboard open: nobody changes it meanwhile.
        let sequence = self.sequence();
        // A text longer than is read is judged by its beginning, never taken for no text at all.
        let (text, cut) = beginning(&open, TEXT, MAX_TEXT).map(|(bytes, more)| (clip::parse_text(&bytes), more && !clip::text_closed(&bytes))).unwrap_or_default();
        let files = block(&open, FILES, MAX_FILES).map(|bytes| clip::parse_files(&bytes)).unwrap_or_default();
        // A picture beside a text or files is their rendering; asking for it would make the program that copied
        // them draw it for nothing.
        let image = if text.trim().is_empty() && !cut && files.is_empty() { block(&open, PICTURE, MAX_PICTURE).unwrap_or_default() } else { Vec::new() };
        Some((sequence, Clip { text, cut, files, image, forms: Vec::new() }))
    }

    fn empty(&mut self, clip: &mut Clip, sequence: u32) -> Option<u32> {
        {
            let open = Open::new()?;
            if self.sequence() != sequence {
                return None;
            }
            // Once emptied, the forms that were not read are gone: what is put back with the content is kept first.
            clip.forms = self.kept(&open, clip.cut);
            // SAFETY: the clipboard is open.
            unsafe { EmptyClipboard() }.ok()?;
        }
        // Windows numbers a change when the clipboard is closed: the number is read at once after.
        Some(self.sequence())
    }

    fn put(&mut self, clip: &Clip, sequence: u32) -> Put {
        {
            let Some(open) = Open::new() else { return Put::Busy };
            if self.sequence() != sequence {
                return Put::Newer;
            }
            // SAFETY: the clipboard is open.
            if unsafe { EmptyClipboard() }.is_err() {
                return Put::Busy;
            }
            if self.private_mark != 0 {
                place(&open, self.private_mark, &[0u8; 4]);
            }
            let kept = |form: u32| clip.forms.iter().any(|(kept, _)| *kept == form);
            let mut whole = !clip.cut || kept(TEXT);
            if !clip.text.is_empty() && !kept(TEXT) {
                whole &= place(&open, TEXT, &clip::text_block(&clip.text));
            }
            if !clip.files.is_empty() {
                whole &= place(&open, FILES, &clip::files_block(&clip.files));
            }
            if !clip.image.is_empty() {
                whole &= place(&open, PICTURE, &clip.image);
            }
            for (form, bytes) in &clip.forms {
                whole &= place(&open, *form, bytes);
            }
            if !whole {
                log::warn!("A content taken off the clipboard was not put back whole");
            }
        }
        // Windows numbers the content when the clipboard is closed, after it adds the forms it makes of those
        // written (the text in the older code pages): the number is read at once after.
        Put::Written(self.sequence())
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
            if said.contains("clipboard of its own: skipped") {
                println!("skipped: the window station of this logon session belongs to another program (a sandbox of a browser or of a tool); its clipboard is closed to this check");
                return;
            }
            assert!(said.contains("clipboard of its own: done"), "the check did not run:\n{said}");
            return;
        }
        if apart() {
            println!("clipboard of its own: done");
        } else {
            println!("clipboard of its own: skipped");
        }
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

    /// False when the check could not have a clipboard of its own: Windows names a window station made without a
    /// name after the logon session, so when another program of the same person has made one already (the sandbox of
    /// a browser or of a development tool), this process is given that one, with the rights its maker left — and
    /// its clipboard may be closed to everybody else. Nothing is touched then.
    fn apart() -> bool {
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
            match OpenClipboard(None) {
                Ok(()) => {
                    let _ = CloseClipboard();
                }
                Err(error) => {
                    println!("the clipboard of the window station {name} cannot be opened: {error}");
                    return false;
                }
            }
        }
        let mut desk = WindowsDesk::new(Extras::default(), false);
        assert_eq!(desk.kept_forms.len(), 3, "the forms kept to be put back are known to this window station");
        let (rtf, html, drop_effect) = (desk.kept_forms[0], desk.kept_forms[1], desk.kept_forms[2]);
        let raw = |form: u32| block(&Open::new().expect("the clipboard is free"), form, MAX_KEPT_TEXT);

        // The forms of the clipboard, written and read back. The number a writing tells is the one the clipboard
        // has: it was read before anybody else could copy anything.
        let start = desk.sequence();
        let folder = std::env::temp_dir().join(format!("dlp-clip-apart-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("список.txt");
        std::fs::write(&file, format!("Иванов, ИИН {IIN}")).unwrap();
        let text = Clip { text: format!("Студент Иванов, ИИН {IIN} 😀"), ..Clip::default() };
        let Put::Written(written) = desk.put(&text, start) else { panic!("the clipboard is free") };
        assert_eq!(written, desk.sequence(), "the number told is not the one of what was written");
        let (number, read) = desk.read().expect("the clipboard is free");
        assert_eq!(number, written);
        assert_ne!(written, start, "writing to the clipboard changes its number");
        assert_eq!(read, text);
        let files = Clip { files: vec![file.clone(), PathBuf::from(r"C:\нет\такого.pdf")], ..Clip::default() };
        let Put::Written(written) = desk.put(&files, written) else { panic!("the clipboard is free") };
        let (_, read) = desk.read().unwrap();
        assert_eq!(read, files);
        let picture = Clip { image: crate::clip::tests::bitmap(16, 8), ..Clip::default() };
        let Put::Written(written) = desk.put(&picture, written) else { panic!("the clipboard is free") };
        let (_, read) = desk.read().unwrap();
        assert_eq!(read.image, picture.image, "a picture came back otherwise than it was put");
        assert!(read.text.is_empty() && read.files.is_empty());
        // A content is put, or the clipboard emptied, only while nothing was copied since; a writing that did not
        // happen says so.
        assert_eq!(desk.put(&text, written.wrapping_sub(1)), Put::Newer);
        assert_eq!(desk.read().unwrap().1.image, picture.image, "an older content was put over a newer one");
        assert_eq!(desk.empty(&mut Clip::default(), written.wrapping_sub(1)), None);
        let emptied = desk.empty(&mut Clip::default(), written).expect("the clipboard is emptied");
        assert_eq!(emptied, desk.sequence(), "the number told is not the one of the empty clipboard");
        let (number, read) = desk.read().unwrap();
        assert!(read.is_empty() && number == emptied && emptied != written);

        // A text longer than is read: its beginning is read, and it is not taken for an empty clipboard.
        let long = format!("Студент Иванов, ИИН {IIN}\n{}", "а".repeat(MAX_TEXT / 2 + 512 * 1024));
        let Put::Written(_) = desk.put(&Clip { text: long.clone(), ..Clip::default() }, emptied) else { panic!("the clipboard is free") };
        let (_, read) = desk.read().unwrap();
        assert!(read.cut && !read.is_empty(), "a text longer than is read was taken for no text");
        assert!(read.text.len() > 1 << 20 && long.starts_with(&read.text));
        // Its whole is kept when the clipboard is emptied for it.
        let mut taken = read.clone();
        let sequence = desk.sequence();
        assert!(desk.empty(&mut taken, sequence).is_some());
        let whole = clip::text_block(&long);
        assert!(taken.forms.len() == 1 && taken.forms[0].0 == TEXT && taken.forms[0].1 == whole, "the whole of a long text was not kept ({} forms)", taken.forms.len());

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
            fn empty(&mut self, clip: &mut Clip, sequence: u32) -> Option<u32> {
                self.0.empty(clip, sequence)
            }
            fn put(&mut self, clip: &Clip, sequence: u32) -> Put {
                self.0.put(clip, sequence)
            }
            fn picture(&mut self) -> bool {
                self.0.picture()
            }
            fn owner(&mut self) -> String {
                self.0.owner()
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
        assert!(matches!(staged.put(&text, sequence), Put::Written(_)));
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
        // A file with personal data cut in Explorer: taken away, and given back still cut — pasted in a folder, it
        // is moved, not copied.
        let sequence = desk.sequence();
        let moved = Clip { files: vec![file.clone()], forms: vec![(drop_effect, vec![2, 0, 0, 0])], ..Clip::default() };
        assert!(matches!(desk.put(&moved, sequence), Put::Written(_)));
        guard.step(now);
        assert!(guard.holds() && desk.read().unwrap().1.is_empty(), "a forbidden file stayed on the clipboard");
        assert_eq!(events.lock().unwrap()[1].0, "web.upload");
        guard.release();
        assert_eq!(desk.read().unwrap().1.files, moved.files);
        assert_eq!(raw(drop_effect), Some(vec![2, 0, 0, 0]), "files cut in Explorer came back as copied ones");
        // A clean text.
        let sequence = desk.sequence();
        let clean = Clip { text: "Подготовь план занятия".into(), ..Clip::default() };
        assert!(matches!(desk.put(&clean, sequence), Put::Written(_)));
        let before = desk.sequence();
        guard.step(now);
        assert!(!guard.holds());
        assert_eq!(desk.read().unwrap().1, clean);
        assert_eq!(desk.sequence(), before, "a clean text was written to the clipboard anew");
        assert_eq!(events.lock().unwrap().len(), 2);

        // A table copied from a document: its text refused, and everything of it given back with its formatting.
        let table = format!("Ведомость группы: Иванов, ИИН {IIN}");
        let rtf_bytes = "{\\rtf1\\ansi {\\b Ведомость}\\par Иванов}".as_bytes().to_vec();
        let html_bytes = "Version:0.9\r\nStartHTML:0\r\n<table><tr><td>Иванов</td></tr></table>".as_bytes().to_vec();
        let formatted = Clip { text: table.clone(), forms: vec![(rtf, rtf_bytes.clone()), (html, html_bytes.clone())], ..Clip::default() };
        let sequence = desk.sequence();
        assert!(matches!(desk.put(&formatted, sequence), Put::Written(_)));
        guard.step(now);
        assert!(guard.holds() && desk.read().unwrap().1.is_empty(), "a forbidden table stayed on the clipboard");
        assert_eq!((raw(rtf), raw(html)), (None, None));
        guard.release();
        assert_eq!(raw(TEXT), Some(clip::text_block(&table)));
        assert_eq!(raw(rtf), Some(rtf_bytes), "the RTF of the text was lost");
        assert_eq!(raw(html), Some(html_bytes), "the HTML of the text was lost");
        assert_eq!(events.lock().unwrap().len(), 3);

        // A text longer than is read, with personal data at its beginning: refused, and given back whole.
        let sequence = desk.sequence();
        assert!(matches!(desk.put(&Clip { text: long.clone(), ..Clip::default() }, sequence), Put::Written(_)));
        guard.step(now);
        assert!(guard.holds() && desk.read().unwrap().1.is_empty(), "a long text with personal data stayed on the clipboard");
        assert_eq!(events.lock().unwrap().len(), 4);
        assert_eq!(events.lock().unwrap()[3].0, "web.message");
        guard.release();
        assert!(raw(TEXT) == Some(whole), "a long text came back cut");

        // Screenshots (the channel «screen»): whatever program is in front, a picture with an IIN on it is taken off
        // the real clipboard for good, a harmless one is given back, a text is not even read.
        let shots = Policies::new();
        shots.set(vec![json!({"id": "s-iin", "name": "ИИН на снимках экрана", "version": 1, "channel": "screen", "mode": "block", "condition": "classifier",
            "value": "kz_iin", "inspect_content": true})]);
        let emit: Emit = {
            let events = events.clone();
            Arc::new(move |kind: &str, details: Value, _| events.lock().unwrap().push((kind.to_string(), details)))
        };
        let judge = ContentJudge::new(Decider::new(shots, emit, Arc::new(Digits)), &folder, StopToken::new());
        let noticed = Arc::new(Mutex::new(Vec::<String>::new()));
        let said = noticed.clone();
        let mut shooter = Guard::new(Staged(WindowsDesk::new(Extras::default(), false), Front::Other), judge, move |message: &str| said.lock().unwrap().push(message.to_string()));
        assert!(shooter.screens());
        let mut secret = crate::clip::tests::bitmap(16, 4);
        secret[40..40 + IIN.len()].copy_from_slice(IIN.as_bytes());
        let before = events.lock().unwrap().len();
        let sequence = desk.sequence();
        assert!(matches!(desk.put(&Clip { image: secret.clone(), ..Clip::default() }, sequence), Put::Written(_)));
        shooter.step(now);
        assert!(desk.read().unwrap().1.is_empty(), "a screenshot with an IIN stayed on the clipboard");
        assert_eq!(noticed.lock().unwrap().len(), 1);
        assert!(noticed.lock().unwrap()[0].contains("Снимок экрана удалён"), "{:?}", noticed.lock().unwrap());
        let reported = events.lock().unwrap()[before].clone();
        assert_eq!((reported.0.as_str(), reported.1["enforcement_mechanism"].clone()), ("screen.capture", json!("agent.screen")));
        shooter.step(now);
        assert!(desk.read().unwrap().1.is_empty(), "a refused screenshot came back");
        let harmless = crate::clip::tests::bitmap(16, 8);
        let sequence = desk.sequence();
        assert!(matches!(desk.put(&Clip { image: harmless.clone(), ..Clip::default() }, sequence), Put::Written(_)));
        shooter.step(now);
        assert_eq!(desk.read().unwrap().1.image, harmless, "a harmless screenshot was not given back");
        let sequence = desk.sequence();
        let iin_text = Clip { text: format!("Иванов, ИИН {IIN}"), ..Clip::default() };
        assert!(matches!(desk.put(&iin_text, sequence), Put::Written(_)));
        let written = desk.sequence();
        shooter.step(now);
        assert_eq!((desk.sequence(), desk.read().unwrap().1), (written, iin_text), "a text was touched by the watch of screenshots");
        assert_eq!(events.lock().unwrap().len(), before + 1);
        std::fs::remove_dir_all(&folder).unwrap();
        true
    }
}
