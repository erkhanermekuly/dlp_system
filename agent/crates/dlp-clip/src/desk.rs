//! The desktop of Windows for the watch: the program of the window in front, the clipboard of the session.
//!
//! The separate copy worker listens for clipboard updates and checks the sequence as a fallback. The foreground
//! watcher uses the foreground window and clipboard sequence for its own policies. Restored entries are excluded
//! from clipboard history and synchronization because they were there once already.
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
use dlp_gate::{ClipboardDecision, MAX_LETTER_TEXT};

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

/// An absent text form is complete. An advertised form may need to be rendered by its owner later.
fn copy_form(open: &Open, format: u32, decode: impl FnOnce(&[u8], bool) -> (String, bool)) -> Result<(String, bool), ()> {
    // SAFETY: the clipboard is open and the format number was registered by this process or is standard.
    if format == 0 || unsafe { IsClipboardFormatAvailable(format) }.is_err() {
        return Ok((String::new(), false));
    }
    let (bytes, more) = beginning(open, format, MAX_TEXT).ok_or(())?;
    Ok(decode(&bytes, more))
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
    /// Identifies an individual restore when Windows adds derived formats during CloseClipboard.
    restore_mark: u32,
    html_format: u32,
    /// The forms kept to be put back beside what is read: «Rich Text Format» and «HTML Format» (the formatting of
    /// a text), «Preferred DropEffect» (files cut in Explorer are moved where they are pasted, copied ones copied).
    kept_forms: Vec<u32>,
}

impl WindowsDesk {
    /// `history`: clear the history of the clipboard when a content is refused (it would hold a copy of it).
    pub fn new(extras: Extras, history: bool) -> WindowsDesk {
        // SAFETY: constant names; the numbers are the same for every program of the session.
        let (private_mark, restore_mark, html_format, kept_forms) = unsafe {
            let html_format = RegisterClipboardFormatW(w!("HTML Format"));
            let kept = [RegisterClipboardFormatW(w!("Rich Text Format")), html_format, RegisterClipboardFormatW(w!("Preferred DropEffect"))];
            (RegisterClipboardFormatW(w!("ExcludeClipboardContentFromMonitorProcessing")), RegisterClipboardFormatW(w!("University DLP Clipboard Restore")),
                html_format, kept.into_iter().filter(|form| *form != 0).collect())
        };
        WindowsDesk { extras, history, seen: None, private_mark, restore_mark, html_format, kept_forms }
    }

    fn written(&mut self, sequence: u32, mark: Option<uuid::Uuid>) -> Put {
        if self.sequence() == sequence {
            return Put::Written(sequence);
        }
        // CloseClipboard can synthesize formats for our write. Use its newer sequence only after verifying
        // the mark with the clipboard open. A later copy must get its own policy decision.
        let Some(mark) = mark else { return Put::Written(sequence) };
        let Some(open) = Open::new() else { return Put::Written(sequence) };
        if locked(&open, self.restore_mark, |bytes| bytes.starts_with(mark.as_bytes())) == Some(true) {
            Put::Written(self.sequence())
        } else {
            Put::Newer
        }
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

fn copy_limit(mut text: String) -> (String, bool) {
    let Some((end, _)) = text.char_indices().nth(MAX_LETTER_TEXT) else { return (clip::normalize_copy(&text), false) };
    text.truncate(end);
    (clip::normalize_copy(&text), true)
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

    fn inspect_copy(&mut self, inspect: impl FnOnce(&str, &str, bool) -> Option<ClipboardDecision>) -> Option<(u32, Option<ClipboardDecision>)> {
        // Keep the clipboard open from the read to a confirmed clear. A newer clipboard update cannot be
        // mistaken for the one examined here, and a blocked event is emitted only after EmptyClipboard works.
        let open = Open::new()?;
        let plain = copy_form(&open, TEXT, |bytes, more| {
            let (plain, cut) = copy_limit(clip::parse_text(bytes));
            (plain, cut || (more && !clip::text_closed(bytes)))
        });
        let html = copy_form(&open, self.html_format, |bytes, more| {
            let (text, cut) = copy_limit(crate::html::text(bytes));
            (text, cut || more)
        });
        let complete = plain.is_ok() && html.is_ok();
        let (plain, plain_cut) = plain.unwrap_or_default();
        let (html, html_cut) = html.unwrap_or_default();
        // Some applications render formats on request. Take the sequence after the reads, still under the lock.
        let sequence = self.sequence();
        let decision = inspect(&plain, &html, !complete || plain_cut || html_cut);
        if decision.as_ref().is_some_and(ClipboardDecision::blocks) {
            // SAFETY: this thread still owns the open clipboard.
            unsafe { EmptyClipboard() }.ok()?;
        } else if !complete {
            // Leave this sequence eligible for retry. Delay audit events so a successful retry reports it once.
            return None;
        }
        Some((sequence, decision))
    }

    fn held_text(&self, clip: &Clip) -> (String, String) {
        let html = clip.forms.iter().find(|(format, _)| *format == self.html_format)
            .map_or_else(String::new, |(_, bytes)| crate::html::text(&bytes[..bytes.len().min(MAX_TEXT)]));
        (copy_limit(clip.text.clone()).0, copy_limit(html).0)
    }

    fn read(&mut self) -> Option<(u32, Clip)> {
        let open = Open::new()?;
        // A text longer than is read is judged by its beginning, never taken for no text at all.
        let (text, cut) = beginning(&open, TEXT, MAX_TEXT).map(|(bytes, more)| (clip::parse_text(&bytes), more && !clip::text_closed(&bytes))).unwrap_or_default();
        let files = block(&open, FILES, MAX_FILES).map(|bytes| clip::parse_files(&bytes)).unwrap_or_default();
        // A picture beside a text or files is their rendering; asking for it would make the program that copied
        // them draw it for nothing.
        let image = if text.trim().is_empty() && !cut && files.is_empty() { block(&open, PICTURE, MAX_PICTURE).unwrap_or_default() } else { Vec::new() };
        // Reading a delayed format can itself change the sequence. Read it while nobody else can open the clipboard.
        Some((self.sequence(), Clip { text, cut, files, image, forms: Vec::new() }))
    }

    fn empty(&mut self, clip: &mut Clip, sequence: u32) -> Option<u32> {
        let open = Open::new()?;
        if self.sequence() != sequence {
            return None;
        }
        // Keep the forms needed for restoration before emptying removes them.
        clip.forms = self.kept(&open, clip.cut);
        // SAFETY: the clipboard is open.
        unsafe { EmptyClipboard() }.ok()?;
        // EmptyClipboard advances the sequence before the lock is released. A later read could identify a new copy.
        Some(self.sequence())
    }

    fn put(&mut self, clip: &Clip, sequence: u32) -> Put {
        let (written, mark) = {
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
            let mark = uuid::Uuid::new_v4();
            let marked = self.restore_mark != 0 && place(&open, self.restore_mark, mark.as_bytes());
            if !whole {
                log::warn!("A content taken off the clipboard was not put back whole");
            }
            (self.sequence(), marked.then_some(mark))
        };
        self.written(written, mark)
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
    use windows::Win32::UI::WindowsAndMessaging::{CreateWindowExW, DestroyWindow, WINDOW_EX_STYLE, WS_POPUP};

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

        // A restore may pick up Windows-generated formats at close, but never the sequence of another copy.
        let mark = uuid::Uuid::new_v4();
        let restored = {
            let open = Open::new().unwrap();
            // SAFETY: the private clipboard is open on this thread.
            unsafe { EmptyClipboard() }.unwrap();
            assert!(place(&open, TEXT, &clip::text_block("temporary restore")));
            assert!(place(&open, desk.restore_mark, mark.as_bytes()));
            desk.sequence()
        };
        let finished = desk.sequence();
        assert_eq!(desk.written(restored, Some(mark)), Put::Written(finished));
        let newer = Clip { text: "a later copy".into(), ..Clip::default() };
        assert!(matches!(desk.put(&newer, finished), Put::Written(_)));
        assert_eq!(desk.written(restored, Some(mark)), Put::Newer);
        assert_eq!(desk.read().unwrap().1, newer);

        // A text longer than is read: its beginning is read, and it is not taken for an empty clipboard.
        let long = format!("Студент Иванов, ИИН {IIN}\n{}", "а".repeat(MAX_TEXT / 2 + 512 * 1024));
        let before_long = desk.sequence();
        let Put::Written(_) = desk.put(&Clip { text: long.clone(), ..Clip::default() }, before_long) else { panic!("the clipboard is free") };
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

        // A standalone HTML format with protected text is inspected without an AI application in front.
        let copies = Policies::new();
        copies.set(vec![json!({"id":"copy-iin", "name":"ИИН в буфере", "version":1, "channel":"clipboard", "mode":"block", "condition":"classifier", "value":"kz_iin"})]);
        let emit: Emit = {
            let events = events.clone();
            Arc::new(move |kind: &str, details: Value, _| events.lock().unwrap().push((kind.to_string(), details)))
        };
        let judge = ContentJudge::new(Decider::new(copies.clone(), emit, Arc::new(Digits)), &folder, StopToken::new());
        let mut copy_guard = Guard::new(WindowsDesk::new(Extras::default(), false), judge, |_| ());
        let listener = crate::updates::Listener::new().expect("clipboard update listener");
        let fragment = format!("<b>{}</b>&#{};{}", &IIN[..6], IIN.as_bytes()[6], &IIN[7..]);
        let html_only = Clip { forms: vec![(html, fragment.into_bytes())], ..Clip::default() };
        let sequence = desk.sequence();
        assert!(matches!(desk.put(&html_only, sequence), Put::Written(_)));
        assert!(listener.wait(Duration::from_millis(250)), "Windows did not post a clipboard notification");
        copy_guard.watch_copy_notified(true);
        assert!(raw(html).is_none(), "refused HTML stayed on the real clipboard");
        copy_guard.release();
        assert!(raw(html).is_none(), "refused HTML was restored");
        let last = events.lock().unwrap().last().unwrap().clone();
        assert_eq!(last.0, "clipboard.copy");
        assert_eq!(last.1["enforcement_status"], "blocked");

        // A producer may announce a text format but fail to supply its bytes when first asked. A static
        // window, which doesn't render clipboard formats, makes the error repeatable in this private station.
        let owner = unsafe { CreateWindowExW(WINDOW_EX_STYLE(0), w!("STATIC"), w!(""), WS_POPUP, 0, 0, 0, 0, None, None, None, None) }
            .expect("clipboard owner window");
        let put_with_pending_html = |text: &str| {
            // SAFETY: this window and clipboard belong to the private station of this test.
            unsafe { OpenClipboard(Some(owner)) }.expect("the clipboard is free");
            let open = Open;
            unsafe { EmptyClipboard() }.expect("the clipboard can be emptied");
            assert!(place(&open, TEXT, &clip::text_block(text)));
            // Delayed rendering uses a null handle, so success is checked by the advertised format.
            let _ = unsafe { SetClipboardData(html, None) };
            assert!(unsafe { IsClipboardFormatAvailable(html) }.is_ok(), "HTML format was not advertised");
        };
        put_with_pending_html("Обычный текст");
        let mut saw_plain = false;
        assert!(desk.inspect_copy(|plain, html, partial| {
            saw_plain = plain == "Обычный текст" && html.is_empty() && partial;
            None
        }).is_none(), "failed rendering was cached as a successful inspection");
        assert!(saw_plain, "the available representation should still be checked");

        let before = events.lock().unwrap().len();
        put_with_pending_html(IIN);
        copy_guard.step(now);
        assert!(raw(TEXT).is_none(), "a known refusal should clear the clipboard without waiting for another format");
        assert!(unsafe { IsClipboardFormatAvailable(html) }.is_err());
        copy_guard.step(now);
        {
            let events = events.lock().unwrap();
            assert_eq!(events.len(), before + 1);
            assert_eq!(events[before].1["partial"], true);
        }
        // SAFETY: the window is owned by this thread and is no longer needed.
        let _ = unsafe { DestroyWindow(owner) };

        copies.set(vec![json!({"id":"copy-iin", "version":2, "channel":"clipboard", "mode":"audit", "condition":"classifier", "value":"kz_iin"})]);
        let before = events.lock().unwrap().len();
        let sequence = desk.sequence();
        assert!(matches!(desk.put(&text, sequence), Put::Written(_)));
        copy_guard.watch_copy_notified(false);
        assert!(listener.wait(Duration::from_millis(250)));
        // A delayed or duplicate notification may arrive after polling checked the same content.
        copy_guard.watch_copy_notified(true);
        copy_guard.watch_copy_notified(true);
        assert_eq!(events.lock().unwrap().len(), before + 1);
        assert_eq!(desk.read().unwrap().1, text);
        std::fs::remove_dir_all(&folder).unwrap();
        true
    }
}
