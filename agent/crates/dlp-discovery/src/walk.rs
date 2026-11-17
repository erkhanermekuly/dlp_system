//! The walk of the places of a task: which files are worth reading and which folders are left out.

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};

use dlp_core::content::MAX_DOCUMENT_BYTES;

use crate::task::{TaskInfo, ALL_FIXED_DRIVES};

/// Kinds of file worth reading; inside, the type is told by the bytes.
const CANDIDATES: &[&str] = &[
    ".txt", ".csv", ".log", ".json", ".xml", ".html", ".htm", ".md", ".sql", ".pdf", ".rtf", ".doc", ".docx", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx",
    ".odt", ".ods", ".odp", ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".jpg", ".jpeg", ".png", ".tif", ".tiff", ".bmp", ".webp", ".heic",
    ".p12", ".pfx", ".jks", ".pem", ".key", ".ppk", ".cer",
];

const ARCHIVES: &[&str] = &[".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz"];

/// Folders of Windows and programs: no documents of people live there. In upper case: names are compared
/// without regard to case.
const SKIPPED_FOLDERS: &[&str] = &[
    r"\WINDOWS\",
    r"\PROGRAM FILES\",
    r"\PROGRAM FILES (X86)\",
    r"\PROGRAMDATA\",
    r"\$RECYCLE.BIN\",
    r"\SYSTEM VOLUME INFORMATION\",
    r"\APPDATA\LOCAL\MICROSOFT\",
    r"\APPDATA\LOCAL\PACKAGES\",
    r"\APPDATA\LOCAL\TEMP\",
    r"\NODE_MODULES\",
    r"\.GIT\",
];

/// The largest archive that is opened; its members are held to the limit of a document each.
const MAX_ARCHIVE_BYTES: u64 = 200 << 20;

/// A file worth reading.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Candidate {
    pub path: PathBuf,
    /// The full path as the report and the index of files already read name it.
    pub name: String,
    pub size: u64,
    /// The time of the last write as the C# agent kept it: 100 nanoseconds since the year 1, UTC.
    pub modified: i64,
}

/// The extension of a file with its dot, as the C# agent read it: «.pem» for a file named «.pem», nothing for a
/// name that ends with a dot.
fn extension(path: &str) -> &str {
    let name = path.rfind(['\\', '/']).map_or(path, |slash| &path[slash + 1..]);
    match name.rfind('.') {
        Some(dot) if dot + 1 < name.len() => &name[dot..],
        _ => "",
    }
}

fn is_candidate(path: &str) -> bool {
    CANDIDATES.contains(&extension(path).to_ascii_lowercase().as_str())
}

fn is_archive(path: &str) -> bool {
    ARCHIVES.contains(&extension(path).to_ascii_lowercase().as_str())
}

/// Whether a path is left out of a place: the data folder of the agent, and system folders inside the place (a
/// place named on purpose inside one, such as a folder in Temp, is still walked). `root`: the data folder in
/// upper case.
fn skipped(root: &str, place: &str, path: &str) -> bool {
    if path.to_uppercase().starts_with(root) {
        return true;
    }
    // Windows names no file with «/»; where folders are divided so, the same folders are left out.
    const SLASHES: [char; 2] = ['\\', '/'];
    let below = place.trim_end_matches(SLASHES).len().min(path.len());
    let inside = format!("\\{}", path.get(below..).unwrap_or("").trim_start_matches(SLASHES)).to_uppercase().replace('/', "\\");
    SKIPPED_FOLDERS.iter().any(|folder| inside.contains(folder))
}

/// The time of the last write in the count of the C# agent (`DateTime.Ticks`).
#[cfg(windows)]
fn ticks(metadata: &fs::Metadata) -> i64 {
    use std::os::windows::fs::MetadataExt;
    /// From the year 1 to the year 1601, where the time of Windows files begins, in 100 nanoseconds.
    const TO_1601: u64 = 504_911_232_000_000_000;
    (metadata.last_write_time() + TO_1601) as i64
}

#[cfg(not(windows))]
fn ticks(metadata: &fs::Metadata) -> i64 {
    /// From the year 1 to the year 1970, in 100 nanoseconds.
    const TO_1970: i64 = 621_355_968_000_000_000;
    let since_1970 = metadata.modified().ok().and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |since| since.as_nanos() / 100);
    TO_1970 + since_1970 as i64
}

enum Kind {
    Folder,
    File,
}

/// What an entry of a folder is; `None` for what is left out: links and mount points (a walk must not leave
/// its place or go in circles), files kept in the cloud and not on the disk (reading would download them),
/// devices.
#[cfg(windows)]
fn kind(entry: &fs::DirEntry) -> Option<Kind> {
    use std::os::windows::fs::MetadataExt;
    const DEVICE: u32 = 0x0000_0040;
    const DIRECTORY: u32 = 0x0000_0010;
    const REPARSE_POINT: u32 = 0x0000_0400;
    const OFFLINE: u32 = 0x0000_1000;
    const RECALL_ON_OPEN: u32 = 0x0004_0000;
    const RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
    // The attributes come with the listing of the folder: no further question to the disk.
    let attributes = entry.metadata().ok()?.file_attributes();
    if attributes & (REPARSE_POINT | OFFLINE | DEVICE | RECALL_ON_DATA_ACCESS | RECALL_ON_OPEN) != 0 {
        return None;
    }
    Some(if attributes & DIRECTORY != 0 { Kind::Folder } else { Kind::File })
}

#[cfg(not(windows))]
fn kind(entry: &fs::DirEntry) -> Option<Kind> {
    let kind = entry.file_type().ok()?;
    if kind.is_dir() {
        Some(Kind::Folder)
    } else if kind.is_file() {
        Some(Kind::File)
    } else {
        None
    }
}

/// The roots of the local disks of the computer («C:\»).
#[cfg(windows)]
fn fixed_drives() -> Vec<String> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    /// A disk that cannot be taken out of the computer (`DRIVE_FIXED`).
    const FIXED: u32 = 3;
    // SAFETY: no arguments, no pointers.
    let present = unsafe { GetLogicalDrives() };
    ('A'..='Z')
        .enumerate()
        .filter(|(bit, _)| present & (1 << bit) != 0)
        .map(|(_, letter)| format!("{letter}:\\"))
        .filter(|root| {
            let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
            // SAFETY: the path is a string that ends with zero and lives through the call.
            unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) == FIXED }
        })
        // A disk that is there but not ready (locked, without a file system) is left out.
        .filter(|root| Path::new(root).is_dir())
        .collect()
}

#[cfg(not(windows))]
fn fixed_drives() -> Vec<String> {
    // Stage 2 (Linux, macOS) names the local file systems here; until then «all local disks» names nothing.
    Vec::new()
}

/// The places of a task: every fixed disk for «fixed_drives», the folders and shares named otherwise.
pub(crate) fn places(task: &TaskInfo) -> Vec<String> {
    task.paths.iter().flat_map(|place| if place == ALL_FIXED_DRIVES { fixed_drives() } else { vec![place.clone()] }).collect()
}

/// The files of the places of a task worth reading, one at a time: a scan of a whole disk never holds the list
/// of its files. Folders are read in the order they are met, as the C# agent did.
pub(crate) struct Walk {
    /// The data folder of the agent, in upper case.
    root: String,
    places: std::vec::IntoIter<String>,
    /// The place being walked, as the paths of its files begin.
    place: String,
    /// Folders of the place still to read.
    folders: VecDeque<PathBuf>,
    reading: Option<fs::ReadDir>,
}

impl Walk {
    pub fn new(root: &Path, task: &TaskInfo) -> Walk {
        Walk { root: root.to_string_lossy().to_uppercase(), places: places(task).into_iter(), place: String::new(), folders: VecDeque::new(), reading: None }
    }

    /// Looks at one entry of a folder: a folder is kept to be read later, a file worth reading is returned.
    fn consider(&mut self, entry: &fs::DirEntry) -> Option<Candidate> {
        let kind = kind(entry)?;
        let path = entry.path();
        let name = path.to_string_lossy().into_owned();
        match kind {
            Kind::Folder => {
                // Every file below a folder that is left out would be left out one by one: the folder is not opened.
                if !skipped(&self.root, &self.place, &format!("{name}\\")) {
                    self.folders.push_back(path);
                }
                None
            }
            Kind::File => {
                if !is_candidate(&name) || skipped(&self.root, &self.place, &name) {
                    return None;
                }
                // The file itself is asked: the listing of a folder may lag behind a file being written.
                let metadata = fs::metadata(&path).ok()?;
                let size = metadata.len();
                if size == 0 || size > if is_archive(&name) { MAX_ARCHIVE_BYTES } else { MAX_DOCUMENT_BYTES } {
                    return None;
                }
                Some(Candidate { path, name, size, modified: ticks(&metadata) })
            }
        }
    }
}

impl Iterator for Walk {
    type Item = Candidate;

    fn next(&mut self) -> Option<Candidate> {
        loop {
            if let Some(reading) = self.reading.as_mut() {
                match reading.next() {
                    Some(Ok(entry)) => {
                        if let Some(candidate) = self.consider(&entry) {
                            return Some(candidate);
                        }
                    }
                    // The listing of a folder broke off (a share that went away, a damaged folder): the other
                    // folders of the place are still read.
                    Some(Err(_)) | None => self.reading = None,
                }
            } else if let Some(folder) = self.folders.pop_front() {
                // A folder that may not be opened, or is gone by now, is passed by.
                self.reading = fs::read_dir(folder).ok();
            } else {
                let place = self.places.next()?;
                // The paths of a place begin the way Windows writes them («C:/Users» is «C:\Users»).
                let start = std::path::absolute(&place).unwrap_or_else(|_| PathBuf::from(&place));
                if start.is_dir() {
                    self.place = start.to_string_lossy().into_owned();
                    self.folders.push_back(start);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documents_archives_pictures_and_key_files_are_worth_reading_whatever_the_case_of_the_extension() {
        for name in [r"C:\Users\u\заявление.docx", r"C:\Users\u\ОТЧЁТ.XLSX", r"D:\скан.Jpeg", r"\\fs01\Общая\ключ.p12", r"C:\Users\u\.pem", "архив.tar.gz"] {
            assert!(is_candidate(name), "{name}");
        }
        for name in [r"C:\Users\u\программа.exe", r"C:\Users\u\без расширения", r"C:\Users\u\точка.", r"C:\Users\u.docx\файл", r"C:\Users\u\библиотека.dll"] {
            assert!(!is_candidate(name), "{name}");
        }
        assert!(is_archive(r"C:\Users\u\Старое.ZIP") && is_archive("a.tgz") && !is_archive("a.docx"));
        assert_eq!(extension(r"C:\Users\u\архив.tar.gz"), ".gz");
    }

    #[test]
    fn system_folders_are_left_out_inside_a_place_but_a_place_named_inside_one_is_walked() {
        let root = r"C:\PROGRAMDATA\UNIVERSITYDLP";
        for path in [
            r"C:\Windows\System32\license.rtf",
            r"C:\Program Files\App\readme.txt",
            r"C:\Program Files (x86)\App\readme.txt",
            r"C:\ProgramData\App\cache.json",
            r"C:\$Recycle.Bin\S-1-5-21\$R1.docx",
            r"C:\System Volume Information\tracking.log",
            r"C:\Users\u\AppData\Local\Microsoft\Edge\data.json",
            r"C:\Users\u\AppData\Local\Packages\App\state.json",
            r"C:\Users\u\AppData\Local\Temp\tmp1.txt",
            r"C:\Users\u\project\node_modules\package\readme.md",
            r"C:\Users\u\project\.git\description.txt",
            r"C:\users\u\PROJECT\NODE_MODULES\package\readme.md",
        ] {
            assert!(skipped(root, r"C:\", path), "{path}");
        }
        for path in [r"C:\Users\u\Documents\список.docx", r"C:\Users\u\AppData\Roaming\App\notes.txt", r"C:\Windows.old.txt", r"C:\Users\u\node_modules.txt"] {
            assert!(!skipped(root, r"C:\", path), "{path}");
        }
        // The folder a task names on purpose, wherever it lies; system folders below it are still left out.
        let place = r"C:\Users\u\AppData\Local\Temp\job";
        assert!(!skipped(root, place, r"C:\Users\u\AppData\Local\Temp\job\список.docx"));
        assert!(skipped(root, place, r"C:\Users\u\AppData\Local\Temp\job\node_modules\readme.md"));
        assert!(!skipped(root, r"C:\Windows\", r"C:\Windows\notes.txt"));
        // A folder is judged by its path with the slash that ends it.
        assert!(skipped(root, r"C:\", r"C:\Windows\"));
        assert!(!skipped(root, r"C:\", r"C:\Users\"));
    }

    #[test]
    fn the_data_folder_of_the_agent_is_left_out_wherever_the_place_is() {
        let root = r"D:\DLP\ДАННЫЕ";
        assert!(skipped(root, r"D:\", r"D:\dlp\Данные\quarantine\список.docx"));
        assert!(skipped(root, r"D:\dlp", r"D:\dlp\данные\"));
        assert!(!skipped(root, r"D:\", r"D:\dlp\Документы\список.docx"));
    }

    #[cfg(windows)]
    #[test]
    fn all_local_disks_are_named_by_their_roots() {
        let task = TaskInfo { paths: vec![ALL_FIXED_DRIVES.into(), r"\\fs01\Общая".into()], ..TaskInfo::default() };
        let places = places(&task);
        assert_eq!(places.last().map(String::as_str), Some(r"\\fs01\Общая"));
        let drives = &places[..places.len() - 1];
        assert!(drives.iter().all(|root| root.len() == 3 && root.ends_with(":\\")), "{drives:?}");
        // The disk Windows runs from is a local one.
        let system = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into()).to_uppercase() + "\\";
        assert!(drives.contains(&system), "{drives:?}");
    }
}
