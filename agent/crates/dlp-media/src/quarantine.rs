//! Block of a file on a removable medium: the mechanism (US-05, PL-04).
//!
//! A file a policy does not allow on the medium is moved into the quarantine folder of the agent on this
//! computer; what is left on the medium is overwritten and deleted.
//!
//! This is a reaction, not an interception: the agent sees the file once it has been written (stage 1 has no
//! file-system filter driver), so for the second or two until the listing is compared the file is on the medium.
//! What happened to each file is reported as it was: «quarantined» only after the copy is verified and the file
//! is gone from the medium, «failed» with the reason otherwise. Nothing is destroyed: the quarantined copy stays
//! on the computer until the retention term passes.
//!
//! The folder and the record kept beside each file are those of the C# agent: `quarantine\<id>.bin` and
//! `quarantine\<id>.json`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use dlp_core::clock;
use dlp_core::intercept::{Kept, Returned, Taken};
use ring::digest;
use serde_json::{json, Value};

/// How the mechanism is named in events; the server counts «quarantined» as a block only with a rule behind it.
pub const MECHANISM: &str = "agent.removable.quarantine";
/// The largest file that is moved; a larger one stays on the medium and the event says «too_large».
pub const MAX_FILE_BYTES: u64 = 512 * 1024 * 1024;
/// The most the quarantine folder holds.
pub const MAX_FOLDER_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Free space the disk of the agent keeps after a file was moved there.
const FREE_SPACE_MARGIN: u64 = 64 * 1024 * 1024;

/// What the quarantine takes: the largest file and the most the folder holds.
struct Limits {
    file: u64,
    folder: u64,
}
/// A part of a copy that was never finished is removed after this time.
const STALE_PART: Duration = Duration::from_secs(60 * 60);
const BLOCK: usize = 1024 * 1024;

/// How long quarantined files are kept is chosen at installation, in days.
pub const KEEP_DAYS_SWITCH: &str = "DLP_QUARANTINE_DAYS";

/// How long quarantined files are kept, in days: `DLP_QUARANTINE_DAYS` (1 … 365), otherwise 30.
pub fn keep_days() -> u32 {
    std::env::var(KEEP_DAYS_SWITCH).ok().and_then(|days| days.trim().parse::<i64>().ok()).map_or(30, |days| days.clamp(1, 365) as u32)
}

/// Where the files taken off media are kept.
pub fn folder(data_root: &Path) -> PathBuf {
    data_root.join("quarantine")
}

fn failed(reason: &str) -> Taken {
    Taken { status: "failed".into(), reason: reason.into(), ..Taken::default() }
}

/// The kind of a failure of the file system as events name it. The names are those the C# agent reported, so the
/// journal of the console reads the same before and after the upgrade.
pub(crate) fn failure_name(error: &io::Error) -> &'static str {
    match error.kind() {
        io::ErrorKind::PermissionDenied => "UnauthorizedAccessException",
        io::ErrorKind::NotFound => "FileNotFoundException",
        _ => "IOException",
    }
}

#[cfg(windows)]
mod system {
    use std::fs::{Metadata, OpenOptions};
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::path::Path;

    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, SetFileAttributesW, FILE_ATTRIBUTE_NORMAL};

    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const FILE_SHARE_READ: u32 = 1;

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
    }

    /// The error of the system behind an error of its programming interface, so that its kind can be told.
    pub(super) fn system_error(error: windows::core::Error) -> io::Error {
        io::Error::from_raw_os_error(error.code().0 & 0xFFFF)
    }

    pub fn is_folder(metadata: &Metadata) -> bool {
        metadata.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0
    }

    /// A link or a mount point: what it points at is not on the medium, so it is never followed.
    pub fn is_link(metadata: &Metadata) -> bool {
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }

    /// Others may read the file meanwhile, nobody may change it under the copy.
    pub fn shared_for_reading(options: &mut OpenOptions) {
        options.share_mode(FILE_SHARE_READ);
    }

    /// Nobody else may have the file open: what is written must be the whole of it.
    pub fn exclusive(options: &mut OpenOptions) {
        options.share_mode(0);
    }

    pub fn free_space(folder: &Path) -> io::Result<u64> {
        let folder = wide(folder);
        let mut free = 0u64;
        // SAFETY: the path is NUL-terminated and outlives the call; free is a valid out pointer.
        unsafe { GetDiskFreeSpaceExW(PCWSTR(folder.as_ptr()), Some(&mut free), None, None) }.map_err(system_error)?;
        Ok(free)
    }

    /// A read-only or hidden file is deleted like any other.
    pub fn clear_attributes(file: &Path) -> io::Result<()> {
        let file = wide(file);
        // SAFETY: the path is NUL-terminated and outlives the call.
        unsafe { SetFileAttributesW(PCWSTR(file.as_ptr()), FILE_ATTRIBUTE_NORMAL) }.map_err(system_error)
    }
}

#[cfg(not(windows))]
mod system {
    use std::fs::{Metadata, OpenOptions};
    use std::io;
    use std::path::Path;

    pub fn is_folder(metadata: &Metadata) -> bool {
        metadata.is_dir()
    }

    pub fn is_link(metadata: &Metadata) -> bool {
        metadata.file_type().is_symlink()
    }

    // Stage 2 (Linux, macOS) brings the locks and the free-space query of those systems.
    pub fn shared_for_reading(_options: &mut OpenOptions) {}

    pub fn exclusive(_options: &mut OpenOptions) {}

    pub fn free_space(_folder: &Path) -> io::Result<u64> {
        Ok(u64::MAX)
    }

    pub fn clear_attributes(_file: &Path) -> io::Result<()> {
        Ok(())
    }
}

/// Opens a file that another program (the copy that has just ended, an antivirus scan) may still hold for a moment.
fn open_patiently(file: &Path, options: &OpenOptions) -> io::Result<File> {
    let mut attempt = 0;
    loop {
        match options.open(file) {
            Ok(opened) => return Ok(opened),
            // Waiting helps against a program that is about to let go, not against a refusal of the system.
            Err(error) if attempt < 8 && !refused_by_system(&error) && file.exists() => {
                attempt += 1;
                std::thread::sleep(Duration::from_millis(250));
            }
            Err(error) => return Err(error),
        }
    }
}

/// The system does not let the agent write there at all: rights, or a medium that is write-protected.
fn refused_by_system(error: &io::Error) -> bool {
    matches!(error.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem)
}

/// Copies the file into `part` and returns the SHA-256 of what was copied, in lower-case hexadecimal.
fn copy_hashed(file: &Path, part: &Path) -> io::Result<String> {
    let mut reading = OpenOptions::new();
    reading.read(true);
    system::shared_for_reading(&mut reading);
    let mut from = open_patiently(file, &reading)?;
    write_copy(&mut from, part)
}

fn write_copy(from: &mut File, part: &Path) -> io::Result<String> {
    let mut writing = OpenOptions::new();
    writing.write(true).create_new(true);
    system::exclusive(&mut writing);
    let mut to = writing.open(part)?;
    let mut hash = digest::Context::new(&digest::SHA256);
    let mut buffer = vec![0u8; BLOCK];
    loop {
        let read = from.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hash.update(&buffer[..read]);
        to.write_all(&buffer[..read])?;
    }
    to.sync_all()?;
    Ok(hash.finish().as_ref().iter().map(|byte| format!("{byte:02x}")).collect())
}

/// How far the removal of the original got when it failed.
enum Removal {
    /// The file could not even be opened for writing: it is on the medium as it was.
    Untouched(io::Error),
    /// Overwriting had begun: what is on the medium, if anything, is no longer the document.
    Overwritten,
}

/// Overwrites what stays on the medium before it is deleted, so an ordinary undelete tool finds nothing. (On
/// flash memory with wear levelling older blocks may physically survive.)
fn wipe_and_delete(file: &Path, size: u64) -> Result<(), Removal> {
    system::clear_attributes(file).map_err(Removal::Untouched)?;
    let mut writing = OpenOptions::new();
    writing.write(true);
    system::exclusive(&mut writing);
    let mut wipe = open_patiently(file, &writing).map_err(Removal::Untouched)?;
    let zeros = vec![0u8; BLOCK];
    let mut left = size;
    while left > 0 {
        let now = left.min(BLOCK as u64) as usize;
        wipe.write_all(&zeros[..now]).map_err(|_| Removal::Overwritten)?;
        left -= now as u64;
    }
    wipe.sync_all().map_err(|_| Removal::Overwritten)?;
    drop(wipe);
    fs::remove_file(file).map_err(|_| Removal::Overwritten)
}

/// The record kept beside a quarantined file, written as the C# agent wrote it: indented, lines ended as
/// Windows ends them, letters of any alphabet as they are.
fn record(id: &str, file: &Path, size: u64, sha256: &str, about: &Value) -> io::Result<String> {
    let record = json!({
        "id": id,
        "original_path": file.to_string_lossy(),
        "size": size,
        "sha256": sha256,
        "quarantined_at": clock::now_iso(),
        "details": about,
    });
    let text = serde_json::to_string_pretty(&record).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    // Inside a JSON string a line break is always escaped, so every line break here is one between members.
    Ok(text.replace('\n', "\r\n"))
}

fn files_with_extension(folder: &Path, extension: &str) -> io::Result<Vec<(PathBuf, fs::Metadata)>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let path = entry.path();
        if !path.extension().is_some_and(|found| found.eq_ignore_ascii_case(extension)) {
            continue;
        }
        if let Ok(metadata) = entry.metadata() {
            if metadata.is_file() {
                found.push((path, metadata));
            }
        }
    }
    Ok(found)
}

fn move_into(file: &Path, folder: &Path, id: &str, part: &Path, about: &Value, limits: &Limits) -> io::Result<Taken> {
    fs::create_dir_all(folder)?;
    // A file that is no longer there, or is a folder, or cannot even be looked at, is not there to be taken.
    let Ok(source) = fs::symlink_metadata(file) else { return Ok(failed("gone")) };
    if system::is_folder(&source) {
        return Ok(failed("gone"));
    }
    if system::is_link(&source) {
        return Ok(failed("reparse_point"));
    }
    let size = source.len();
    if size > limits.file {
        return Ok(failed("too_large"));
    }
    let used: u64 = files_with_extension(folder, "bin")?.iter().map(|(_, metadata)| metadata.len()).sum();
    if used + size > limits.folder || system::free_space(folder)? < size + FREE_SPACE_MARGIN {
        return Ok(failed("quarantine_full"));
    }
    // The copy is finished and verified before the original is touched.
    let sha256 = copy_hashed(file, part)?;
    if fs::metadata(part)?.len() != size {
        fs::remove_file(part)?;
        return Ok(failed("changed_while_copying"));
    }
    let kept = folder.join(format!("{id}.bin"));
    let note = folder.join(format!("{id}.json"));
    fs::rename(part, &kept)?;
    fs::write(&note, record(id, file, size, &sha256, about)?)?;
    match wipe_and_delete(file, size) {
        // The file is on the medium as it was (write-protected, held open): nothing was blocked, nothing is kept.
        Err(Removal::Untouched(error)) if file.exists() => {
            fs::remove_file(&kept)?;
            fs::remove_file(&note)?;
            return Ok(failed(if refused_by_system(&error) { "medium_read_only" } else { "file_in_use" }));
        }
        // Removed; or gone by itself meanwhile; or what is left on the medium is no longer the document — then
        // the copy is the document and stays, and the check below tells that the medium still holds a file.
        Ok(()) | Err(_) => {}
    }
    if file.exists() {
        return Ok(Taken { status: "failed".into(), reason: "still_on_medium".into(), id: id.into(), sha256 });
    }
    Ok(Taken { status: "quarantined".into(), reason: String::new(), id: id.into(), sha256 })
}

fn take_within(file: &Path, data_root: &Path, about: &Value, limits: &Limits) -> Taken {
    let folder = folder(data_root);
    let id = uuid::Uuid::new_v4().simple().to_string();
    let part = folder.join(format!("{id}.bin.part"));
    match move_into(file, &folder, &id, &part, about, limits) {
        Ok(taken) => taken,
        Err(error) => {
            let _ = fs::remove_file(&part);
            failed(failure_name(&error))
        }
    }
}

/// Moves the file from the medium into quarantine and keeps `about` (the policies, the person, the medium)
/// beside it for the officer. If the original cannot be removed the copy is deleted again and the result is
/// «failed»: a file is never reported as taken away while it is still on the medium.
pub fn take(file: &Path, data_root: &Path, about: &Value) -> Taken {
    take_within(file, data_root, about, &Limits { file: MAX_FILE_BYTES, folder: MAX_FOLDER_BYTES })
}

#[cfg(windows)]
mod download {
    use super::*;
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::{GENERIC_READ, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, GetFinalPathNameByHandleW, SetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO_EX, FILE_DISPOSITION_INFO_EX_FLAGS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED, FILE_SHARE_READ, FileDispositionInfoEx,
    };

    /// Keeps the inspected download open without sharing writes or deletion. Its handle is also the one unlinked.
    pub struct DownloadFile {
        file: File,
        path: PathBuf,
    }

    impl DownloadFile {
        /// Opens the actual downloaded file without following a link or accepting an alias to a different path.
        pub fn open(path: &Path) -> io::Result<Self> {
            let path = std::path::absolute(path)?;
            let file = OpenOptions::new()
                .access_mode(GENERIC_READ.0 | DELETE.0)
                .share_mode(FILE_SHARE_READ.0)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
                .open(&path)?;
            let download = Self { file, path };
            download.check_file()?;
            Ok(download)
        }

        fn handle(&self) -> HANDLE {
            HANDLE(self.file.as_raw_handle())
        }

        fn check_file(&self) -> io::Result<()> {
            let mut info = BY_HANDLE_FILE_INFORMATION::default();
            // SAFETY: the file holds a live handle and info is writable.
            unsafe { GetFileInformationByHandle(self.handle(), &mut info) }.map_err(system::system_error)?;
            if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY.0 | FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 || info.nNumberOfLinks != 1 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "a download must be a regular file with one link"));
            }
            let mut name = vec![0; 512];
            loop {
                // SAFETY: the file holds a live handle and name is a writable buffer.
                let length = unsafe { GetFinalPathNameByHandleW(self.handle(), &mut name, FILE_NAME_NORMALIZED) } as usize;
                if length == 0 {
                    return Err(io::Error::last_os_error());
                }
                if length < name.len() {
                    name.truncate(length);
                    break;
                }
                name.resize(length + 1, 0);
            }
            let actual = OsString::from_wide(&name);
            let expected = self.path.to_string_lossy();
            let actual = actual.to_string_lossy();
            let actual = actual.strip_prefix(r"\\?\").unwrap_or(&actual);
            let expected = expected.strip_prefix(r"\\?\").unwrap_or(&expected);
            if actual.to_lowercase() != expected.to_lowercase() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "the download no longer names the file that was opened"));
            }
            Ok(())
        }

        fn unlink(&self) -> io::Result<()> {
            let flags = FILE_DISPOSITION_INFO_EX_FLAGS(FILE_DISPOSITION_FLAG_DELETE.0 | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS.0);
            let disposition = FILE_DISPOSITION_INFO_EX { Flags: flags };
            // SAFETY: the live handle was opened with DELETE access and disposition has the documented layout.
            unsafe {
                SetFileInformationByHandle(
                    self.handle(),
                    FileDispositionInfoEx,
                    (&disposition as *const FILE_DISPOSITION_INFO_EX).cast(),
                    std::mem::size_of_val(&disposition) as u32,
                )
            }
            .map_err(system::system_error)
        }

        /// Quarantines the open download without writing to its original contents.
        pub fn take(mut self, path: &Path, data_root: &Path, about: &Value) -> Taken {
            if !std::path::absolute(path).is_ok_and(|absolute| absolute == self.path) {
                return failed("download_changed");
            }
            let saved = folder(data_root);
            let id = uuid::Uuid::new_v4().simple().to_string();
            let part = saved.join(format!("{id}.bin.part"));
            let kept = saved.join(format!("{id}.bin"));
            let note = saved.join(format!("{id}.json"));
            let result = (|| -> io::Result<_> {
                self.check_file()?;
                let size = self.file.metadata()?.len();
                if size > MAX_FILE_BYTES {
                    return Ok(Err("too_large"));
                }
                fs::create_dir_all(&saved)?;
                let used: u64 = files_with_extension(&saved, "bin")?.iter().map(|(_, metadata)| metadata.len()).sum();
                if used + size > MAX_FOLDER_BYTES || system::free_space(&saved)? < size + FREE_SPACE_MARGIN {
                    return Ok(Err("quarantine_full"));
                }
                let sha256 = write_copy(&mut self.file, &part)?;
                if fs::metadata(&part)?.len() != size {
                    return Ok(Err("changed_while_copying"));
                }
                fs::rename(&part, &kept)?;
                let mut metadata = OpenOptions::new().write(true).create_new(true).open(&note)?;
                metadata.write_all(record(&id, path, size, &sha256, about)?.as_bytes())?;
                metadata.sync_all()?;
                self.check_file()?;
                self.unlink()?;
                Ok(Ok(sha256))
            })();
            drop(self);
            let reason = match result {
                Ok(Ok(sha256)) => {
                    return match fs::symlink_metadata(path) {
                        Err(error) if error.kind() == io::ErrorKind::NotFound => Taken { status: "quarantined".into(), id, sha256, ..Taken::default() },
                        _ => Taken { status: "failed".into(), reason: "download_removal_unverified".into(), id, sha256 },
                    };
                }
                Ok(Err(reason)) => reason,
                Err(error) => failure_name(&error),
            };
            for staged in [&part, &kept, &note] {
                let _ = fs::remove_file(staged);
            }
            failed(reason)
        }
    }
}

#[cfg(windows)]
pub use download::DownloadFile;

/// Download quarantine requires Windows file handles.
#[cfg(not(windows))]
pub struct DownloadFile {
    _private: (),
}

#[cfg(not(windows))]
impl DownloadFile {
    pub fn open(_path: &Path) -> io::Result<Self> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "download quarantine requires Windows"))
    }

    pub fn take(self, _path: &Path, _data_root: &Path, _about: &Value) -> Taken {
        failed("unsupported")
    }
}

/// An identifier as [`take`] makes them: 32 hexadecimal digits. Anything else names no file of the quarantine — an
/// identifier comes from the server, and must never be read as a path.
fn is_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// What is kept under an identifier: where the file was taken from, the medium, its size and hash, as the record
/// beside it says. `None` when the file or its record is not there (never kept, given back, purged).
pub fn kept(data_root: &Path, id: &str) -> Option<Kept> {
    if !is_id(id) {
        return None;
    }
    let folder = folder(data_root);
    if !folder.join(format!("{id}.bin")).is_file() {
        return None;
    }
    let record: Value = serde_json::from_str(&fs::read_to_string(folder.join(format!("{id}.json"))).ok()?).ok()?;
    let path = record.get("original_path").and_then(Value::as_str).filter(|path| !path.is_empty())?;
    Some(Kept {
        path: PathBuf::from(path),
        serial: record.pointer("/details/serial").and_then(Value::as_str).unwrap_or("").to_string(),
        cloud_provider: record.pointer("/details/cloud_provider").and_then(Value::as_str).unwrap_or("").to_string(),
        size: record.get("size").and_then(Value::as_u64).unwrap_or(0),
        sha256: record.get("sha256").and_then(Value::as_str).unwrap_or("").to_string(),
    })
}

fn not_returned(reason: &str) -> Returned {
    Returned { status: "failed".into(), reason: reason.into() }
}

fn sha256_of(file: &Path) -> io::Result<String> {
    let mut reading = OpenOptions::new();
    reading.read(true);
    system::shared_for_reading(&mut reading);
    let mut from = open_patiently(file, &reading)?;
    let mut hash = digest::Context::new(&digest::SHA256);
    let mut buffer = vec![0u8; BLOCK];
    loop {
        let read = from.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hash.update(&buffer[..read]);
    }
    Ok(hash.finish().as_ref().iter().map(|byte| format!("{byte:02x}")).collect())
}

fn put_back(data_root: &Path, id: &str) -> io::Result<Returned> {
    let Some(record) = kept(data_root, id) else { return Ok(not_returned("gone")) };
    let folder = folder(data_root);
    let (bin, note) = (folder.join(format!("{id}.bin")), folder.join(format!("{id}.json")));
    // The folder the file stood in must be there: the medium put in again, with its folders as they were.
    if !record.path.parent().is_some_and(Path::is_dir) {
        return Ok(not_returned("medium_absent"));
    }
    if fs::symlink_metadata(&record.path).is_ok() {
        // The very file is there already (a request repeated after the answer was lost): nothing more to do.
        if record.path.is_file() && sha256_of(&record.path)? == record.sha256 {
            fs::remove_file(&bin)?;
            let _ = fs::remove_file(&note);
            return Ok(Returned { status: "restored".into(), reason: String::new() });
        }
        return Ok(not_returned("exists"));
    }
    // Written under its own name at once: a part under another name would be a new file on the medium to the watch.
    let written = match copy_hashed(&bin, &record.path) {
        Ok(written) => written,
        Err(error) => {
            let _ = fs::remove_file(&record.path);
            return Ok(not_returned(if refused_by_system(&error) { "medium_read_only" } else { failure_name(&error) }));
        }
    };
    if written != record.sha256 {
        // What was kept is not what was taken: it stays kept for the officer, and nothing is put on the medium.
        let _ = fs::remove_file(&record.path);
        return Ok(not_returned("hash_mismatch"));
    }
    fs::remove_file(&bin)?;
    let _ = fs::remove_file(&note);
    Ok(Returned { status: "restored".into(), reason: String::new() })
}

/// Puts a quarantined file back where it was taken from and removes it from the quarantine. A file that stands there
/// now is never overwritten; when the medium is not in, or the file cannot be written, the kept one stays kept and the
/// reason is told.
pub fn give_back(data_root: &Path, id: &str) -> Returned {
    if !is_id(id) {
        return not_returned("unknown");
    }
    put_back(data_root, id).unwrap_or_else(|error| not_returned(failure_name(&error)))
}

/// Deletes quarantined files kept for `retention` or longer, with their records, and parts of copies that were
/// never finished; returns how many files were deleted.
pub fn purge(data_root: &Path, retention: Duration, now: SystemTime) -> usize {
    let folder = folder(data_root);
    // How long ago a moment was; a moment after `now` (a clock set back) is not «long ago».
    let age = |moment: io::Result<SystemTime>| moment.ok().and_then(|moment| now.duration_since(moment).ok()).unwrap_or(Duration::ZERO);
    let mut purged = 0;
    for (kept, metadata) in files_with_extension(&folder, "bin").unwrap_or_default() {
        // Where the file system does not tell when a file was made, the time it was written is the same moment.
        if age(metadata.created().or_else(|_| metadata.modified())) < retention {
            continue;
        }
        if fs::remove_file(&kept).is_ok() {
            let _ = fs::remove_file(kept.with_extension("json"));
            purged += 1;
        }
    }
    for (stale, metadata) in files_with_extension(&folder, "part").unwrap_or_default() {
        if age(metadata.modified()) > STALE_PART {
            let _ = fs::remove_file(stale);
        }
    }
    purged
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder that stands in for the data of the agent and for a medium; removed when the test ends.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Scratch {
            let folder = std::env::temp_dir().join(format!("dlp-media-{name}-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(folder.join("stick")).unwrap();
            Scratch(folder)
        }

        fn root(&self) -> &Path {
            &self.0
        }

        fn on_stick(&self, name: &str, content: &str) -> PathBuf {
            let file = self.0.join("stick").join(name);
            fs::write(&file, content).unwrap();
            file
        }

        fn kept(&self) -> Vec<String> {
            let mut names: Vec<String> = match fs::read_dir(folder(&self.0)) {
                Ok(entries) => entries.map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect(),
                Err(_) => Vec::new(),
            };
            names.sort();
            names
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sha256(bytes: &[u8]) -> String {
        digest::digest(&digest::SHA256, bytes).as_ref().iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[cfg(windows)]
    #[test]
    fn a_download_stays_readable_but_cannot_be_replaced_before_it_is_taken() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE};

        let scratch = Scratch::new("download");
        let path = scratch.on_stick("download.txt", "sample document");
        let download = DownloadFile::open(&path).unwrap();
        let mut reader = OpenOptions::new()
            .read(true)
            .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
            .open(&path)
            .unwrap();
        let mut content = String::new();
        reader.read_to_string(&mut content).unwrap();
        assert_eq!(content, "sample document");
        assert!(fs::write(&path, "replacement").is_err());
        assert!(fs::rename(&path, path.with_extension("bak")).is_err());

        let taken = download.take(&path, scratch.root(), &json!({"download": true}));
        assert_eq!((taken.status.as_str(), taken.reason.as_str()), ("quarantined", ""));
        assert!(matches!(fs::symlink_metadata(&path), Err(error) if error.kind() == io::ErrorKind::NotFound));
        assert_eq!(taken.sha256, sha256(b"sample document"));
        assert_eq!(fs::read(folder(scratch.root()).join(format!("{}.bin", taken.id))).unwrap(), b"sample document");
        assert_eq!(kept(scratch.root(), &taken.id).unwrap().path, path);
    }

    #[cfg(windows)]
    #[test]
    fn a_download_link_or_a_different_path_does_not_enter_quarantine() {
        let scratch = Scratch::new("download-link");
        let original_path = scratch.on_stick("original.txt", "original document");
        let link = original_path.with_extension("link");
        fs::hard_link(&original_path, &link).unwrap();
        assert!(DownloadFile::open(&link).is_err());
        assert_eq!(fs::read(&original_path).unwrap(), b"original document");

        let downloaded_path = scratch.on_stick("download.txt", "downloaded document");
        let download = DownloadFile::open(&downloaded_path).unwrap();
        let result = download.take(&original_path, scratch.root(), &json!({"download": true}));
        assert_eq!(result.status, "failed");
        assert_eq!(fs::read(&downloaded_path).unwrap(), b"downloaded document");
        assert_eq!(fs::read(&original_path).unwrap(), b"original document");
        assert!(scratch.kept().is_empty());
    }

    #[test]
    fn a_file_is_moved_into_quarantine_intact_and_is_gone_from_the_medium() {
        let scratch = Scratch::new("move");
        let file = scratch.on_stick("ведомость.txt", "synthetic document that must leave the medium");
        let expected = sha256(&fs::read(&file).unwrap());
        let about = json!({"policies": ["ИИН"], "user": r"KAZTBU\student", "serial": "STICK-1"});
        let taken = take(&file, scratch.root(), &about);
        assert_eq!(taken.status, "quarantined");
        assert_eq!(taken.reason, "");
        assert_eq!(taken.sha256, expected);
        assert_eq!(taken.id.len(), 32);
        assert!(!file.exists());
        let kept = folder(scratch.root()).join(format!("{}.bin", taken.id));
        assert_eq!(sha256(&fs::read(&kept).unwrap()), expected);
        assert_eq!(scratch.kept(), vec![format!("{}.bin", taken.id), format!("{}.json", taken.id)]);

        let text = fs::read_to_string(kept.with_extension("json")).unwrap();
        // Written for a person to open: the name in its own letters, one member per line, lines as Windows ends them.
        assert!(text.contains("ведомость.txt") && text.contains("ИИН"));
        assert!(text.starts_with("{\r\n  \"id\": \""));
        assert_eq!(text.matches('\n').count(), text.matches("\r\n").count());
        let record: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(record["id"], json!(taken.id));
        assert_eq!(record["original_path"], json!(file.to_string_lossy()));
        assert_eq!(record["size"], json!(45));
        assert_eq!(record["sha256"], json!(expected));
        assert_eq!(record["details"], about);
        assert!(clock::parse(record["quarantined_at"].as_str().unwrap()).is_some());
        let names: Vec<&str> = record.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(names, ["id", "original_path", "size", "sha256", "quarantined_at", "details"]);
    }

    #[cfg(windows)]
    #[test]
    fn a_file_in_use_stays_where_it_is_and_nothing_is_left_in_quarantine() {
        let scratch = Scratch::new("held");
        let held = scratch.on_stick("held.txt", "still being used");
        {
            // Another program reads the file and lets others read it, as an editor or a viewer does.
            use std::os::windows::fs::OpenOptionsExt;
            let _holder = OpenOptions::new().read(true).share_mode(1).open(&held).unwrap();
            let refused = take(&held, scratch.root(), &json!({"test": true}));
            assert_eq!((refused.status.as_str(), refused.reason.as_str()), ("failed", "file_in_use"));
            assert_eq!((refused.id.as_str(), refused.sha256.as_str()), ("", ""));
        }
        assert_eq!(fs::read_to_string(&held).unwrap(), "still being used");
        assert!(scratch.kept().is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn a_read_only_file_is_taken_like_any_other() {
        let scratch = Scratch::new("readonly");
        let file = scratch.on_stick("только чтение.txt", "protected by an attribute, not by the medium");
        let mut permissions = fs::metadata(&file).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&file, permissions).unwrap();
        let taken = take(&file, scratch.root(), &json!({}));
        assert_eq!(taken.status, "quarantined");
        assert!(!file.exists());
    }

    #[test]
    fn a_missing_file_and_a_folder_are_not_taken() {
        let scratch = Scratch::new("absent");
        let missing = take(&scratch.root().join("stick").join("missing.txt"), scratch.root(), &json!({}));
        assert_eq!((missing.status.as_str(), missing.reason.as_str()), ("failed", "gone"));
        let directory = take(&scratch.root().join("stick"), scratch.root(), &json!({}));
        assert_eq!((directory.status.as_str(), directory.reason.as_str()), ("failed", "gone"));
        assert!(scratch.kept().is_empty());
    }

    #[test]
    fn a_file_the_quarantine_has_no_room_for_stays_on_the_medium_and_the_reason_is_told() {
        let scratch = Scratch::new("limits");
        let first = scratch.on_stick("first.txt", "0123456789ABCDEF");
        let too_large = take_within(&first, scratch.root(), &json!({}), &Limits { file: 15, folder: MAX_FOLDER_BYTES });
        assert_eq!((too_large.status.as_str(), too_large.reason.as_str()), ("failed", "too_large"));
        assert!(first.exists() && scratch.kept().is_empty());

        let room_for_one = Limits { file: 16, folder: 20 };
        assert_eq!(take_within(&first, scratch.root(), &json!({}), &room_for_one).status, "quarantined");
        let second = scratch.on_stick("second.txt", "0123456789ABCDEF");
        let full = take_within(&second, scratch.root(), &json!({}), &room_for_one);
        assert_eq!((full.status.as_str(), full.reason.as_str()), ("failed", "quarantine_full"));
        assert_eq!(fs::read_to_string(&second).unwrap(), "0123456789ABCDEF");
        assert_eq!(scratch.kept().len(), 2, "only the first file and its record are kept");
    }

    #[test]
    fn a_fresh_file_is_kept_and_an_expired_one_is_purged_with_its_record() {
        let scratch = Scratch::new("purge");
        let file = scratch.on_stick("a.txt", "kept for the retention term");
        assert_eq!(take(&file, scratch.root(), &json!({})).status, "quarantined");
        let month = Duration::from_secs(30 * 24 * 60 * 60);
        let now = SystemTime::now();
        assert_eq!(purge(scratch.root(), month, now), 0);
        assert_eq!(scratch.kept().len(), 2);
        // A part of a copy that was never finished goes after an hour, and is not counted as a purged file.
        fs::write(folder(scratch.root()).join("0123.bin.part"), b"half").unwrap();
        assert_eq!(purge(scratch.root(), month, now + Duration::from_secs(30 * 60)), 0);
        assert_eq!(scratch.kept().len(), 3);
        assert_eq!(purge(scratch.root(), month, now + month + Duration::from_secs(24 * 60 * 60)), 1);
        assert!(scratch.kept().is_empty());
        // Nothing to purge where nothing was ever quarantined.
        assert_eq!(purge(&scratch.root().join("nowhere"), month, now), 0);
    }

    #[test]
    fn a_kept_file_is_given_back_intact_where_it_was_taken_from_and_leaves_the_quarantine() {
        let scratch = Scratch::new("back");
        let file = scratch.on_stick("ведомость.txt", "synthetic document the officer lets through");
        let expected = sha256(&fs::read(&file).unwrap());
        let size = fs::metadata(&file).unwrap().len();
        let taken = take(&file, scratch.root(), &json!({"policies": ["ИИН"], "user": "student", "serial": "STICK-1"}));
        assert_eq!(taken.status, "quarantined");
        let record = kept(scratch.root(), &taken.id).expect("the file is kept");
        assert_eq!((record.path.as_path(), record.serial.as_str(), record.size, record.sha256.as_str()), (file.as_path(), "STICK-1", size, expected.as_str()));

        assert_eq!(give_back(scratch.root(), &taken.id), Returned { status: "restored".into(), reason: String::new() });
        assert_eq!(sha256(&fs::read(&file).unwrap()), expected);
        assert!(scratch.kept().is_empty(), "nothing of the file stays in quarantine");
        assert_eq!(kept(scratch.root(), &taken.id), None);
        // Asked again (the answer was lost on the way): there is nothing kept to give back any more.
        assert_eq!(give_back(scratch.root(), &taken.id).reason, "gone");
    }

    #[test]
    fn a_file_that_stands_there_now_is_never_overwritten_and_a_missing_medium_keeps_the_file_kept() {
        let scratch = Scratch::new("refuse");
        let file = scratch.on_stick("отчёт.txt", "the one that was taken");
        let taken = take(&file, scratch.root(), &json!({"serial": "STICK-1"}));
        // Another file took the name meanwhile.
        fs::write(&file, "a newer one of the same name").unwrap();
        assert_eq!(give_back(scratch.root(), &taken.id), Returned { status: "failed".into(), reason: "exists".into() });
        assert_eq!(fs::read_to_string(&file).unwrap(), "a newer one of the same name");
        assert_eq!(scratch.kept().len(), 2);
        // The same file already back (a repeated request that finds the work done) is a success, and the copy goes.
        fs::write(&file, "the one that was taken").unwrap();
        assert_eq!(give_back(scratch.root(), &taken.id).status, "restored");
        assert!(scratch.kept().is_empty());

        // The medium is not in: the folder the file stood in is not there.
        let other = scratch.on_stick("план.txt", "kept while the stick is away");
        let away = take(&other, scratch.root(), &json!({}));
        fs::remove_dir_all(scratch.root().join("stick")).unwrap();
        assert_eq!(give_back(scratch.root(), &away.id), Returned { status: "failed".into(), reason: "medium_absent".into() });
        assert_eq!(scratch.kept().len(), 2, "the file stays kept until the medium is back");
    }

    #[test]
    fn an_identifier_is_never_read_as_a_path_and_a_changed_copy_is_not_put_on_the_medium() {
        let scratch = Scratch::new("ids");
        let file = scratch.on_stick("a.txt", "content");
        let taken = take(&file, scratch.root(), &json!({}));
        let strange = ["".to_string(), "..".into(), r"..\stick\a".into(), "../../etc/passwd".into(), taken.id[..31].to_string(), format!("{}0", taken.id), format!("{}/", &taken.id[..31])];
        for id in &strange {
            assert_eq!(give_back(scratch.root(), id).reason, "unknown", "{id:?}");
            assert_eq!(kept(scratch.root(), id), None, "{id:?}");
        }
        // The kept copy was altered: it is not what was taken, and does not go back to the medium.
        fs::write(folder(scratch.root()).join(format!("{}.bin", taken.id)), "altered").unwrap();
        assert_eq!(give_back(scratch.root(), &taken.id), Returned { status: "failed".into(), reason: "hash_mismatch".into() });
        assert!(!file.exists());
        assert_eq!(scratch.kept().len(), 2);
    }

    #[test]
    fn a_failure_of_the_file_system_is_named_as_the_journal_knows_it() {
        assert_eq!(failure_name(&io::Error::from(io::ErrorKind::PermissionDenied)), "UnauthorizedAccessException");
        assert_eq!(failure_name(&io::Error::from(io::ErrorKind::NotFound)), "FileNotFoundException");
        assert_eq!(failure_name(&io::Error::other("disk")), "IOException");
    }
}
