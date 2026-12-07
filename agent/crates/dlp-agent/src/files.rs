//! File operations in the folders chosen at installation (FL-01, FL-02): creation, change, removal and renaming
//! are reported; the content of a file is read only inside those folders and on attached removable media.

use std::io;
use std::path::{Path, PathBuf};

use dlp_core::stop::StopToken;

/// What happened in a watched folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileEvent {
    Created(PathBuf),
    Modified(PathBuf),
    Deleted(PathBuf),
    Renamed { from: PathBuf, to: PathBuf },
    /// The system could not keep up: some notifications were lost.
    Overflow,
}

const REPARSE_POINT: u32 = 0x400;

#[cfg(windows)]
fn attributes(path: &Path) -> io::Result<u32> {
    use std::os::windows::fs::MetadataExt;
    Ok(std::fs::symlink_metadata(path)?.file_attributes())
}

#[cfg(not(windows))]
fn attributes(path: &Path) -> io::Result<u32> {
    Ok(if std::fs::symlink_metadata(path)?.file_type().is_symlink() { REPARSE_POINT } else { 0 })
}

fn trimmed(path: &Path) -> String {
    path.to_string_lossy().trim_end_matches(['\\', '/']).to_lowercase()
}

pub(crate) fn ordinary_directory(path: &Path) -> bool {
    attributes(path).is_ok_and(|flags| flags & REPARSE_POINT == 0) && path.is_dir()
}

/// Whether the content of a file may be read: it lies inside one of the roots and neither it nor any folder between
/// it and the root is a link to somewhere else (a junction would lead the agent out of the approved folders).
pub fn approved_path(path: &Path, roots: &[PathBuf]) -> io::Result<bool> {
    let full = std::path::absolute(path)?;
    let lowered = full.to_string_lossy().to_lowercase();
    let Some(root) = roots.iter().map(|root| trimmed(root)).find(|root| lowered.starts_with(&format!("{root}{}", std::path::MAIN_SEPARATOR))) else {
        return Ok(false);
    };
    if attributes(&full)? & REPARSE_POINT != 0 {
        return Ok(false);
    }
    let mut folder = full.parent();
    while let Some(current) = folder {
        if attributes(current)? & REPARSE_POINT != 0 {
            return Ok(false);
        }
        if trimmed(current) == root {
            return Ok(true);
        }
        folder = current.parent();
    }
    Ok(false)
}

#[cfg(windows)]
mod imp {
    use super::*;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, ReadDirectoryChangesW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_REMOVED, FILE_ACTION_RENAMED_NEW_NAME,
        FILE_ACTION_RENAMED_OLD_NAME, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_FILE_NAME,
        FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE, FILE_NOTIFY_INFORMATION, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };
    use windows::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};
    use windows::Win32::System::IO::{CancelIo, GetOverlappedResult, OVERLAPPED};

    struct Handles {
        directory: HANDLE,
        event: HANDLE,
    }

    impl Drop for Handles {
        fn drop(&mut self) {
            // SAFETY: both handles were opened by this watcher and are closed once.
            unsafe {
                let _ = CloseHandle(self.directory);
                let _ = CloseHandle(self.event);
            }
        }
    }

    fn io_error(error: windows::core::Error) -> io::Error {
        io::Error::other(error.to_string())
    }

    /// A folder opened to be followed.
    pub struct Watch {
        directory: PathBuf,
        handles: Handles,
    }

    pub fn open(directory: &Path) -> io::Result<Watch> {
        let name: Vec<u16> = directory.as_os_str().to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: the name is NUL-terminated and outlives the call.
        let handle = unsafe {
            CreateFileW(
                PCWSTR(name.as_ptr()),
                FILE_LIST_DIRECTORY.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                None,
            )
        }
        .map_err(io_error)?;
        // SAFETY: a manual-reset event without a name.
        let event = match unsafe { CreateEventW(None, true, false, PCWSTR::null()) } {
            Ok(event) => event,
            Err(error) => {
                // SAFETY: the handle of the folder was opened just above and is closed once.
                unsafe {
                    let _ = CloseHandle(handle);
                }
                return Err(io_error(error));
            }
        };
        Ok(Watch { directory: directory.to_path_buf(), handles: Handles { directory: handle, event } })
    }

    impl Watch {
        pub fn follow(self, stop: &StopToken, on_event: &mut dyn FnMut(FileEvent)) -> io::Result<()> {
            let Watch { directory, handles } = &self;
            // The entries are aligned to four bytes: a buffer of u32 gives that.
            let mut buffer = vec![0u32; 16 * 1024];
            let bytes = (buffer.len() * 4) as u32;
            let filter = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE;
            loop {
                let mut overlapped = OVERLAPPED { hEvent: handles.event, ..Default::default() };
                // SAFETY: buffer and overlapped stay alive until the operation completes or is cancelled below.
                unsafe {
                    let _ = ResetEvent(handles.event);
                    ReadDirectoryChangesW(handles.directory, buffer.as_mut_ptr().cast(), bytes, true, filter, None, Some(&mut overlapped), None)
                        .map_err(io_error)?;
                }
                loop {
                    // SAFETY: the event handle is valid.
                    let waited = unsafe { WaitForSingleObject(handles.event, 500) };
                    if waited == WAIT_OBJECT_0 {
                        break;
                    }
                    let failed = waited != WAIT_TIMEOUT;
                    if failed || stop.stopped() {
                        // SAFETY: cancels the pending read on this handle and waits for it to end before the buffer goes.
                        unsafe {
                            let _ = CancelIo(handles.directory);
                            let mut ignored = 0u32;
                            let _ = GetOverlappedResult(handles.directory, &overlapped, &mut ignored, true);
                        }
                        // A wait that failed is no stop: the watch ended, and the caller begins it again.
                        return if failed { Err(io::Error::other("the wait for changes of the folder failed")) } else { Ok(()) };
                    }
                }
                let mut returned = 0u32;
                // SAFETY: the operation has completed (its event is set).
                unsafe { GetOverlappedResult(handles.directory, &overlapped, &mut returned, false) }.map_err(io_error)?;
                if returned == 0 {
                    on_event(FileEvent::Overflow);
                    continue;
                }
                let mut offset = 0usize;
                let mut renamed_from: Option<PathBuf> = None;
                loop {
                    // SAFETY: the system filled `returned` bytes with entries; every entry lies inside the buffer.
                    let (action, name, next) = unsafe {
                        let entry = (buffer.as_ptr() as *const u8).add(offset) as *const FILE_NOTIFY_INFORMATION;
                        let length = (*entry).FileNameLength as usize / 2;
                        let name = std::slice::from_raw_parts((*entry).FileName.as_ptr(), length);
                        ((*entry).Action, String::from_utf16_lossy(name), (*entry).NextEntryOffset as usize)
                    };
                    let path = directory.join(name);
                    if action == FILE_ACTION_ADDED {
                        on_event(FileEvent::Created(path));
                    } else if action == FILE_ACTION_MODIFIED {
                        on_event(FileEvent::Modified(path));
                    } else if action == FILE_ACTION_REMOVED {
                        on_event(FileEvent::Deleted(path));
                    } else if action == FILE_ACTION_RENAMED_OLD_NAME {
                        renamed_from = Some(path);
                    } else if action == FILE_ACTION_RENAMED_NEW_NAME {
                        match renamed_from.take() {
                            Some(from) => on_event(FileEvent::Renamed { from, to: path }),
                            None => on_event(FileEvent::Created(path)),
                        }
                    }
                    if next == 0 || offset + next >= returned as usize {
                        break;
                    }
                    offset += next;
                }
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub struct Watch;

    fn unsupported() -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, "folder watching is implemented for Windows only")
    }

    pub fn open(_directory: &Path) -> io::Result<Watch> {
        Err(unsupported())
    }

    impl Watch {
        pub fn follow(self, _stop: &StopToken, _on_event: &mut dyn FnMut(FileEvent)) -> io::Result<()> {
            Err(unsupported())
        }
    }
}

/// A folder opened to be followed, with everything below it: [`Watch::follow`] hands every change to its callback
/// until the agent stops. The folder is watched from the moment it is opened.
pub use imp::Watch;

/// Opens a folder to follow it; an error when it cannot be followed at all (not there, no access).
pub fn open(directory: &Path) -> io::Result<Watch> {
    imp::open(directory)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    fn scratch(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("dlp-agent-files-{name}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&folder).unwrap();
        folder
    }

    #[test]
    fn changes_in_a_watched_folder_are_seen_and_the_watch_ends_with_the_agent() {
        let folder = scratch("watch");
        let stop = StopToken::new();
        let (sender, receiver) = mpsc::channel();
        let watcher = {
            let (folder, stop) = (folder.clone(), stop.clone());
            std::thread::spawn(move || open(&folder)?.follow(&stop, &mut |event| sender.send(event).unwrap()))
        };
        std::thread::sleep(Duration::from_millis(300));
        let file = folder.join("отчёт.txt");
        std::fs::write(&file, "первый").unwrap();
        std::fs::rename(&file, folder.join("итог.txt")).unwrap();
        std::fs::remove_file(folder.join("итог.txt")).unwrap();
        let mut seen = Vec::new();
        while let Ok(event) = receiver.recv_timeout(Duration::from_secs(3)) {
            let last = matches!(event, FileEvent::Deleted(_));
            seen.push(event);
            if last {
                break;
            }
        }
        assert!(seen.contains(&FileEvent::Created(file.clone())), "{seen:?}");
        assert!(seen.contains(&FileEvent::Renamed { from: file.clone(), to: folder.join("итог.txt") }), "{seen:?}");
        assert!(seen.contains(&FileEvent::Deleted(folder.join("итог.txt"))), "{seen:?}");
        stop.stop();
        watcher.join().unwrap().unwrap();
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// The channel begins a watch again when its folder is back: that rests on a removed folder ending its watch with
    /// an error, and on a folder that is not there not being opened.
    #[test]
    fn a_folder_removed_while_it_is_watched_ends_the_watch_with_an_error() {
        let folder = scratch("removed");
        let stop = StopToken::new();
        let watcher = {
            let (folder, stop) = (folder.clone(), stop.clone());
            std::thread::spawn(move || open(&folder)?.follow(&stop, &mut |_| {}))
        };
        std::thread::sleep(Duration::from_millis(300));
        std::fs::remove_dir_all(&folder).unwrap();
        let started = std::time::Instant::now();
        while !watcher.is_finished() && started.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(50));
        }
        stop.stop();
        assert!(watcher.join().unwrap().is_err(), "the watch of a removed folder went on");
        assert!(open(&folder).is_err());
    }

    #[test]
    fn content_is_read_only_inside_the_approved_folders() {
        let folder = scratch("approved");
        let inside = folder.join("документы");
        std::fs::create_dir_all(&inside).unwrap();
        let file = inside.join("a.txt");
        std::fs::write(&file, "x").unwrap();
        let roots = vec![folder.clone()];
        assert!(approved_path(&file, &roots).unwrap());
        assert!(approved_path(&file, &[PathBuf::from(folder.to_string_lossy().to_uppercase() + "\\")]).unwrap());
        // A neighbour whose name merely starts like the root is outside.
        let neighbour = PathBuf::from(format!("{}-other", folder.display()));
        std::fs::create_dir_all(&neighbour).unwrap();
        std::fs::write(neighbour.join("b.txt"), "x").unwrap();
        assert!(!approved_path(&neighbour.join("b.txt"), &roots).unwrap());
        assert!(!approved_path(&file, &[]).unwrap());
        assert!(approved_path(&inside.join("missing.txt"), &roots).is_err());
        std::fs::remove_dir_all(&folder).unwrap();
        std::fs::remove_dir_all(&neighbour).unwrap();
    }
}
