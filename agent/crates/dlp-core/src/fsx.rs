//! Where the agent keeps its files, and how it writes them so that a power cut never leaves half a file.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::dpapi;

/// The folder of the agent's data: `DLP_AGENT_DATA`, otherwise [`standard_root`].
pub fn data_root() -> PathBuf {
    if let Some(named) = std::env::var_os("DLP_AGENT_DATA").filter(|v| !v.is_empty()) {
        return PathBuf::from(named);
    }
    standard_root()
}

/// `%ProgramData%\UniversityDlp`: the folder the installer makes for the data of the agent. The installer sets its
/// access rules and the service takes it over at every start, so it is closed to the ordinary users of the computer.
pub fn standard_root() -> PathBuf {
    let base = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("UniversityDlp")
}

/// The folder the agent runs from (its executable, the content module, the OCR).
pub fn install_dir() -> PathBuf {
    std::env::current_exe().ok().and_then(|exe| exe.parent().map(Path::to_path_buf)).unwrap_or_else(|| PathBuf::from("."))
}

/// Writes beside the target and renames over it: a reader sees the old file or the new one, never a part.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    fs::write(&temporary, bytes)?;
    fs::rename(&temporary, path)
}

/// Keeps bytes under the protection of the computer.
pub fn write_protected(path: &Path, bytes: &[u8]) -> io::Result<()> {
    atomic_write(path, &dpapi::protect(bytes)?)
}

/// Reads what [`write_protected`] kept; `Ok(None)` when there is no such file.
pub fn read_protected(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(kept) => dpapi::unprotect(&kept).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Removes a file; a file that is not there is no error.
pub fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn a_protected_file_is_read_back_and_a_missing_one_is_none() {
        let folder = std::env::temp_dir().join(format!("dlp-core-fsx-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&folder).unwrap();
        let file = folder.join("identity.bin");
        assert_eq!(read_protected(&file).unwrap(), None);
        write_protected(&file, b"{\"endpoint_id\":\"x\"}").unwrap();
        assert_eq!(read_protected(&file).unwrap().as_deref(), Some(&b"{\"endpoint_id\":\"x\"}"[..]));
        assert!(!folder.join("identity.bin.tmp").exists());
        fs::write(&file, b"changed").unwrap();
        assert!(read_protected(&file).is_err());
        remove(&file).unwrap();
        remove(&file).unwrap();
        fs::remove_dir_all(&folder).unwrap();
    }
}
