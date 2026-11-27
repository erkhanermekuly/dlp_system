//! Where the agent keeps its files, and how it writes them so that a power cut never leaves half a file.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// The largest file whose SHA-256 is computed for an event (FL-02, US-05, WB-02): larger files are named without it.
pub const HASHED_BYTES: u64 = 256 * 1024 * 1024;

/// The SHA-256 of a file in hex, when it can be read and is not larger than `HASHED_BYTES`.
pub fn sha256_hex(path: &std::path::Path) -> Option<String> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    if file.metadata().ok()?.len() > HASHED_BYTES {
        return None;
    }
    let mut reader = std::io::BufReader::with_capacity(1 << 16, file);
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buffer = vec![0u8; 1 << 16];
    loop {
        let read = reader.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        context.update(&buffer[..read]);
    }
    Some(context.finish().as_ref().iter().map(|byte| format!("{byte:02x}")).collect())
}

/// The SHA-256 of bytes in hex: how a text is named where its words must not be kept.
pub fn sha256_hex_of(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes).as_ref().iter().map(|byte| format!("{byte:02x}")).collect()
}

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

/// Moves a file aside under its own name and `suffix` («identity.bin» → «identity.bin.unknown-20261123T101500Z»):
/// kept, not deleted, for an administrator who wants to look at it or put it back. Returns where it went;
/// `Ok(None)` when there is no such file.
pub fn set_aside(path: &Path, suffix: &str) -> io::Result<Option<PathBuf>> {
    let mut name = path.as_os_str().to_owned();
    name.push(".");
    name.push(suffix);
    let aside = PathBuf::from(name);
    match fs::rename(path, &aside) {
        Ok(()) => Ok(Some(aside)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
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

    #[test]
    fn a_file_set_aside_keeps_its_content_under_a_name_of_its_own() {
        let folder = std::env::temp_dir().join(format!("dlp-core-aside-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&folder).unwrap();
        let file = folder.join("identity.bin");
        fs::write(&file, b"registration").unwrap();
        let aside = set_aside(&file, "unknown-20261123T101500Z").unwrap().unwrap();
        assert_eq!(aside, folder.join("identity.bin.unknown-20261123T101500Z"));
        assert_eq!(fs::read(&aside).unwrap(), b"registration");
        assert!(!file.exists());
        assert_eq!(set_aside(&file, "again").unwrap(), None);
        fs::remove_dir_all(&folder).unwrap();
    }
}

#[cfg(test)]
mod hash_tests {
    #[test]
    fn a_file_is_named_by_the_sha256_of_its_content() {
        let path = std::env::temp_dir().join(format!("dlp-hash-{}.txt", uuid::Uuid::new_v4()));
        std::fs::write(&path, b"abc").unwrap();
        assert_eq!(super::sha256_hex(&path).as_deref(), Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
        std::fs::remove_file(&path).unwrap();
        assert_eq!(super::sha256_hex(&path), None);
    }
}
