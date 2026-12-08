//! Replaces intact plaintext copies left by earlier agents while keeping their original quarantine age.

use std::fs::{self, FileTimes};
use std::io;
use std::os::windows::fs::FileTimesExt;
use std::path::Path;

use dlp_core::stop::StopToken;

use super::{create_exclusive, crypto, files_with_extension, folder, is_id, kept, open_for_reading, system, FREE_SPACE_MARGIN, MAX_FILE_BYTES, MUTATION};

/// Protects old payloads one at a time. A copy is replaced only after the sealed replacement is complete.
pub fn encrypt_legacy(data_root: &Path, stop: &StopToken) {
    let directory = folder(data_root);
    let files = match files_with_extension(&directory, "bin") {
        Ok(files) => files,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return,
        Err(error) => {
            log::warn!("Quarantine could not be checked for legacy files ({})", error.kind());
            return;
        }
    };
    let mut protected = 0;
    for (path, _) in files {
        if stop.stopped() {
            break;
        }
        let Some(id) = path.file_stem().and_then(|id| id.to_str()).filter(|id| is_id(id)) else { continue };
        let _guard = MUTATION.lock().unwrap_or_else(|error| error.into_inner());
        match encrypt_entry(data_root, &directory, &path, id) {
            Ok(true) => protected += 1,
            Ok(false) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => log::warn!("A legacy quarantine file could not be encrypted ({})", error.kind()),
        }
    }
    if protected > 0 {
        log::info!("Encrypted {protected} legacy quarantine files");
    }
}

fn encrypt_entry(data_root: &Path, directory: &Path, path: &Path, id: &str) -> io::Result<bool> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || system::is_link(&metadata) {
        return Ok(false);
    }
    let Some(record) = kept(data_root, id) else { return Ok(false) };
    if metadata.len() != record.size || record.size > MAX_FILE_BYTES || record.sha256.len() != 64 || !record.sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Ok(false);
    }

    let mut original = open_for_reading(path)?;
    let metadata = original.metadata()?;
    if metadata.len() != record.size || system::is_link(&metadata) {
        return Ok(false);
    }
    let needed = record.size + crypto::maximum_overhead(record.size) + FREE_SPACE_MARGIN;
    if system::free_space(directory)? < needed {
        return Err(io::Error::from(io::ErrorKind::StorageFull));
    }
    let times = FileTimes::new().set_created(metadata.created()?).set_modified(metadata.modified()?);
    let part = path.with_extension(format!("bin.{}.part", uuid::Uuid::new_v4().simple()));
    let mut staged = create_exclusive(&part)?;
    let sealed = (|| -> io::Result<()> {
        let hash = crypto::seal(&mut original, &mut staged, id, record.size)?;
        if hash != record.sha256 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "legacy quarantine hash mismatch"));
        }
        staged.set_times(times)?;
        staged.sync_all()
    })();
    drop(staged);
    let prepared = sealed.and_then(|()| {
        let mut verified = open_for_reading(&part)?;
        if crypto::open(&mut verified, &mut io::sink(), id, record.size)? != record.sha256 {
            return Err(io::Error::other("legacy quarantine copy failed verification"));
        }
        Ok(())
    });
    drop(original);
    if let Err(error) = prepared.and_then(|()| fs::rename(&part, path)) {
        let _ = fs::remove_file(part);
        return Err(error);
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::*;
    use crate::quarantine::{give_back, record};

    #[test]
    fn intact_legacy_copies_are_encrypted_once_and_keep_their_age_and_restore_data() {
        let root = std::env::temp_dir().join(format!("dlp-legacy-quarantine-{}", uuid::Uuid::new_v4()));
        let directory = folder(&root);
        fs::create_dir_all(&directory).unwrap();
        let contents = b"intact legacy document";
        let hash = dlp_core::fsx::sha256_hex_of(contents);
        let id = uuid::Uuid::new_v4().simple().to_string();
        let original = root.join("example.txt");
        let bin = directory.join(format!("{id}.bin"));
        let note = bin.with_extension("json");
        let sidecar = record(&id, &original, contents.len() as u64, &hash, &serde_json::json!({})).unwrap();
        fs::write(&note, &sidecar).unwrap();
        let past = SystemTime::now() - Duration::from_secs(24 * 60 * 60);
        {
            use std::io::Write;
            let mut plain = create_exclusive(&bin).unwrap();
            plain.write_all(contents).unwrap();
            plain.set_times(FileTimes::new().set_created(past).set_modified(past)).unwrap();
            plain.sync_all().unwrap();
        }
        let previous = fs::metadata(&bin).unwrap();

        let damaged_id = uuid::Uuid::new_v4().simple().to_string();
        let damaged = directory.join(format!("{damaged_id}.bin"));
        fs::write(&damaged, contents).unwrap();
        let unmatching = dlp_core::fsx::sha256_hex_of(b"not the quarantined document");
        let bad_note = record(&damaged_id, &original, contents.len() as u64, &unmatching, &serde_json::json!({})).unwrap();
        fs::write(damaged.with_extension("json"), &bad_note).unwrap();

        let stop = StopToken::new();
        encrypt_legacy(&root, &stop);
        let protected = fs::read(&bin).unwrap();
        assert_ne!(protected, contents);
        assert_eq!(fs::read(&damaged).unwrap(), contents);
        assert_eq!(fs::read_to_string(&note).unwrap(), sidecar);
        let current = fs::metadata(&bin).unwrap();
        assert_eq!(current.created().unwrap(), previous.created().unwrap());
        assert_eq!(current.modified().unwrap(), previous.modified().unwrap());
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 4, "no incomplete copy remains");
        encrypt_legacy(&root, &stop);
        assert_eq!(fs::read(&bin).unwrap(), protected);
        assert_eq!(give_back(&root, &id).status, "restored");
        assert_eq!(fs::read(&original).unwrap(), contents);
        fs::remove_dir_all(root).unwrap();
    }
}
