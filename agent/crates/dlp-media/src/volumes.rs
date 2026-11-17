//! Which volumes of this computer are removable media. The agent asks at its start and whenever the set of
//! volumes changes; a volume listed here is followed for files written to it and judged by the rules on media.

/// The roots of the removable volumes connected now («E:\»), in the order of their letters.
#[cfg(windows)]
pub fn removable() -> Vec<String> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};

    const DRIVE_REMOVABLE: u32 = 2;
    // SAFETY: no arguments, no pointers.
    let letters = unsafe { GetLogicalDrives() };
    let mut found = Vec::new();
    for index in 0..26u8 {
        if letters & (1 << index) == 0 {
            continue;
        }
        let root = format!("{}:\\", char::from(b'A' + index));
        let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: the root is NUL-terminated and outlives the call.
        if unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) } == DRIVE_REMOVABLE {
            found.push(root);
        }
    }
    found
}

/// Stage 2 (Linux, macOS) brings the way those systems tell removable media from fixed disks.
#[cfg(not(windows))]
pub fn removable() -> Vec<String> {
    Vec::new()
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn removable_volumes_are_named_by_their_roots_and_the_system_drive_is_not_one() {
        let volumes = removable();
        assert!(volumes.iter().all(|root| root.len() == 3 && root.ends_with(":\\") && root.as_bytes()[0].is_ascii_uppercase()));
        let system = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        assert!(!volumes.contains(&format!("{system}\\")));
    }
}
