//! What the agent keeps on disk is protected by the data protection of Windows (DPAPI) with the key of the
//! computer: the registration, the cached policies, the queue of events, the software key of the certificate
//! (AG-02, AG-04). The same call and scope as the C# agent (`ProtectedData`, `LocalMachine`), so its files are read.

use std::io;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scope {
    /// Readable by the services and administrators of this computer only (the folder is closed to others).
    Machine,
    /// Readable by the account that wrote it; used by tests.
    User,
}

#[cfg(windows)]
mod imp {
    use super::Scope;
    use std::io;
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    fn take(blob: CRYPT_INTEGER_BLOB) -> Vec<u8> {
        if blob.pbData.is_null() {
            return Vec::new();
        }
        // SAFETY: the API returned a buffer of cbData bytes that we own and must free with LocalFree.
        let bytes = unsafe { std::slice::from_raw_parts(blob.pbData, blob.cbData as usize) }.to_vec();
        unsafe {
            let _ = LocalFree(Some(HLOCAL(blob.pbData.cast())));
        }
        bytes
    }

    pub fn protect(data: &[u8], scope: Scope) -> io::Result<Vec<u8>> {
        let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
        let mut output = CRYPT_INTEGER_BLOB::default();
        let flags = CRYPTPROTECT_UI_FORBIDDEN | if scope == Scope::Machine { CRYPTPROTECT_LOCAL_MACHINE } else { 0 };
        // SAFETY: input points at `data` for the duration of the call; output is filled by the API.
        unsafe { CryptProtectData(&input, None, None, None, None, flags, &mut output) }
            .map_err(|e| io::Error::other(format!("CryptProtectData: {e}")))?;
        Ok(take(output))
    }

    pub fn unprotect(data: &[u8]) -> io::Result<Vec<u8>> {
        let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
        let mut output = CRYPT_INTEGER_BLOB::default();
        // SAFETY: as above.
        unsafe { CryptUnprotectData(&input, None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut output) }
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("CryptUnprotectData: {e}")))?;
        Ok(take(output))
    }
}

#[cfg(not(windows))]
mod imp {
    use super::Scope;
    use std::io;

    // Stage 2 (Linux, macOS) brings the key store of those systems; until then nothing is kept unprotected.
    pub fn protect(_data: &[u8], _scope: Scope) -> io::Result<Vec<u8>> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "data protection is implemented for Windows only"))
    }

    pub fn unprotect(_data: &[u8]) -> io::Result<Vec<u8>> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "data protection is implemented for Windows only"))
    }
}

/// Protects bytes with the key of the computer.
pub fn protect(data: &[u8]) -> io::Result<Vec<u8>> {
    imp::protect(data, Scope::Machine)
}

pub fn protect_for(data: &[u8], scope: Scope) -> io::Result<Vec<u8>> {
    imp::protect(data, scope)
}

/// Reads what [`protect`] (or the C# agent) wrote; an error when the bytes were changed or come from another computer.
pub fn unprotect(data: &[u8]) -> io::Result<Vec<u8>> {
    imp::unprotect(data)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn protected_bytes_come_back_and_changed_bytes_are_refused() {
        let secret = "токен агента".as_bytes();
        for scope in [Scope::Machine, Scope::User] {
            let kept = protect_for(secret, scope).unwrap();
            assert_ne!(kept, secret);
            assert_eq!(unprotect(&kept).unwrap(), secret);
            let mut changed = kept.clone();
            let last = changed.len() - 1;
            changed[last] ^= 0x55;
            assert!(unprotect(&changed).is_err());
        }
    }
}
