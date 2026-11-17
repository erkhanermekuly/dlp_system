//! Who published a package (Authenticode). Windows verifies the signature of the file and the chain of the
//! certificate behind it; the agent then compares the certificate of the signer with the one pinned at
//! installation (`DLP_UPDATE_SIGNER_THUMBPRINT`), so that a valid signature of anybody else is not enough.

use std::path::Path;

/// Only the hexadecimal digits of a thumbprint, in upper case: «ab cd…» pasted from the certificate dialog of
/// Windows (which also puts an invisible mark before it) and «ABCD…» name the same certificate.
fn digits(thumbprint: &str) -> String {
    thumbprint.chars().filter(char::is_ascii_hexdigit).map(|digit| digit.to_ascii_uppercase()).collect()
}

/// Whether two thumbprints name the same certificate; an empty one names none.
pub(crate) fn same_thumbprint(left: &str, right: &str) -> bool {
    let left = digits(left);
    !left.is_empty() && left == digits(right)
}

/// The SHA-1 thumbprint of the certificate that signed the file, when the signature is valid and Windows trusts
/// its chain. The error is the code of the trust provider («not signed», «untrusted root», «changed after
/// signing»), for the journal.
#[cfg(windows)]
pub(crate) fn signer_thumbprint(file: &Path) -> Result<String, String> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HANDLE, HWND, INVALID_HANDLE_VALUE};
    use windows::Win32::Security::WinTrust::{
        WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2,
        WINTRUST_DATA, WINTRUST_DATA_PROVIDER_FLAGS, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE,
        WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    /// The certificate of the first signer, from the state the verification left behind.
    ///
    /// SAFETY: `state` is the state of a verification that succeeded and was not closed yet.
    unsafe fn signer(state: HANDLE) -> Option<String> {
        let provider = WTHelperProvDataFromStateData(state);
        if provider.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
        if signer.is_null() {
            return None;
        }
        let certificate = WTHelperGetProvCertFromChain(signer, 0);
        if certificate.is_null() || (*certificate).pCert.is_null() {
            return None;
        }
        let context = &*(*certificate).pCert;
        let encoded = std::slice::from_raw_parts(context.pbCertEncoded, context.cbCertEncoded as usize);
        let thumbprint = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, encoded);
        Some(thumbprint.as_ref().iter().map(|byte| format!("{byte:02X}")).collect())
    }

    let path: Vec<u16> = file.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut subject = WINTRUST_FILE_INFO { cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32, pcwszFilePath: PCWSTR(path.as_ptr()), ..Default::default() };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        // A service has no desktop: never a dialog.
        dwUIChoice: WTD_UI_NONE,
        // Computers of a closed network cannot reach revocation lists; the check must not wait for them.
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwProvFlags: WINTRUST_DATA_PROVIDER_FLAGS(WTD_REVOCATION_CHECK_NONE.0 | WTD_CACHE_ONLY_URL_RETRIEVAL.0),
        dwUnionChoice: WTD_CHOICE_FILE,
        dwStateAction: WTD_STATEACTION_VERIFY,
        ..Default::default()
    };
    data.Anonymous.pFile = &mut subject;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let window = HWND(INVALID_HANDLE_VALUE.0);
    // SAFETY: the structures live until the state is closed below; the path is null-terminated.
    let status = unsafe { WinVerifyTrust(window, &mut action, (&mut data as *mut WINTRUST_DATA).cast()) };
    let thumbprint = if status == 0 { unsafe { signer(data.hWVTStateData) } } else { None };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: as above; this call releases the state of the verification.
    unsafe {
        WinVerifyTrust(window, &mut action, (&mut data as *mut WINTRUST_DATA).cast());
    }
    if status != 0 {
        return Err(format!("WinVerifyTrust 0x{:08X}", status as u32));
    }
    thumbprint.ok_or_else(|| "the certificate of the signer cannot be read".to_string())
}

#[cfg(not(windows))]
pub(crate) fn signer_thumbprint(_file: &Path) -> Result<String, String> {
    Err("Authenticode is checked on Windows only".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thumbprints_are_compared_by_their_digits() {
        assert!(same_thumbprint("87FBD690969080F40B15B911F2D6F8B61C24975B", "87fbd690969080f40b15b911f2d6f8b61c24975b"));
        assert!(same_thumbprint("\u{200e}87 fb d6 90 96 90 80 f4 0b 15 b9 11 f2 d6 f8 b6 1c 24 97 5b", "87FBD690969080F40B15B911F2D6F8B61C24975B"));
        assert!(!same_thumbprint("87FBD690969080F40B15B911F2D6F8B61C24975B", "87FBD690969080F40B15B911F2D6F8B61C24975C"));
        assert!(!same_thumbprint("", ""));
        assert!(!same_thumbprint("  ", "\u{200e}"));
    }

    #[cfg(windows)]
    #[test]
    fn a_file_without_a_signature_has_no_publisher() {
        // The program of these checks is an executable nobody signed.
        let unsigned = std::env::current_exe().unwrap();
        let error = signer_thumbprint(&unsigned).unwrap_err();
        assert!(error.starts_with("WinVerifyTrust 0x800B0100"), "{error}"); // TRUST_E_NOSIGNATURE
        let folder = crate::testkit::TempFolder::new("unsigned");
        let text = folder.path().join("update.cab");
        std::fs::write(&text, b"not a cabinet").unwrap();
        assert!(signer_thumbprint(&text).is_err());
        assert!(signer_thumbprint(&folder.path().join("missing.exe")).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn the_publisher_of_a_signed_program_is_the_one_windows_powershell_names() {
        // Programs that carry their signature in the file itself (most of Windows is signed by catalogue instead).
        let windows = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()));
        let candidates = [windows.join("System32").join("MRT.exe"), windows.join("System32").join("OneDriveSetup.exe"), windows.join("SysWOW64").join("OneDriveSetup.exe")];
        let Some((file, thumbprint)) = candidates.iter().find_map(|file| signer_thumbprint(file).ok().map(|thumbprint| (file, thumbprint))) else {
            eprintln!("NOTE: no program with an embedded signature was found on this computer; a valid Authenticode signature is not exercised");
            return;
        };
        assert_eq!(thumbprint.len(), 40);
        assert!(thumbprint.bytes().all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte)));
        // The helper script decides by `Get-AuthenticodeSignature`: the agent and the script must name the same
        // publisher, or an update the agent hands over would be refused by the script.
        let asked = format!("(Get-AuthenticodeSignature -LiteralPath '{}').SignerCertificate.Thumbprint", file.display());
        let powershell = windows.join("System32").join("WindowsPowerShell").join("v1.0").join("powershell.exe");
        let told = std::process::Command::new(powershell).args(["-NoProfile", "-NonInteractive", "-Command", &asked]).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&told.stdout).trim(), thumbprint);
    }
}
