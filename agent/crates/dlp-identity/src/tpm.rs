//! A P-256 key in the TPM of the computer (AG-02): made, used and deleted through the key storage provider
//! «Microsoft Platform Crypto Provider». The private key never leaves the TPM — the provider is asked to sign.
//! The calls and their options are those .NET made for the C# agent (`CngKey.Create`, `CngKey.Open`), so a key
//! that agent made is opened by its name.

use std::sync::Mutex;

use windows::core::{HRESULT, PCWSTR};
use windows::Win32::Security::Cryptography::{
    NCryptCreatePersistedKey, NCryptDeleteKey, NCryptExportKey, NCryptFinalizeKey, NCryptFreeObject, NCryptOpenKey, NCryptOpenStorageProvider,
    NCryptSetProperty, NCryptSignHash, BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDSA_P256_ALGORITHM, BCRYPT_ECDSA_PUBLIC_P256_MAGIC, CERT_KEY_SPEC,
    MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_EXPORT_POLICY_PROPERTY, NCRYPT_FLAGS, NCRYPT_HANDLE, NCRYPT_KEY_HANDLE, NCRYPT_MACHINE_KEY_FLAG,
    NCRYPT_PERSIST_FLAG, NCRYPT_PROV_HANDLE, NCRYPT_SILENT_FLAG,
};

use crate::der::P256_POINT;
use crate::key::KeyError;

/// The header of a public key blob (magic, length of a coordinate) and the two coordinates.
const PUBLIC_BLOB: usize = 8 + 64;

fn failed(call: &str, error: windows::core::Error) -> KeyError {
    // The code of the provider tells «no TPM» from «refused»; it holds nothing secret.
    KeyError(format!("{call}: 0x{:08X}", error.code().0))
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn scope(machine: bool) -> NCRYPT_FLAGS {
    // A service keeps its key with the computer; a person who runs the agent by hand keeps it in their profile.
    if machine {
        NCRYPT_MACHINE_KEY_FLAG
    } else {
        NCRYPT_FLAGS(0)
    }
}

/// An open handle of the provider or of a key, released when dropped.
struct Handle(NCRYPT_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        if self.0 .0 != 0 {
            // SAFETY: the handle came from NCrypt and is released once.
            unsafe {
                let _ = NCryptFreeObject(self.0);
            }
        }
    }
}

fn provider() -> Result<Handle, KeyError> {
    let mut provider = NCRYPT_PROV_HANDLE::default();
    // SAFETY: the out pointer is valid; the name is a constant of the system.
    unsafe { NCryptOpenStorageProvider(&mut provider, MS_PLATFORM_CRYPTO_PROVIDER, 0) }.map_err(|error| failed("NCryptOpenStorageProvider", error))?;
    Ok(Handle(NCRYPT_HANDLE(provider.0)))
}

pub(crate) struct TpmKey {
    point: [u8; P256_POINT],
    // Declared before the provider: the key is released first. One signature at a time: the TPM works that way
    // anyway, and nothing is assumed about the provider.
    key: Mutex<Handle>,
    _provider: Handle,
}

impl TpmKey {
    /// Makes a key that cannot be exported. Fails when the computer has no TPM, the TPM has no elliptic curves
    /// or the provider refuses: the caller falls back to a software key.
    pub(crate) fn create(name: &str, machine: bool) -> Result<TpmKey, KeyError> {
        let provider = provider()?;
        let name_wide = wide(name);
        let mut key = NCRYPT_KEY_HANDLE::default();
        // SAFETY: handles and pointers are valid for the calls; the key handle is owned by `Handle` from here on.
        unsafe {
            NCryptCreatePersistedKey(
                NCRYPT_PROV_HANDLE(provider.0 .0),
                &mut key,
                BCRYPT_ECDSA_P256_ALGORITHM,
                PCWSTR(name_wide.as_ptr()),
                CERT_KEY_SPEC(0),
                scope(machine),
            )
        }
        .map_err(|error| failed("NCryptCreatePersistedKey", error))?;
        let key = Handle(NCRYPT_HANDLE(key.0));
        // Export policy «none», kept with the key; a key that is not finalized is not kept at all.
        unsafe { NCryptSetProperty(key.0, NCRYPT_EXPORT_POLICY_PROPERTY, &0u32.to_le_bytes(), NCRYPT_PERSIST_FLAG) }
            .map_err(|error| failed("NCryptSetProperty", error))?;
        unsafe { NCryptFinalizeKey(NCRYPT_KEY_HANDLE(key.0 .0), NCRYPT_FLAGS(0)) }.map_err(|error| failed("NCryptFinalizeKey", error))?;
        match Self::with_handles(provider, key) {
            Ok(key) => Ok(key),
            Err(error) => {
                // A key that cannot be read back is of no use: it is not left in the TPM.
                let _ = Self::delete(name, machine);
                Err(error)
            }
        }
    }

    /// Opens the key named in `client-key.tpm`.
    pub(crate) fn open(name: &str, machine: bool) -> Result<TpmKey, KeyError> {
        let provider = provider()?;
        let key = open_handle(&provider, name, machine).map_err(|error| failed("NCryptOpenKey", error))?;
        Self::with_handles(provider, key)
    }

    fn with_handles(provider: Handle, key: Handle) -> Result<TpmKey, KeyError> {
        let mut blob = [0u8; PUBLIC_BLOB];
        let mut size = 0u32;
        // SAFETY: the buffer is valid for its length; the provider writes at most that much.
        unsafe { NCryptExportKey(NCRYPT_KEY_HANDLE(key.0 .0), None, BCRYPT_ECCPUBLIC_BLOB, None, Some(&mut blob), &mut size, NCRYPT_FLAGS(0)) }
            .map_err(|error| failed("NCryptExportKey", error))?;
        let magic = u32::from_le_bytes([blob[0], blob[1], blob[2], blob[3]]);
        let coordinate = u32::from_le_bytes([blob[4], blob[5], blob[6], blob[7]]);
        if size as usize != PUBLIC_BLOB || magic != BCRYPT_ECDSA_PUBLIC_P256_MAGIC || coordinate != 32 {
            return Err(KeyError("the key in the TPM is not an ECDSA P-256 key".into()));
        }
        let mut point = [0u8; P256_POINT];
        point[0] = 0x04;
        point[1..].copy_from_slice(&blob[8..]);
        Ok(TpmKey { point, key: Mutex::new(key), _provider: provider })
    }

    /// The public key as an uncompressed point.
    pub(crate) fn point(&self) -> &[u8] {
        &self.point
    }

    /// Signs a SHA-256 digest; the answer is r, then s, 32 bytes each.
    pub(crate) fn sign_digest(&self, digest: &[u8]) -> Result<[u8; 64], KeyError> {
        let key = self.key.lock().unwrap_or_else(|e| e.into_inner());
        let mut signature = [0u8; 64];
        let mut size = 0u32;
        // SAFETY: both buffers are valid for their lengths. A service has no desktop: the provider must never
        // wait for a person, so it is told to stay silent.
        unsafe { NCryptSignHash(NCRYPT_KEY_HANDLE(key.0 .0), None, digest, Some(&mut signature), &mut size, NCRYPT_SILENT_FLAG) }
            .map_err(|error| failed("NCryptSignHash", error))?;
        if size as usize != signature.len() {
            return Err(KeyError("the TPM returned a signature of an unexpected size".into()));
        }
        Ok(signature)
    }

    /// Removes a key from the TPM by its name; a key that is not there is no error.
    pub(crate) fn delete(name: &str, machine: bool) -> Result<(), KeyError> {
        let provider = provider()?;
        let key = match open_handle(&provider, name, machine) {
            Ok(key) => key,
            Err(error) if error.code() == NTE_BAD_KEYSET => return Ok(()),
            Err(error) => return Err(failed("NCryptOpenKey", error)),
        };
        // SAFETY: the handle is valid; a successful deletion releases it, so it must not be released again.
        unsafe { NCryptDeleteKey(NCRYPT_KEY_HANDLE(key.0 .0), 0) }.map_err(|error| failed("NCryptDeleteKey", error))?;
        std::mem::forget(key);
        Ok(())
    }
}

/// «Keyset does not exist»: no key of that name.
const NTE_BAD_KEYSET: HRESULT = HRESULT(0x8009_0016_u32 as i32);

fn open_handle(provider: &Handle, name: &str, machine: bool) -> windows::core::Result<Handle> {
    let name_wide = wide(name);
    let mut key = NCRYPT_KEY_HANDLE::default();
    // SAFETY: handles and pointers are valid for the call.
    unsafe { NCryptOpenKey(NCRYPT_PROV_HANDLE(provider.0 .0), &mut key, PCWSTR(name_wide.as_ptr()), CERT_KEY_SPEC(0), scope(machine)) }?;
    Ok(Handle(NCRYPT_HANDLE(key.0)))
}
