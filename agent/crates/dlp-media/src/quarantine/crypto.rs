//! Quarantine payloads use a fresh AES-256-GCM key per file, wrapped by Windows machine DPAPI.

use std::io::{self, Read, Write};

use dlp_core::dpapi;
use ring::rand::SecureRandom;
use ring::{aead, digest, rand};

use super::{BLOCK, MAX_FILE_BYTES};

const MAGIC: [u8; 8] = *b"UDLPQ\0\0\x01";
const KEY_LEN: usize = 32;
const TAG_LEN: usize = aead::MAX_TAG_LEN;
const MAX_WRAPPED_KEY_LEN: usize = 4096;
const HEADER_LEN: usize = MAGIC.len() + 8 + 2;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn chunks(size: u64) -> u64 {
    size.div_ceil(BLOCK as u64).max(1)
}

pub(super) fn maximum_overhead(size: u64) -> u64 {
    (HEADER_LEN + MAX_WRAPPED_KEY_LEN) as u64 + chunks(size) * TAG_LEN as u64
}

fn context(size: u64, id: &str) -> Vec<u8> {
    let mut context = Vec::with_capacity(MAGIC.len() + 8 + id.len());
    context.extend_from_slice(&MAGIC);
    context.extend_from_slice(&size.to_le_bytes());
    // A Windows quarantine filename can be referred to with either case.
    context.extend(id.bytes().map(|byte| byte.to_ascii_lowercase()));
    context
}

fn nonce(index: u64) -> aead::Nonce {
    let mut bytes = [0; aead::NONCE_LEN];
    bytes[4..].copy_from_slice(&index.to_be_bytes());
    aead::Nonce::assume_unique_for_key(bytes)
}

fn key(bytes: &[u8]) -> io::Result<aead::LessSafeKey> {
    aead::UnboundKey::new(&aead::AES_256_GCM, bytes)
        .map(aead::LessSafeKey::new)
        .map_err(|_| invalid("invalid quarantine encryption key"))
}

fn check_size(size: u64) -> io::Result<()> {
    if size > MAX_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "quarantine payload exceeds file limit",
        ));
    }
    Ok(())
}

fn require_eof(input: &mut impl Read) -> io::Result<()> {
    match input.read_exact(&mut [0]) {
        Ok(()) => Err(invalid("unexpected bytes after quarantine payload")),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(()),
        Err(error) => Err(error),
    }
}

fn sha256_hex(hash: digest::Context) -> String {
    hash.finish()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub(super) fn seal(
    input: &mut impl Read,
    output: &mut impl Write,
    id: &str,
    size: u64,
) -> io::Result<String> {
    check_size(size)?;
    let mut clear_key = [0; KEY_LEN];
    rand::SystemRandom::new()
        .fill(&mut clear_key)
        .map_err(|_| io::Error::other("quarantine key generation failed"))?;
    let wrapped = dpapi::protect(&clear_key)?;
    let key = key(&clear_key)?;
    if wrapped.is_empty() || wrapped.len() > MAX_WRAPPED_KEY_LEN {
        return Err(io::Error::other(
            "DPAPI returned an invalid wrapped quarantine key length",
        ));
    }
    output.write_all(&MAGIC)?;
    output.write_all(&size.to_le_bytes())?;
    output.write_all(&(wrapped.len() as u16).to_le_bytes())?;
    output.write_all(&wrapped)?;

    let context = context(size, id);
    let mut hash = digest::Context::new(&digest::SHA256);
    let mut buffer = vec![0; size.min(BLOCK as u64) as usize];
    let mut remaining = size;
    // An empty file still gets one authentication tag. The index is unique under this file's key.
    for index in 0..chunks(size) {
        let count = remaining.min(BLOCK as u64) as usize;
        let block = &mut buffer[..count];
        input.read_exact(block)?;
        hash.update(block);
        let tag = key
            .seal_in_place_separate_tag(nonce(index), aead::Aad::from(&context), block)
            .map_err(|_| io::Error::other("quarantine block encryption failed"))?;
        output.write_all(block)?;
        output.write_all(tag.as_ref())?;
        remaining -= count as u64;
    }
    require_eof(input)?;
    Ok(sha256_hex(hash))
}

pub(super) fn open(
    input: &mut impl Read,
    output: &mut impl Write,
    id: &str,
    size: u64,
) -> io::Result<String> {
    check_size(size)?;
    let mut magic = [0; MAGIC.len()];
    input.read_exact(&mut magic)?;
    if magic != MAGIC {
        return Err(invalid("unknown quarantine payload format"));
    }
    let mut header_size = [0; 8];
    input.read_exact(&mut header_size)?;
    if u64::from_le_bytes(header_size) != size {
        return Err(invalid("quarantine payload size differs from its record"));
    }
    let mut key_len = [0; 2];
    input.read_exact(&mut key_len)?;
    let key_len = usize::from(u16::from_le_bytes(key_len));
    if !(1..=MAX_WRAPPED_KEY_LEN).contains(&key_len) {
        return Err(invalid("invalid wrapped quarantine key length"));
    }
    let mut wrapped = vec![0; key_len];
    input.read_exact(&mut wrapped)?;
    let key = key(&dpapi::unprotect(&wrapped)?)?;

    let context = context(size, id);
    let mut hash = digest::Context::new(&digest::SHA256);
    let mut buffer = vec![0; size.min(BLOCK as u64) as usize + TAG_LEN];
    let mut remaining = size;
    for index in 0..chunks(size) {
        let count = remaining.min(BLOCK as u64) as usize;
        let block = &mut buffer[..count + TAG_LEN];
        input.read_exact(block)?;
        let clear = key
            .open_in_place(nonce(index), aead::Aad::from(&context), block)
            .map_err(|_| invalid("quarantine block authentication failed"))?;
        hash.update(clear);
        output.write_all(clear)?;
        remaining -= count as u64;
    }
    require_eof(input)?;
    Ok(sha256_hex(hash))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    const ID: &str = "1234567890abcdef1234567890abcdef";

    #[test]
    fn protected_payloads_verify_across_chunk_boundaries_and_when_empty() {
        let document = vec![0xA5; BLOCK + 1];
        for original in [&[][..], &document[..BLOCK], &document] {
            let mut protected = Vec::new();
            let size = original.len() as u64;
            let expected_hash = dlp_core::fsx::sha256_hex_of(original);
            let mut source = original;
            assert_eq!(
                seal(&mut source, &mut protected, ID, size).unwrap(),
                expected_hash
            );
            assert_ne!(protected, original);
            assert!(protected.len() as u64 <= size + maximum_overhead(size));
            let mut restored = Vec::new();
            assert_eq!(
                open(&mut protected.as_slice(), &mut restored, ID, size).unwrap(),
                expected_hash
            );
            assert_eq!(restored, original);
        }
    }

    #[test]
    fn wrong_identity_corruption_truncation_and_trailing_bytes_are_rejected() {
        let plain = b"quarantined document";
        let mut protected = Vec::new();
        let size = plain.len() as u64;
        seal(&mut plain.as_slice(), &mut protected, ID, size).unwrap();
        assert!(open(&mut protected.as_slice(), &mut io::sink(), &ID.to_ascii_uppercase(), size).is_ok());
        assert!(open(
            &mut protected.as_slice(),
            &mut io::sink(),
            "different id",
            size
        )
        .is_err());
        assert!(open(&mut protected.as_slice(), &mut io::sink(), ID, size + 1).is_err());
        assert!(open(
            &mut &protected[..protected.len() - 1],
            &mut io::sink(),
            ID,
            size
        )
        .is_err());
        protected.push(0);
        assert!(open(&mut protected.as_slice(), &mut io::sink(), ID, size).is_err());
        protected.pop();
        *protected.last_mut().unwrap() ^= 1;
        assert!(open(&mut protected.as_slice(), &mut io::sink(), ID, size).is_err());
    }
}
