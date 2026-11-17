//! Containers of private keys — the keys of an electronic digital signature (ЭЦП) among them — are known by the
//! bytes of a file, not by its text or its name: a container renamed to «.txt» or «.jpg» is still a container.
//! The same rules as `KeyContainers` of the server (`server/internal/core/keys.go`).

use std::sync::LazyLock;

use regex::bytes::Regex;

/// Only the beginning of a file is looked at.
const HEAD_BYTES: usize = 64 * 1024;

static PEM_PRIVATE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    // A constant of this crate: an expression that does not compile is a mistake in the source, found by the tests.
    Regex::new(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----").unwrap_or_else(|error| panic!("a built-in expression does not compile: {error}"))
});

/// Skips the length octets of a BER/DER element and tells where its content begins. BouncyCastle (NCALayer, the
/// keys of НУЦ РК) writes indefinite lengths (0x80), OpenSSL and Windows definite ones.
fn der_content(data: &[u8], at: usize) -> Option<usize> {
    let first = *data.get(at)?;
    if first <= 0x80 {
        return Some(at + 1);
    }
    if first > 0x84 {
        return None;
    }
    let next = at + 1 + usize::from(first & 0x7f);
    (next <= data.len()).then_some(next)
}

/// A PFX: SEQUENCE { INTEGER 3, ContentInfo { OID pkcs7-data or pkcs7-signedData, … } }.
fn is_pkcs12(data: &[u8]) -> bool {
    const PKCS7: [u8; 10] = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07];
    if data.len() < 24 || data[0] != 0x30 {
        return false;
    }
    let Some(mut at) = der_content(data, 1) else { return false };
    if !data[at..].starts_with(&[0x02, 0x01, 0x03]) {
        return false;
    }
    at += 3;
    if data.get(at) != Some(&0x30) {
        return false;
    }
    let Some(at) = der_content(data, at + 1) else { return false };
    data[at..].starts_with(&PKCS7) && matches!(data.get(at + PKCS7.len()), Some(0x01 | 0x02))
}

/// The kinds of private-key containers a file is, judged by its first bytes: «pkcs12» (.p12, .pfx — the keys of
/// НУЦ РК are such files), «jks» and «jceks» (Java key stores), «pem_private_key», «putty_private_key».
pub fn key_containers(head: &[u8]) -> Vec<String> {
    let head = &head[..head.len().min(HEAD_BYTES)];
    let mut kinds = Vec::new();
    if is_pkcs12(head) {
        kinds.push("pkcs12");
    }
    if head.starts_with(&[0xfe, 0xed, 0xfe, 0xed]) {
        kinds.push("jks");
    }
    if head.starts_with(&[0xce, 0xce, 0xce, 0xce]) {
        kinds.push("jceks");
    }
    if PEM_PRIVATE_KEY.is_match(head) {
        kinds.push("pem_private_key");
    }
    if head.starts_with(b"PuTTY-User-Key-File-") {
        kinds.push("putty_private_key");
    }
    kinds.into_iter().map(String::from).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use dlp_core::json;
    use serde_json::Value;

    #[test]
    fn key_containers_are_known_by_their_first_bytes_as_on_the_server() {
        let vectors: Value = serde_json::from_str(include_str!("../testdata/tally-vectors.json")).unwrap();
        let samples = json::list(&vectors, "key_containers");
        assert!(samples.len() >= 20);
        let mut seen = std::collections::BTreeSet::new();
        for sample in samples {
            let head = base64::engine::general_purpose::STANDARD.decode(json::text(sample, "head")).unwrap();
            let kinds = key_containers(&head);
            assert_eq!(kinds, json::strings(sample, "kinds"), "{}", json::text(sample, "name"));
            seen.extend(kinds);
        }
        assert_eq!(seen.into_iter().collect::<Vec<_>>(), ["jceks", "jks", "pem_private_key", "pkcs12", "putty_private_key"]);
    }

    #[test]
    fn only_the_beginning_of_a_file_is_looked_at() {
        let marker = b"-----BEGIN PRIVATE KEY-----";
        let mut inside = vec![b'a'; HEAD_BYTES - marker.len()];
        inside.extend_from_slice(marker);
        assert_eq!(key_containers(&inside), ["pem_private_key"]);
        let mut cut = vec![b'a'; HEAD_BYTES - marker.len() + 1];
        cut.extend_from_slice(marker);
        assert!(key_containers(&cut).is_empty());
        let mut beyond = vec![0u8; HEAD_BYTES];
        beyond.extend_from_slice(marker);
        assert!(key_containers(&beyond).is_empty());
    }
}
