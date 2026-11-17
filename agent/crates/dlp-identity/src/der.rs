//! The little ASN.1 DER this crate writes itself: the certificate request of the agent, the public key of a
//! P-256 key and ECDSA signatures. Reading certificates is left to `x509-parser`.

pub(crate) const SEQUENCE: u8 = 0x30;
pub(crate) const SET: u8 = 0x31;
pub(crate) const INTEGER: u8 = 0x02;
pub(crate) const BIT_STRING: u8 = 0x03;
pub(crate) const UTF8_STRING: u8 = 0x0C;
pub(crate) const PRINTABLE_STRING: u8 = 0x13;

/// SubjectPublicKeyInfo of a P-256 key up to the point itself: id-ecPublicKey, prime256v1, a BIT STRING of 65
/// bytes without unused bits. A key on this curve has exactly this head, so it is compared instead of parsed.
pub(crate) const P256_SPKI_HEAD: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// The length of an uncompressed point of the curve: 0x04, X, Y.
pub(crate) const P256_POINT: usize = 65;

/// AlgorithmIdentifier of ecdsa-with-SHA256 (no parameters).
pub(crate) const ECDSA_WITH_SHA256: [u8; 12] = [0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];

/// The object identifier of commonName (2.5.4.3).
pub(crate) const COMMON_NAME: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];

/// One element: tag, length, content.
pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    if content.len() < 0x80 {
        out.push(content.len() as u8);
    } else {
        let length = content.len().to_be_bytes();
        let skip = length.iter().take_while(|byte| **byte == 0).count();
        out.push(0x80 | (length.len() - skip) as u8);
        out.extend_from_slice(&length[skip..]);
    }
    out.extend_from_slice(content);
    out
}

pub(crate) fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    tlv(SEQUENCE, &parts.concat())
}

/// A non-negative INTEGER from big-endian bytes: no needless leading zeros, one zero when the top bit is set.
pub(crate) fn unsigned_integer(big_endian: &[u8]) -> Vec<u8> {
    let skip = big_endian.iter().take_while(|byte| **byte == 0).count().min(big_endian.len().saturating_sub(1));
    let digits = &big_endian[skip..];
    let mut content = Vec::with_capacity(digits.len() + 1);
    if digits.first().is_none_or(|first| first & 0x80 != 0) {
        content.push(0);
    }
    content.extend_from_slice(digits);
    tlv(INTEGER, &content)
}

/// A BIT STRING whose bits are whole bytes.
pub(crate) fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(bytes.len() + 1);
    content.push(0);
    content.extend_from_slice(bytes);
    tlv(BIT_STRING, &content)
}

/// SubjectPublicKeyInfo of a P-256 key from its uncompressed point.
pub(crate) fn p256_spki(point: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(P256_SPKI_HEAD.len() + point.len());
    out.extend_from_slice(&P256_SPKI_HEAD);
    out.extend_from_slice(point);
    out
}

/// The uncompressed point of a SubjectPublicKeyInfo, when it is a P-256 key.
pub(crate) fn p256_point(spki: &[u8]) -> Option<&[u8]> {
    let point = spki.strip_prefix(&P256_SPKI_HEAD[..])?;
    (point.len() == P256_POINT && point[0] == 0x04).then_some(point)
}

/// The signature the key store of Windows returns (r, then s, 32 bytes each) as TLS and X.509 carry it:
/// `SEQUENCE { INTEGER r, INTEGER s }`.
pub(crate) fn ecdsa_signature(raw: &[u8]) -> Vec<u8> {
    let (r, s) = raw.split_at(raw.len() / 2);
    sequence(&[&unsigned_integer(r), &unsigned_integer(s)])
}

/// Whether a text may be written as a PrintableString (letters, digits, space and `'()+,-./:=?`).
pub(crate) fn printable(text: &str) -> bool {
    text.bytes().all(|byte| byte.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_are_written_in_the_shortest_form() {
        assert_eq!(tlv(0x04, &[]), [0x04, 0x00]);
        assert_eq!(tlv(0x04, &[7; 127])[..2], [0x04, 0x7F]);
        assert_eq!(tlv(0x04, &[7; 128])[..3], [0x04, 0x81, 0x80]);
        assert_eq!(tlv(0x04, &[7; 300])[..4], [0x04, 0x82, 0x01, 0x2C]);
    }

    #[test]
    fn an_integer_is_positive_and_has_no_needless_zeros() {
        assert_eq!(unsigned_integer(&[0x00, 0x00, 0x7F]), [0x02, 0x01, 0x7F]);
        assert_eq!(unsigned_integer(&[0x80, 0x01]), [0x02, 0x03, 0x00, 0x80, 0x01]);
        assert_eq!(unsigned_integer(&[0x00, 0x00]), [0x02, 0x01, 0x00]);
        assert_eq!(unsigned_integer(&[]), [0x02, 0x01, 0x00]);
    }

    #[test]
    fn a_raw_signature_becomes_a_sequence_of_two_integers() {
        let mut raw = [0u8; 64];
        raw[0] = 0x90; // r has its top bit set: a zero goes before it
        raw[1] = 0x11;
        raw[63] = 0x05; // s is small: its leading zeros go away
        let der = ecdsa_signature(&raw);
        assert_eq!(der[..5], [0x30, 0x26, 0x02, 0x21, 0x00]);
        assert_eq!(der[5], 0x90);
        assert_eq!(der[der.len() - 3..], [0x02, 0x01, 0x05]);
    }

    #[test]
    fn the_point_of_a_p256_key_is_found_and_other_keys_are_not() {
        let mut point = [0x55u8; P256_POINT];
        point[0] = 0x04;
        let spki = p256_spki(&point);
        assert_eq!(spki.len(), 91);
        assert_eq!(p256_point(&spki), Some(&point[..]));
        assert_eq!(p256_point(&spki[..90]), None);
        let mut other_curve = spki.clone();
        other_curve[22] = 0x22;
        assert_eq!(p256_point(&other_curve), None);
    }

    #[test]
    fn a_host_name_is_printable_and_cyrillic_is_not() {
        assert!(printable("DESKTOP-TEST 01"));
        assert!(!printable("Каб-12"));
        assert!(!printable("host_name"));
    }
}
