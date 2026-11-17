//! The certificate request of the agent (PKCS#10): its public key under the name of the computer, signed by
//! the key itself. The server reads the key from it and proves by the signature that the agent holds it; the
//! name in the certificate is chosen by the server (the identifier of the endpoint), not taken from here.

use crate::der::{self, bit_string, sequence, tlv};
use crate::key::{AgentKey, KeyError};

/// `CN=<host>` with commas turned into spaces, as the C# agent wrote it (a comma would start another part of
/// the name there).
fn subject(hostname: &str) -> Vec<u8> {
    let common_name = hostname.replace(',', " ");
    // The usual host name fits a PrintableString, which is what .NET wrote; anything else goes as UTF-8.
    let kind = if der::printable(&common_name) { der::PRINTABLE_STRING } else { der::UTF8_STRING };
    let attribute = sequence(&[&der::COMMON_NAME, &tlv(kind, common_name.as_bytes())]);
    sequence(&[&tlv(der::SET, &attribute)])
}

/// What the signature covers: version 0, the name, the public key, no attributes.
fn request_info(hostname: &str, spki: &[u8]) -> Vec<u8> {
    sequence(&[&[der::INTEGER, 0x01, 0x00], &subject(hostname), spki, &[0xA0, 0x00]])
}

/// The request in DER, signed with ecdsa-with-SHA256 by the key it is for.
pub(crate) fn certificate_request(hostname: &str, key: &AgentKey) -> Result<Vec<u8>, KeyError> {
    let info = request_info(hostname, &key.spki());
    let signature = key.sign(&info)?;
    Ok(sequence(&[&info, &der::ECDSA_WITH_SHA256, &bit_string(&signature)]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::SoftwareKey;
    use crate::testkit::{unhex, DOTNET_PKCS8};
    use x509_parser::certification_request::X509CertificationRequest;
    use x509_parser::prelude::FromDer;

    /// `new CertificateRequest("CN=DESKTOP-TEST 01", key, SHA256).CreateSigningRequest()` of .NET 10 for the key
    /// in `DOTNET_PKCS8`, up to the signature (which is different every time).
    const DOTNET_REQUEST_INFO: &str = "307C020100301A311830160603550403130F4445534B544F502D544553542030313059301306072A8648CE3D020106082A8648CE3D0301070342000496BD8EE7ED65AA66A0341C4E40BF63B8332FB5554935C6CF13E2273EEA9DE1D6DB85495B7B5B241515BF65D0C6AA5715B622C25F9F0B0B622F1BB669FF8C1646A000";

    #[test]
    fn the_request_is_the_one_dotnet_built_for_the_same_key_and_name() {
        let key = AgentKey::Software(SoftwareKey::from_pkcs8(&unhex(DOTNET_PKCS8)).unwrap());
        assert_eq!(request_info("DESKTOP-TEST 01", &key.spki()), unhex(DOTNET_REQUEST_INFO));
        let request = certificate_request("DESKTOP-TEST 01", &key).unwrap();
        let info = unhex(DOTNET_REQUEST_INFO);
        // SEQUENCE, its length, then the same info and the same algorithm as in the request of .NET.
        assert_eq!(request[3..3 + info.len()], info[..]);
        assert_eq!(request[3 + info.len()..3 + info.len() + 12], der::ECDSA_WITH_SHA256);
    }

    #[test]
    fn the_request_parses_and_its_signature_verifies() {
        let (key, _) = SoftwareKey::generate().unwrap();
        let key = AgentKey::Software(key);
        let der = certificate_request("LAB-3,room 214", &key).unwrap();
        let (rest, request) = X509CertificationRequest::from_der(&der).unwrap();
        assert!(rest.is_empty());
        request.verify_signature().unwrap();
        let info = &request.certification_request_info;
        assert_eq!(info.version.0, 0);
        assert_eq!(info.subject.to_string(), "CN=LAB-3 room 214");
        assert_eq!(info.subject_pki.raw, &key.spki()[..]);
        assert_eq!(request.signature_algorithm.algorithm.to_id_string(), "1.2.840.10045.4.3.2");
    }

    #[test]
    fn a_request_changed_on_the_way_no_longer_verifies() {
        let (key, _) = SoftwareKey::generate().unwrap();
        let mut der = certificate_request("LAB-3", &AgentKey::Software(key)).unwrap();
        let name_at = der.windows(5).position(|window| window == b"LAB-3").unwrap();
        der[name_at] = b'B';
        let (_, request) = X509CertificationRequest::from_der(&der).unwrap();
        assert!(request.verify_signature().is_err());
    }

    #[test]
    fn a_name_outside_the_printable_alphabet_is_written_as_utf8() {
        let (key, _) = SoftwareKey::generate().unwrap();
        let der = certificate_request("Каб-12", &AgentKey::Software(key)).unwrap();
        let (_, request) = X509CertificationRequest::from_der(&der).unwrap();
        request.verify_signature().unwrap();
        let name = request.certification_request_info.subject.iter_common_name().next().unwrap().as_str().unwrap().to_string();
        assert_eq!(name, "Каб-12");
    }
}
