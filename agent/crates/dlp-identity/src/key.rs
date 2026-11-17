//! The key of the device (AG-02): a P-256 key in the TPM when the computer has one, otherwise a software key
//! kept under the data protection of the computer. Either kind signs the certificate request and the TLS
//! handshake; the rest of the crate does not care which it is.

use std::fmt;
use std::sync::Arc;

use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use rustls::sign::{Signer, SigningKey};
use rustls::{SignatureAlgorithm, SignatureScheme};
use rustls_pki_types::SubjectPublicKeyInfoDer;

use crate::der;

/// A key could not be made, read or used. The text names the step and a code, never key material (AG-11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyError(pub(crate) String);

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for KeyError {}

/// Where a key lives; the words are those the server shows («mtls.tpm», «mtls.software»).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Storage {
    Tpm,
    Software,
}

impl Storage {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Storage::Tpm => "tpm",
            Storage::Software => "software",
        }
    }
}

/// A software key: PKCS#8 on disk (as .NET wrote it for the C# agent, as ring writes it now), in memory only
/// inside ring.
pub(crate) struct SoftwareKey {
    pair: EcdsaKeyPair,
    random: SystemRandom,
}

impl SoftwareKey {
    /// A new key and its PKCS#8 form, which the caller keeps under the protection of the computer.
    pub(crate) fn generate() -> Result<(SoftwareKey, Vec<u8>), KeyError> {
        let random = SystemRandom::new();
        let document =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random).map_err(|_| KeyError("a software key could not be generated".into()))?;
        let key = Self::from_pkcs8(document.as_ref())?;
        Ok((key, document.as_ref().to_vec()))
    }

    pub(crate) fn from_pkcs8(pkcs8: &[u8]) -> Result<SoftwareKey, KeyError> {
        let random = SystemRandom::new();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &random)
            .map_err(|error| KeyError(format!("the software key is not a P-256 key in PKCS#8 ({error})")))?;
        Ok(SoftwareKey { pair, random })
    }
}

pub(crate) enum AgentKey {
    #[cfg(windows)]
    Tpm(crate::tpm::TpmKey),
    Software(SoftwareKey),
}

impl AgentKey {
    pub(crate) fn storage(&self) -> Storage {
        match self {
            #[cfg(windows)]
            AgentKey::Tpm(_) => Storage::Tpm,
            AgentKey::Software(_) => Storage::Software,
        }
    }

    /// The public key as SubjectPublicKeyInfo: what the certificate request carries and what the certificate
    /// issued must carry.
    pub(crate) fn spki(&self) -> Vec<u8> {
        match self {
            #[cfg(windows)]
            AgentKey::Tpm(key) => der::p256_spki(key.point()),
            AgentKey::Software(key) => der::p256_spki(key.pair.public_key().as_ref()),
        }
    }

    /// ECDSA over the SHA-256 digest of the message, as an ASN.1 `SEQUENCE { r, s }`: the form X.509 and TLS use.
    pub(crate) fn sign(&self, message: &[u8]) -> Result<Vec<u8>, KeyError> {
        match self {
            #[cfg(windows)]
            AgentKey::Tpm(key) => {
                let digest = ring::digest::digest(&ring::digest::SHA256, message);
                Ok(der::ecdsa_signature(&key.sign_digest(digest.as_ref())?))
            }
            AgentKey::Software(key) => {
                key.pair.sign(&key.random, message).map(|signature| signature.as_ref().to_vec()).map_err(|_| KeyError("the software key could not sign".into()))
            }
        }
    }
}

impl fmt::Debug for AgentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AgentKey({})", self.storage().as_str())
    }
}

/// The key as rustls uses it for the client side of the handshake.
#[derive(Debug)]
pub(crate) struct TlsKey(pub(crate) Arc<AgentKey>);

impl SigningKey for TlsKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&SignatureScheme::ECDSA_NISTP256_SHA256).then(|| Box::new(TlsSigner(self.0.clone())) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.0.spki()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

#[derive(Debug)]
struct TlsSigner(Arc<AgentKey>);

impl Signer for TlsSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.0.sign(message).map_err(|error| rustls::Error::General(error.to_string()))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{unhex, verifies, DOTNET_POINT, DOTNET_PKCS8};

    /// The same kind of key exported by the key storage of Windows itself (`ECDsaCng.ExportPkcs8PrivateKey()` of
    /// .NET 10): the curve is named once more inside and a key-usage attribute follows.
    const CNG_PKCS8: &str = "3081A2020100301306072A8648CE3D020106082A8648CE3D0301070479307702010104206B550E4EA260DC635F32801764AD7DD2432B7260ABD9334DD2516AEC33CA0597A00A06082A8648CE3D030107A144034200047DB1C7579ADD8075D85D3B53881182EBC1942AFCC0873CA3FD4CF4B810DCA64032DC8BAD45B7C2742CC49420799011F037A986D2495260D4563BF63BA27D5979A00D300B0603551D0F310403020080";
    const CNG_POINT: &str = "047DB1C7579ADD8075D85D3B53881182EBC1942AFCC0873CA3FD4CF4B810DCA64032DC8BAD45B7C2742CC49420799011F037A986D2495260D4563BF63BA27D5979";

    #[test]
    fn a_key_written_by_dotnet_is_read_and_signs() {
        for (pkcs8, point) in [(DOTNET_PKCS8, DOTNET_POINT), (CNG_PKCS8, CNG_POINT)] {
            let key = AgentKey::Software(SoftwareKey::from_pkcs8(&unhex(pkcs8)).unwrap());
            assert_eq!(key.spki(), der::p256_spki(&unhex(point)));
            let signature = key.sign(b"certificate request").unwrap();
            assert!(verifies(&key, b"certificate request", &signature));
            assert!(!verifies(&key, b"another request", &signature));
        }
    }

    #[test]
    fn a_new_software_key_comes_back_from_its_pkcs8() {
        let (key, pkcs8) = SoftwareKey::generate().unwrap();
        let again = SoftwareKey::from_pkcs8(&pkcs8).unwrap();
        assert_eq!(AgentKey::Software(key).spki(), AgentKey::Software(again).spki());
    }

    #[test]
    fn bytes_that_are_no_key_are_refused_without_being_printed() {
        let error = SoftwareKey::from_pkcs8(b"secret-looking bytes").err().unwrap();
        assert!(!error.to_string().contains("secret-looking"));
        let mut damaged = unhex(DOTNET_PKCS8);
        damaged[40] ^= 1; // the private number no longer belongs to the public point
        assert!(SoftwareKey::from_pkcs8(&damaged).is_err());
    }

    #[test]
    fn rustls_is_offered_ecdsa_p256_and_nothing_else() {
        let (key, _) = SoftwareKey::generate().unwrap();
        let key = TlsKey(Arc::new(AgentKey::Software(key)));
        assert_eq!(key.algorithm(), SignatureAlgorithm::ECDSA);
        assert!(key.choose_scheme(&[SignatureScheme::RSA_PSS_SHA256, SignatureScheme::ED25519]).is_none());
        let signer = key.choose_scheme(&[SignatureScheme::RSA_PSS_SHA256, SignatureScheme::ECDSA_NISTP256_SHA256]).unwrap();
        assert_eq!(signer.scheme(), SignatureScheme::ECDSA_NISTP256_SHA256);
        let signature = signer.sign(b"handshake transcript").unwrap();
        assert!(verifies(&key.0, b"handshake transcript", &signature));
        assert_eq!(key.public_key().unwrap().as_ref(), key.0.spki());
        assert_eq!(format!("{key:?}"), "TlsKey(AgentKey(software))");
    }

    #[cfg(windows)]
    #[test]
    fn a_key_in_the_tpm_signs_is_found_by_its_name_and_is_deleted() {
        use crate::testkit::{tpm_for_a_check, tpm_key_names, DiscardTpmKey};
        use crate::tpm::TpmKey;
        let Some(_tpm) = tpm_for_a_check() else { return };
        let before = tpm_key_names();
        let name = crate::certificate::tpm_key_name().unwrap();
        let key = TpmKey::create(&name, false).unwrap();
        // Whatever fails below, the key does not stay in the TPM of the computer that runs the checks.
        let _discard = DiscardTpmKey(name.clone());
        // The list the checks use to tell that they left no key behind does see the keys of the agent.
        assert!(tpm_key_names().contains(&name));
        let key = AgentKey::Tpm(key);
        assert_eq!(key.storage(), Storage::Tpm);
        let signature = key.sign(b"certificate request").unwrap();
        assert!(verifies(&key, b"certificate request", &signature));
        assert!(!verifies(&key, b"another request", &signature));
        let spki = key.spki();
        drop(key);
        // The key is found again by its name, as after a restart of the agent, and is the same key.
        assert_eq!(der::p256_spki(TpmKey::open(&name, false).unwrap().point()), spki);
        TpmKey::delete(&name, false).unwrap();
        assert!(TpmKey::open(&name, false).is_err());
        // Deleting a key that is gone is no error: a renewal may be repeated.
        TpmKey::delete(&name, false).unwrap();
        assert_eq!(tpm_key_names(), before);
    }
}
