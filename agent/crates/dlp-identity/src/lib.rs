//! The certificate of the device and signed updates of the agent (ТЗ 2.1, AG-02, AG-03, AG-07).
//!
//! * [`AgentCertificate`] — the client certificate for mutual TLS: a key in the TPM of the computer (or a
//!   software key under the data protection of the computer), the certificate request, renewal before the end,
//!   and the identity `dlp_core::http::Client` presents at every handshake;
//! * [`update`] — updates of the agent: a manifest signed by the pinned release key, a package checked by size,
//!   hash and Authenticode publisher, installation by the local helper script and the way back when the new
//!   version does not start (automatic rollback).
//!
//! The files on disk and the exchange with the server are those of the C# agent this crate replaces
//! (`agent-windows/AgentCertificate.cs`, `UpdateClient.cs`).

mod authenticode;
mod certificate;
mod csr;
mod der;
mod key;
mod told;
#[cfg(windows)]
mod tpm;
pub mod update;

#[cfg(test)]
mod testkit;

pub use certificate::{try_key, AgentCertificate, CertificateError};
pub use key::KeyError;
