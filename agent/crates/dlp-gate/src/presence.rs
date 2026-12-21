//! Attribute an extension's greeting to the process that opened its loopback connection. Chromium
//! derivatives can present identical User-Agent strings; the executable is determined by Windows.

use std::net::TcpStream;
use std::time::{Duration, Instant};

use dlp_core::clock;
use time::OffsetDateTime;

use super::BrowserGate;

const MAX_CONTACTS: usize = 64;
const PRESENCE: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, Debug)]
pub struct ExtensionContact {
    pub pid: Option<u32>,
    pub version: Option<String>,
    pub at: OffsetDateTime,
    pub seen: Instant,
}

impl ExtensionContact {
    pub fn active(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.seen) < PRESENCE
    }
}

// An older extension sends no version. A malformed header must never prevent a policy check.
fn manifest_version(text: &str) -> Option<String> {
    if text.len() > 23 || text.split('.').count() > 4 {
        return None;
    }
    text.split('.')
        .all(|part| part.len() <= 5 && part.bytes().all(|b| b.is_ascii_digit()) && part.parse::<u16>().is_ok())
        .then(|| text.to_string())
}

impl BrowserGate {
    pub(crate) fn greeted(&self, stream: &TcpStream, version: &str) {
        let pid = client_pid(stream);
        let mut contacts = self.contacts.lock().unwrap_or_else(|e| e.into_inner());
        contacts.retain(|old| old.pid != pid);
        if contacts.len() >= MAX_CONTACTS {
            contacts.remove(0);
        }
        contacts.push(ExtensionContact { pid, version: manifest_version(version), at: clock::now(), seen: Instant::now() });
    }

    /// Aggregate capability for older servers. An unassigned hello cannot confirm any particular browser.
    pub fn extension_present(&self) -> bool {
        self.contacts.lock().unwrap_or_else(|e| e.into_inner()).last().is_some_and(|contact| contact.active(Instant::now()))
    }

    pub fn extension_contacts(&self) -> Vec<ExtensionContact> {
        self.contacts.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

#[cfg(not(windows))]
fn client_pid(_: &TcpStream) -> Option<u32> {
    None
}

#[cfg(windows)]
fn client_pid(stream: &TcpStream) -> Option<u32> {
    use std::mem::{offset_of, size_of};
    use std::net::SocketAddr;
    use windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows::Win32::NetworkManagement::IpHelper::{GetTcpTable2, MIB_TCPROW2, MIB_TCPTABLE2};

    let (SocketAddr::V4(client), SocketAddr::V4(server)) = (stream.peer_addr().ok()?, stream.local_addr().ok()?) else { return None };
    let mut bytes = 16 * 1024u32;
    // The TCP table can grow between calls. Keep both retries and memory bounded.
    for _ in 0..3 {
        if !(size_of::<MIB_TCPTABLE2>()..=1024 * 1024).contains(&(bytes as usize)) {
            break;
        }
        let mut data = vec![0u32; (bytes as usize).div_ceil(size_of::<u32>())];
        // SAFETY: MIB_TCPTABLE2 and its rows are DWORD-aligned, and the vector holds at least 'bytes'.
        let result = unsafe { GetTcpTable2(Some(data.as_mut_ptr().cast()), &mut bytes, false) };
        if result == ERROR_INSUFFICIENT_BUFFER.0 {
            continue;
        }
        let count = data[0] as usize;
        let available = data.len() * size_of::<u32>() - offset_of!(MIB_TCPTABLE2, table);
        if result != 0 || count > available / size_of::<MIB_TCPROW2>() {
            return None;
        }
        // SAFETY: successful call, checked row count, aligned first row in the same live allocation.
        let rows = unsafe {
            std::slice::from_raw_parts(data.as_ptr().byte_add(offset_of!(MIB_TCPTABLE2, table)).cast::<MIB_TCPROW2>(), count)
        };
        return rows.iter().find(|row| {
            row.dwOwningPid != 0
                && row.dwLocalAddr.to_ne_bytes() == client.ip().octets()
                && row.dwRemoteAddr.to_ne_bytes() == server.ip().octets()
                && u16::from_be(row.dwLocalPort as u16) == client.port()
                && u16::from_be(row.dwRemotePort as u16) == server.port()
        }).map(|row| row.dwOwningPid);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_manifest_version_is_taken() {
        for invalid in ["", "2..3", "0.5.8 extra", "1.2.3.4.5", "65536.0", "1.+1", "bad"] {
            assert_eq!(manifest_version(invalid), None);
        }
        assert_eq!(manifest_version("0.5.8").as_deref(), Some("0.5.8"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_attributes_a_live_loopback_connection_to_its_client() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        assert_eq!(client_pid(&server), Some(std::process::id()));
    }
}
