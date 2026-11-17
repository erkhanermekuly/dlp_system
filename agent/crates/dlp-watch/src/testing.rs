//! What the checks of this crate share: a folder of their own, and a server on the loopback address that reads
//! every request whole, keeps it and answers as the check says.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use dlp_core::http::{Client, NoIdentity};

use crate::sessions::LogonSession;

pub(crate) const FIRST: &str = "5b0c7a1e-2f4d-4c8b-9a6e-3d1f0b2c4e5a";
pub(crate) const SECOND: &str = "0d9e8f7a-6b5c-4d3e-8f2a-1b0c9d8e7f6a";
pub(crate) const THIRD: &str = "9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d";
pub(crate) const TOKEN: &str = "self-test-token";

/// A new empty folder for one check; the check removes it when it is done.
pub(crate) fn scratch(name: &str) -> PathBuf {
    let folder = std::env::temp_dir().join(format!("dlp-watch-{name}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&folder).unwrap();
    folder
}

pub(crate) fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

/// A remote desktop logon as Terminal Services would report it.
pub(crate) fn logon(wts: u32, logon_ticks: i64, user: &str, active: bool) -> LogonSession {
    LogonSession { wts, logon_ticks, active, username: user.into(), protocol: "rdp".into(), client_address: format!("10.0.0.{wts}"), client_name: format!("PC-{wts}") }
}

/// A request as the stub received it; the names of the headers are in lower case.
#[derive(Clone, Debug)]
pub(crate) struct Received {
    pub line: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl Received {
    pub fn header(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", String::as_str)
    }
}

fn headers(text: &str) -> HashMap<String, String> {
    text.split("\r\n").filter_map(|line| line.split_once(':')).map(|(name, value)| (name.trim().to_lowercase(), value.trim().to_string())).collect()
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

/// The parts of a `multipart/form-data` body: the headers of each and its content.
pub(crate) fn parts(body: &[u8], boundary: &str) -> Vec<(HashMap<String, String>, Vec<u8>)> {
    let delimiter = format!("--{boundary}").into_bytes();
    let mut found = Vec::new();
    let mut at = find(body, &delimiter);
    while let Some(position) = at {
        let start = position + delimiter.len();
        if body[start..].starts_with(b"--") {
            break;
        }
        let head = start + 2 + find(&body[start + 2..], b"\r\n\r\n").unwrap();
        let next = start + find(&body[start..], &delimiter).unwrap();
        found.push((headers(&String::from_utf8_lossy(&body[start + 2..head])), body[head + 4..next - 2].to_vec()));
        at = Some(next);
    }
    found
}

type Responder = Arc<dyn Fn(&Received) -> (u16, String) + Send + Sync>;

fn serve(mut stream: TcpStream, received: &Mutex<Vec<Received>>, responder: &Responder) {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 65536];
    let mut head: Option<(usize, usize)> = None;
    loop {
        if let Some((end, length)) = head {
            if buffer.len() >= end + 4 + length {
                break;
            }
        }
        let read = stream.read(&mut chunk).unwrap_or(0);
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if head.is_none() {
            if let Some(end) = find(&buffer, b"\r\n\r\n") {
                let text = String::from_utf8_lossy(&buffer[..end]).into_owned();
                let length = headers(&text).get("content-length").and_then(|value| value.parse().ok()).unwrap_or(0);
                head = Some((end, length));
            }
        }
    }
    let Some((end, length)) = head else { return };
    if buffer.len() < end + 4 + length {
        return;
    }
    let text = String::from_utf8_lossy(&buffer[..end]).into_owned();
    let (line, rest) = text.split_once("\r\n").unwrap_or((&text, ""));
    let request = Received { line: line.to_string(), headers: headers(rest), body: buffer[end + 4..end + 4 + length].to_vec() };
    received.lock().unwrap().push(request.clone());
    let (status, body) = responder(&request);
    let answer = format!("HTTP/1.1 {status} Stub\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    let _ = stream.write_all(answer.as_bytes());
}

/// A server on 127.0.0.1 for one check. Requests are served side by side, so one held open (the long poll of
/// live control) does not keep the others waiting.
pub(crate) struct Stub {
    address: String,
    received: Arc<Mutex<Vec<Received>>>,
    done: Arc<AtomicBool>,
    serving: Option<JoinHandle<()>>,
}

impl Stub {
    pub fn new(responder: impl Fn(&Received) -> (u16, String) + Send + Sync + 'static) -> Stub {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let received: Arc<Mutex<Vec<Received>>> = Arc::default();
        let done = Arc::new(AtomicBool::new(false));
        let responder: Responder = Arc::new(responder);
        let (kept, finished) = (received.clone(), done.clone());
        let serving = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if finished.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(stream) = stream {
                    let (kept, responder) = (kept.clone(), responder.clone());
                    std::thread::spawn(move || serve(stream, &kept, &responder));
                }
            }
        });
        Stub { address, received, done, serving: Some(serving) }
    }

    /// A connection of the agent to this server, with the token of the agent on it.
    pub fn client(&self) -> Arc<Client> {
        let client = Client::new(&format!("http://{}", self.address), Duration::from_secs(20), Arc::new(NoIdentity)).unwrap();
        client.set_token(Some(TOKEN.to_string()));
        Arc::new(client)
    }

    pub fn received(&self) -> Vec<Received> {
        self.received.lock().unwrap().clone()
    }
}

impl Drop for Stub {
    fn drop(&mut self) {
        self.done.store(true, Ordering::SeqCst);
        // The listener wakes on one more connection and sees that the check is over.
        let _ = TcpStream::connect(&self.address);
        if let Some(serving) = self.serving.take() {
            let _ = serving.join();
        }
    }
}
