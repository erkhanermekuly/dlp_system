//! What the tests of this crate share: a folder made for one test and removed after it, an analysis of content
//! that counts what it is asked, a collector of findings and a server on the loopback address that answers as
//! the test tells it. The numbers in the samples are made up.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use dlp_core::content::{ContentAnalysis, Counts, Inspection, KEY_CLASSIFIER};
use dlp_core::stop::StopToken;
use serde_json::Value;

use crate::scanner::Finding;

/// An IIN that passes the control digit, as in the self-test of the C# agent.
pub const IIN: &str = "900515300018";

/// A folder of one test under the temporary folder of the system; removed with everything in it when the test ends.
pub struct Scratch {
    root: PathBuf,
}

impl Scratch {
    pub fn new(name: &str) -> Scratch {
        let root = std::env::temp_dir().join(format!("dlp-discovery-{name}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        Scratch { root }
    }

    /// A path below the folder, written with «/» in the tests.
    pub fn path(&self, relative: &str) -> PathBuf {
        relative.split('/').fold(self.root.clone(), |path, part| path.join(part))
    }

    /// A folder below the folder of the test, made when it is not there.
    pub fn folder(&self, relative: &str) -> PathBuf {
        let folder = self.path(relative);
        fs::create_dir_all(&folder).unwrap();
        folder
    }

    pub fn write(&self, relative: &str, text: &str) -> PathBuf {
        let file = self.path(relative);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, text).unwrap();
        file
    }

    /// A file of a given size (of zeroes).
    pub fn sized(&self, relative: &str, bytes: u64) -> PathBuf {
        let file = self.write(relative, "");
        fs::OpenOptions::new().write(true).open(&file).unwrap().set_len(bytes).unwrap();
        file
    }

    pub fn size(&self, relative: &str) -> u64 {
        fs::metadata(self.path(relative)).unwrap().len()
    }

    /// The files a task remembers in the index kept in the data folder `data`.
    pub fn index_paths(&self, data: &str, task: &str) -> Vec<String> {
        let index = rusqlite::Connection::open(self.path(data).join("discovery-index.db")).unwrap();
        let mut rows = index.prepare("SELECT path FROM files WHERE task=?1 ORDER BY path").unwrap();
        let paths = rows.query_map([task], |row| row.get(0)).unwrap().collect::<Result<Vec<String>, _>>().unwrap();
        paths
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let removed = fs::remove_dir_all(&self.root);
        // A test that already failed is not buried under a second failure.
        if !thread::panicking() {
            removed.unwrap();
        }
    }
}

/// Stands for the content module: «reads» a file as plain text, finds the sample IIN, takes a .p12 file for a
/// key container, a name that begins with «зашифрован» for a file it cannot open, answers «no cards» with a
/// count of zero, and knows one reference document. Counts the readings and remembers how it was asked.
#[derive(Default)]
pub struct FakeAnalysis {
    pub read: AtomicUsize,
    pub names: Mutex<Vec<String>>,
    pub threads: Mutex<Vec<String>>,
    pub asked_at_normal_priority: AtomicBool,
    /// The content module cannot be run at all.
    pub broken: bool,
    /// The signal raised in the middle of a reading.
    pub stops: Option<StopToken>,
    /// Do not open the files (they are large and empty): record their names only.
    pub reads_names_only: bool,
}

impl FakeAnalysis {
    pub fn read(&self) -> usize {
        self.read.load(Ordering::SeqCst)
    }

    /// The names of the files read, in order of the alphabet.
    pub fn names(&self) -> Vec<String> {
        let mut names = self.names.lock().unwrap().clone();
        names.sort();
        names
    }

    /// The names of the threads the readings were asked on.
    pub fn threads(&self) -> Vec<String> {
        let mut threads = self.threads.lock().unwrap().clone();
        threads.sort();
        threads.dedup();
        threads
    }

    pub fn always_low_priority(&self) -> bool {
        !self.asked_at_normal_priority.load(Ordering::SeqCst)
    }
}

impl ContentAnalysis for FakeAnalysis {
    fn inspect(&self, file: &Path, low_priority: bool, _stop: &StopToken) -> io::Result<Inspection> {
        self.read.fetch_add(1, Ordering::SeqCst);
        let name = file.file_name().unwrap().to_string_lossy().into_owned();
        self.names.lock().unwrap().push(name.clone());
        self.threads.lock().unwrap().push(thread::current().name().unwrap_or("").to_string());
        if !low_priority {
            self.asked_at_normal_priority.store(true, Ordering::SeqCst);
        }
        if self.broken {
            return Err(io::Error::new(io::ErrorKind::NotFound, "dlp-inspect.exe"));
        }
        if let Some(stop) = &self.stops {
            stop.stop();
        }
        if name.starts_with("зашифрован") {
            return Ok(Inspection::unread("encrypted"));
        }
        let text = if self.reads_names_only { String::new() } else { String::from_utf8_lossy(&fs::read(file)?).into_owned() };
        let format = file.extension().map(|extension| extension.to_string_lossy().to_lowercase()).unwrap_or_default();
        let mut counts = self.counts(&text);
        if text.contains("ни одной карты") {
            counts.insert("payment_card".to_string(), 0);
        }
        let mut key_containers = Vec::new();
        if format == "p12" {
            counts.insert(KEY_CLASSIFIER.to_string(), 1);
            key_containers.push("pkcs12".to_string());
        }
        Ok(Inspection { status: "inspected".into(), reason: String::new(), answer: serde_json::json!({"status": "inspected", "format": format}), format, text, counts, key_containers })
    }

    fn counts(&self, text: &str) -> Counts {
        let mut counts = Counts::new();
        let found = text.matches(IIN).count();
        if found > 0 {
            counts.insert("kz_iin".to_string(), found as i64);
        }
        counts
    }

    fn add_set_matches(&self, text: &str, counts: &mut Counts) {
        if text.contains("Положение о персональных данных") {
            counts.insert("fingerprint:set-1".to_string(), 40);
        }
    }

    fn set_finding(&self, _classification: &str) -> Option<String> {
        None
    }
}

/// Collects the findings a scan reports.
#[derive(Default)]
pub struct Found(Mutex<Vec<Finding>>);

impl Found {
    pub fn report(&self) -> impl Fn(Finding) + Sync + '_ {
        |finding| self.0.lock().unwrap().push(finding)
    }

    /// The findings so far, in the order reported; the collector is empty afterwards.
    pub fn take(&self) -> Vec<Finding> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }

    /// The full paths of the files found, in order of the alphabet.
    pub fn paths(&self) -> Vec<String> {
        let mut paths: Vec<String> = self.0.lock().unwrap().iter().map(|finding| finding.path.clone()).collect();
        paths.sort();
        paths
    }

    /// The names of the files found, in order of the alphabet.
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.paths().iter().map(|path| Path::new(path).file_name().unwrap().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    pub fn named(&self, name: &str) -> Finding {
        self.0.lock().unwrap().iter().find(|finding| Path::new(&finding.path).file_name().unwrap().to_string_lossy() == name).cloned().expect(name)
    }
}

/// A request the stub server received.
#[derive(Clone, Debug)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub authorization: String,
    pub body: String,
}

impl Request {
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap()
    }

    /// Whether this is a POST to a path that ends so.
    pub fn posts(&self, ending: &str) -> bool {
        self.method == "POST" && self.path.ends_with(ending)
    }
}

/// A server on the loopback address. Answers each request with the status and the JSON the test gives for it;
/// `None` closes the connection without an answer, as a server that went away does.
pub struct Stub {
    pub address: String,
    requests: Arc<Mutex<Vec<Request>>>,
    closing: Arc<AtomicBool>,
    serving: Option<thread::JoinHandle<()>>,
}

impl Stub {
    pub fn start(answer: impl Fn(&Request) -> Option<(u16, Value)> + Send + 'static) -> Stub {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let closing = Arc::new(AtomicBool::new(false));
        let (seen, done) = (requests.clone(), closing.clone());
        let serving = thread::spawn(move || {
            while !done.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        // A request that cannot be read (the client gave up) is not a request.
                        if let Ok(request) = Self::receive(&stream) {
                            let answer = answer(&request);
                            seen.lock().unwrap().push(request);
                            if let Some((status, body)) = answer {
                                let body = body.to_string();
                                let _ = (&stream).write_all(
                                    format!("HTTP/1.1 {status} Stub\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                                        .as_bytes(),
                                );
                            }
                        }
                    }
                    Err(_) => thread::sleep(Duration::from_millis(2)),
                }
            }
        });
        Stub { address, requests, closing, serving: Some(serving) }
    }

    fn receive(mut stream: &TcpStream) -> io::Result<Request> {
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 16 * 1024];
        let (head, length) = loop {
            let read = stream.read(&mut buffer)?;
            if read == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            bytes.extend_from_slice(&buffer[..read]);
            if let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&bytes[..end]).into_owned();
                let length = head.lines().find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:").map(|value| value.trim().parse::<usize>().unwrap()));
                break (head, length.unwrap_or(0));
            }
        };
        let body_at = head.len() + 4;
        while bytes.len() < body_at + length {
            let read = stream.read(&mut buffer)?;
            if read == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            bytes.extend_from_slice(&buffer[..read]);
        }
        let mut lines = head.lines();
        let mut first = lines.next().unwrap_or("").split(' ');
        let header = |name: &str| {
            head.lines().find_map(|line| line.split_once(':').filter(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.trim().to_string())).unwrap_or_default()
        };
        Ok(Request {
            method: first.next().unwrap_or("").to_string(),
            path: first.next().unwrap_or("").to_string(),
            authorization: header("authorization"),
            body: String::from_utf8_lossy(&bytes[body_at..body_at + length]).into_owned(),
        })
    }

    pub fn requests(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }

    /// Waits until the requests received satisfy the test, and returns them; fails after half a minute.
    pub fn wait_for(&self, what: &str, satisfied: impl Fn(&[Request]) -> bool) -> Vec<Request> {
        let started = Instant::now();
        loop {
            let requests = self.requests();
            if satisfied(&requests) {
                return requests;
            }
            assert!(started.elapsed() < Duration::from_secs(30), "the server did not see {what}: {requests:?}");
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for Stub {
    fn drop(&mut self) {
        self.closing.store(true, Ordering::SeqCst);
        if let Some(serving) = self.serving.take() {
            let _ = serving.join();
        }
    }
}
