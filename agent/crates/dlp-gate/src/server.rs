//! The exchange with the browser extension over the loopback address: one request per connection, answered and
//! closed. Everything a browser can send is bounded before it is read — the head, the body by its declared
//! length, the time a connection may take — and a request that is not from an extension is refused by its head
//! alone, its body never read.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use dlp_core::stop::StopToken;
use dlp_core::{json, AGENT_VERSION};
use dlp_media::rules::lower;
use serde_json::{json, Value};

use crate::decide::{Letter, Upload};
use crate::text::{clean, kept_extension, page_address, unescape};
use crate::{BrowserGate, MAX_APPROVAL_BODY, MAX_BODY, MAX_LETTER_BODY, MAX_VISIT_BODY};

/// The longest head of a request that is read.
const MAX_HEAD: usize = 32 * 1024;
/// How long one connection may take, from its first byte to the answer.
const CONNECTION_LIMIT: Duration = Duration::from_secs(60);
/// How many connections are served at once; a browser opens a handful.
const MAX_CONNECTIONS: usize = 64;
/// How many recipients of a letter are judged and reported.
const MAX_RECIPIENTS: usize = 1000;
/// How often a wait looks whether the agent is stopping.
const PATIENCE: Duration = Duration::from_millis(500);
/// How much of a body is read at once.
const PIECE: usize = 256 * 1024;
/// How long, and how much, of what a browser still sends after the answer is read and dropped.
const LINGER: Duration = Duration::from_millis(500);
const LINGER_BYTES: usize = 256 * 1024;

/// The inspections that may run at the same moment: reading documents is heavy, the person's work comes first.
pub(crate) struct Slots {
    free: Mutex<usize>,
    released: Condvar,
}

pub(crate) struct Slot<'a>(&'a Slots);

impl Slots {
    pub(crate) fn new(count: usize) -> Slots {
        Slots { free: Mutex::new(count), released: Condvar::new() }
    }

    /// Waits for a free slot; `None` when the connection ran out of time or the agent is stopping.
    fn take(&self, deadline: Instant, stop: &StopToken) -> Option<Slot<'_>> {
        let mut free = self.free.lock().unwrap_or_else(|e| e.into_inner());
        while *free == 0 {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || stop.stopped() {
                return None;
            }
            free = self.released.wait_timeout(free, left.min(PATIENCE)).unwrap_or_else(|e| e.into_inner()).0;
        }
        *free -= 1;
        Some(Slot(self))
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        *self.0.free.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        self.0.released.notify_one();
    }
}

/// The head of a request: its first line and its headers, and what of the body came with them.
struct Head {
    method: String,
    path: String,
    /// By name in lower case; of two headers with one name the later counts.
    headers: HashMap<String, String>,
    leftover: Vec<u8>,
}

impl Head {
    fn parse(head: &[u8], leftover: &[u8]) -> Option<Head> {
        // Headers are ASCII; anything else in them is not a letter the gate needs to tell apart.
        let text: String = head.iter().map(|byte| if byte.is_ascii() { char::from(*byte) } else { '?' }).collect();
        let mut lines = text.split("\r\n");
        let mut request = lines.next()?.split(' ');
        let (method, path) = (request.next()?, request.next()?);
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':').filter(|(name, _)| !name.is_empty()) {
                headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
            }
        }
        Some(Head { method: method.to_string(), path: path.to_string(), headers, leftover: leftover.to_vec() })
    }

    fn header(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", String::as_str)
    }

    /// The declared length of the body, when it is declared and within what the gate takes.
    fn body_length(&self, most: u64) -> Option<u64> {
        self.header("content-length").parse::<u64>().ok().filter(|length| *length <= most)
    }
}

struct Connection<'a> {
    stream: TcpStream,
    deadline: Instant,
    stop: &'a StopToken,
}

impl Connection<'_> {
    /// Reads what the browser has sent; gives up when the connection ran out of time or the agent is stopping.
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            let left = self.deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || self.stop.stopped() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            self.stream.set_read_timeout(Some(left.min(PATIENCE)))?;
            match self.stream.read(buffer) {
                Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => continue,
                read => return read,
            }
        }
    }

    /// `None`: the browser went away, or what it sent is not the head of a request.
    fn read_head(&mut self) -> io::Result<Option<Head>> {
        let mut buffer = vec![0u8; MAX_HEAD];
        let mut filled = 0;
        while filled < buffer.len() {
            let read = self.read(&mut buffer[filled..])?;
            if read == 0 {
                return Ok(None);
            }
            // The end of the head may lie across two reads: look from three bytes before the new ones.
            let from = filled.saturating_sub(3);
            filled += read;
            if let Some(end) = buffer[from..filled].windows(4).position(|window| window == b"\r\n\r\n").map(|at| from + at) {
                return Ok(Head::parse(&buffer[..end], &buffer[end + 4..filled]));
            }
        }
        Ok(None)
    }

    /// The body of the declared length, in memory; `None` when the browser went away before it was whole. Room
    /// is taken as the bytes come, not by the length a request merely declares.
    fn read_body(&mut self, head: &Head, length: usize) -> io::Result<Option<Vec<u8>>> {
        let mut body = head.leftover[..head.leftover.len().min(length)].to_vec();
        let mut piece = vec![0u8; PIECE.min(length)];
        while body.len() < length {
            let most = piece.len().min(length - body.len());
            let read = self.read(&mut piece[..most])?;
            if read == 0 {
                return Ok(None);
            }
            body.extend_from_slice(&piece[..read]);
        }
        Ok(Some(body))
    }

    fn reply(&mut self, status: u16, body: &Value) -> io::Result<()> {
        let body = serde_json::to_vec(body).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let reason = match status {
            200 => "OK",
            400 => "Bad Request",
            403 => "Forbidden",
            404 => "Not Found",
            413 => "Payload Too Large",
            _ => "Error",
        };
        let mut answer = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        answer.extend_from_slice(&body);
        let left = self.deadline.saturating_duration_since(Instant::now());
        // The answer is short; a browser that does not take it within a moment is gone.
        self.stream.set_write_timeout(Some(left.max(Duration::from_secs(1))))?;
        self.stream.write_all(&answer)?;
        self.stream.flush()?;
        self.linger();
        Ok(())
    }

    /// Lets the answer reach a browser that is still sending. A connection closed over bytes nobody read is
    /// reset, and a reset can take the answer away with it: a request refused by its head alone has a body on its
    /// way. So the sending side is closed first, and what still comes is read and dropped — briefly and boundedly.
    fn linger(&mut self) {
        if self.stream.shutdown(Shutdown::Write).is_err() {
            return;
        }
        let until = Instant::now() + LINGER;
        let mut dropped = 0;
        let mut sink = [0u8; 16 * 1024];
        while dropped < LINGER_BYTES && !self.stop.stopped() {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() || self.stream.set_read_timeout(Some(left)).is_err() {
                return;
            }
            match self.stream.read(&mut sink) {
                Ok(read) if read > 0 => dropped += read,
                _ => return,
            }
        }
    }
}

/// The file kept for an inspection. It is removed when the inspection is over and, whatever happens to the
/// connection meanwhile, when this goes out of scope: nothing a browser sent stays on the disk.
#[derive(Default)]
struct Kept(Option<PathBuf>);

impl Kept {
    fn remove(&mut self) {
        if let Some(file) = self.0.take() {
            if let Err(error) = dlp_core::fsx::remove(&file) {
                log::warn!("A file from a browser was not removed after its inspection ({})", error.kind());
            }
        }
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        self.remove();
    }
}

/// Counts the connections being served, so that their number stays bounded however many are opened.
struct Served<'a>(&'a AtomicUsize);

impl Drop for Served<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl BrowserGate {
    /// Serves the extension until the agent stops. Run on a thread of its own; every connection is served on a
    /// thread of its own, and all of them have ended when this returns.
    pub fn run(&self, stop: &StopToken) {
        let serving = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            // Waiting for a connection cannot be interrupted, so the stop itself makes one.
            scope.spawn(|| {
                while !stop.wait(Duration::from_secs(60 * 60)) {}
                let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
            });
            let mut failing = false;
            loop {
                let accepted = self.listener.accept();
                if stop.stopped() {
                    break;
                }
                let stream = match accepted {
                    Ok((stream, _)) => stream,
                    Err(error) => {
                        // A connection that was reset before it was taken is nothing; a failure that lasts must
                        // neither spin nor fill the journal.
                        if !failing {
                            log::warn!("The browser gate could not take a connection ({})", error.kind());
                        }
                        failing = true;
                        stop.wait(Duration::from_millis(100));
                        continue;
                    }
                };
                failing = false;
                if serving.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                    serving.fetch_sub(1, Ordering::SeqCst);
                    continue; // closed unanswered: the extension asks again
                }
                let served = Served(&serving);
                let spawned = std::thread::Builder::new().name("dlp-gate".into()).spawn_scoped(scope, move || {
                    let _served = served;
                    // A fault while one request is served (in the analysis of content, in a hook) ends that
                    // request, not the gate.
                    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.serve(stream, stop))).is_err() {
                        log::warn!("A request of the browser extension was not served: an unexpected fault");
                    }
                });
                if let Err(error) = spawned {
                    log::warn!("The browser gate could not serve a connection ({})", error.kind());
                }
            }
        });
    }

    fn serve(&self, stream: TcpStream, stop: &StopToken) {
        let mut connection = Connection { stream, deadline: Instant::now() + CONNECTION_LIMIT, stop };
        let mut kept = Kept::default();
        // A browser that went away, a body that is not what it was declared to be, a disk that refuses: the
        // connection is closed unanswered and the extension, as with no agent at all, lets the person go on.
        let _ = self.exchange(&mut connection, &mut kept);
    }

    fn exchange(&self, connection: &mut Connection, kept: &mut Kept) -> io::Result<()> {
        let Some(head) = connection.read_head()? else { return Ok(()) };
        // A web page cannot give itself the Origin of an extension; anybody else is refused by the head alone. An
        // installation that names the extension of the university refuses the other extensions of the browser too.
        let origin = head.header("origin");
        let Some(extension) = origin.strip_prefix("chrome-extension://").or_else(|| origin.strip_prefix("moz-extension://")) else {
            return connection.reply(403, &json!({"error": "extension_only"}));
        };
        let extension = extension.split('/').next().unwrap_or_default().to_ascii_lowercase();
        if !self.extensions.is_empty() && !self.extensions.contains(&extension) {
            return connection.reply(403, &json!({"error": "extension_only"}));
        }
        match (head.method.as_str(), head.path.as_str()) {
            ("POST", "/v1/hello") => {
                self.greeted(&connection.stream, head.header("x-dlp-extension-version"));
                connection.reply(
                    200,
                    &json!({"agent": AGENT_VERSION, "inspect": self.decider.watching(), "max_bytes": MAX_BODY - 1024 * 1024, "letters": true, "approvals": true}),
                )
            }
            ("POST", "/v1/message") => self.serve_letter(connection, &head),
            ("POST", "/v1/visit") => self.serve_visit(connection, &head),
            ("POST", "/v1/inspect") => self.serve_file(connection, &head, kept),
            ("POST", "/v1/approval") => self.serve_approval(connection, &head),
            _ => connection.reply(404, &json!({"error": "not_found"})),
        }
    }

    /// A file on its way to a site: kept in a temporary file for the time of the inspection, never longer.
    fn serve_file(&self, connection: &mut Connection, head: &Head, kept: &mut Kept) -> io::Result<()> {
        let Some(length) = head.body_length(MAX_BODY) else {
            return connection.reply(413, &json!({"error": "too_large"}));
        };
        let mut filename = clean(&unescape(head.header("x-dlp-name")), 260);
        if filename.is_empty() {
            filename = "file".to_string();
        }
        let site = lower(&clean(head.header("x-dlp-site"), 255));
        // picker, drop, paste: how the page received the file; upload: the file reached the upload of web mail
        // some other way; inline, forward, attachment: a picture in a letter, an attachment of a letter it
        // forwards, an attachment the letter carries from earlier.
        let how = match head.header("x-dlp-how") {
            how @ ("drop" | "paste" | "upload" | "inline" | "forward" | "attachment") => how,
            _ => "picker",
        };
        let size = head.header("x-dlp-size").parse::<u64>().ok().filter(|whole| *whole >= length).unwrap_or(length);
        let truncated = head.header("x-dlp-truncated") == "1";

        let folder = self.root.join("browser");
        fs::create_dir_all(&folder)?;
        let temporary = folder.join(format!("{}{}", uuid::Uuid::new_v4().simple(), kept_extension(&filename)));
        let mut file = File::options().write(true).create_new(true).open(&temporary)?;
        kept.0 = Some(temporary.clone());
        let came = (head.leftover.len() as u64).min(length) as usize;
        file.write_all(&head.leftover[..came])?;
        let mut left = length - came as u64;
        let mut buffer = vec![0u8; PIECE];
        while left > 0 {
            let most = (buffer.len() as u64).min(left) as usize;
            let read = connection.read(&mut buffer[..most])?;
            if read == 0 {
                return Ok(()); // the browser went away mid-file
            }
            file.write_all(&buffer[..read])?;
            left -= read as u64;
        }
        drop(file);

        let answer = {
            let Some(_slot) = self.slots.take(connection.deadline, connection.stop) else { return Ok(()) };
            self.decide_file(&Upload { file: &temporary, filename: &filename, site: &site, how, size, truncated, application: None }, connection.stop)
        };
        // Special control: a copy of the file for an order in force, taken while the file is still kept.
        if let Some(shadow) = &self.shadow {
            shadow(&temporary, &filename, &site, truncated);
        }
        // The inspection is over: the bytes are gone before the extension has its answer.
        kept.remove();
        self.remember(&answer);
        connection.reply(200, &answer.to_json())
    }

    /// PL-04: the person asks the officer for what a rule held, from the window that told of it: the number of the
    /// refusal and a few words why. Only what this gate held under that number a moment ago can be asked for.
    fn serve_approval(&self, connection: &mut Connection, head: &Head) -> io::Result<()> {
        let Some(length) = head.body_length(MAX_APPROVAL_BODY) else {
            return connection.reply(413, &json!({"error": "too_large"}));
        };
        let Some(body) = connection.read_body(head, length as usize)? else { return Ok(()) };
        let request: Value = serde_json::from_slice(&body).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let requested = self.request_approval(&clean(json::text(&request, "reference"), 40), json::text(&request, "justification"));
        connection.reply(200, &json!({"requested": requested}))
    }

    /// A letter from web mail: JSON with the subject, the texts, the recipients and the site. Kept in memory only.
    fn serve_letter(&self, connection: &mut Connection, head: &Head) -> io::Result<()> {
        let Some(length) = head.body_length(MAX_LETTER_BODY) else {
            return connection.reply(413, &json!({"error": "too_large"}));
        };
        let Some(body) = connection.read_body(head, length as usize)? else { return Ok(()) };
        let letter: Value = serde_json::from_slice(&body).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if !letter.is_object() {
            return connection.reply(400, &json!({"error": "not_a_letter"}));
        }
        let mut all: Vec<String> = Vec::new();
        let mut seen = HashSet::new();
        for recipient in json::strings(&letter, "recipients") {
            let address = lower(&clean(recipient, 320));
            if !address.is_empty() && seen.insert(address.clone()) {
                all.push(address);
            }
        }
        // The extension says it had to drop recipients; the gate also treats its own cap as a drop. A letter whose
        // list was cut is never spared by a recipient exception — a dropped address could be an outside one.
        let truncated = json::flag(&letter, "recipients_truncated") || all.len() > MAX_RECIPIENTS;
        all.truncate(MAX_RECIPIENTS);
        let site = lower(&clean(json::text(&letter, "site"), 255));
        let answer = {
            let Some(_slot) = self.slots.take(connection.deadline, connection.stop) else { return Ok(()) };
            self.decide_letter(&Letter {
                subject: json::text(&letter, "subject"),
                text: json::text(&letter, "text"),
                html_text: json::text(&letter, "html_text"),
                quoted_text: json::text(&letter, "quoted_text"),
                recipients: &all,
                site: &site,
                recipients_truncated: truncated,
                how: match json::text(&letter, "kind") {
                    "paste" => "paste",
                    "message" => "message",
                    _ => "send",
                },
                application: None,
            })
        };
        self.remember(&answer);
        connection.reply(200, &answer.to_json())
    }

    /// The address of a page the person opened (WT-04). Read only to hand it to special control; the gate keeps
    /// nothing, and without an order in force the address goes nowhere.
    fn serve_visit(&self, connection: &mut Connection, head: &Head) -> io::Result<()> {
        let Some(length) = head.body_length(MAX_VISIT_BODY) else {
            return connection.reply(413, &json!({"error": "too_large"}));
        };
        let Some(body) = connection.read_body(head, length as usize)? else { return Ok(()) };
        let visit: Value = serde_json::from_slice(&body).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let Some(address) = page_address(json::text(&visit, "url")) else {
            return connection.reply(200, &json!({"ok": true}));
        };
        // «active»: a tab or a window came to the front (WT-06); otherwise a page was opened (WT-04).
        let told = if visit.get("active").and_then(Value::as_bool) == Some(true) { &self.active } else { &self.visit };
        if let Some(told) = told {
            told(&clean(&address, 300), &clean(json::text(&visit, "title"), 200));
        }
        connection.reply(200, &json!({"ok": true}))
    }
}
