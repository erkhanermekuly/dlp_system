//! Runs the tasks of the search when they are due and reports the runs to the server.

use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use dlp_core::clock;
use dlp_core::http::Client;
use dlp_core::stop::StopToken;
use dlp_core::Emit;
use serde_json::{json, Value};

use crate::scanner::{DiscoveryScanner, Finding, Progress, State};
use crate::task::{due, local, TaskInfo};

/// Findings wait for a batch of this size while the scan goes on…
const BATCH_WORTH_SENDING: usize = 50;
/// …and travel at most so many at a time (the server takes up to 500)…
const BATCH_LIMIT: usize = 200;
/// …in at most so many bytes: well below the 2 MiB the server reads of a request (long paths, many readers).
const BATCH_BYTES: usize = 1 << 20;
/// How many times the last findings of a run are offered to the server.
const DELIVERY_ATTEMPTS: usize = 3;
/// How soon a scan that has ended lets go of the watch for the stop of the agent.
const STOP_WATCH: Duration = Duration::from_millis(100);

/// The rhythm of the runner.
struct Pace {
    /// How often the tasks are looked at for one that is due.
    tick: Duration,
    /// How often the findings gathered so far are sent while a scan goes on.
    flush: Duration,
    /// The pause before the last findings are offered to the server again.
    retry: Duration,
}

struct Shared {
    tasks: Arc<Vec<TaskInfo>>,
    /// The task of the run in progress and the signal that stops its scan.
    current: Option<(String, StopToken)>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Runs the tasks of the search for data at rest when they are due, one at a time, and reports to the server:
/// the start of a run, its findings in batches, its end. A task withdrawn by the server stops the run in progress.
pub struct DiscoveryRunner {
    scanner: DiscoveryScanner,
    client: Arc<Client>,
    emit: Emit,
    pace: Pace,
    shared: Mutex<Shared>,
}

impl DiscoveryRunner {
    pub fn new(scanner: DiscoveryScanner, client: Arc<Client>, emit: Emit) -> DiscoveryRunner {
        DiscoveryRunner {
            scanner,
            client,
            emit,
            pace: Pace { tick: Duration::from_secs(20), flush: Duration::from_secs(10), retry: Duration::from_secs(5) },
            shared: Mutex::new(Shared { tasks: Arc::new(Vec::new()), current: None }),
        }
    }

    /// The tasks the server gave with the policies; a run of a task no longer given is stopped.
    pub fn update(&self, next: Vec<TaskInfo>) {
        let mut shared = lock(&self.shared);
        if let Some((running, cancel)) = &shared.current {
            if next.iter().find(|task| &task.id == running).is_none_or(|task| task.idle_minutes < 0) {
                cancel.stop();
            }
        }
        shared.tasks = Arc::new(next);
    }

    /// Looks for a due task every twenty seconds and runs it; returns when the agent stops. Meant for a thread
    /// of its own.
    pub fn run(&self, stop: &StopToken) {
        while !stop.wait(self.pace.tick) {
            let tasks = lock(&self.shared).tasks.clone();
            let now = local(clock::now());
            let mut first_due = None;
            for task in tasks.iter() {
                match self.scanner.last_start(&task.id) {
                    Ok(last_start) if due(task, now, last_start) => {
                        first_due = Some(task);
                        break;
                    }
                    Ok(_) => {}
                    // The index is busy or cannot be read now: looked at again at the next tick.
                    Err(_) => break,
                }
            }
            if let Some(task) = first_due {
                self.run_task(task, stop);
            }
        }
    }

    /// Sends the findings gathered: all of them, or only once there are enough for a batch. False when the
    /// server did not take them; they stay to be offered again.
    fn flush(&self, run_id: &str, pending: &Mutex<Vec<Finding>>, all: bool) -> bool {
        loop {
            let batch: Vec<Finding> = {
                let pending = lock(pending);
                if pending.is_empty() || (!all && pending.len() < BATCH_WORTH_SENDING) {
                    return true;
                }
                within_bytes(&pending[..pending.len().min(BATCH_LIMIT)], BATCH_BYTES).to_vec()
            };
            let left = self.send(run_id, &batch);
            // The scan only adds at the end: what was sent is still at the front.
            lock(pending).drain(..left);
            if left < batch.len() {
                return false;
            }
        }
    }

    /// Sends findings and tells how many of the first of them left. A batch larger than the server reads (413) is
    /// halved; a single finding it still refuses as too large is given up with a line in the journal, so that it does
    /// not hold back every finding after it.
    fn send(&self, run_id: &str, findings: &[Finding]) -> usize {
        match self.client.post_json(&format!("api/v1/agents/discovery/runs/{run_id}/findings"), &json!({ "findings": findings })) {
            Ok(reply) if reply.ok() => findings.len(),
            Ok(reply) if reply.status == 413 && findings.len() > 1 => {
                let half = findings.len() / 2;
                let first = self.send(run_id, &findings[..half]);
                if first < half {
                    first
                } else {
                    half + self.send(run_id, &findings[half..])
                }
            }
            Ok(reply) if reply.status == 413 => {
                log::warn!("A finding of the search is larger than the server takes ({} bytes); it was left out", encoded_size(&findings[0]));
                1
            }
            _ => 0,
        }
    }

    fn run_task(&self, task: &TaskInfo, stop: &StopToken) {
        let Ok(reply) = self.client.post_json("api/v1/agents/discovery/runs", &json!({ "task_id": task.id })) else {
            return; // no server now: tried again soon
        };
        if reply.status == 404 || reply.status == 409 {
            // The task is not for this computer (any more): wait for its next slot. If even that cannot be
            // remembered, the server is asked again at the next tick.
            let _ = self.scanner.started(&task.id, clock::now());
            return;
        }
        let answer = if reply.ok() { reply.json().ok() } else { None };
        let Some(run_id) = answer.as_ref().and_then(|answer| answer.get("run_id")).and_then(Value::as_str).filter(|id| !id.is_empty()).map(str::to_string) else {
            return; // refused for another reason, or not an answer of the server at all: tried again soon
        };

        let pending = Mutex::new(Vec::new());
        let cancel = StopToken::new();
        lock(&self.shared).current = Some((task.id.clone(), cancel.clone()));
        let scanned = thread::scope(|scope| {
            // Findings leave in batches while the scan goes on.
            scope.spawn(|| {
                while !cancel.wait(self.pace.flush) {
                    self.flush(&run_id, &pending, false);
                }
            });
            // The stop of the agent ends the scan at once, the way the withdrawal of its task does.
            scope.spawn(|| {
                while !cancel.stopped() {
                    if stop.wait(STOP_WATCH) {
                        cancel.stop();
                    }
                }
            });
            let scanned = self.scanner.scan_in_background(task, &|finding| lock(&pending).push(finding), &cancel);
            lock(&self.shared).current = None;
            cancel.stop();
            scanned
        });
        let progress = scanned.unwrap_or_else(|error| Progress { scanned: 0, bytes: 0, paused_seconds: 0, state: State::Failed, note: error.note() });

        let mut delivered = self.flush(&run_id, &pending, true);
        for _ in 1..DELIVERY_ATTEMPTS {
            if delivered {
                break;
            }
            // An agent that stops does not linger: its attempts follow each other at once.
            stop.wait(self.pace.retry);
            delivered = self.flush(&run_id, &pending, true);
        }
        let (state, note) = if delivered { (progress.state.as_str(), progress.note.as_str()) } else { (State::Failed.as_str(), "findings_not_delivered") };
        log::info!(
            "Search for data at rest: task {} {state}, {} files, {} bytes read, {} s waiting for the person{}{note}",
            task.id,
            progress.scanned,
            progress.bytes,
            progress.paused_seconds,
            if note.is_empty() { "" } else { ", " },
        );
        let finish = json!({ "state": state, "files_scanned": progress.scanned, "bytes_scanned": progress.bytes, "paused_seconds": progress.paused_seconds, "note": note });
        if self.client.post_json(&format!("api/v1/agents/discovery/runs/{run_id}/finish"), &finish).is_err() {
            (self.emit)("agent.discovery_unreported", json!({ "task_id": task.id, "run_id": run_id, "state": state }), None);
        }
    }
}

/// The size of a finding in a batch, in bytes.
fn encoded_size(finding: &Finding) -> usize {
    serde_json::to_vec(finding).map_or(0, |bytes| bytes.len())
}

/// The first findings whose batch stays within `limit` bytes; at least one.
fn within_bytes(findings: &[Finding], limit: usize) -> &[Finding] {
    let mut size = r#"{"findings":[]}"#.len();
    let mut count = 0;
    for finding in findings {
        size += encoded_size(finding) + 1;
        if count > 0 && size > limit {
            break;
        }
        count += 1;
    }
    &findings[..count]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{FakeAnalysis, Request, Scratch, Stub, IIN};
    use dlp_core::http::NoIdentity;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    type Events = Arc<Mutex<Vec<(String, Value, Option<i32>)>>>;

    /// A server that takes everything: starts the run «r1», counts the findings, closes the run.
    fn willing(request: &Request) -> Option<(u16, Value)> {
        Some(if request.posts("/runs") {
            (201, json!({"run_id": "r1"}))
        } else if request.posts("/findings") {
            (200, json!({"files_found": request.json()["findings"].as_array().unwrap().len()}))
        } else {
            (200, json!({"state": request.json()["state"]}))
        })
    }

    fn ended(requests: &[Request]) -> bool {
        requests.iter().any(|request| request.posts("/finish"))
    }

    /// A task for once over a folder with a Word file and a ZIP with IINs and a text without one.
    fn documents(scratch: &Scratch) -> TaskInfo {
        scratch.write("место/Документы/заявление.docx", &format!("Заявление. ИИН {IIN}."));
        scratch.write("место/Документы/readme.txt", "Расписание занятий на весенний семестр.");
        scratch.write("место/Документы/Архив/старое.zip", &format!("Иванов, ИИН {IIN}; Петров, ИИН {IIN}"));
        TaskInfo { id: "t1".into(), name: "Проверка".into(), paths: vec![scratch.path("место").to_string_lossy().into_owned()], schedule: "once".into(), ..TaskInfo::default() }
    }

    fn bytes_of_documents(scratch: &Scratch) -> u64 {
        ["заявление.docx", "readme.txt", "Архив/старое.zip"].iter().map(|name| scratch.size(&format!("место/Документы/{name}"))).sum()
    }

    fn scanner(scratch: &Scratch) -> DiscoveryScanner {
        DiscoveryScanner::new(scratch.folder("agent"), Arc::new(FakeAnalysis::default())).with_user_idle(|| None)
    }

    /// A runner in a hurry: it looks for due tasks, sends batches and retries every few milliseconds.
    fn runner(stub: &Stub, scanner: DiscoveryScanner) -> (DiscoveryRunner, Events) {
        let client = Client::new(&stub.address, Duration::from_secs(10), Arc::new(NoIdentity)).unwrap();
        client.set_token(Some("agent-token".into()));
        let events = Events::default();
        let journal = events.clone();
        let emit: Emit = Arc::new(move |kind: &str, details: Value, priority: Option<i32>| journal.lock().unwrap().push((kind.to_string(), details, priority)));
        let mut runner = DiscoveryRunner::new(scanner, Arc::new(client), emit);
        runner.pace = Pace { tick: Duration::from_millis(10), flush: Duration::from_millis(10), retry: Duration::from_millis(10) };
        (runner, events)
    }

    /// Runs the runner on a thread of its own, as the agent does, while the test watches the server; the agent
    /// stops when the test has seen enough.
    fn running<T>(runner: &DiscoveryRunner, watch: impl FnOnce(&StopToken) -> T) -> T {
        let stop = StopToken::new();
        thread::scope(|scope| {
            let looping = scope.spawn(|| runner.run(&stop));
            let seen = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| watch(&stop)));
            stop.stop();
            looping.join().unwrap();
            seen.unwrap_or_else(|failure| std::panic::resume_unwind(failure))
        })
    }

    #[test]
    fn a_due_task_is_run_and_reported_in_the_shapes_the_server_expects() {
        let scratch = Scratch::new("runner");
        let task = documents(&scratch);
        let stub = Stub::start(willing);
        let (runner, events) = runner(&stub, scanner(&scratch));
        runner.update(vec![task]);
        let requests = running(&runner, |_| {
            let requests = stub.wait_for("the end of the run", ended);
            // A task for once does not run a second time.
            thread::sleep(Duration::from_millis(150));
            assert_eq!(stub.requests().len(), requests.len());
            requests
        });

        assert!(requests.iter().all(|request| request.method == "POST" && request.authorization == "Bearer agent-token"), "{requests:?}");
        assert_eq!(requests[0].path, "/api/v1/agents/discovery/runs");
        assert_eq!(requests[0].body, r#"{"task_id":"t1"}"#);
        let last = requests.last().unwrap();
        assert_eq!(last.path, "/api/v1/agents/discovery/runs/r1/finish");
        assert_eq!(last.body, format!(r#"{{"state":"done","files_scanned":3,"bytes_scanned":{},"paused_seconds":0,"note":""}}"#, bytes_of_documents(&scratch)));

        let batches = &requests[1..requests.len() - 1];
        assert!(!batches.is_empty() && batches.iter().all(|request| request.path == "/api/v1/agents/discovery/runs/r1/findings"), "{requests:?}");
        let findings: Vec<Value> = batches.iter().flat_map(|request| request.json()["findings"].as_array().unwrap().clone()).collect();
        assert_eq!(findings.len(), 2);
        let zip = findings.iter().find(|finding| finding["path"].as_str().unwrap().ends_with("старое.zip")).unwrap();
        let fields: Vec<&str> = zip.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(fields, ["path", "size", "modified_at", "owner", "readers", "open_to_all", "format", "classifications", "key_containers"]);
        assert_eq!(zip["path"], json!(scratch.path("место/Документы/Архив/старое.zip").to_string_lossy()));
        assert_eq!(zip["size"], json!(scratch.size("место/Документы/Архив/старое.zip")));
        assert!(clock::parse(zip["modified_at"].as_str().unwrap()).is_some() && zip["modified_at"].as_str().unwrap().ends_with('Z'));
        assert!(zip["owner"].is_string() && zip["readers"].as_array().unwrap().iter().all(Value::is_string) && zip["open_to_all"].is_boolean());
        assert_eq!(zip["format"], json!("zip"));
        assert_eq!(zip["classifications"], json!([{"id": "kz_iin", "count": 2}]));
        assert_eq!(zip["key_containers"], json!([]));
        assert!(events.lock().unwrap().is_empty());
    }

    #[test]
    fn a_task_the_server_does_not_give_this_computer_waits_for_its_next_slot() {
        let scratch = Scratch::new("refused");
        let task = documents(&scratch);
        let stub = Stub::start(|_| Some((409, json!({"detail": "Задание не действует для этого компьютера"}))));
        let (runner, _) = runner(&stub, scanner(&scratch));
        runner.update(vec![task]);
        running(&runner, |_| {
            stub.wait_for("the start of a run", |requests| !requests.is_empty());
            thread::sleep(Duration::from_millis(150));
        });
        // Asked once, not at every tick; and nothing was scanned.
        assert_eq!(stub.requests().len(), 1);
        assert!(runner.scanner.last_start("t1").unwrap().is_some());
        assert!(scratch.index_paths("agent", "t1").is_empty());
    }

    #[test]
    fn a_server_that_cannot_start_the_run_now_is_asked_again_and_nothing_is_scanned_meanwhile() {
        let scratch = Scratch::new("later");
        let task = documents(&scratch);
        // A gateway in front of the server answers for it, then the connection is cut without an answer.
        let seen = Arc::new(AtomicBool::new(false));
        let first = seen.clone();
        let stub = Stub::start(move |_| if first.swap(true, Ordering::SeqCst) { None } else { Some((502, json!({"detail": "Bad gateway"}))) });
        let (runner, _) = runner(&stub, scanner(&scratch));
        runner.update(vec![task]);
        running(&runner, |_| {
            stub.wait_for("more attempts to start the run", |requests| requests.len() >= 3);
        });
        assert!(stub.requests().iter().all(|request| request.path == "/api/v1/agents/discovery/runs"));
        assert_eq!(runner.scanner.last_start("t1").unwrap(), None);
    }

    #[test]
    fn a_run_stops_when_its_task_is_withdrawn() {
        let scratch = Scratch::new("withdrawn-run");
        let task = TaskInfo { idle_minutes: 5, ..documents(&scratch) };
        let stub = Stub::start(willing);
        // The person works: the scan waits, ten minutes at a time.
        let (runner, _) = runner(&stub, scanner(&scratch).with_user_idle(|| Some(Duration::ZERO)).with_pause_step(Duration::from_secs(600)));
        runner.update(vec![task.clone()]);
        let requests = running(&runner, |_| {
            stub.wait_for("the start of the run", |requests| !requests.is_empty());
            // The task is still given: the run goes on.
            runner.update(vec![task.clone()]);
            thread::sleep(Duration::from_millis(100));
            assert_eq!(stub.requests().len(), 1);
            // The server gives another task (not due by itself), not this one.
            runner.update(vec![TaskInfo { id: "t2".into(), ..TaskInfo::default() }]);
            let requests = stub.wait_for("the end of the run", ended);
            assert!(lock(&runner.shared).current.is_none());
            requests
        });
        assert_eq!(requests.len(), 2, "{requests:?}");
        assert_eq!(requests[1].path, "/api/v1/agents/discovery/runs/r1/finish");
        assert_eq!(requests[1].body, r#"{"state":"stopped","files_scanned":0,"bytes_scanned":0,"paused_seconds":0,"note":""}"#);
    }

    #[test]
    fn the_stop_of_the_agent_ends_the_run_and_the_run_is_closed_on_the_server() {
        let scratch = Scratch::new("agent-stop");
        let task = TaskInfo { idle_minutes: 5, ..documents(&scratch) };
        let stub = Stub::start(willing);
        let (runner, _) = runner(&stub, scanner(&scratch).with_user_idle(|| Some(Duration::ZERO)).with_pause_step(Duration::from_secs(600)));
        runner.update(vec![task]);
        let started = Instant::now();
        running(&runner, |stop| {
            stub.wait_for("the start of the run", |requests| !requests.is_empty());
            stop.stop();
        });
        // `running` has waited for the runner to return: by then the run was reported, long before the scan
        // would have looked again whether the person still works.
        assert!(started.elapsed() < Duration::from_secs(120));
        let requests = stub.requests();
        assert_eq!(requests.len(), 2, "{requests:?}");
        assert_eq!(requests[1].path, "/api/v1/agents/discovery/runs/r1/finish");
        assert_eq!(requests[1].json()["state"], json!("stopped"));
    }

    #[test]
    fn findings_the_server_does_not_take_fail_the_run() {
        let scratch = Scratch::new("undelivered");
        let task = documents(&scratch);
        let stub = Stub::start(|request| if request.posts("/findings") { Some((500, json!({"detail": "Internal error"}))) } else { willing(request) });
        let (mut runner, _) = runner(&stub, scanner(&scratch));
        // No batches on the way: only the delivery at the end of the run is counted.
        runner.pace.flush = Duration::from_secs(600);
        runner.update(vec![task]);
        let requests = running(&runner, |_| stub.wait_for("the end of the run", ended));
        assert_eq!(requests.iter().filter(|request| request.posts("/findings")).count(), DELIVERY_ATTEMPTS);
        assert_eq!(
            requests.last().unwrap().body,
            format!(r#"{{"state":"failed","files_scanned":3,"bytes_scanned":{},"paused_seconds":0,"note":"findings_not_delivered"}}"#, bytes_of_documents(&scratch))
        );
    }

    #[test]
    fn a_scan_that_could_not_go_on_is_reported_as_failed_with_the_kind_of_the_failure() {
        let scratch = Scratch::new("failed-run");
        let task = documents(&scratch);
        let stub = Stub::start(willing);
        let broken = Arc::new(FakeAnalysis { broken: true, ..FakeAnalysis::default() });
        let (runner, _) = runner(&stub, DiscoveryScanner::new(scratch.folder("agent"), broken).with_user_idle(|| None));
        runner.update(vec![task]);
        let requests = running(&runner, |_| stub.wait_for("the end of the run", ended));
        assert_eq!(requests.len(), 2, "{requests:?}");
        assert_eq!(requests[1].body, r#"{"state":"failed","files_scanned":0,"bytes_scanned":0,"paused_seconds":0,"note":"content_module: NotFound"}"#);
    }

    #[test]
    fn a_run_whose_end_did_not_reach_the_server_is_told_in_an_event() {
        let scratch = Scratch::new("unreported");
        let task = documents(&scratch);
        // The server goes away before the end of the run.
        let stub = Stub::start(|request| if request.posts("/finish") { None } else { willing(request) });
        let (runner, events) = runner(&stub, scanner(&scratch));
        runner.update(vec![task]);
        running(&runner, |_| {
            let started = Instant::now();
            while events.lock().unwrap().is_empty() {
                assert!(started.elapsed() < Duration::from_secs(30), "no event");
                thread::sleep(Duration::from_millis(5));
            }
        });
        let events = events.lock().unwrap();
        assert_eq!(*events, [("agent.discovery_unreported".to_string(), json!({"task_id": "t1", "run_id": "r1", "state": "done"}), None)]);
        assert_eq!(events[0].1.to_string(), r#"{"task_id":"t1","run_id":"r1","state":"done"}"#);
    }

    #[test]
    fn findings_wait_for_a_batch_while_the_scan_goes_on_and_travel_two_hundred_at_a_time() {
        let scratch = Scratch::new("batches");
        let stub = Stub::start(willing);
        let (runner, _) = runner(&stub, scanner(&scratch));
        let finding = |n: usize| Finding { path: format!(r"C:\Users\ivanov\Documents\список-{n}.docx"), size: 2048, format: "docx".into(), ..Finding::default() };
        let pending = Mutex::new((0..49).map(finding).collect::<Vec<_>>());
        // Too few for a batch: they wait.
        assert!(runner.flush("r1", &pending, false));
        assert!(stub.requests().is_empty());
        pending.lock().unwrap().extend((49..450).map(finding));
        assert!(runner.flush("r1", &pending, false));
        let sizes = |requests: &[Request]| requests.iter().map(|request| request.json()["findings"].as_array().unwrap().len()).collect::<Vec<_>>();
        // The last fifty are a batch worth sending too.
        assert_eq!(sizes(&stub.requests()), [200, 200, 50]);
        assert!(pending.lock().unwrap().is_empty());
        pending.lock().unwrap().extend((450..460).map(finding));
        assert!(runner.flush("r1", &pending, false));
        assert_eq!(stub.requests().len(), 3);
        // At the end of a run everything goes, in the order found.
        assert!(runner.flush("r1", &pending, true));
        let requests = stub.requests();
        assert_eq!(sizes(&requests), [200, 200, 50, 10]);
        assert!(requests.iter().all(|request| request.path == "/api/v1/agents/discovery/runs/r1/findings"));
        assert_eq!(requests[0].json()["findings"][0]["path"], json!(r"C:\Users\ivanov\Documents\список-0.docx"));
        assert_eq!(requests[3].json()["findings"][9]["path"], json!(r"C:\Users\ivanov\Documents\список-459.docx"));
    }

    /// A finding whose path is about `bytes` long in a batch.
    fn long(n: usize, bytes: usize) -> Finding {
        Finding { path: format!(r"\\fs\share\{}{n}.docx", r"long-folder-name\".repeat(bytes / 18)), format: "docx".into(), ..Finding::default() }
    }

    fn paths(requests: &[Request], taken: impl Fn(&Request) -> bool) -> Vec<String> {
        requests
            .iter()
            .filter(|request| taken(request))
            .flat_map(|request| request.json()["findings"].as_array().unwrap().iter().map(|finding| finding["path"].as_str().unwrap().to_string()).collect::<Vec<_>>())
            .collect()
    }

    /// The server reads 2 MiB of a request: findings with long paths (network shares) travel in batches it takes.
    #[test]
    fn findings_with_long_paths_travel_in_batches_the_server_reads() {
        let scratch = Scratch::new("bytes");
        let stub = Stub::start(|request| if request.body.len() > 2 << 20 { Some((413, json!({"detail": "Запрос превышает 2 MiB"}))) } else { willing(request) });
        let (runner, _) = runner(&stub, scanner(&scratch));
        let findings: Vec<Finding> = (0..10).map(|n| long(n, 300_000)).collect();
        let pending = Mutex::new(findings.clone());
        assert!(runner.flush("r1", &pending, true));
        assert!(pending.lock().unwrap().is_empty());
        let requests = stub.requests();
        assert!(requests.iter().all(|request| request.body.len() <= BATCH_BYTES), "{:?}", requests.iter().map(|request| request.body.len()).collect::<Vec<_>>());
        assert_eq!(paths(&requests, |_| true), findings.iter().map(|finding| finding.path.clone()).collect::<Vec<_>>());
    }

    /// A server behind a gateway that reads less: a refused batch is halved until it is taken, and a finding that
    /// is too large alone is left out instead of holding back all the others for ever.
    #[test]
    fn a_batch_too_large_for_the_server_is_halved_and_a_finding_too_large_alone_is_left_out() {
        let scratch = Scratch::new("halved");
        let stub = Stub::start(|request| if request.body.len() > 200_000 { Some((413, json!({"detail": "Request Entity Too Large"}))) } else { willing(request) });
        let (runner, _) = runner(&stub, scanner(&scratch));
        let mut findings: Vec<Finding> = (0..15).map(|n| long(n, 20_000)).collect();
        findings.push(long(15, 300_000));
        findings.extend((16..31).map(|n| long(n, 20_000)));
        let pending = Mutex::new(findings.clone());
        assert!(runner.flush("r1", &pending, true));
        assert!(pending.lock().unwrap().is_empty());
        let taken = paths(&stub.requests(), |request| request.body.len() <= 200_000);
        let expected: Vec<String> = findings.iter().filter(|finding| !finding.path.ends_with(r"\15.docx")).map(|finding| finding.path.clone()).collect();
        assert_eq!(taken, expected, "every other finding arrives, in the order found");
    }

    #[test]
    fn findings_the_server_refused_stay_to_be_offered_again() {
        let scratch = Scratch::new("kept-batch");
        let refuse = Arc::new(AtomicBool::new(true));
        let refusing = refuse.clone();
        let stub = Stub::start(move |request| if refusing.load(Ordering::SeqCst) { Some((503, json!({"detail": "busy"}))) } else { willing(request) });
        let (runner, _) = runner(&stub, scanner(&scratch));
        let pending = Mutex::new((0..60).map(|n| Finding { path: format!(r"D:\Архив\карты-{n}.xlsx"), ..Finding::default() }).collect::<Vec<_>>());
        assert!(!runner.flush("r1", &pending, true));
        assert_eq!(pending.lock().unwrap().len(), 60);
        refuse.store(false, Ordering::SeqCst);
        assert!(runner.flush("r1", &pending, true));
        assert!(pending.lock().unwrap().is_empty());
        assert_eq!(stub.requests().len(), 2);
    }
}
