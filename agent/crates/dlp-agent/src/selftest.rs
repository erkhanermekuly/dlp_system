//! `dlp-agent --self-test`: what an administrator runs on a workstation to see that the agent can do its work
//! there — the protection of its files, the queue, the content module, the detectors, the key of the device, the
//! picture of the screen. Nothing is sent anywhere, nothing of the computer is changed, the screen is captured
//! into memory only. The logic itself is checked by the tests of the crates (`cargo test`).

use std::path::Path;

use dlp_core::content::ContentAnalysis;
use dlp_core::queue::DurableQueue;
use dlp_core::stop::StopToken;
use dlp_core::{dpapi, fsx, session, texts};
use serde_json::json;

type Check = Result<String, String>;

fn protection() -> Check {
    let secret = "проверка".as_bytes();
    let kept = dpapi::protect(secret).map_err(|error| error.to_string())?;
    if dpapi::unprotect(&kept).map_err(|error| error.to_string())? != secret {
        return Err("protected bytes did not come back".into());
    }
    Ok("files are kept under the protection of the computer".into())
}

fn queue(folder: &Path) -> Check {
    let queue = DurableQueue::open_bounded(&folder.join("queue.db"), 3).map_err(|error| error.to_string())?;
    for number in 0..5 {
        queue.try_add("file.created", json!({"n": number}), None).map_err(|error| error.to_string())?;
    }
    queue.try_add("agent.tamper.integrity", json!({}), None).map_err(|error| error.to_string())?;
    let batch = queue.read(10).map_err(|error| error.to_string())?;
    if batch.len() != 3 || batch[0].event_type != "agent.tamper.integrity" || queue.dropped() != 3 {
        return Err("the bound or the order of the queue is wrong".into());
    }
    queue.ack(batch.iter().map(|event| event.event_id.as_str())).map_err(|error| error.to_string())?;
    Ok("durable bounded queue, urgent events first".into())
}

fn content(folder: &Path) -> Check {
    let analysis = dlp_content::Analyzer::new(&fsx::install_dir());
    if analysis.counts("Студент, ИИН 900515300018").get("kz_iin") != Some(&1) {
        return Err("the detectors did not find an IIN in a text".into());
    }
    let sample = folder.join("sample.txt");
    std::fs::write(&sample, "конфиденциально; ИИН 900515300018").map_err(|error| error.to_string())?;
    let inspection = analysis.inspect(&sample, false, &StopToken::new()).map_err(|error| format!("the content module cannot be run ({})", error.kind()))?;
    if !inspection.inspected() || inspection.counts.get("kz_iin") != Some(&1) {
        return Err(format!("the content module answered {} {}", inspection.status, inspection.reason));
    }
    let ocr = if dlp_content::ocr::windows_available() { format!("OCR of Windows ({})", dlp_content::ocr::windows_language()) } else { "no OCR of Windows".to_string() };
    Ok(format!("detectors and content module ({}); {ocr}", analysis.inspector().module().display()))
}

fn device_key() -> Check {
    dlp_identity::try_key().map(|storage| format!("key of the device: {storage}")).map_err(|error| error.reason().to_string())
}

#[cfg(windows)]
fn screen() -> Check {
    if session::current_session() == 0 {
        return Ok("screen: not checked from session 0 (the service starts a helper in the session of the person)".into());
    }
    let frames = dlp_watch::screen::capture_all().map_err(|error| error.to_string())?;
    if frames.is_empty() {
        return Err("no monitor was captured".into());
    }
    Ok(format!("screen capture of {} monitor(s) in memory", frames.len()))
}

#[cfg(not(windows))]
fn screen() -> Check {
    let _ = session::current_session;
    Ok("screen: not on this system".into())
}

pub fn run() -> i32 {
    let folder = std::env::temp_dir().join(format!("dlp-agent-self-test-{}", uuid::Uuid::new_v4()));
    if let Err(error) = std::fs::create_dir_all(&folder) {
        println!("FAIL: temp folder ({})", error.kind());
        return 1;
    }
    let interception = crate::worker::standard_interception(&fsx::install_dir());
    let checks: Vec<(&str, Check)> = vec![
        ("data protection", protection()),
        ("queue", queue(&folder)),
        ("texts", texts::check().map(|()| "notices in Russian, Kazakh and English".to_string())),
        ("content", content(&folder)),
        ("device key", device_key()),
        ("screen", screen()),
        ("interception", Ok(format!("interception interface: {} mechanisms ({})", interception.stage(), interception.storage.mechanism()))),
    ];
    let _ = std::fs::remove_dir_all(&folder);
    let failed: Vec<String> = checks.iter().filter_map(|(name, result)| result.as_ref().err().map(|reason| format!("{name}: {reason}"))).collect();
    if failed.is_empty() {
        let passed: Vec<&str> = checks.iter().filter_map(|(_, result)| result.as_ref().ok().map(String::as_str)).collect();
        println!("PASS: {}", passed.join("; "));
        0
    } else {
        println!("FAIL: {}", failed.join("; "));
        1
    }
}
