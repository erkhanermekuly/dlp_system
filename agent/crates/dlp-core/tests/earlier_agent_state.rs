//! The data folder of the earlier agent (C#) is read as it is: registration, cached policies, the queue of events.
//!
//! The check needs a real folder, so it runs only when `DLP_COMPAT_STATE` names one — a COPY of the data folder of an
//! agent of this very computer (the files are protected for the computer they were written on):
//!
//!   robocopy %LOCALAPPDATA%\UniversityDlpLocal\state %TEMP%\dlp-state-copy
//!   set DLP_COMPAT_STATE=%TEMP%\dlp-state-copy
//!   agent\cargo.cmd test -p dlp-core --test earlier_agent_state -- --nocapture
//!
//! Nothing secret is printed: neither the token of the agent nor the contents of events.
#![cfg(windows)]

use std::path::PathBuf;

use dlp_core::identity::AgentIdentity;
use dlp_core::policy::Policies;
use dlp_core::queue::DurableQueue;

#[test]
fn the_files_of_the_earlier_agent_are_read_as_they_are() {
    let Some(folder) = std::env::var_os("DLP_COMPAT_STATE").map(PathBuf::from) else {
        println!("DLP_COMPAT_STATE is not set: no folder of an earlier agent to read, nothing checked");
        return;
    };
    assert!(folder.is_dir(), "{} is not a folder", folder.display());

    let identity = AgentIdentity::load(&folder.join("identity.bin")).expect("identity.bin is read").expect("the computer is registered");
    assert!(!identity.endpoint_id.is_empty(), "the identifier of the computer");
    assert!(identity.agent_token.len() >= 20, "the token of the agent");
    println!("identity.bin: computer {}, token of {} characters", identity.endpoint_id, identity.agent_token.len());

    let policies = Policies::new();
    let cached = policies.load(&folder.join("policy.bin")).expect("policy.bin is read");
    let list = policies.get();
    println!("policy.bin: present {cached}, policies {}", list.len());
    if cached {
        for policy in list.iter() {
            assert!(policy.get("id").is_some(), "a cached policy has an identifier");
        }
    }

    let queue = DurableQueue::open(&folder.join("queue.db")).expect("queue.db is opened");
    let waiting = queue.len().expect("the queue is counted");
    let events = queue.read(50).expect("queued events are read and unprotected");
    assert_eq!(events.len() as i64, waiting.min(50), "every queued event of the first fifty is readable");
    for event in &events {
        assert!(!event.event_id.is_empty() && !event.event_type.is_empty() && !event.occurred_at.is_empty());
    }
    let mut kinds: Vec<&str> = events.iter().map(|event| event.event_type.as_str()).collect();
    kinds.sort_unstable();
    kinds.dedup();
    println!("queue.db: {waiting} events wait, kinds among the first {}: {kinds:?}", events.len());
}
