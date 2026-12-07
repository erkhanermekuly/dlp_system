//! Read-only status of the Defender protection that acts on the threats the agent reports.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use dlp_core::stop::StopToken;
use wmi::{COMLibrary, Variant, WMIConnection};

const REALTIME: u8 = 1;
const FOLDER_BLOCK: u8 = 2;
const FOLDER_AUDIT: u8 = 4;

pub fn capabilities(state: &AtomicU8) -> impl Iterator<Item = &'static str> {
    let state = state.load(Ordering::Acquire);
    [(REALTIME, "defender.realtime"), (FOLDER_BLOCK, "defender.cfa_block"), (FOLDER_AUDIT, "defender.cfa_audit")]
        .into_iter()
        .filter_map(move |(flag, capability)| ((state & flag) != 0).then_some(capability))
}

fn protection() -> wmi::WMIResult<u8> {
    let connection = WMIConnection::with_namespace_path("ROOT\\Microsoft\\Windows\\Defender", COMLibrary::new()?)?;
    let instances: Vec<HashMap<String, Variant>> = connection.raw_query(
        "SELECT AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled FROM MSFT_MpComputerStatus",
    )?;
    let realtime = instances.first().is_some_and(|status| {
        ["AMServiceEnabled", "AntivirusEnabled", "RealTimeProtectionEnabled"].into_iter()
            .all(|property| matches!(status.get(property), Some(Variant::Bool(true))))
    });
    if !realtime {
        return Ok(0);
    }
    let preferences: Vec<HashMap<String, Variant>> = connection.raw_query(
        "SELECT EnableControlledFolderAccess FROM MSFT_MpPreference",
    ).unwrap_or_default();
    let folders = match preferences.first().and_then(|data| data.get("EnableControlledFolderAccess")) {
        Some(Variant::UI1(1)) => FOLDER_BLOCK,
        Some(Variant::UI1(2)) => FOLDER_AUDIT,
        _ => 0,
    };
    Ok(REALTIME | folders)
}

pub fn run(stop: &StopToken, state: &AtomicU8) {
    while !stop.stopped() {
        state.store(protection().unwrap_or(0), Ordering::Release);
        if stop.wait(Duration::from_secs(30)) {
            break;
        }
    }
    state.store(0, Ordering::Release);
}
