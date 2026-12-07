//! Read-only status of the Defender protection that acts on the threats the agent reports.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use dlp_core::stop::StopToken;
use wmi::{COMLibrary, Variant, WMIConnection};

pub const REALTIME_CAPABILITY: &str = "defender.realtime";

fn realtime_active() -> wmi::WMIResult<bool> {
    let connection = WMIConnection::with_namespace_path("ROOT\\Microsoft\\Windows\\Defender", COMLibrary::new()?)?;
    let instances: Vec<HashMap<String, Variant>> = connection.raw_query(
        "SELECT AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled FROM MSFT_MpComputerStatus",
    )?;
    Ok(instances.first().is_some_and(|status| {
        ["AMServiceEnabled", "AntivirusEnabled", "RealTimeProtectionEnabled"].into_iter()
            .all(|property| matches!(status.get(property), Some(Variant::Bool(true))))
    }))
}

pub fn run(stop: &StopToken, active: &AtomicBool) {
    while !stop.stopped() {
        active.store(realtime_active().unwrap_or(false), Ordering::Release);
        if stop.wait(Duration::from_secs(30)) {
            break;
        }
    }
    active.store(false, Ordering::Release);
}
