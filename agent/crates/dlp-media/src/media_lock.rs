//! Removable media are closed by default (US-02, US-03).
//!
//! A policy of the channel «usb» with the condition «untrusted» in the mode Block makes the agent take away every
//! removable medium that is not allowed on this computer: the device is ejected, as «Безопасное извлечение» does,
//! so the volume is gone until the medium is put in again. A medium is allowed when the server lists it for this
//! computer (the trusted list, or access the security officer opened for a time); the list travels with the
//! policy, with the time each medium stays allowed, so it also works and also runs out without the server.
//!
//! This is a reaction after the medium was connected (about a second), not a refusal to mount it: closing media
//! in the system itself needs the removable-storage policy of Windows ([`crate::storage_policy`]).

use dlp_core::{clock, json};
use serde_json::Value;
use time::OffsetDateTime;

use crate::rules;

/// How the mechanism is named in events (`EjectMechanism` of the server).
pub const MECHANISM: &str = "agent.removable.eject";

/// A published rule that keeps media that are not allowed away from this computer.
pub fn denies(policy: &Value) -> bool {
    json::text(policy, "channel") == "usb" && json::text(policy, "mode") == "block" && json::text(policy, "condition") == "untrusted"
}

/// Until when the rule allows the medium on this computer; `None` when it does not (or no longer).
pub fn allowed_until(policy: &Value, serial: &str, now: OffsetDateTime) -> Option<OffsetDateTime> {
    if serial.is_empty() {
        return None;
    }
    json::list(policy, "trusted_media")
        .iter()
        .filter(|medium| json::text(medium, "serial") == serial)
        .filter_map(|medium| clock::parse(json::text(medium, "expires_at")))
        .filter(|until| *until > now)
        .max()
}

/// What the rules say of one medium.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Standing {
    /// The medium must be taken away.
    pub refused: bool,
    /// The moment the first of the rules that allow the medium stops allowing it.
    pub allowed_until: Option<OffsetDateTime>,
}

/// Whether the medium must be taken away, by any of the rules: a rule denies it unless it lists the medium as
/// allowed now. A medium without a serial number cannot be on any list.
pub fn standing(policies: &[Value], serial: &str, path: &str, now: OffsetDateTime) -> Standing {
    let mut standing = Standing { refused: false, allowed_until: None };
    let haystack = rules::lower(&format!("{path} {serial} removable_storage"));
    for policy in policies.iter().filter(|policy| denies(policy)) {
        if rules::excepted(policy, &haystack) {
            continue;
        }
        match allowed_until(policy, serial, now) {
            None => standing.refused = true,
            Some(until) => {
                if standing.allowed_until.is_none_or(|earliest| until < earliest) {
                    standing.allowed_until = Some(until);
                }
            }
        }
    }
    standing
}

/// [`standing`], for a caller that only needs to know whether to take the medium away.
pub fn refused(policies: &[Value], serial: &str, path: &str, now: OffsetDateTime) -> bool {
    standing(policies, serial, path, now).refused
}

#[cfg(windows)]
mod imp {
    use std::time::Duration;

    use windows::core::PCWSTR;
    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        CM_Get_Parent, CM_Locate_DevNodeW, CM_Request_Device_EjectW, PNP_VetoDevice, PNP_VetoOutstandingOpen, PNP_VetoTypeUnknown, CM_LOCATE_DEVNODE_NORMAL,
        CR_SUCCESS, PNP_VETO_TYPE,
    };

    fn locate(device_id: &[u16]) -> Option<u32> {
        let mut node = 0u32;
        // SAFETY: device_id is NUL-terminated and outlives the call; node is a valid out pointer.
        let found = unsafe { CM_Locate_DevNodeW(&mut node, PCWSTR(device_id.as_ptr()), CM_LOCATE_DEVNODE_NORMAL) };
        (found == CR_SUCCESS).then_some(node)
    }

    pub fn eject(pnp_device_id: &str) -> Result<(), &'static str> {
        let device_id: Vec<u16> = pnp_device_id.encode_utf16().chain(std::iter::once(0)).collect();
        let Some(disk) = locate(&device_id) else { return Err("unknown_device") };
        // The disk is a child of the USB device; ejecting the parent takes the whole medium away.
        let mut parent = 0u32;
        // SAFETY: parent is a valid out pointer; disk was returned by the configuration manager.
        let target = if unsafe { CM_Get_Parent(&mut parent, disk, 0) } == CR_SUCCESS { parent } else { disk };
        let mut reason = "refused";
        for _ in 0..6 {
            let mut veto = PNP_VETO_TYPE(0);
            let mut veto_name = [0u16; 260];
            // SAFETY: both out parameters are valid for the call; the name buffer is passed with its length.
            let asked = unsafe { CM_Request_Device_EjectW(target, Some(&mut veto), Some(&mut veto_name), 0) };
            if asked == CR_SUCCESS && veto == PNP_VetoTypeUnknown {
                return Ok(());
            }
            // The volume refuses while a program (often the shell that has just opened the folder) holds a file or
            // the device itself open.
            reason = if veto == PNP_VetoDevice || veto == PNP_VetoOutstandingOpen { "in_use" } else { "refused" };
            std::thread::sleep(Duration::from_millis(700));
            if locate(&device_id).is_none() {
                return Ok(()); // gone meanwhile
            }
        }
        Err(reason)
    }
}

#[cfg(not(windows))]
mod imp {
    // Stage 2 (Linux, macOS) brings the way those systems take a medium away.
    pub fn eject(_pnp_device_id: &str) -> Result<(), &'static str> {
        Err("unknown_device")
    }
}

/// Ejects the device the volume lives on, given the device path of its disk (`USBSTOR\DISK…`, «pnp_device_id» of
/// [`crate::inventory::describe`]). `Err` tells why the device is still there: «unknown_device», «in_use»
/// (something holds a file on it open), «refused».
pub fn eject(pnp_device_id: &str) -> Result<(), &'static str> {
    if pnp_device_id.trim().is_empty() {
        return Err("unknown_device");
    }
    imp::eject(pnp_device_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use time::Duration;

    fn rules_of_a_closed_computer(now: OffsetDateTime) -> (Value, Value, Value, OffsetDateTime) {
        let open_until = now + Duration::hours(2);
        let closed = json!({
            "channel": "usb", "mode": "block", "condition": "untrusted", "exceptions": ["LAB-EXEMPT"],
            "trusted_media": [
                {"serial": "ALLOWED-1", "expires_at": clock::iso(open_until)},
                {"serial": "EXPIRED-1", "expires_at": clock::iso(now - Duration::minutes(1))},
            ],
        });
        let alert = json!({"channel": "usb", "mode": "alert", "condition": "untrusted"});
        let read_only = json!({"channel": "usb", "mode": "block"});
        (closed, alert, read_only, open_until)
    }

    #[test]
    fn only_a_blocking_rule_on_untrusted_media_closes_them() {
        let (closed, alert, read_only, _) = rules_of_a_closed_computer(clock::now());
        assert!(denies(&closed));
        assert!(!denies(&alert));
        assert!(!denies(&read_only));
        assert!(!denies(&json!({"channel": "file", "mode": "block", "condition": "untrusted"})));
    }

    #[test]
    fn unknown_expired_and_nameless_media_are_refused() {
        let now = clock::now();
        let (closed, alert, _, _) = rules_of_a_closed_computer(now);
        let rules = [closed];
        assert!(refused(&rules, "STRANGER", r"E:\", now));
        assert!(refused(&rules, "", r"E:\", now));
        assert!(refused(&rules, "EXPIRED-1", r"E:\", now));
        // A rule that only warns takes nothing away, and neither does the absence of rules.
        assert!(!refused(&[alert], "STRANGER", r"E:\", now));
        assert!(!refused(&[], "STRANGER", r"E:\", now));
    }

    #[test]
    fn an_allowed_medium_is_kept_until_its_time_and_not_a_minute_longer() {
        let now = clock::now();
        let (closed, _, _, open_until) = rules_of_a_closed_computer(now);
        let rules = [closed];
        let allowed = standing(&rules, "ALLOWED-1", r"E:\", now);
        assert!(!allowed.refused);
        assert!(allowed.allowed_until.is_some_and(|until| (until - open_until).abs() < Duration::seconds(1)));
        assert_eq!(allowed_until(&rules[0], "ALLOWED-1", now), allowed.allowed_until);
        assert!(refused(&rules, "ALLOWED-1", r"E:\", open_until + Duration::minutes(1)));
        assert_eq!(allowed_until(&rules[0], "ALLOWED-1", open_until + Duration::minutes(1)), None);
        assert_eq!(allowed_until(&rules[0], "", now), None);
    }

    #[test]
    fn a_medium_named_in_the_exceptions_is_left_alone() {
        let now = clock::now();
        let (closed, _, _, _) = rules_of_a_closed_computer(now);
        let spared = standing(&[closed], "LAB-EXEMPT-7", r"E:\", now);
        assert_eq!(spared, Standing { refused: false, allowed_until: None });
    }

    #[test]
    fn of_several_rules_one_refusal_is_enough_and_the_earliest_end_of_access_counts() {
        let now = clock::now();
        let rule = |hours: i64| {
            json!({"channel": "usb", "mode": "block", "condition": "untrusted",
                "trusted_media": [{"serial": "S-1", "expires_at": clock::iso(now + Duration::hours(hours))}]})
        };
        let strict = json!({"channel": "usb", "mode": "block", "condition": "untrusted", "trusted_media": []});
        let both = standing(&[rule(5), rule(2)], "S-1", r"E:\", now);
        assert!(!both.refused);
        assert!(both.allowed_until.is_some_and(|until| (until - (now + Duration::hours(2))).abs() < Duration::seconds(1)));
        let with_strict = standing(&[rule(5), strict], "S-1", r"E:\", now);
        assert!(with_strict.refused && with_strict.allowed_until.is_some());
        // Of two entries for one medium in one rule the later end counts: the officer extended the access.
        let extended = json!({"channel": "usb", "mode": "block", "condition": "untrusted", "trusted_media": [
            {"serial": "S-1", "expires_at": clock::iso(now + Duration::hours(1))},
            {"serial": "S-1", "expires_at": clock::iso(now + Duration::hours(3))},
            {"serial": "S-1", "expires_at": "not a time"},
        ]});
        assert!(allowed_until(&extended, "S-1", now).is_some_and(|until| until > now + Duration::hours(2)));
    }

    #[test]
    fn a_device_the_system_does_not_know_cannot_be_ejected() {
        assert_eq!(eject(r"USBSTOR\DISK&VEN_NONE&PROD_NONE&REV_0\000000000000&0"), Err("unknown_device"));
        assert_eq!(eject("  "), Err("unknown_device"));
    }
}
