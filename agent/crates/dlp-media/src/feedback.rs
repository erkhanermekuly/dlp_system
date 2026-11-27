//! The receipt the agent gives the server for each policy: how the rule is carried out on this computer, said
//! truthfully. A rule that cannot be kept here is «unsupported» or «no_browser_extension», a restriction that
//! could not be put in place or taken back is «failed» — never «audit», never a claim of blocking.

use dlp_core::json;
use serde_json::Value;

use crate::{block, media_lock};

/// A rule that blocks what is sent through a browser, or holds it until the officer approves it (PL-04). Both are
/// carried out by the browser extension through the gate of the agent (`dlp-gate` decides the same of a rule).
fn blocks_in_browser(policy: &Value) -> bool {
    json::text(policy, "channel") == "web" && matches!(json::text(policy, "mode"), "block" | "approval")
}

/// The status of one policy for the receipt. `storage_state` is what the removable-storage policy of the system
/// answered ([`crate::storage_policy::apply`]); `browser_extension`: a browser extension talked to the gate of
/// the agent within the last minutes.
pub fn status(policy: &Value, storage_state: &str, browser_extension: bool) -> String {
    let channel = json::text(policy, "channel");
    let mode = json::text(policy, "mode");
    // A failed restoration remains a failure even if the new policy is Audit.
    if channel == "usb" && matches!(storage_state, "failed" | "conflict" | "restore_required") {
        return "failed".into();
    }
    // Media that are not allowed on this computer are ejected by the agent itself.
    if media_lock::denies(policy) {
        return "eject".into();
    }
    if channel == "usb" && mode == "block" {
        return storage_state.into();
    }
    // A file rule that blocks on removable media or in the folders of cloud storage is carried out by the agent itself.
    if block::blocks(policy) || block::blocks_in_cloud(policy) {
        return "quarantine".into();
    }
    // A rule that blocks files sent through a browser is carried out by the browser extension; without the
    // extension in a browser of this computer the rule cannot be kept, and the receipt says so.
    if blocks_in_browser(policy) {
        return if browser_extension { "browser" } else { "no_browser_extension" }.into();
    }
    if matches!(mode, "block" | "approval") {
        return "unsupported".into();
    }
    "audit".into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_failed_rollback_is_not_hidden_by_an_audit_policy() {
        let audit = json!({"channel": "usb", "mode": "audit"});
        for state in ["failed", "conflict", "restore_required"] {
            assert_eq!(status(&audit, state, false), "failed");
        }
        assert_eq!(status(&audit, "audit", false), "audit");
        // The state of removable storage says nothing about a rule of another channel.
        assert_eq!(status(&json!({"channel": "file", "mode": "audit"}), "conflict", false), "audit");
    }

    #[test]
    fn a_blocking_usb_policy_reports_the_state_of_the_system_as_it_is() {
        let block = json!({"channel": "usb", "mode": "block"});
        assert_eq!(status(&block, "configured_pending_test", false), "configured_pending_test");
        assert_eq!(status(&block, "unsupported", false), "unsupported");
        assert_eq!(status(&block, "failed", false), "failed");
    }

    #[test]
    fn rules_the_agent_carries_out_itself_say_how() {
        let closed = json!({"channel": "usb", "mode": "block", "condition": "untrusted"});
        assert_eq!(status(&closed, "unsupported", false), "eject");
        assert_eq!(status(&closed, "conflict", false), "failed");
        let on_media = json!({"channel": "file", "mode": "block", "location": "untrusted_removable", "condition": "classifier", "value": "kz_iin"});
        assert_eq!(status(&on_media, "audit", false), "quarantine");
    }

    #[test]
    fn a_browser_rule_is_kept_only_where_the_extension_is() {
        let web = json!({"channel": "web", "mode": "block", "condition": "classifier", "value": "kz_iin"});
        assert_eq!(status(&web, "audit", true), "browser");
        assert_eq!(status(&web, "audit", false), "no_browser_extension");
        assert_eq!(status(&json!({"channel": "web", "mode": "audit"}), "audit", false), "audit");
    }

    #[test]
    fn a_block_the_agent_has_no_mechanism_for_is_unsupported() {
        assert_eq!(status(&json!({"channel": "file", "mode": "block", "location": "any"}), "audit", true), "unsupported");
        assert_eq!(status(&json!({"channel": "print", "mode": "approval"}), "audit", true), "unsupported");
        assert_eq!(status(&json!({"channel": "email", "mode": "alert"}), "audit", true), "audit");
    }
}
