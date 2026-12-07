package core

// NativeUSBPolicy is the blanket Windows Removable Storage Access restriction, distinct from software ejection.
func NativeUSBPolicy(config *PolicyConfig) bool {
	return config.Channel == "usb" && config.Mode == "block" && !config.DeniesUntrustedMedia() &&
		(config.USBAction == "deny_write" || config.USBAction == "deny_all")
}

// ExpectedPolicyReceipt describes a receipt of the current policy version. A configured Windows restriction
// is a configuration acknowledgement. Actual denial requires a physical test or event-level evidence.
func ExpectedPolicyReceipt(config *PolicyConfig) string {
	if status := AgentReceipt(config); status != "" {
		return status
	}
	if NativeUSBPolicy(config) {
		return "configured_pending_test"
	}
	return "audit"
}

// PolicyDeliveryState interprets a receipt alongside the current agent's reachability and the published policy.
func PolicyDeliveryState(policy *ActivePolicy, receipt M, endpoint *Endpoint, reachable bool) string {
	if !reachable {
		return "agent_unavailable"
	}
	if policy.Config.Channel == "clipboard" && !SupportsClipboard(endpoint) {
		return "clipboard_capability_unreported"
	}
	if policy.Config.Channel == "download" && !SupportsDownloads(endpoint) {
		return "download_capability_unreported"
	}
	if len(receipt) == 0 {
		return "not_reported"
	}
	if version, ok := receipt["version"].(float64); !ok || version != float64(policy.Version) {
		return "version_mismatch"
	}
	status, _ := receipt["status"].(string)
	switch status {
	case "failed", "unsupported", "no_browser_extension":
		return status
	}
	if NativeUSBPolicy(&policy.Config) && !endpoint.HasCapability("usb.policy") {
		return "usb_capability_unreported"
	}
	if status != ExpectedPolicyReceipt(&policy.Config) {
		return "unexpected_receipt"
	}
	return status
}
