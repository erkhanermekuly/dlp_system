package core

import "strings"

// SupportsClipboard checks the version and advertised Windows clipboard capability. Receipts report readiness.
func SupportsClipboard(endpoint *Endpoint) bool {
	return CompareVersions(endpoint.AgentVersion, "0.9.12") >= 0 && endpoint.HasCapability(ClipboardCapability)
}

// clipboardEventDetails keeps only the clipboard protocol's bounded, structured metadata. Arbitrary strings sent
// by a collector or a misconfigured agent never enter the event store and cannot feed policy evaluation.
func clipboardEventDetails(raw M) M {
	details := M{}
	if raw["inspection_status"] == "inspected" {
		details["inspection_status"] = "inspected"
	}
	if raw["enforcement_mechanism"] == ClipboardMechanism {
		details["enforcement_mechanism"] = ClipboardMechanism
		switch status := raw["enforcement_status"]; status {
		case "blocked", "failed":
			details["enforcement_status"] = status
		}
	}
	for key, value := range inspectionFindings(raw) {
		details[key] = value
	}
	return details
}

// inspectionFindings keeps bounded detector counts and references to policies evaluated by the agent.
func inspectionFindings(raw M) M {
	details := M{}
	if entries, ok := raw["classifications"].([]any); ok {
		clean := []any{}
		for _, item := range entries[:min(100, len(entries))] {
			entry, _ := item.(M)
			id, _ := entry["id"].(string)
			count, whole := wholeNumber(entry["count"])
			if whole && count > 0 && count <= MaxTallyRunes && clipboardClassifier(id) {
				clean = append(clean, M{"id": id, "count": float64(count)})
			}
		}
		details["classifications"] = clean
	}
	if refs := policyReferences(raw["local_rule_matches"]); refs != nil {
		details["local_rule_matches"] = refs
	}
	return details
}

func policyReferences(raw any) []any {
	entries, ok := raw.([]any)
	if !ok {
		return nil
	}
	clean := []any{}
	for _, item := range entries[:min(100, len(entries))] {
		entry, _ := item.(M)
		id, _ := entry["policy_id"].(string)
		version, whole := wholeNumber(entry["version"])
		if whole && version > 0 && IsUUID(id) {
			clean = append(clean, M{"policy_id": id, "version": float64(version)})
		}
	}
	return clean
}

func clipboardClassifier(id string) bool {
	if KnownClassifier(id) {
		return true
	}
	for _, prefix := range []string{FingerprintPrefix, EDMPrefix} {
		if value, found := strings.CutPrefix(id, prefix); found && IsUUID(value) {
			return true
		}
	}
	return false
}
