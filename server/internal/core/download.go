package core

import "strings"

const (
	// DownloadEvent is the result of inspecting a saved browser download on the computer.
	DownloadEvent = "file.download"
	// DownloadMechanism takes a matching download out of its saved location.
	DownloadMechanism = "agent.download"
	// DownloadCapability is reported by Windows agents that watch browser downloads.
	DownloadCapability = "file.download"
)

// SupportsDownloads checks the version and advertised capability. Receipts report watch readiness.
func SupportsDownloads(endpoint *Endpoint) bool {
	return CompareVersions(endpoint.AgentVersion, "0.9.17") >= 0 && endpoint.HasCapability(DownloadCapability)
}

// downloadDetails admits the structured inspection and quarantine result, without document text or source URLs.
func downloadDetails(raw M) M {
	details := M{}
	for _, key := range []string{"path", "filename"} {
		if name, ok := raw[key].(string); ok && name != "" {
			details[key] = Truncate(name, 1000)
		}
	}
	for _, key := range []string{"detected_format", "reason", "enforcement_reason"} {
		if value, ok := raw[key].(string); ok && downloadStatusCode(value) {
			details[key] = value
		}
	}
	if size, ok := raw["size"].(float64); ok && size >= 0 && size <= 1<<53 {
		details["size"] = size
	}
	if raw["inspection_status"] == "inspected" || raw["inspection_status"] == "not_inspected" {
		details["inspection_status"] = raw["inspection_status"]
	}
	if raw["enforcement_mechanism"] == DownloadMechanism {
		details["enforcement_mechanism"] = DownloadMechanism
	}
	switch status := raw["enforcement_status"]; status {
	case "audit", "quarantined", "failed":
		details["enforcement_status"] = status
	}
	if id, ok := raw["quarantine_id"].(string); ok && len(id) == 32 && IsFileHash(id) {
		details["quarantine_id"] = id
	}
	if hash, ok := raw["sha256"].(string); ok && len(hash) == 64 && IsFileHash(hash) {
		details["sha256"] = hash
	}
	if reference, ok := raw["reference"].(string); ok && refusalNumber.MatchString(reference) && reference == strings.ToUpper(reference) {
		details["reference"] = reference
	}
	for key, value := range inspectionFindings(raw) {
		details[key] = value
	}
	if refs := policyReferences(raw["blocked_by"]); len(refs) > 0 {
		details["blocked_by"] = refs
	}
	return details
}

func downloadStatusCode(code string) bool {
	if len(code) == 0 || len(code) > 64 {
		return false
	}
	for _, char := range code {
		if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '_' || char == '-') {
			return false
		}
	}
	return true
}

func downloadOutcome(details M, agent bool, matching []*ActivePolicy) string {
	status := details["enforcement_status"]
	if status == nil || status == "audit" {
		return "audit"
	}
	if agent && details["enforcement_mechanism"] == DownloadMechanism {
		for _, policy := range matching {
			if !policy.Config.BlocksDownloads() {
				continue
			}
			if status == "failed" {
				return "failed"
			}
			if details["quarantine_id"] != nil && details["sha256"] != nil {
				return "blocked"
			}
		}
	}
	return "unverified"
}
