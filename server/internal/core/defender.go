package core

import (
	"strconv"
	"strings"
	"unicode"
)

const (
	DefenderThreatEvent    = "defender.threat"
	DefenderCapability     = "defender.events"
	DefenderLiveCapability = "defender.events_live"
	DefenderRealTime       = "defender.realtime"
	// The archived system policy supplies an incident subject. It is never delivered or matched.
	DefenderPolicyID = "00000000-0000-4000-8000-00000000d1a2"
)

func defenderAgent(endpoint *Endpoint) bool {
	os := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(endpoint.OS)), "microsoft ")
	windows := os == "windows" || strings.HasPrefix(os, "windows ")
	return windows && CompareVersions(endpoint.AgentVersion, "0.9.18") >= 0 && endpoint.HasCapability(DefenderCapability)
}

func defenderText(value any, length int) string {
	valueText, _ := value.(string)
	return Truncate(strings.TrimSpace(strings.Map(func(c rune) rune {
		if unicode.IsControl(c) {
			return -1
		}
		return c
	}, valueText)), length)
}

// defenderDetails retains only Defender's structured evidence and derives a display state from the native codes.
// Paths, URLs, command lines, report prose and claimed DLP enforcement fields are deliberately excluded.
func defenderDetails(raw M, trusted bool) M {
	details := M{}
	id, ok := wholeNumber(raw["windows_event_id"])
	if !ok || id < 1116 || id > 1119 {
		return details
	}
	details["windows_event_id"] = id
	detection := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(text(raw["detection_id"]))), "{"), "}")
	if IsUUID(detection) && detection != "00000000-0000-0000-0000-000000000000" {
		details["detection_id"] = detection
	}
	if threat, err := strconv.ParseUint(text(raw["threat_id"]), 10, 64); err == nil && threat > 0 {
		details["threat_id"] = strconv.FormatUint(threat, 10)
	}
	threatName := defenderText(raw["threat_name"], 160)
	if threatName != "" {
		details["threat_name"] = threatName
	}
	category := defenderText(raw["category"], 80)
	if category != "" {
		details["category"] = category
	}
	categoryID, knownCategory := wholeNumber(raw["category_id"])
	if knownCategory && categoryID >= 0 && categoryID <= 255 {
		details["category_id"] = categoryID
	}
	if severity, ok := wholeNumber(raw["severity_id"]); ok && severity >= 0 && severity <= 255 {
		details["severity_id"] = severity
	}
	action, ok := wholeNumber(raw["action_id"])
	if ok && action >= 0 && action <= 255 {
		details["action_id"] = action
	}
	errorCode := strings.TrimSpace(text(raw["error_code"]))
	errorDigits, base := errorCode, 10
	if strings.HasPrefix(strings.ToLower(errorCode), "0x") {
		errorDigits, base = errorCode[2:], 16
	}
	code, codeError := strconv.ParseUint(errorDigits, base, 32)
	if codeError == nil {
		details["error_code"] = errorCode
	}
	// An external collector, older agent or report without any threat identity cannot attest remediation.
	if !trusted || (threatName == "" && details["threat_id"] == nil && details["detection_id"] == nil) {
		return details
	}
	threatKind, _, categorized := strings.Cut(strings.ToLower(threatName), ":")
	if categoryID == 50 || (categorized && (threatKind == "ransom" || threatKind == "ransomware")) || strings.EqualFold(category, "ransom") || strings.EqualFold(category, "ransomware") {
		details["ransomware"] = true
	}
	switch id {
	case 1116:
		details["defender_state"] = "detected"
	case 1118, 1119:
		details["defender_state"] = "failed"
	case 1117:
		state := "action_taken"
		if codeError == nil && code != 0 {
			state = "failed"
		} else if codeError == nil {
			switch action {
			case 1:
				state = "cleaned"
			case 2:
				state = "quarantined"
			case 3:
				state = "removed"
			case 6:
				state = "allowed"
			case 9, 11:
				state = "detected"
			case 10:
				state = "blocked"
			}
		}
		details["defender_state"] = state
	}
	return details
}

func ensureDefenderPolicy(t *Tx) error {
	config := DefaultPolicy()
	config.Name, config.Description = "Microsoft Defender", "Системная запись для инцидентов из журнала Microsoft Defender. Не применяется на компьютерах."
	config.Channel, config.Condition, config.Mode, config.Severity = "file", "any", "alert", "high"
	_, err := t.Exec(`INSERT INTO policies (id, name, status, version, config, updated_at) VALUES (?, ?, 'archived', 1, ?, ?)
		ON CONFLICT (id) DO NOTHING`, DefenderPolicyID, config.Name, ToJSON(config), Now())
	return err
}

// defenderIncident links events by Defender's detection GUID on the device. A later action still goes to the
// original incident after it has been closed. Without a GUID, reports remain separate.
func defenderIncident(t *Tx, endpoint *Endpoint, details M, severity, eventID string) (*Incident, bool, error) {
	detection := text(details["detection_id"])
	if detection != "" {
		incident, err := Get[Incident](t, `SELECT i.* FROM defender_detections d JOIN incidents i ON i.id=d.incident_id
			WHERE d.endpoint_id=? AND d.detection_id=?`+t.ForUpdate(), endpoint.ID, detection)
		if err != nil {
			return nil, false, err
		}
		if incident != nil {
			if severityRank[severity] > severityRank[incident.Severity] {
				incident.Severity = severity
			}
			return incident, false, appendSystemIncidentEvent(t, incident, eventID)
		}
	}
	if err := ensureDefenderPolicy(t); err != nil {
		return nil, false, err
	}
	title := "Microsoft Defender: обнаружена угроза"
	if name := text(details["threat_name"]); name != "" {
		title = "Microsoft Defender: " + name
	}
	incident, err := newSystemIncident(t, endpoint, DefenderPolicyID, title, severity, "Агент передал запись из журнала Microsoft Defender", eventID)
	if err != nil {
		return nil, false, err
	}
	if detection != "" {
		if _, err := t.Exec("INSERT INTO defender_detections (endpoint_id, detection_id, incident_id) VALUES (?, ?, ?)", endpoint.ID, detection, incident.ID); err != nil {
			return nil, false, err
		}
	}
	return incident, true, nil
}
