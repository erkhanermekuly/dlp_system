package core

import "strings"

const (
	RansomwareEvent      = "ransomware.suspected"
	RansomwareCapability = "ransomware.behavior"
	RansomwarePolicyID   = "00000000-0000-4000-8000-00000000d1a3"
)

// Only retain bounded observations. The agent's heuristic can raise a suspicion but cannot confirm a threat or a block.
func ransomwareDetails(raw M, trusted bool) M {
	details := M{}
	episode := strings.ToLower(strings.TrimSpace(text(raw["episode_id"])))
	if IsUUID(episode) && episode != "00000000-0000-0000-0000-000000000000" {
		details["episode_id"] = episode
	}
	if name := processBasename(raw["process"]); name != "" {
		details["process"] = name
	}
	counters := [...]struct {
		name string
		max  int
	}{
		{"affected_files", 64}, {"affected_folders", 64}, {"renamed_files", 64}, {"rewritten_files", 64}, {"observation_seconds", 3600},
	}
	var values [len(counters)]int
	sane := true
	for i, counter := range counters {
		value, ok := wholeNumber(raw[counter.name])
		if !ok || value < 0 || value > counter.max {
			sane = false
			continue
		}
		details[counter.name] = value
		values[i] = value
	}
	files, folders, renamed, rewritten, seconds := values[0], values[1], values[2], values[3], values[4]
	minimum := 8
	if folders == 1 {
		minimum = 16
	}
	if trusted && sane && details["episode_id"] != nil && details["process"] != nil &&
		folders >= 1 && files >= max(folders, minimum) && files == renamed+rewritten && seconds > 0 {
		details["ransomware_state"] = "suspected"
	}
	return details
}

func ransomwareIncident(t *Tx, endpoint *Endpoint, episode, severity, eventID string) (*Incident, bool, error) {
	incident, err := Get[Incident](t, `SELECT i.* FROM ransomware_episodes e JOIN incidents i ON i.id=e.incident_id
		WHERE e.endpoint_id=? AND e.episode_id=?`+t.ForUpdate(), endpoint.ID, episode)
	if err != nil {
		return nil, false, err
	}
	if incident != nil {
		return incident, false, appendSystemIncidentEvent(t, incident, eventID)
	}
	config := DefaultPolicy()
	config.Name = "Признаки массового шифрования"
	config.Description = "Системная запись для инцидентов по подозрительным массовым изменениям документов."
	config.Channel, config.Condition, config.Mode, config.Severity = "file", "any", "alert", severity
	if _, err := t.Exec(`INSERT INTO policies (id, name, status, version, config, updated_at) VALUES (?, ?, 'archived', 1, ?, ?)
		ON CONFLICT (id) DO NOTHING`, RansomwarePolicyID, config.Name, ToJSON(config), Now()); err != nil {
		return nil, false, err
	}
	incident, err = newSystemIncident(t, endpoint, RansomwarePolicyID, config.Name, severity,
		"Агент обнаружил подозрительные массовые изменения документов. Требуется проверка.", eventID)
	if err != nil {
		return nil, false, err
	}
	if _, err := t.Exec("INSERT INTO ransomware_episodes (endpoint_id, episode_id, incident_id) VALUES (?, ?, ?)", endpoint.ID, episode, incident.ID); err != nil {
		return nil, false, err
	}
	return incident, true, nil
}
