package core

import (
	"strings"
	"time"
)

// Self-protection of the agent (ТЗ 2.1, SP-01 … SP-05, AG-08). The agent refuses to be stopped, changed or removed
// through its supported controls unless removal is authorised for that computer by a security officer;
// what it sees of an attempt — a stopped or killed service, changed files or service settings, a firewall rule
// against it, a removal refused — comes as an event «agent.tamper.*», which is of high severity and opens an incident.
// An agent that fell silent while the directory says its computer still works is an incident too (SP-05).

// SelfProtectionPolicyID is the system rule the incidents of self-protection belong to: an incident always names a
// rule. It is archived (never delivered, never applied to events) and made at the first need.
const SelfProtectionPolicyID = "00000000-0000-4000-8000-00000000d1a0"

// TamperPrefix starts the type of every event of self-protection.
const TamperPrefix = "agent.tamper."

func ensureSelfProtectionPolicy(t *Tx) error {
	existing, err := Scalar[string](t, "SELECT id FROM policies WHERE id=?", SelfProtectionPolicyID)
	if err != nil || existing != "" {
		return err
	}
	config := DefaultPolicy()
	config.Name, config.Description = "Самозащита агента", "Системное правило: инциденты попыток остановить, изменить или удалить агент и пропавших агентов (SP-04, SP-05). Не доставляется агентам."
	config.Channel, config.Condition, config.Mode, config.Severity = "file", "any", "alert", "high"
	return Insert(t, "policies", &Policy{ID: SelfProtectionPolicyID, Name: config.Name, Status: "archived", Version: 1, Config: ToJSON(config), UpdatedAt: Now()})
}

// SystemIncident opens an incident of self-protection for a computer, or adds to the one still open from the last
// seven days with the same title. eventID may be empty.
func SystemIncident(t *Tx, endpoint *Endpoint, title, severity, comment, eventID string) (*Incident, bool, error) {
	if err := ensureSelfProtectionPolicy(t); err != nil {
		return nil, false, err
	}
	since := Stamp(time.Now().Add(-7 * 24 * time.Hour))
	open, err := Get[Incident](t, "SELECT * FROM incidents WHERE endpoint_id=? AND policy_id=? AND title=? AND status IN ('new','assigned','investigating','waiting') AND created_at>=?"+t.ForUpdate(),
		endpoint.ID, SelfProtectionPolicyID, title, since)
	if err != nil {
		return nil, false, err
	}
	if open != nil {
		return open, false, appendSystemIncidentEvent(t, open, eventID)
	}
	incident, err := newSystemIncident(t, endpoint, SelfProtectionPolicyID, title, severity, comment, eventID)
	return incident, err == nil, err
}

// appendSystemIncidentEvent links later trusted evidence to an existing system incident.
func appendSystemIncidentEvent(t *Tx, incident *Incident, eventID string) error {
	if eventID == "" {
		return nil
	}
	incident.EventIDs = ToJSON(append(incident.EventIDs.List(), eventID))
	incident.UpdatedAt = Now()
	if _, err := t.Exec("UPDATE incidents SET event_ids=?, updated_at=?, severity=? WHERE id=?", incident.EventIDs, incident.UpdatedAt, incident.Severity, incident.ID); err != nil {
		return err
	}
	return linkSystemIncidentEvent(t, incident.ID, eventID)
}

func linkSystemIncidentEvent(t *Tx, incidentID, eventID string) error {
	if _, err := t.Exec("INSERT INTO incident_events (incident_id, event_id) VALUES (?, ?)", incidentID, eventID); err != nil {
		return err
	}
	return HoldEvent(t, eventID)
}

func newSystemIncident(t *Tx, endpoint *Endpoint, policyID, title, severity, comment, eventID string) (*Incident, error) {
	opened := Now()
	ids := []string{}
	if eventID != "" {
		ids = append(ids, eventID)
	}
	incident := &Incident{ID: UID(), Number: "INC-" + strings.ToUpper(UID()[:8]), Title: title, EndpointID: endpoint.ID, PolicyID: policyID,
		Severity: severity, Status: "new", CreatedAt: opened, UpdatedAt: opened, EventIDs: ToJSON(ids),
		History: ToJSON([]M{{"at": opened, "actor": "system", "status": "new", "comment": comment}})}
	if err := Insert(t, "incidents", incident); err != nil {
		return nil, err
	}
	if err := Insert(t, "incident_actions", &IncidentAction{ID: UID(), IncidentID: incident.ID, At: opened, Actor: "system", Status: "new", Comment: comment}); err != nil {
		return nil, err
	}
	if eventID != "" {
		if err := linkSystemIncidentEvent(t, incident.ID, eventID); err != nil {
			return nil, err
		}
	}
	return incident, NotifyIncident(t, incident)
}

// TamperTitles names the incident of each kind of attempt the agent reports.
var TamperTitles = map[string]string{
	"agent.tamper.stopped":          "Самозащита агента: попытка остановить службу агента",
	"agent.tamper.killed":           "Самозащита агента: процесс агента был завершён",
	"agent.tamper.guard_stopped":    "Самозащита агента: вмешательство в работу службы-наблюдателя",
	"agent.tamper.integrity":        "Самозащита агента: изменены файлы агента",
	"agent.tamper.service_config":   "Самозащита агента: изменены параметры службы",
	"agent.tamper.firewall":         "Самозащита агента: брандмауэр блокирует связь агента",
	"agent.tamper.uninstall_denied": "Самозащита агента: попытка удалить агент без разрешения ИБ",
	"agent.tamper.unlock_denied":    "Самозащита агента: попытка открыть самозащиту",
	// WB-01: a browser runs for minutes without the extension that checks what is sent to sites.
	"agent.tamper.browser_extension": "Самозащита: браузер работает без расширения DLP (отключено или удалено)",
}

// TamperTitle is the title of the incident of a tamper event.
func TamperTitle(eventType string) string {
	if title, ok := TamperTitles[eventType]; ok {
		return title
	}
	return "Самозащита агента: " + strings.TrimPrefix(eventType, TamperPrefix)
}
