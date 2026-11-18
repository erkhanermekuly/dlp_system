package core

import (
	"encoding/base64"
	"strings"
	"time"

	"universitydlp/internal/cryptomod"
)

// Self-protection of the agent (ТЗ 2.1, SP-01 … SP-05, AG-08). The agent refuses to be stopped, changed or removed
// without the uninstall password of the DLP administrator (or a permission given from the console for one computer);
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
		if eventID != "" {
			open.EventIDs = ToJSON(append(open.EventIDs.List(), eventID))
			if _, err := t.Exec("UPDATE incidents SET event_ids=?, updated_at=? WHERE id=?", open.EventIDs, Now(), open.ID); err != nil {
				return nil, false, err
			}
			if _, err := t.Exec("INSERT INTO incident_events (incident_id, event_id) VALUES (?, ?)", open.ID, eventID); err != nil {
				return nil, false, err
			}
			if err := HoldEvent(t, eventID); err != nil {
				return nil, false, err
			}
		}
		return open, false, nil
	}
	opened := Now()
	ids := []string{}
	if eventID != "" {
		ids = append(ids, eventID)
	}
	incident := &Incident{ID: UID(), Number: "INC-" + strings.ToUpper(UID()[:8]), Title: title, EndpointID: endpoint.ID, PolicyID: SelfProtectionPolicyID,
		Severity: severity, Status: "new", CreatedAt: opened, UpdatedAt: opened, EventIDs: ToJSON(ids),
		History: ToJSON([]M{{"at": opened, "actor": "system", "status": "new", "comment": comment}})}
	if err := Insert(t, "incidents", incident); err != nil {
		return nil, false, err
	}
	if err := Insert(t, "incident_actions", &IncidentAction{ID: UID(), IncidentID: incident.ID, At: opened, Actor: "system", Status: "new", Comment: comment}); err != nil {
		return nil, false, err
	}
	if eventID != "" {
		if _, err := t.Exec("INSERT INTO incident_events (incident_id, event_id) VALUES (?, ?)", incident.ID, eventID); err != nil {
			return nil, false, err
		}
		if err := HoldEvent(t, eventID); err != nil {
			return nil, false, err
		}
	}
	return incident, true, NotifyIncident(t, incident)
}

// TamperTitles names the incident of each kind of attempt the agent reports.
var TamperTitles = map[string]string{
	"agent.tamper.stopped":          "Самозащита агента: попытка остановить службу агента",
	"agent.tamper.killed":           "Самозащита агента: процесс агента был завершён",
	"agent.tamper.guard_stopped":    "Самозащита агента: вмешательство в работу службы-наблюдателя",
	"agent.tamper.integrity":        "Самозащита агента: изменены файлы агента",
	"agent.tamper.service_config":   "Самозащита агента: изменены параметры службы",
	"agent.tamper.firewall":         "Самозащита агента: брандмауэр блокирует связь агента",
	"agent.tamper.uninstall_denied": "Самозащита агента: попытка удалить агент без пароля",
	"agent.tamper.unlock_denied":    "Самозащита агента: неверный пароль администратора DLP",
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

// ---- the uninstall password of the DLP administrator ----

const uninstallSetting = "agent_uninstall_password"

// UninstallIterations is the work factor of the password hash the agents check (PBKDF2-HMAC-SHA-256).
const UninstallIterations = 200000

// UninstallSecret is what the agent gets to check the password offline: the salt, the work factor and the hash.
type UninstallSecret struct {
	Salt       string `json:"salt"`
	Iterations int    `json:"iterations"`
	Hash       string `json:"hash"`
	SetBy      string `json:"set_by"`
	SetAt      string `json:"set_at"`
}

// UninstallHash hashes the password the way the agent checks it (agent-windows/Protection.cs).
func UninstallHash(password string, salt []byte, iterations int) []byte {
	key, _ := cryptomod.Current().DeriveKey([]byte(password), salt, iterations, 32)
	return key
}

// SetUninstallPassword stores the hash of a new uninstall password.
func SetUninstallPassword(t *Tx, password, by string) error {
	salt := cryptomod.RandomBytes(16)
	return PutSetting(t, uninstallSetting, UninstallSecret{Salt: base64.StdEncoding.EncodeToString(salt), Iterations: UninstallIterations,
		Hash: base64.StdEncoding.EncodeToString(UninstallHash(password, salt, UninstallIterations)), SetBy: by, SetAt: Now()})
}

// GetUninstallSecret returns the stored hash, or nil when no password was set.
func GetUninstallSecret(t *Tx) (*UninstallSecret, error) {
	raw, found, err := GetSetting(t, uninstallSetting)
	if err != nil || !found {
		return nil, err
	}
	var secret UninstallSecret
	if raw.Decode(&secret) != nil || secret.Hash == "" {
		return nil, nil
	}
	return &secret, nil
}

// CheckUninstallPassword compares a password with the stored hash.
func CheckUninstallPassword(secret *UninstallSecret, password string) bool {
	salt, err1 := base64.StdEncoding.DecodeString(secret.Salt)
	want, err2 := base64.StdEncoding.DecodeString(secret.Hash)
	if err1 != nil || err2 != nil {
		return false
	}
	return cryptomod.Equal(UninstallHash(password, salt, secret.Iterations), want)
}
