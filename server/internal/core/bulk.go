package core

import (
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// Mass export (owner, 30.11.2026: «ещё должна быть массовая выгрузка. И кто сделал его. Данные не должны уйти»; from
// a list of kinds of it the owner chose «много файлов за короткое время»). The agent counts the files a person sends
// by one channel — written to a removable medium, put into a folder of cloud storage, sent to a site from the browser —
// and when there are as many as the officer set within the minutes set, it is a mass export: in the mode «block» the
// agent stops it (the files of the burst still on the medium or in the cloud folder are taken into quarantine, and so
// is every file sent by that channel while the export goes on; the browser refuses), and tells it with the event
// «bulk.export». The server opens an incident of the person who did it.

const (
	// BulkExportPolicyID is the system rule the incidents of mass export belong to: an incident always names a rule.
	// It is archived (never delivered, never applied to events) and made at the first need.
	BulkExportPolicyID = "00000000-0000-4000-8000-0000000b0e1c"
	// BulkExportName is how the rule is named: in the incidents, in the quarantine, in what the person is told.
	BulkExportName = "Массовая выгрузка"
	// BulkExportEvent is the event of the agent about one mass export.
	BulkExportEvent = "bulk.export"
	// BulkTakenEvent is the event about a file of the burst taken back off the medium or out of the cloud folder after
	// it had been written there.
	BulkTakenEvent = "file.bulk_taken"
	// BulkMechanism names what stopped the export in the events: the counting of the agent.
	BulkMechanism = "agent.bulk"
	// BulkCapability is what an agent that counts names among its capabilities.
	BulkCapability = "bulk.export"

	bulkSetting = "bulk_export"
)

// BulkChannels are the channels the agent counts on: removable media, folders of cloud storage, the browser.
var BulkChannels = []string{"usb", "cloud", "web"}

// bulkWhere names a channel in the title of an incident.
var bulkWhere = map[string]string{"usb": "на съёмный носитель", "cloud": "в облачное хранилище", "web": "через браузер"}

// BulkExport is the rule of mass export as the officer sets it.
type BulkExport struct {
	Enabled bool `json:"enabled"`
	// As many files as this within Minutes make a mass export.
	Files   int `json:"files"`
	Minutes int `json:"minutes"`
	// «block»: the agent stops the export; «alert»: it only tells.
	Action   string   `json:"action"`
	Channels []string `json:"channels"`
	// The severity of the incident.
	Severity string `json:"severity"`
}

// DefaultBulkExport is the rule of an installation the officer has not set yet: on, twenty files within ten minutes on
// a removable medium or through the browser stop the export. Folders of cloud storage are left to the officer: on
// computers where Windows keeps the desktop and the documents in OneDrive every file saved there would be counted.
func DefaultBulkExport() BulkExport {
	return BulkExport{Enabled: true, Files: 20, Minutes: 10, Action: "block", Channels: []string{"usb", "web"}, Severity: "critical"}
}

// Validate checks the rule the officer sent.
func (b *BulkExport) Validate() error {
	var v Check
	v.Range("files", b.Files, 2, 10000)
	v.Range("minutes", b.Minutes, 1, 1440)
	v.OneOf("action", b.Action, "block", "alert")
	v.OneOf("severity", b.Severity, "low", "medium", "high", "critical")
	if b.Channels == nil {
		b.Channels = []string{}
	}
	seen := map[string]bool{}
	channels := []string{}
	for _, channel := range b.Channels {
		v.OneOf("channels", channel, BulkChannels...)
		if !seen[channel] {
			seen[channel] = true
			channels = append(channels, channel)
		}
	}
	b.Channels = channels
	v.That(!b.Enabled || len(b.Channels) > 0, "channels", "Выберите хотя бы один канал")
	return v.Err()
}

// Watches tells whether the rule counts files on a channel.
func (b BulkExport) Watches(channel string) bool {
	if !b.Enabled {
		return false
	}
	for _, watched := range b.Channels {
		if watched == channel {
			return true
		}
	}
	return false
}

// Blocks tells whether the rule stops an export on a channel.
func (b BulkExport) Blocks(channel string) bool { return b.Watches(channel) && b.Action == "block" }

// GetBulkExport returns the rule in force: the default one until the officer sets it.
func GetBulkExport(t *Tx) (BulkExport, error) {
	out := DefaultBulkExport()
	raw, found, err := GetSetting(t, bulkSetting)
	if err != nil || !found {
		return out, err
	}
	if err := raw.Decode(&out); err != nil {
		return DefaultBulkExport(), nil
	}
	if out.Channels == nil {
		out.Channels = []string{}
	}
	return out, nil
}

// PutBulkExport keeps the rule the officer set.
func PutBulkExport(t *Tx, rule BulkExport) error { return PutSetting(t, bulkSetting, rule) }

// BulkForAgent is the part of the rule an agent needs.
func BulkForAgent(rule BulkExport) M {
	return M{"enabled": rule.Enabled, "files": rule.Files, "minutes": rule.Minutes, "action": rule.Action, "channels": rule.Channels}
}

func ensureBulkPolicy(t *Tx) error {
	existing, err := Scalar[string](t, "SELECT id FROM policies WHERE id=?", BulkExportPolicyID)
	if err != nil || existing != "" {
		return err
	}
	config := DefaultPolicy()
	config.Name, config.Description = BulkExportName, "Системное правило: инциденты массовой выгрузки — много файлов за короткое время на съёмный носитель, в облачное хранилище или через браузер. Порог задаётся в разделе «Массовая выгрузка». Не доставляется агентам."
	config.Channel, config.Condition, config.Mode, config.Severity = "file", "any", "block", "critical"
	return Insert(t, "policies", &Policy{ID: BulkExportPolicyID, Name: config.Name, Status: "archived", Version: 1, Config: ToJSON(config), UpdatedAt: Now()})
}

// plural picks the Russian word for a number: 1 файл, 2 файла, 5 файлов.
func plural(n int, one, few, many string) string {
	if n%10 == 1 && n%100 != 11 {
		return one
	}
	if n%10 >= 2 && n%10 <= 4 && (n%100 < 12 || n%100 > 14) {
		return few
	}
	return many
}

// BulkTitle is the title of the incident of a mass export: how many files, within how long, where to.
func BulkTitle(details M) string {
	files, _ := wholeNumber(details["files"])
	minutes, _ := wholeNumber(details["minutes"])
	channel, _ := details["channel"].(string)
	where := bulkWhere[channel]
	if where == "" {
		where = "по каналу «" + Truncate(channel, 40) + "»"
	}
	return fmt.Sprintf("Массовая выгрузка %s: %d %s за %d мин", where, files, plural(files, "файл", "файла", "файлов"), minutes)
}

// BulkIncident opens the incident of a mass export of a person, or adds the event to the incident of that person
// still open from the last day: a person who goes on trying is one incident. eventID may be empty.
func BulkIncident(t *Tx, endpoint *Endpoint, username, title, severity, comment, eventID string) (*Incident, bool, error) {
	if err := ensureBulkPolicy(t); err != nil {
		return nil, false, err
	}
	account := AccountName(username)
	since := Stamp(time.Now().Add(-24 * time.Hour))
	var open *Incident
	var err error
	if account != "" {
		open, err = Get[Incident](t, "SELECT * FROM incidents WHERE policy_id=? AND username=? AND status IN ('new','assigned','investigating','waiting') AND created_at>=? ORDER BY created_at DESC LIMIT 1"+t.ForUpdate(),
			BulkExportPolicyID, account, since)
	} else {
		open, err = Get[Incident](t, "SELECT * FROM incidents WHERE policy_id=? AND endpoint_id=? AND username='' AND status IN ('new','assigned','investigating','waiting') AND created_at>=? ORDER BY created_at DESC LIMIT 1"+t.ForUpdate(),
			BulkExportPolicyID, endpoint.ID, since)
	}
	if err != nil {
		return nil, false, err
	}
	if open != nil {
		if eventID != "" {
			open.EventIDs = ToJSON(append(open.EventIDs.List(), eventID))
			raised := open.Severity
			if severityRank[severity] > severityRank[raised] {
				raised = severity
			}
			if _, err := t.Exec("UPDATE incidents SET event_ids=?, severity=?, updated_at=? WHERE id=?", open.EventIDs, raised, Now(), open.ID); err != nil {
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
	incident := &Incident{ID: UID(), Number: "INC-" + strings.ToUpper(UID()[:8]), Title: Truncate(title, 300), EndpointID: endpoint.ID, PolicyID: BulkExportPolicyID,
		Severity: severity, Status: "new", CreatedAt: opened, UpdatedAt: opened, EventIDs: ToJSON(ids),
		History: ToJSON([]M{{"at": opened, "actor": "system", "status": "new", "comment": comment}}), Username: account}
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

// bulkEvent tells whether an event belongs to a mass export: its summary, or a file the counting took.
func bulkEvent(eventType string, details M) bool {
	if eventType == BulkExportEvent || eventType == BulkTakenEvent {
		return true
	}
	marked, _ := details["bulk_export"].(bool)
	return marked
}

// bulkEnforcement verifies the channel and its mechanism before recording a reported block.
func bulkEnforcement(rule BulkExport, item *EventInput, fromAgent bool) string {
	if !fromAgent {
		return "unverified"
	}
	details := item.Details
	status, _ := details["enforcement_status"].(string)
	mechanism, _ := details["enforcement_mechanism"].(string)
	switch item.EventType {
	case BulkExportEvent:
		channel, _ := details["channel"].(string)
		if mechanism != BulkMechanism || !rule.Blocks(channel) {
			return "unverified"
		}
		result := bulkRecovery(details)
		if status == "blocked" || (status == "failed" && result == "failed") {
			return result
		}
	case "web.upload":
		if status == "blocked" && mechanism == BrowserMechanism && details["reason"] == "bulk_export" && rule.Blocks("web") {
			return "blocked"
		}
	case BulkTakenEvent, "file.removable_write", "file.cloud_write":
		channel := ""
		removable, _ := details["removable"].(bool)
		cloud, _ := details["cloud_sync"].(bool)
		switch {
		case removable && !cloud && item.EventType != "file.cloud_write" && mechanism == QuarantineMechanism:
			channel = "usb"
		case cloud && !removable && item.EventType != "file.removable_write" && mechanism == CloudMechanism:
			channel = "cloud"
		}
		id, _ := details["quarantine_id"].(string)
		digest, _ := details["sha256"].(string)
		path, _ := details["path"].(string)
		if !rule.Blocks(channel) || strings.TrimSpace(path) == "" {
			return "unverified"
		}
		if status == "failed" {
			return "failed"
		}
		if status == "quarantined" && len(id) == 32 && len(digest) == 64 {
			_, idErr := hex.DecodeString(id)
			_, digestErr := hex.DecodeString(digest)
			if idErr == nil && digestErr == nil {
				return "blocked"
			}
		}
	}
	return "unverified"
}

// bulkRecovery interprets a claimed stop of the whole burst. Web refusals are confirmed by separate file events.
func bulkRecovery(details M) string {
	switch details["channel"] {
	case "web":
		return "audit"
	case "usb", "cloud":
		files, validFiles := wholeNumber(details["files"])
		taken, validTaken := wholeNumber(details["taken_back"])
		if !validFiles || !validTaken || files < 2 || taken < 0 || taken > files {
			return "unverified"
		}
		if taken < files {
			return "failed"
		}
		return "blocked"
	default:
		return "unverified"
	}
}
