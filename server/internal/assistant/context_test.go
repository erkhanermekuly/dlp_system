package assistant

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"universitydlp/internal/core"
)

func TestContextCoversIncidentHistoryAndRespectsRestrictions(t *testing.T) {
	db, err := core.Open("sqlite:///" + filepath.ToSlash(filepath.Join(t.TempDir(), "assistant.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.SQL.Close() })
	if _, err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	app := core.NewApp(db, &core.Config{MonitorEnabled: true}, "required")
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	seed := func(statement string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	recent, old := core.Stamp(now.Add(-time.Minute)), core.Stamp(now.AddDate(-2, 0, 0))
	seed(`INSERT INTO endpoints (id, hostname, username, ip, os, agent_version, department, "group", enrolled_at, last_seen, enabled,
		token_hash, policy_state, capabilities, registered) VALUES ('pc', 'PRIVATE-HOST', '', '', '', '', '', '', '', ?, TRUE, 'token', '{}', '[]', TRUE)`, recent)
	seed(`INSERT INTO policies (id, name, status, version, config, updated_at) VALUES ('p', 'PRIVATE-POLICY', 'active', 1, '{}', '')`)
	seed(`INSERT INTO processing_restrictions (id, account, basis, restricted_by, restricted_at) VALUES ('r', 'private-account', 'request', 'admin', '')`)
	addIncident := func(number, severity, status, assignee, account, created string) string {
		t.Helper()
		id := core.UID()
		incident := core.Incident{
			ID: id, Number: number, Title: "PRIVATE-TITLE", EndpointID: "pc", PolicyID: "p", Severity: severity, Status: status,
			Assignee: assignee, Username: account, CreatedAt: created, UpdatedAt: created, Resolution: "PRIVATE-RESOLUTION",
			EventIDs: core.ToJSON([]string{}), History: core.ToJSON([]core.M{}),
		}
		if err := core.Insert(tx, "incidents", &incident); err != nil {
			t.Fatal(err)
		}
		return id
	}
	const recentIncidents = 520
	for i := 1; i <= recentIncidents; i++ {
		addIncident(fmt.Sprintf("INC-%08X", i), "high", "assigned", "private-owner", "", recent)
	}
	selectedID := addIncident("INC-12345678", "critical", "investigating", "", "private-account", old)
	addIncident("INC-87654321", "low", "closed", "", "", old)
	hiddenID := addIncident("INC-22222222", "critical", "closed", "", "private-account", old)
	addIncident("PRIVATE-NUMBER", "PRIVATE-SEVERITY", "PRIVATE-STATUS", "", "", "PRIVATE-DATE")

	for _, eventType := range []string{"web.upload", "web.message", "file.cloud_write", "PRIVATE-TYPE.upload"} {
		event := core.Event{ID: core.UID(), EndpointID: "pc", EventType: eventType, OccurredAt: old, ReceivedAt: old,
			Username: "private-account", Severity: "critical", Outcome: "blocked", Details: core.ToJSON(core.M{"payload": "PRIVATE-PAYLOAD"}), Matches: core.ToJSON([]core.M{})}
		if err := core.Events().Add(tx, &event); err != nil {
			t.Fatal(err)
		}
		seed(`INSERT INTO incident_events (incident_id, event_id) VALUES (?, ?)`, selectedID, event.ID)
	}

	snapshot, err := LoadContext(app, tx, selectedID)
	if err != nil {
		t.Fatal(err)
	}
	summary := snapshot.Incidents
	if summary.Total != recentIncidents+3 || summary.Open != recentIncidents+2 || summary.Unassigned != 2 || summary.ByStatus["closed"] != 1 ||
		summary.BySeverity["critical"] != 1 || summary.BySeverity["other"] != 1 || summary.Monthly["earlier"] != 2 || summary.Monthly["other"] != 1 {
		t.Fatalf("unexpected incident summary: %+v", summary)
	}
	if len(summary.Priority) != priorityLimit || summary.Priority[0].ID != selectedID {
		t.Fatalf("unexpected priority list: %+v", summary.Priority)
	}
	if snapshot.Incident == nil || snapshot.Incident.Number != "INC-12345678" || snapshot.Incident.EventCount != 4 ||
		snapshot.Incident.Channels["web"] != 2 || snapshot.Incident.Channels["cloud"] != 1 || snapshot.Incident.Channels["other"] != 1 {
		t.Fatalf("unexpected selected incident: %+v", snapshot.Incident)
	}
	if snapshot.Project.Database != "sqlite" || snapshot.Project.MFAMode != "required" || !snapshot.Project.MonitorEnabled ||
		snapshot.Project.Policies["active"] != 1 || snapshot.Project.Endpoints["reporting"] != 1 {
		t.Fatalf("unexpected project summary: %+v", snapshot.Project)
	}
	data, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"PRIVATE-", "private-", hiddenID, "INC-22222222"} {
		if strings.Contains(string(data), secret) {
			t.Errorf("snapshot contained %q", secret)
		}
	}
	_, err = LoadContext(app, tx, hiddenID)
	var denied *core.Error
	if !errors.As(err, &denied) || denied.Status != http.StatusNotFound {
		t.Fatalf("restricted incident should be absent: %v", err)
	}
}
