package assistant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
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

	snapshot, err := LoadContext(app, tx, selectedID, 0)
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
	_, err = LoadContext(app, tx, hiddenID, 0)
	var denied *core.Error
	if !errors.As(err, &denied) || denied.Status != http.StatusNotFound {
		t.Fatalf("restricted incident should be absent: %v", err)
	}

	t.Run("query can skip a configured model for each scope", func(t *testing.T) {
		// A provider without a transport can be present, but must never be called for this query.
		handler := analyze(&Provider{}, "ready", make(chan struct{}, 2), true)
		query := func(payload string) analysis {
			t.Helper()
			req := httptest.NewRequest(http.MethodPost, "/api/v1/assistant/query", nil)
			value, err := handler(&core.Ctx{R: req, App: app, Tx: tx, Body: []byte(payload)})
			if err != nil {
				t.Fatal(err)
			}
			result := value.(analysis)
			if result.Mode != "local" || result.ModelStatus != "skipped" {
				t.Fatalf("expected local-only analysis: %+v", result)
			}
			return result
		}
		project := query(`{"question":"What happened?","language":"en","focus":"trends","use_model":false,"days":7}`)
		if project.Days != 7 || project.Incident != nil || project.Project == nil ||
			project.Coverage != (coverage{Incidents: recentIncidents, Policies: 1, Endpoints: 1}) ||
			*project.Project != (projectReport{OpenIncidents: recentIncidents, ActivePolicies: 1}) ||
			len(project.Sources) != priorityLimit || project.Sources[0].ID == selectedID ||
			!strings.Contains(project.Answer, "The past 7 days include 520 visible incidents.") {
			t.Fatalf("unexpected project result: %+v", project)
		}
		focused := query(fmt.Sprintf(`{"question":"What happened?","use_model":false,"incident_id":%q}`, selectedID))
		if focused.Days != 0 || focused.Project != nil || focused.Incident == nil ||
			focused.Incident.Number != "INC-12345678" || focused.Incident.Severity != "critical" ||
			focused.Incident.Status != "investigating" || focused.Incident.EventCount != 4 ||
			focused.Incident.Channels["web"] != 2 || focused.Incident.Channels["cloud"] != 1 ||
			len(focused.Sources) != 1 || focused.Sources[0].ID != selectedID {
			t.Fatalf("unexpected selected result: %+v", focused)
		}
	})

	t.Run("rolling period includes both boundaries across months", func(t *testing.T) {
		clock := time.Date(2000, time.February, 2, 11, 5, 0, 0, time.UTC)
		start := clock.AddDate(0, 0, -7)
		lower := addIncident("INC-0000FACE", "high", "new", "", "", start.Format("2006-01-02T15:04:05-07:00"))
		addIncident("INC-0000C0DE", "low", "closed", "", "", core.Stamp(clock))
		addIncident("INC-0000EDBE", "critical", "new", "", "", core.Stamp(start.Add(-time.Second)))
		addIncident("INC-0000FEED", "critical", "new", "", "", core.Stamp(clock.Add(time.Second)))
		addIncident("INC-0000FADE", "critical", "closed", "", "private-account", core.Stamp(start.Add(time.Hour)))
		filter, args, err := core.RestrictedIncidents(tx, "i")
		if err != nil {
			t.Fatal(err)
		}
		filtered, err := summarizeIncidents(tx, clock, 7, filter, args)
		if err != nil {
			t.Fatal(err)
		}
		if filtered.PeriodDays != 7 || filtered.Total != 2 || filtered.Open != 1 || filtered.Unassigned != 1 ||
			len(filtered.Priority) != 1 || filtered.Priority[0].ID != lower ||
			len(filtered.Monthly) != 2 || filtered.Monthly["2000-01"] != 1 || filtered.Monthly["2000-02"] != 1 {
			t.Fatalf("unexpected filtered incidents: %+v", filtered)
		}
	})

	t.Run("model receives sanitized period and filtered facts", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var request completionRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil || len(request.Messages) != 2 {
				t.Errorf("unexpected completion request: %v", err)
				return
			}
			contents := request.Messages[1].Content
			var input struct {
				Snapshot Snapshot `json:"snapshot"`
			}
			if err := json.Unmarshal([]byte(contents), &input); err != nil || input.Snapshot.Incidents.PeriodDays != 7 ||
				input.Snapshot.Incidents.Total != recentIncidents || input.Snapshot.Project.Policies["active"] != 1 ||
				strings.Contains(contents, selectedID) || strings.Contains(contents, "INC-12345678") {
				t.Errorf("unexpected model input: %+v (%v)", input, err)
			}
			_, _ = io.WriteString(w, `{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"Period summary"}}]}`)
		}))
		t.Cleanup(server.Close)
		model, err := NewProvider(Config{BaseURL: server.URL, Model: "local-model"})
		if err != nil {
			t.Fatal(err)
		}
		handler := analyze(model, "ready", make(chan struct{}, 2), true)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/assistant/query", nil)
		body := []byte(`{"question":"What happened?","days":7}`)
		value, err := handler(&core.Ctx{R: req, App: app, Tx: tx, Body: body})
		if err != nil {
			t.Fatal(err)
		}
		result := value.(analysis)
		if result.Mode != "ai" || result.ModelStatus != "ready" || result.Days != 7 || result.Answer != "Period summary" {
			t.Fatalf("unexpected model result: %+v", result)
		}
	})
}

func TestAnalysisRejectsUnsupportedQueries(t *testing.T) {
	for _, item := range []struct {
		name, body string
		query      bool
	}{
		{"period", `{"question":"test","days":14}`, true},
		{"incident with period", `{"question":"test","days":30,"incident_id":"01234567-89ab-cdef-0123-456789abcdef"}`, true},
		{"legacy calls cannot request local-only", `{"question":"test","use_model":false}`, false},
		{"legacy calls cannot request a period", `{"question":"test","days":90}`, false},
	} {
		t.Run(item.name, func(t *testing.T) {
			handler := analyze(&Provider{}, "ready", make(chan struct{}, 2), item.query)
			_, err := handler(&core.Ctx{Body: []byte(item.body)})
			var invalid *core.Error
			if !errors.As(err, &invalid) || invalid.Status != http.StatusUnprocessableEntity {
				t.Fatalf("expected a validation error, got %v", err)
			}
		})
	}
}

func TestAnalysisDoesNotStartForCanceledRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/assistant/query", nil)
	slots := make(chan struct{}, 1)
	// Without an application or transport the handler can only return before querying the database or the model.
	handler := analyze(&Provider{}, "ready", slots, true)
	value, err := handler(&core.Ctx{R: request, Body: []byte(`{"question":"What happened?","days":7}`)})
	var canceled *core.Error
	if value != nil || !errors.As(err, &canceled) || canceled.Status != http.StatusRequestTimeout || len(slots) != 0 {
		t.Fatalf("canceled request returned %+v, %v with %d slots occupied", value, err, len(slots))
	}
}
