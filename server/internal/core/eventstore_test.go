package core

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestEventTableBehindStore checks AR-04: outside the SQL implementation of the event store no code of the server
// names the table of events, so another store can replace it.
func TestEventTableBehindStore(t *testing.T) {
	root := filepath.Join("..", "..")
	var offenders []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if name := entry.Name(); name == "migrations" || name == "contract" || name == "testdata" || strings.HasPrefix(name, ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || filepath.Base(path) == "eventstore_sql.go" {
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(content), "dlp_events") {
			offenders = append(offenders, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(offenders) > 0 {
		t.Fatalf("the events table is named outside the event store: %v", offenders)
	}
}

func scratchDB(t *testing.T) *DB {
	t.Helper()
	db, err := Open("sqlite:///" + filepath.ToSlash(filepath.Join(t.TempDir(), "events.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.SQL.Close() })
	if _, err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	return db
}

func addComputer(t *testing.T, tx *Tx, id, hostname, department string) {
	t.Helper()
	if _, err := tx.Exec(`INSERT INTO endpoints (id, hostname, username, ip, os, agent_version, department, "group", enrolled_at, last_seen, enabled,
		token_hash, policy_state, capabilities, registered) VALUES (?, ?, '', '', '', '', ?, '', '', '', ?, ?, '{}', '{}', ?)`,
		id, hostname, department, true, Digest(id), true); err != nil {
		t.Fatal(err)
	}
}

// TestSQLEventStore runs the queries of the modules against the SQL store.
func TestSQLEventStore(t *testing.T) {
	db := scratchDB(t)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	addComputer(t, tx, "pc-1", "BUH-01", "Бухгалтерия")
	addComputer(t, tx, "pc-2", "LAB-07", "Лаборатория")
	day := func(n int, hour int) string {
		return Stamp(time.Date(2026, 11, n, hour, 0, 0, 0, time.UTC))
	}
	hash := "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	policy := "11111111-2222-4333-8444-555555555555"
	events := []*Event{
		{ID: "e1", EndpointID: "pc-1", EventType: "usb.file_written", OccurredAt: day(10, 9), ReceivedAt: day(10, 9), Username: `KAZTBU\Ivanov`,
			Severity: "high", Outcome: "blocked", Details: ToJSON(M{"sha256": hash, "filename": "ведомость.xlsx"}),
			Matches: ToJSON([]M{{"id": policy, "name": "ИИН", "version": 1, "mode": "block"}})},
		{ID: "e2", EndpointID: "pc-1", EventType: "web.upload", OccurredAt: day(11, 9), ReceivedAt: day(11, 10), Username: "ivanov@kaztbu.edu.kz",
			Severity: "medium", Outcome: "audit", Details: ToJSON(M{"url": "https://drive.example"}), Matches: ToJSON([]M{})},
		{ID: "e3", EndpointID: "pc-2", EventType: "usb.volume_connected", OccurredAt: day(12, 9), ReceivedAt: day(12, 9), Username: "petrov",
			Severity: "low", Outcome: "audit", Details: ToJSON(M{}), Matches: ToJSON([]M{})},
		// Written by release 0.5.0 (Python), with spaces after separators.
		{ID: "e4", EndpointID: "pc-2", EventType: "file.modified", OccurredAt: day(13, 9), ReceivedAt: day(13, 9), Username: "petrov",
			Severity: "high", Outcome: "audit", Details: JSON(`{"sha256": "` + strings.ToUpper(hash) + `"}`),
			Matches: JSON(`[{"id": "` + policy + `", "name": "ИИН"}]`)},
	}
	store := Events()
	if err := store.Add(tx, events...); err != nil {
		t.Fatal(err)
	}
	if err := store.Add(tx, &Event{ID: "e1", EndpointID: "pc-1", EventType: "x", OccurredAt: day(10, 9), ReceivedAt: day(10, 9), Details: ToJSON(M{}), Matches: ToJSON([]M{})}); err == nil || !IsUnique(err) {
		t.Fatalf("a repeated identifier must be a unique violation, got %v", err)
	}
	ids := func(q EventQuery) string {
		t.Helper()
		found, err := store.Find(tx, q)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, event := range found {
			out = append(out, event.ID)
		}
		return strings.Join(out, ",")
	}
	cases := []struct {
		name  string
		query EventQuery
		want  string
	}{
		{"all, newest first", EventQuery{}, "e4,e3,e2,e1"},
		{"oldest first", EventQuery{Order: OldestFirst}, "e1,e2,e3,e4"},
		{"by computer", EventQuery{ByEndpoint: true, Endpoints: []string{"pc-2"}}, "e4,e3"},
		{"no computer", EventQuery{ByEndpoint: true}, ""},
		{"account in any form", EventQuery{Username: "IVANOV"}, "e2,e1"},
		{"text in user name", EventQuery{Text: "petr"}, "e4,e3"},
		{"text matches the computer name", EventQuery{Text: "buh", TextEndpoints: []string{"pc-1"}}, "e2,e1"},
		{"channel", EventQuery{Channel: "usb"}, "e3,e1"},
		{"policy, both JSON forms", EventQuery{Policy: policy}, "e4,e1"},
		{"file hash, any case", EventQuery{Hash: hash[:12]}, "e4,e1"},
		{"severity", EventQuery{Severity: "high"}, "e4,e1"},
		{"matched only", EventQuery{Matched: true}, "e4,e1"},
		{"period", EventQuery{OccurredFrom: day(11, 0), OccurredBefore: day(13, 0)}, "e3,e2"},
		{"types", EventQuery{Types: []string{"web.upload", "file.modified"}}, "e4,e2"},
		{"receiving order after a cursor", EventQuery{After: &EventCursor{At: day(10, 9), ID: "e1"}, Order: ReceivedOrder, Limit: 2}, "e2,e3"},
		{"page", EventQuery{Limit: 2, Offset: 1}, "e3,e2"},
		{"identifiers", EventQuery{IDs: []string{"e3", "e1"}, Order: OldestFirst}, "e1,e3"},
	}
	for _, c := range cases {
		if got := ids(c.query); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	if count, err := store.Count(tx, EventQuery{Channel: "usb"}); err != nil || count != 2 {
		t.Errorf("count: %d %v", count, err)
	}
	byPolicy, err := store.CountBy(tx, EventQuery{}, ByPolicy)
	if err != nil || byPolicy[policy] != 2 || len(byPolicy) != 1 {
		t.Errorf("count by policy: %v %v", byPolicy, err)
	}
	byDay, err := store.CountBy(tx, EventQuery{}, ByDay)
	if err != nil || byDay["2026-11-10"] != 1 || len(byDay) != 4 {
		t.Errorf("count by day: %v %v", byDay, err)
	}
	byComputer, err := store.CountBy(tx, EventQuery{}, ByComputer)
	if err != nil || byComputer["pc-1"] != 2 || byComputer["pc-2"] != 2 {
		t.Errorf("count by computer: %v %v", byComputer, err)
	}
	if newest, err := store.Newest(tx, EventQuery{Channel: "web"}); err != nil || newest != day(11, 10) {
		t.Errorf("newest: %q %v", newest, err)
	}
	owners, err := store.Owners(tx, []string{"e1", "e3", "missing"})
	if err != nil || owners["e1"] != "pc-1" || owners["e3"] != "pc-2" || len(owners) != 2 {
		t.Errorf("owners: %v %v", owners, err)
	}
	devices, err := EventDevices(tx, []Event{*events[0]})
	if err != nil || devices["pc-1"].Hostname != "BUH-01" || devices["pc-1"].Department != "Бухгалтерия" {
		t.Errorf("devices: %v %v", devices, err)
	}
	// Retention: a held event and one linked to an incident stay.
	if err := store.Hold(tx, "e2"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("INSERT INTO policies (id, name, status, version, config, updated_at) VALUES (?, 'ИИН', 'active', 1, '{}', '')", policy); err != nil {
		t.Fatal(err)
	}
	incident := Incident{ID: "i1", Number: "INC-1", Title: "t", EndpointID: "pc-2", PolicyID: policy, Severity: "low", Status: "new",
		CreatedAt: day(12, 9), UpdatedAt: day(12, 9), EventIDs: ToJSON([]string{"e3"}), History: ToJSON([]M{})}
	if err := Insert(tx, "incidents", &incident); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("INSERT INTO incident_events (incident_id, event_id) VALUES (?, ?)", "i1", "e3"); err != nil {
		t.Fatal(err)
	}
	cutoff := day(14, 0)
	if expired, err := store.Expired(tx, cutoff); err != nil || expired != 2 {
		t.Errorf("expired: %d %v", expired, err)
	}
	if _, err := store.Purge(tx, cutoff); err != nil {
		t.Fatal(err)
	}
	if left := ids(EventQuery{Order: OldestFirst}); left != "e2,e3" {
		t.Errorf("after purge: %q", left)
	}
}

// TestAccountFilterMeansOneAccount: the user filter and the hiding of a restricted account (DT-05) find exactly the
// events whose user name AccountName reads as that account, whatever form the name was stored in.
func TestAccountFilterMeansOneAccount(t *testing.T) {
	db := scratchDB(t)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	addComputer(t, tx, "pc-1", "BUH-01", "Бухгалтерия")
	names := []string{`KAZTBU\Ivanov`, "ivanov@kaztbu.edu.kz", "a.ivanov@kaztbu.edu.kz", "petrivanov@kaztbu.edu.kz", `KAZTBU\a.ivanov`, "ivanov",
		`KAZTBU\ivanov@kaztbu.edu.kz`, "s.ivanov", "PC-07/ivanov@kaztbu.edu.kz", "PC-07/s.ivanov", "ivanov_admin", "ivanov2@kaztbu.edu.kz"}
	var events []*Event
	for n, name := range names {
		events = append(events, &Event{ID: "e" + string(rune('a'+n)), EndpointID: "pc-1", EventType: "usb.file_written",
			OccurredAt: Stamp(time.Date(2026, 11, 10, 9, n, 0, 0, time.UTC)), ReceivedAt: Stamp(time.Date(2026, 11, 10, 9, n, 0, 0, time.UTC)),
			Username: name, Severity: "low", Outcome: "audit", Details: ToJSON(M{}), Matches: ToJSON([]M{})})
	}
	store := Events()
	if err := store.Add(tx, events...); err != nil {
		t.Fatal(err)
	}
	found := func(q EventQuery) map[string]bool {
		t.Helper()
		rows, err := store.Find(tx, q)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, event := range rows {
			out[event.Username] = true
		}
		return out
	}
	for _, name := range names {
		account := AccountName(name)
		shown, hidden := found(EventQuery{Username: name}), found(EventQuery{Hidden: []string{account}})
		for _, other := range names {
			same := AccountName(other) == account
			if shown[other] != same {
				t.Errorf("filter by %q (account %q): %q found=%v, its account is %q", name, account, other, shown[other], AccountName(other))
			}
			if hidden[other] == same {
				t.Errorf("hiding %q: %q visible=%v, its account is %q", account, other, hidden[other], AccountName(other))
			}
		}
	}
}

func TestFileHashInput(t *testing.T) {
	for value, want := range map[string]bool{"9f86d081": true, "9F86D081884C": true, "9f86d08": false, "zz86d081": false, strings.Repeat("a", 65): false} {
		if IsFileHash(value) != want {
			t.Errorf("IsFileHash(%q) != %v", value, want)
		}
	}
}
