package core

import (
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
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
		{"same file, including legacy events", EventQuery{FileSHA256: strings.ToUpper(hash), Order: OldestFirst}, "e1,e4"},
		{"partial hash cannot identify the same file", EventQuery{FileSHA256: hash[:12]}, ""},
		{"severity", EventQuery{Severity: "high"}, "e4,e1"},
		{"matched only", EventQuery{Matched: true}, "e4,e1"},
		{"period", EventQuery{OccurredFrom: day(11, 0), OccurredBefore: day(13, 0)}, "e3,e2"},
		{"types", EventQuery{Types: []string{"web.upload", "file.modified"}}, "e4,e2"},
		{"receiving order after a cursor", EventQuery{After: &EventCursor{At: day(10, 9), ID: "e1"}, Order: ReceivedOrder, Limit: 2}, "e2,e3"},
		{"page", EventQuery{Limit: 2, Offset: 1}, "e3,e2"},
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
	// By person: «KAZTBU\Ivanov» and «ivanov@kaztbu.edu.kz» are one account.
	people, err := store.People(tx, EventQuery{})
	if err != nil || len(people) != 2 || people[0].Account != "ivanov" || people[1].Account != "petrov" {
		t.Fatalf("people: %+v %v", people, err)
	}
	ivanov, petrov := people[0], people[1]
	if ivanov.Events != 2 || ivanov.Matched != 1 || ivanov.Blocked != 1 || ivanov.BySeverity["high"] != 1 || len(ivanov.BySeverity) != 1 ||
		ivanov.Last != day(11, 9) || ivanov.Computers["pc-1"] != 2 || len(ivanov.Computers) != 1 {
		t.Errorf("ivanov: %+v", ivanov)
	}
	if petrov.Events != 2 || petrov.Matched != 1 || petrov.Blocked != 0 || petrov.BySeverity["high"] != 1 || petrov.Last != day(13, 9) || petrov.Computers["pc-2"] != 2 {
		t.Errorf("petrov: %+v", petrov)
	}
	if recent, err := store.People(tx, EventQuery{OccurredFrom: day(12, 0)}); err != nil || len(recent) != 1 || recent[0].Account != "petrov" || recent[0].Events != 2 {
		t.Errorf("people of a period: %+v %v", recent, err)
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
	if got := ids(EventQuery{Incident: "i1"}); got != "e3" {
		t.Errorf("the events of an incident: %q", got)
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
// events whose user name AccountName reads as that account, whatever form and alphabet the name was stored in: SQLite
// folds the case of Latin letters only, so «PC01\Айгерим» and «Администратор» were not found as «айгерим» and
// «администратор».
func TestAccountFilterMeansOneAccount(t *testing.T) {
	db := scratchDB(t)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	addComputer(t, tx, "pc-1", "BUH-01", "Бухгалтерия")
	names := []string{`KAZTBU\Ivanov`, "ivanov@kaztbu.edu.kz", "a.ivanov@kaztbu.edu.kz", "petrivanov@kaztbu.edu.kz", `KAZTBU\a.ivanov`, "ivanov",
		`KAZTBU\ivanov@kaztbu.edu.kz`, "s.ivanov", "PC-07/ivanov@kaztbu.edu.kz", "PC-07/s.ivanov", "ivanov_admin", "ivanov2@kaztbu.edu.kz",
		`PC01\Айгерим`, "АЙГЕРИМ@kaztbu.edu.kz", "айгерим", "Айгерим.С", "Администратор", `PC01\администратор`, "ӘСЕЛ", `KAZTBU\әсел`}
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
	if got := found(EventQuery{Username: "айгерим"}); len(got) != 3 || !got[`PC01\Айгерим`] || !got["АЙГЕРИМ@kaztbu.edu.kz"] {
		t.Errorf("«айгерим»: %v", got)
	}
}

func TestPeopleCountsOnlyCompleteHistoricalBulkBlocks(t *testing.T) {
	db := scratchDB(t)
	if err := db.InTx(func(tx *Tx) error {
		addComputer(t, tx, "pc-bulk", "LAB-BULK", "Lab")
		now := Now()
		for _, report := range []struct {
			channel string
			taken   int
		}{{"usb", 20}, {"usb", 19}, {"web", 0}} {
			event := Event{ID: UID(), EndpointID: "pc-bulk", EventType: BulkExportEvent, OccurredAt: now, ReceivedAt: now,
				Username: "student", Severity: "high", Outcome: "blocked", Matches: ToJSON([]M{}),
				Details: ToJSON(M{"channel": report.channel, "files": 20, "taken_back": report.taken})}
			if err := Events().Add(tx, &event); err != nil {
				return err
			}
		}
		people, err := Events().People(tx, EventQuery{Types: []string{BulkExportEvent}})
		if err != nil {
			return err
		}
		if len(people) != 1 || people[0].Events != 3 || people[0].Blocked != 1 {
			t.Fatalf("activity counted a partial or browser bulk report as blocked: %+v", people)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// TestEventAccountsOfEarlierEvents: the events stored before the accounts were kept (migration 0024) are found by
// their account as well; the migration reads their user names.
func TestEventAccountsOfEarlierEvents(t *testing.T) {
	db := scratchDB(t)
	if err := db.InTx(func(tx *Tx) error {
		addComputer(t, tx, "pc-1", "BUH-01", "Бухгалтерия")
		// The database as release 0.9 left it: events, no accounts of their names.
		// The migrations after 0024 go too: the migrator applies what is above the newest version it has.
		for _, table := range []string{"event_accounts", "mail_gateways", "mail_held", "mail_checks", "incident_documents", "issued_documents", "quarantine_items", "web_approvals", "incident_journal", "watch_capture_reports", "defender_detections", "ransomware_episodes", "endpoint_protection_health", "endpoint_quarantine_storage"} {
			if _, err := tx.Exec("DROP TABLE " + table); err != nil {
				return err
			}
		}
		if _, err := tx.Exec("DROP INDEX ix_recording_frames_order_sequence"); err != nil {
			return err
		}
		if _, err := tx.Exec("CREATE INDEX ix_recording_frames_order_time ON recording_frames (order_id, captured_at)"); err != nil {
			return err
		}
		if _, err := tx.Exec("ALTER TABLE watch_orders DROP COLUMN hourly_snapshots"); err != nil {
			return err
		}
		if _, err := tx.Exec("DROP INDEX ix_endpoints_revoked_agent_contact"); err != nil {
			return err
		}
		for _, column := range []string{"last_agent_contact_at", "last_agent_rejected_at", "revoked_agent_contact_key", "uninstall_claimed_at", "browser_extensions"} {
			if _, err := tx.Exec("ALTER TABLE endpoints DROP COLUMN " + column); err != nil {
				return err
			}
		}
		if _, err := tx.Exec("DELETE FROM schema_version WHERE version>=24"); err != nil {
			return err
		}
		for n, name := range []string{`PC01\Айгерим`, "Айгерим@kaztbu.edu.kz", "Администратор", "petrov", ""} {
			moment := Stamp(time.Date(2026, 11, 10, 9, n, 0, 0, time.UTC))
			if _, err := tx.Exec(`INSERT INTO dlp_events (id, endpoint_id, event_type, occurred_at, received_at, username, severity, outcome, details, matches, held)
				VALUES (?, 'pc-1', 'usb.file_written', ?, ?, ?, 'low', 'audit', '{}', '[]', ?)`, "old-"+string(rune('a'+n)), moment, moment, name, false); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	applied, err := db.Migrate()
	if err != nil || len(applied) == 0 || applied[0] != "0024_event_accounts" {
		t.Fatalf("migration: %v %v", applied, err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	count := func(q EventQuery) int64 {
		t.Helper()
		n, err := Events().Count(tx, q)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count(EventQuery{Username: "айгерим"}) != 2 || count(EventQuery{Username: `KAZTBU\АДМИНИСТРАТОР`}) != 1 || count(EventQuery{Hidden: []string{"айгерим"}}) != 3 {
		t.Errorf("earlier events by their accounts: %d %d %d", count(EventQuery{Username: "айгерим"}), count(EventQuery{Username: `KAZTBU\АДМИНИСТРАТОР`}),
			count(EventQuery{Hidden: []string{"айгерим"}}))
	}
}

// TestEventMomentBounds: a period compares right with both forms the moments of events are stored in — a whole second
// without a fraction (the intake, release 0.5.0) and with one (the server). An event at the very first second of a
// day belongs to that day, one at the first second of the next day does not.
func TestEventMomentBounds(t *testing.T) {
	db := scratchDB(t)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	addComputer(t, tx, "pc-1", "BUH-01", "Бухгалтерия")
	moments := map[string]string{
		"midnight": "2026-11-19T19:00:00+00:00", "midnight-stamp": "2026-11-19T19:00:00.000000+00:00", "before": "2026-11-19T18:59:59.999999+00:00",
		"last": "2026-11-20T18:59:59.999999+00:00", "next": "2026-11-20T19:00:00+00:00", "next-stamp": "2026-11-20T19:00:00.000000+00:00",
	}
	for id, moment := range moments {
		if err := Events().Add(tx, &Event{ID: id, EndpointID: "pc-1", EventType: "usb.file_written", OccurredAt: moment, ReceivedAt: moment,
			Severity: "low", Outcome: "audit", Details: ToJSON(M{}), Matches: ToJSON([]M{})}); err != nil {
			t.Fatal(err)
		}
	}
	// 20 November in Almaty (UTC+5), as the console asks for it.
	start, end := Stamp(time.Date(2026, 11, 19, 19, 0, 0, 0, time.UTC)), Stamp(time.Date(2026, 11, 20, 18, 59, 59, 999999000, time.UTC))
	next := Stamp(time.Date(2026, 11, 20, 19, 0, 0, 0, time.UTC))
	for name, q := range map[string]EventQuery{
		"from … until":  {OccurredFrom: start, OccurredUntil: end, Order: OldestFirst},
		"from … before": {OccurredFrom: start, OccurredBefore: next, Order: OldestFirst},
		"received":      {ReceivedFrom: start, ReceivedUntil: end, Order: OldestFirst},
	} {
		found, err := Events().Find(tx, q)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for _, event := range found {
			got[event.ID] = true
		}
		if len(got) != 3 || !got["midnight"] || !got["midnight-stamp"] || !got["last"] {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// TestEventsOfALargeIncident: an incident may hold more events than SQLite binds values in one statement (32 766). Its
// events, and those that stay visible while its account is restricted, are read through its links, not as a list.
func TestEventsOfALargeIncident(t *testing.T) {
	db := scratchDB(t)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	addComputer(t, tx, "pc-1", "BUH-01", "Бухгалтерия")
	if _, err := tx.Exec("INSERT INTO policies (id, name, status, version, config, updated_at) VALUES ('p1', 'Флешка', 'active', 1, '{}', '')"); err != nil {
		t.Fatal(err)
	}
	const total = 33000
	opened := Stamp(time.Date(2026, 11, 10, 9, 0, 0, 0, time.UTC))
	for _, incident := range []Incident{{ID: "open", Number: "INC-OPEN", Status: "investigating"}, {ID: "closed", Number: "INC-CLOSED", Status: "closed"}} {
		incident.Title, incident.EndpointID, incident.PolicyID, incident.Severity, incident.Username = "Флешка", "pc-1", "p1", "high", "айгерим"
		incident.CreatedAt, incident.UpdatedAt, incident.EventIDs, incident.History = opened, opened, ToJSON([]string{}), ToJSON([]M{})
		if err := Insert(tx, "incidents", &incident); err != nil {
			t.Fatal(err)
		}
	}
	for n := 0; n < total+1; n++ {
		moment := Stamp(time.Date(2026, 11, 10, 9, 0, 0, n*1000, time.UTC))
		id := "e" + strconv.Itoa(n)
		if err := Events().Add(tx, &Event{ID: id, EndpointID: "pc-1", EventType: "file.removable_write", OccurredAt: moment, ReceivedAt: moment,
			Username: `PC01\Айгерим`, Severity: "high", Outcome: "audit", Details: ToJSON(M{}), Matches: ToJSON([]M{})}); err != nil {
			t.Fatal(err)
		}
		incident := "open"
		if n == total {
			incident = "closed"
		}
		if _, err := tx.Exec("INSERT INTO incident_events (incident_id, event_id) VALUES (?, ?)", incident, id); err != nil {
			t.Fatal(err)
		}
	}
	page, err := Events().Find(tx, EventQuery{Incident: "open", Limit: 500})
	if err != nil || len(page) != 500 || page[0].ID != "e"+strconv.Itoa(total-1) {
		t.Fatalf("the newest page of the incident: %d events, %v", len(page), err)
	}
	if linked, err := Events().Count(tx, EventQuery{Incident: "open"}); err != nil || linked != total {
		t.Fatalf("the events of the incident: %d %v", linked, err)
	}
	// Restricted: the events of the open incident stay, the one of the closed incident leaves.
	visible, err := Events().Count(tx, EventQuery{Hidden: []string{"айгерим"}})
	if err != nil || visible != total {
		t.Fatalf("visible while restricted: %d %v", visible, err)
	}
}

func TestFileHashInput(t *testing.T) {
	for value, want := range map[string]bool{"9f86d081": true, "9F86D081884C": true, "9f86d08": false, "zz86d081": false, strings.Repeat("a", 65): false} {
		if IsFileHash(value) != want {
			t.Errorf("IsFileHash(%q) != %v", value, want)
		}
	}
}
