package core

import (
	"fmt"
	"os"
	"testing"
	"time"
)

// TestEventDelay checks DP-06: the delay is the median over the computers, so one laptop that brings a week of queued
// events does not read as a slow server, while every computer late does.
func TestEventDelay(t *testing.T) {
	db := scratchDB(t)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	add := func(computer string, n int, late time.Duration) {
		t.Helper()
		for i := 0; i < n; i++ {
			received := now.Add(-time.Duration(i) * 10 * time.Second)
			event := &Event{ID: fmt.Sprintf("%s-%d-%d", computer, late, i), EndpointID: computer, EventType: "usb.file_written",
				OccurredAt: Stamp(received.Add(-late)), ReceivedAt: Stamp(received), Details: ToJSON(M{}), Matches: ToJSON([]M{})}
			if err := Events().Add(tx, event); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, id := range []string{"pc-1", "pc-2", "pc-3", "laptop"} {
		addComputer(t, tx, id, id, "Бухгалтерия")
	}
	limit := 10 * time.Minute
	add("pc-1", 10, 2*time.Second)
	add("pc-2", 10, 3*time.Second)
	add("laptop", 60, 7*24*time.Hour) // back after a week away
	// Received before the window and after the moment of the measurement: not counted.
	if err := Events().Add(tx, &Event{ID: "old", EndpointID: "pc-3", EventType: "x", OccurredAt: Stamp(now.Add(-48 * time.Hour)),
		ReceivedAt: Stamp(now.Add(-time.Hour)), Details: ToJSON(M{}), Matches: ToJSON([]M{})}); err != nil {
		t.Fatal(err)
	}
	delay, err := MeasureEventDelay(tx, now, limit)
	if err != nil {
		t.Fatal(err)
	}
	if delay.Events != 80 || delay.Computers != 3 || delay.Delayed != 1 || delay.Median != 3*time.Second || delay.P95 != 7*24*time.Hour {
		t.Fatalf("one late laptop: %+v", delay)
	}
	add("pc-1", 30, 30*time.Minute)
	add("pc-2", 30, 40*time.Minute)
	if delay, err = MeasureEventDelay(tx, now, limit); err != nil {
		t.Fatal(err)
	}
	if delay.Delayed != 3 || delay.Median <= limit {
		t.Fatalf("every computer late: %+v", delay)
	}
	if delay, err = MeasureEventDelay(tx, now.Add(-24*time.Hour), limit); err != nil || delay.Events != 0 || delay.Median != 0 {
		t.Fatalf("nothing received in the window: %+v %v", delay, err)
	}
}

// TestStalledRecipients: a recipient counts as stalled when its latest delivery failed and it took nothing for longer
// than the grace; a new recipient gets the grace from its creation.
func TestStalledRecipients(t *testing.T) {
	db := scratchDB(t)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	at := func(ago time.Duration) string {
		if ago < 0 {
			return ""
		}
		return Stamp(now.Add(-ago))
	}
	add := func(id string, enabled bool, created, ok, failed time.Duration) {
		t.Helper()
		if _, err := tx.Exec(`INSERT INTO outbound_targets (id, name, kind, enabled, settings, secret, streams, min_severity, created_at, created_by,
			cursor_audit, cursor_event_at, cursor_event_id, cursor_incident_at, cursor_incident_id, sent, failed, last_ok_at, last_error, last_error_at)
			VALUES (?, ?, 'syslog', ?, '{}', '', '[]', 'low', ?, 'admin', 0, '', '', '', '', 0, 0, ?, 'connection refused', ?)`,
			id, "SIEM "+id, enabled, at(created), at(ok), at(failed)); err != nil {
			t.Fatal(err)
		}
	}
	grace := 3 * time.Minute
	add("failing", true, 48*time.Hour, time.Hour, time.Minute)        // fails, last success an hour ago
	add("recovered", true, 48*time.Hour, time.Minute, 10*time.Minute) // the latest attempt went through
	add("new", true, time.Minute, -1, 30*time.Second)                 // fails, but was created a minute ago
	add("off", false, 48*time.Hour, time.Hour, time.Minute)           // switched off
	add("never", true, time.Hour, -1, time.Minute)                    // never delivered anything
	stalled, err := StalledRecipients(tx, now, grace)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, target := range stalled {
		got = append(got, target.ID)
	}
	if fmt.Sprint(got) != "[failing never]" {
		t.Fatalf("stalled recipients: %v", got)
	}
}

// TestDiskUsage: the folders on one file system are reported once, together; a missing folder is left out.
func TestDiskUsage(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	t.Setenv("DLP_DISK_PATHS", first+string(os.PathListSeparator)+second+string(os.PathListSeparator)+first+"-missing")
	spaces := DiskUsage()
	if len(spaces) != 1 || len(spaces[0].Paths) != 2 || spaces[0].Total == 0 || spaces[0].Free > spaces[0].Total {
		t.Fatalf("two folders of one file system: %+v", spaces)
	}
	if percent := spaces[0].FreePercent(); percent <= 0 || percent > 100 {
		t.Fatalf("free share %v", percent)
	}
}
