package core

import "testing"

func TestEnforcementStatus(t *testing.T) {
	matched := ToJSON([]M{{"id": "p"}})
	none := ToJSON([]M{})
	cases := []struct {
		event Event
		want  string
	}{
		{Event{EventType: "web.upload", Outcome: "blocked", Matches: matched, Details: ToJSON(M{})}, "blocked"},
		{Event{EventType: "web.upload", Outcome: "unverified", Matches: matched, Details: ToJSON(M{})}, "audit"},
		{Event{EventType: "file.inspected", Outcome: "failed", Matches: matched, Details: ToJSON(M{})}, "failed"},
		{Event{EventType: "usb.access_requested", Outcome: "audit", Matches: none, Details: ToJSON(M{})}, "approval_pending"},
		{Event{EventType: "file.inspected", Outcome: "audit", Matches: matched, Details: ToJSON(M{"inspection_status": "not_inspected", "reason": "encrypted"})}, "not_inspected"},
		{Event{EventType: "file.created", Outcome: "audit", Matches: none, Details: ToJSON(M{"inspection_status": "not_inspected"})}, "allowed"},
		{Event{EventType: "usb.observed", Outcome: "audit", Matches: matched, Details: ToJSON(M{})}, "audit"},
		{Event{EventType: BulkExportEvent, Outcome: "blocked", Details: ToJSON(M{"channel": "usb", "files": 20, "taken_back": 19})}, "failed"},
		{Event{EventType: BulkExportEvent, Outcome: "blocked", Details: ToJSON(M{"channel": "usb", "files": 20, "taken_back": 20})}, "blocked"},
		{Event{EventType: BulkExportEvent, Outcome: "blocked", Details: ToJSON(M{"channel": "web", "files": 20, "taken_back": 0})}, "audit"},
	}
	for _, c := range cases {
		got := EnforcementStatus(&c.event)
		if got != c.want {
			t.Errorf("%s/%s: %s, want %s", c.event.EventType, c.event.Outcome, got, c.want)
		}
		known := false
		for _, value := range EnforcementStatuses {
			known = known || value == got
		}
		if !known {
			t.Errorf("%s is not in the vocabulary of AP-05", got)
		}
	}
}
