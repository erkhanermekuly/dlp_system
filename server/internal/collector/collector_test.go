package collector

import (
	"encoding/json"
	"strings"
	"testing"
)

// text is the event as it goes to the server; the tests look for things that must never be in it.
func text(t *testing.T, event *Event) string {
	t.Helper()
	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func parse(t *testing.T, format, line, source string) *Event {
	t.Helper()
	event, err := ParseLine(format, line, source)
	if err != nil {
		t.Fatalf("ParseLine(%s): %v", format, err)
	}
	if event == nil {
		t.Fatalf("ParseLine(%s): the line gave no event", format)
	}
	return event
}

func TestSquidMinimizesURLAndDoesNotClaimUpload(t *testing.T) {
	line := "1794294000.123 10 192.0.2.1 TCP_MISS/200 125 POST https://example.invalid/private?token=secret - DIRECT/192.0.2.2 text/plain"
	event := parse(t, "squid", line, "stable-source-offset")
	if event.EventType != "web.request_observed" {
		t.Errorf("event type: %q", event.EventType)
	}
	if event.Details["domain"] != "example.invalid" {
		t.Errorf("domain: %v", event.Details["domain"])
	}
	if sent := text(t, event); strings.Contains(sent, "token") || strings.Contains(sent, "private") {
		t.Errorf("the path or the query of the request leaked: %s", sent)
	}
	if again := parse(t, "squid", line, "stable-source-offset"); again.EventID != event.EventID {
		t.Errorf("the identifier is not stable: %s and %s", event.EventID, again.EventID)
	}
	if event.Details["enforcement_status"] != "audit" {
		t.Errorf("enforcement status: %v", event.Details["enforcement_status"])
	}
}

func TestMailAdapterDoesNotStoreRecipientOrBody(t *testing.T) {
	line, _ := json.Marshal(map[string]string{
		"timestamp": "2026-11-10T07:00:00Z",
		"message":   "host postfix/smtp[42]: ABC123: to=<person@example.invalid>, relay=smtp, delay=1, status=sent (250 OK)",
	})
	event := parse(t, "postfix-json", string(line), "mail-source-offset")
	if event.Details["domain"] != "example.invalid" || strings.Contains(text(t, event), "person") {
		t.Errorf("the recipient must be reduced to the domain: %s", text(t, event))
	}
	if event.Details["delivery_status"] != "sent" {
		t.Errorf("delivery status: %v", event.Details["delivery_status"])
	}
}

func TestJSONAdapterCannotClaimBlocking(t *testing.T) {
	line := `{"event_type": "print.job_observed", "occurred_at": "2026-11-10T07:00:00Z", "details": {"enforcement_status": "blocked"}}`
	event := parse(t, "jsonl", line, "print-source-offset")
	if event.Details["enforcement_status"] != "audit" {
		t.Errorf("enforcement status: %v", event.Details["enforcement_status"])
	}
}

// The identifiers and values below were produced by the collector of release 0.5.0 (Python:
// uuid5(NAMESPACE_URL, source), datetime.isoformat). A log line it already delivered must get the
// same identifier here, otherwise the server would store the event a second time.
func TestEventsEqualThoseOfRelease050(t *testing.T) {
	identifiers := map[string]string{
		"stable-source-offset": "d956511d-9073-5eda-afb8-5842b1467533",
		"mail-source-offset":   "7e06c416-b1a5-5ea2-b906-4a6f539fd297",
		"print-source-offset":  "3d3ae2ec-17d1-5f29-a494-bee3fe703954",
		"int:1:0:abc":          "79af8004-ad98-5200-b343-ec227a3a0289",
		"журнал:1":             "82813e7c-0596-56aa-8d17-1b7676fb71e1",
		"":                     "1b4db7eb-4057-5ddf-91e0-36dec72071f5",
	}
	for source, want := range identifiers {
		if got := EventID(source); got != want {
			t.Errorf("EventID(%q) = %s, want %s", source, got, want)
		}
	}

	squid := parse(t, "squid", "1794294000.123 10 192.0.2.1 TCP_MISS/200 125 CONNECT Example.Invalid:443 alice DIRECT/192.0.2.2 -", "s")
	if squid.OccurredAt != "2026-11-10T07:00:00.123000+00:00" || squid.Username != "alice" || squid.Details["domain"] != "example.invalid" {
		t.Errorf("squid: %s", text(t, squid))
	}
	if sent := text(t, squid); !strings.Contains(sent, `"response_bytes":125`) || !strings.Contains(sent, `"elapsed_ms":10`) {
		t.Errorf("squid numbers must stay numbers: %s", sent)
	}
	whole := parse(t, "squid", "1794294000 10 192.0.2.1 TCP_MISS/200 125 GET http://example.invalid/ - DIRECT/192.0.2.2 -", "s")
	if whole.OccurredAt != "2026-11-10T07:00:00+00:00" || whole.Username != "" {
		t.Errorf("squid without a fraction: %s", text(t, whole))
	}

	for stamp, want := range map[string]string{
		"2026-11-10T07:00:00Z":             "2026-11-10T07:00:00+00:00",
		"2026-11-10T13:00:00.5+06:00":      "2026-11-10T07:00:00.500000+00:00",
		"2026-11-10 02:30:00,123456-0430":  "2026-11-10T07:00:00.123456+00:00",
		"20261110T070000+00":               "2026-11-10T07:00:00+00:00",
		"2026-11-10T07:00+00:00":           "2026-11-10T07:00:00+00:00",
		"2026-11-09T24:00:00+00:00":        "2026-11-10T00:00:00+00:00",
		"2026-11-10T07:00:00.1234567+0000": "2026-11-10T07:00:00.123456+00:00",
	} {
		line, _ := json.Marshal(map[string]string{"timestamp": stamp, "message": "mx postfix/smtp[7]: 4F1A2B: to=<a@Example.Invalid>, status=deferred (timeout)"})
		mail := parse(t, "postfix-json", string(line), "m")
		if mail.OccurredAt != want || mail.Details["domain"] != "example.invalid" || mail.Details["queue_id"] != "4F1A2B" || mail.Details["delivery_status"] != "deferred" {
			t.Errorf("postfix %q: %s, want %s", stamp, text(t, mail), want)
		}
	}
}

func TestLinesThatAreNotEvents(t *testing.T) {
	other, _ := json.Marshal(map[string]string{"timestamp": "2026-11-10T07:00:00Z", "message": "host postfix/qmgr[42]: ABC123: removed"})
	if event, err := ParseLine("postfix-json", string(other), "x"); event != nil || err != nil {
		t.Errorf("a line that is not a delivery must be skipped: %v, %v", event, err)
	}
	naive, _ := json.Marshal(map[string]string{"timestamp": "2026-11-10T07:00:00", "message": "host postfix/smtp[42]: ABC123: to=<a@b.invalid>, status=sent"})
	if _, err := ParseLine("postfix-json", string(naive), "x"); err == nil || err.Error() != "Timestamp must include timezone" {
		t.Errorf("a time without a zone must be refused: %v", err)
	}
	if _, err := ParseLine("squid", "1794294000.123 10 192.0.2.1", "x"); err == nil || err.Error() != "Expected native Squid access.log format" {
		t.Errorf("a short Squid line must be refused: %v", err)
	}
	if _, err := ParseLine("jsonl", `{"occurred_at": "2026-11-10T07:00:00Z"}`, "x"); err == nil {
		t.Error("an event without a type must be refused")
	}
	if _, err := ParseLine("syslog", "anything", "x"); err == nil || err.Error() != "Unknown format" {
		t.Errorf("an unknown format must be refused: %v", err)
	}
}
