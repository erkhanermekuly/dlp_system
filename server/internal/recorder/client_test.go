package recorder

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func TestCheckServer(t *testing.T) {
	for server, ok := range map[string]bool{
		"https://dlp.university.example": true,
		"http://127.0.0.1:8000":          true,
		"http://localhost:8000":          true,
		"http://[::1]:8000":              true,
		"http://dlp.university.example":  false,
		"ftp://dlp":                      false,
		"dlp.university.example":         false,
	} {
		if (CheckServer(server) == nil) != ok {
			t.Errorf("%s: accepted=%v", server, !ok)
		}
	}
}

func TestEnrollSavesTheIdentityAndRetriesWithTheSameKey(t *testing.T) {
	s := newStub(t)
	path := filepath.Join(t.TempDir(), "etc", "recorder.json")
	ctx := context.Background()

	s.set(func(s *stub) { s.enrollCode = 500 }) // the answer is lost on the way
	if _, err := Enroll(ctx, s.srv.URL, "one-time", "srv-db1", "Linux Debian 12", "", path); StatusOf(err) != 500 {
		t.Fatalf("enroll against a failing server: %v", err)
	}
	s.set(func(s *stub) { s.enrollCode = 0 })
	id, err := Enroll(ctx, s.srv.URL, "one-time", "srv-db1", "Linux Debian 12", "", path)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	first, second := s.enrolls[0], s.enrolls[1]
	s.mu.Unlock()
	if first["agent_key"] != second["agent_key"] || len(first["agent_key"].(string)) != 64 {
		t.Fatal("the repeated enrollment did not use the same device key")
	}
	for _, field := range []string{"token", "hostname", "os", "agent_version"} {
		if second[field] == "" || second[field] == nil {
			t.Fatalf("enroll without %s: %v", field, second)
		}
	}
	if second["agent_version"] != Version || second["hostname"] != "srv-db1" || second["token"] != "one-time" {
		t.Fatalf("enroll body %v", second)
	}
	saved, err := LoadIdentity(path)
	if err != nil || saved.EndpointID != "ep-1" || saved.AgentToken != id.AgentToken || saved.Server != s.srv.URL {
		t.Fatalf("%v %+v", err, saved)
	}
	if _, err := os.Stat(path + ".pending"); !os.IsNotExist(err) {
		t.Fatal("the pending key outlived the enrollment")
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
			t.Fatalf("identity mode %v", info.Mode().Perm())
		}
	}
	s.set(func(s *stub) { s.enrollCode = 401 })
	if _, err := Enroll(ctx, s.srv.URL, "used", "srv-db1", "", "", filepath.Join(t.TempDir(), "x.json")); StatusOf(err) != 401 {
		t.Fatalf("a used token: %v", err)
	}
}

func TestHeartbeatAndPolicy(t *testing.T) {
	s := newStub(t)
	c := s.client(t)
	ctx := context.Background()
	seconds, err := c.Heartbeat(ctx)
	if err != nil || seconds != 60 {
		t.Fatal(seconds, err)
	}
	s.mu.Lock()
	beat := s.heartbeats[0]
	s.mu.Unlock()
	raw, _ := json.Marshal(beat)
	if string(raw) != `{"agent_version":"`+Version+`","capabilities":["session.terminal"],"username":""}` {
		t.Fatalf("heartbeat body %s", raw)
	}
	got, err := c.Policy(ctx)
	if err != nil || got == nil || got.Scope != "all" || !got.ShowIndicator {
		t.Fatalf("%v %+v", err, got)
	}
	s.set(func(s *stub) {
		s.sessions = `{"scope":"privileged","accounts":["a.ivanov"],"interval_seconds":5,"show_indicator":false,"exclusions":{"processes":["keepass.exe"],"titles":[]}}`
	})
	if got, err := c.Policy(ctx); err != nil || got.Scope != "privileged" || !slices.Equal(got.Accounts, []string{"a.ivanov"}) {
		t.Fatalf("%v %+v", err, got)
	}
	s.set(func(s *stub) { s.sessions = "null" })
	if got, err := c.Policy(ctx); err != nil || got != nil {
		t.Fatalf("null: %v %+v", err, got)
	}
	s.set(func(s *stub) { s.sessions = "" })
	if got, err := c.Policy(ctx); err != nil || got != nil {
		t.Fatalf("missing field: %v %+v", err, got)
	}
	s.set(func(s *stub) { s.sessions = `{"scope":"everything"}` })
	if _, err := c.Policy(ctx); err == nil {
		t.Fatal("an unknown scope was accepted")
	}
	wrong, _ := NewClient(s.srv.URL, "other", "")
	if _, err := wrong.Heartbeat(ctx); StatusOf(err) != 401 {
		t.Fatalf("a wrong token: %v", err)
	}
}

func TestSendPartOutcomes(t *testing.T) {
	s := newStub(t)
	c := s.client(t)
	ctx := context.Background()
	id := NewUUID()
	if _, err := c.ReportSessions(ctx, []SessionReport{{ID: id, Username: "a.ivanov", Protocol: "ssh", StartedAt: Stamp(t0)}}); err != nil {
		t.Fatal(err)
	}
	body := func(seq int) []byte {
		p := Part{SessionID: id, Seq: seq, StartedAt: Stamp(t0), Width: 80, Height: 24, Events: []Event{{0, "o", "x"}}}
		raw, _ := p.Encode()
		return raw
	}
	expect := func(name string, raw []byte, want PartOutcome, wantStatus int) {
		t.Helper()
		got, err := c.SendPart(ctx, raw)
		if wantStatus != 0 {
			if StatusOf(err) != wantStatus {
				t.Fatalf("%s: %v %v", name, got, err)
			}
			return
		}
		if err != nil || got != want {
			t.Fatalf("%s: %v %v", name, got, err)
		}
	}
	expect("stored", body(0), PartStored, 0)
	expect("duplicate", body(0), PartStored, 0)
	other := Part{SessionID: NewUUID(), StartedAt: Stamp(t0), Width: 80, Height: 24, Events: []Event{{0, "o", "x"}}}
	raw, _ := other.Encode()
	expect("unknown session", raw, PartGone, 0)
	for code, want := range map[int]PartOutcome{409: PartGone, 413: PartRejected, 422: PartRejected, 400: PartRejected} {
		s.set(func(s *stub) { s.partCode = func(Part) int { return code } })
		expect("status", body(1), want, 0)
	}
	for _, code := range []int{500, 503, 429, 401} {
		s.set(func(s *stub) { s.partCode = func(Part) int { return code } })
		expect("retry later", body(1), 0, code)
	}
	if _, err := c.ReportSessions(ctx, nil); err == nil {
		t.Fatal("an empty report was sent")
	}
	if _, err := c.ReportSessions(ctx, make([]SessionReport, 51)); err == nil {
		t.Fatal("51 sessions were sent in one report")
	}
}
