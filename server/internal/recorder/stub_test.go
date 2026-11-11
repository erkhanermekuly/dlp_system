package recorder

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"
)

// stub plays the DLP server's side of docs/server-sessions.md, as far as the recorder uses it.
type stub struct {
	t   *testing.T
	srv *httptest.Server

	mu         sync.Mutex
	sessions   string // the "sessions" field as JSON; "" leaves the field out
	reports    []SessionReport
	parts      map[string][]Part // stored parts by session
	refuse     map[string]bool   // sessions answered in "refused"
	reportCode []int             // statuses to answer /sessions with before answering normally
	partCode   func(p Part) int  // status for a part; 0 means store it
	heartbeats []map[string]any
	enrolls    []map[string]any
	enrollCode int
	requests   []string
}

const stubToken = "agent-token-0123456789"

func newStub(t *testing.T) *stub {
	s := &stub{t: t, sessions: `{"scope":"all","accounts":[],"interval_seconds":5,"show_indicator":true}`,
		parts: map[string][]Part{}, refuse: map[string]bool{}}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *stub) client(t *testing.T) *Client {
	c, err := NewClient(s.srv.URL, stubToken, "")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (s *stub) answer(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

func (s *stub) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, r.Method+" "+r.URL.Path)
	raw, _ := io.ReadAll(r.Body)
	if r.URL.Path == "/api/v1/agents/enroll" {
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		s.enrolls = append(s.enrolls, body)
		if s.enrollCode != 0 {
			s.answer(w, s.enrollCode, map[string]any{"detail": "Регистрационный токен недействителен"})
			return
		}
		s.answer(w, http.StatusCreated, map[string]any{"endpoint_id": "ep-1", "agent_token": body["agent_key"], "poll_seconds": 60})
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+stubToken {
		s.answer(w, http.StatusUnauthorized, map[string]any{"detail": "no"})
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "POST /api/v1/agents/heartbeat":
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		s.heartbeats = append(s.heartbeats, body)
		s.answer(w, http.StatusOK, map[string]any{"server_time": Stamp(time.Now()), "poll_seconds": 60})
	case "GET /api/v1/agents/policy":
		out := `{"policies":[],"watch":[],"server_time":"x"`
		if s.sessions != "" {
			out += `,"sessions":` + s.sessions
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, out+"}")
	case "POST /api/v1/agents/sessions":
		if len(s.reportCode) > 0 {
			code := s.reportCode[0]
			s.reportCode = s.reportCode[1:]
			s.answer(w, code, map[string]any{"detail": "stub"})
			return
		}
		var body struct {
			Sessions []SessionReport `json:"sessions"`
		}
		if err := json.Unmarshal(raw, &body); err != nil || len(body.Sessions) < 1 || len(body.Sessions) > 50 {
			s.answer(w, http.StatusUnprocessableEntity, map[string]any{"detail": "bad batch"})
			return
		}
		refused := []string{}
		for _, report := range body.Sessions {
			if s.refuse[report.ID] {
				refused = append(refused, report.ID)
				continue
			}
			s.reports = append(s.reports, report)
		}
		s.answer(w, http.StatusOK, map[string]any{"accepted": len(body.Sessions) - len(refused), "refused": refused})
	case "POST /api/v1/agents/session-terminal":
		if len(raw) > MaxBody {
			s.answer(w, http.StatusRequestEntityTooLarge, map[string]any{"detail": "too large"})
			return
		}
		var p Part
		if err := json.Unmarshal(raw, &p); err != nil {
			s.answer(w, http.StatusUnprocessableEntity, map[string]any{"detail": err.Error()})
			return
		}
		for _, e := range p.Events {
			if e.Code == "i" {
				s.answer(w, http.StatusUnprocessableEntity, map[string]any{"detail": "keyboard input is not recorded"})
				return
			}
		}
		known := slices.ContainsFunc(s.reports, func(r SessionReport) bool { return r.ID == p.SessionID })
		if !known {
			s.answer(w, http.StatusConflict, map[string]any{"detail": "unknown session"})
			return
		}
		if s.partCode != nil {
			if code := s.partCode(p); code != 0 {
				s.answer(w, code, map[string]any{"detail": "stub"})
				return
			}
		}
		for _, have := range s.parts[p.SessionID] {
			if have.Seq == p.Seq {
				s.answer(w, http.StatusOK, map[string]any{"duplicate": true})
				return
			}
		}
		s.parts[p.SessionID] = append(s.parts[p.SessionID], p)
		s.answer(w, http.StatusOK, map[string]any{"stored": true})
	default:
		s.answer(w, http.StatusNotFound, map[string]any{"detail": "not found"})
	}
}

func (s *stub) set(f func(s *stub)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(s)
}

func (s *stub) snapshot() (reports []SessionReport, parts map[string][]Part, requests []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	parts = map[string][]Part{}
	for k, v := range s.parts {
		parts[k] = slices.Clone(v)
	}
	return slices.Clone(s.reports), parts, slices.Clone(s.requests)
}
