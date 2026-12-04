package assistant

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestProviderSendsContextToLocalModel(t *testing.T) {
	const question = "Есть ли критические инциденты?"
	const incidentID = "test-internal-id"
	const incidentNumber = "INC-2026-0001"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer test-key" {
			t.Errorf("unexpected model request %s %s", r.Method, r.URL.Path)
		}
		var request completionRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		if request.Model != "qwen3:8b" || request.Stream || len(request.Messages) != 2 || request.MaxTokens == 0 || request.ReasoningEffort != "none" {
			t.Errorf("unexpected completion request: %+v", request)
			return
		}
		if request.Messages[0].Role != "system" || !strings.HasSuffix(request.Messages[0].Content, "Kazakh.") || request.Messages[1].Role != "user" {
			t.Error("unexpected system or user message")
		}
		var input struct {
			Scope    string   `json:"scope"`
			Question string   `json:"question"`
			Snapshot Snapshot `json:"snapshot"`
		}
		if err := json.Unmarshal([]byte(request.Messages[1].Content), &input); err != nil || input.Question != question ||
			input.Scope != "selected_incident" || input.Snapshot.Incident == nil || input.Snapshot.Incident.Number != incidentNumber ||
			input.Snapshot.Incident.ID != "" || len(input.Snapshot.Incidents.Priority) != 0 {
			t.Errorf("unexpected model input: %+v (%v)", input, err)
		}
		_, _ = io.WriteString(w, `{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"  Талдау дайын.  "}}]}`)
	}))
	t.Cleanup(server.Close)

	provider, err := NewProvider(Config{BaseURL: server.URL + "/v1/", Model: "qwen3:8b", APIKey: "test-key"})
	if err != nil {
		t.Fatal(err)
	}
	incident := IncidentContext{ID: incidentID, Number: incidentNumber}
	snapshot := Snapshot{Incidents: IncidentSummary{Priority: []IncidentContext{incident}}, Incident: &incident}
	answer, err := provider.Generate(t.Context(), "kk", question, snapshot)
	if err != nil || answer != "Талдау дайын." {
		t.Fatalf("Generate returned %q, %v", answer, err)
	}
	if snapshot.Incident.ID != incidentID || snapshot.Incidents.Priority[0].ID != incidentID {
		t.Fatal("Generate mutated the console snapshot")
	}
}

func TestProviderRejectsUnusableResponses(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"upstream error", http.StatusUnauthorized, `{"secret":"model-key"}`, ErrUnavailable},
		{"empty", http.StatusOK, `{"choices":[{"message":{"content":" "}}]}`, ErrInvalidResponse},
		{"tool call", http.StatusOK, `{"choices":[{"message":{"content":"answer", "tool_calls":[{}]}}]}`, ErrInvalidResponse},
		{"truncated", http.StatusOK, `{"choices":[{"finish_reason":"length","message":{"content":"answer"}}]}`, ErrInvalidResponse},
		{"oversized", http.StatusOK, strings.Repeat("x", maxResponseBytes+1), ErrInvalidResponse},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			}))
			t.Cleanup(server.Close)
			provider, err := NewProvider(Config{BaseURL: server.URL, Model: "local-model"})
			if err != nil {
				t.Fatal(err)
			}
			answer, err := provider.Generate(t.Context(), "en", "What is the current status?", Snapshot{})
			if answer != "" || !errors.Is(err, tt.want) {
				t.Fatalf("Generate returned %q, %v; want empty answer and %v", answer, err, tt.want)
			}
		})
	}
}

func TestProviderDoesNotFollowRedirects(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" {
			t.Errorf("visited redirect target %s", r.URL.Path)
			return
		}
		http.Redirect(w, r, "/different-path", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(server.Close)
	provider, err := NewProvider(Config{BaseURL: server.URL, Model: "local-model"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Generate(t.Context(), "ru", "Проверь состояние", Snapshot{}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("redirect returned %v", err)
	}
}

func TestProviderRejectsPublicAndLinkLocalAddresses(t *testing.T) {
	for _, host := range []string{"8.8.8.8", "169.254.169.254", "0.0.0.0", "[2001:4860:4860::8888]"} {
		if _, err := NewProvider(Config{BaseURL: "http://" + host + "/v1", Model: "local-model"}); err == nil {
			t.Errorf("accepted address %s", host)
		}
	}
	for _, literal := range []string{"127.0.0.1", "10.1.2.3", "172.17.0.1", "192.168.1.1", "::1", "fd00::2", "::ffff:127.0.0.1"} {
		if !allowedModelAddress(netip.MustParseAddr(literal)) {
			t.Errorf("rejected local address %s", literal)
		}
	}
	if conn, err := dialModel(context.Background(), "tcp", "169.254.169.254:80"); !errors.Is(err, ErrUnavailable) || conn != nil {
		t.Fatalf("dialModel accepted an out-of-scope address: %v", err)
	}
}

func TestProviderRejectsCloudModelAliases(t *testing.T) {
	for _, model := range []string{"gemma4:cloud", "gpt-oss:120b-cloud"} {
		provider, err := NewProvider(Config{BaseURL: "http://127.0.0.1:11434/v1", Model: model})
		if err == nil || provider != nil {
			t.Errorf("accepted Ollama cloud alias %s", model)
		}
	}
}
