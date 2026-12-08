package assistant

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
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
		name, body, reason string
		status             int
		want               error
	}{
		{"upstream error", `{"secret":"model-key"}`, "upstream HTTP 401", http.StatusUnauthorized, ErrUnavailable},
		{"empty", `{"choices":[{"message":{"content":" "}}]}`, "missing final answer", http.StatusOK, ErrInvalidResponse},
		{"reasoning only", `{"choices":[{"finish_reason":"stop","message":{"reasoning_content":"provider-private"}}]}`, "missing final answer", http.StatusOK, ErrInvalidResponse},
		{"tool call", `{"choices":[{"message":{"content":"answer", "tool_calls":[{}]}}]}`, "", http.StatusOK, ErrInvalidResponse},
		{"truncated", `{"choices":[{"finish_reason":"length","message":{"content":"answer"}}]}`, "completion hit the token limit", http.StatusOK, ErrInvalidResponse},
		{"oversized", strings.Repeat("x", maxResponseBytes+1), "", http.StatusOK, ErrInvalidResponse},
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
			message := tt.want.Error()
			if tt.reason != "" {
				message += ": " + tt.reason
			}
			if err.Error() != message {
				t.Fatalf("Generate diagnostic %q; want %q", err.Error(), message)
			}
		})
	}
}

func TestProviderReportsClientTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-t.Context().Done():
		}
	}))
	t.Cleanup(server.Close)
	provider, err := NewProvider(Config{BaseURL: server.URL, Model: "local-model", Timeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := provider.Generate(t.Context(), "en", "What is the current status?", Snapshot{})
	if answer != "" || !errors.Is(err, errModelTimeout) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Generate returned %q, %v; want a sanitized timeout", answer, err)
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
	if conn, err := dialModel(context.Background(), "tcp", "169.254.169.254:80", allowedModelAddress); !errors.Is(err, ErrUnavailable) || conn != nil {
		t.Fatalf("dialModel accepted an out-of-scope address: %v", err)
	}
}

func TestRemoteProviderRequiresHTTPSAndPublicAddress(t *testing.T) {
	for _, baseURL := range []string{"http://8.8.8.8/v1", "https://127.0.0.1/v1", "https://169.254.169.254/v1"} {
		provider, err := NewProvider(Config{BaseURL: baseURL, Model: "model", AllowRemoteHTTPS: true})
		if err == nil || provider != nil {
			t.Errorf("accepted remote model base URL %s", baseURL)
		}
	}
	for _, address := range []string{"8.8.8.8", "2606:4700:4700::1111", "::ffff:8.8.8.8"} {
		if !allowedRemoteModelAddress(netip.MustParseAddr(address)) {
			t.Errorf("rejected public address %s", address)
		}
	}
	for _, address := range []string{"0.1.2.3", "10.0.0.1", "100.64.0.2", "127.0.0.1", "169.254.169.254", "192.0.2.1", "198.18.0.1",
		"224.0.0.1", "240.0.0.1", "::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2001:db8::1", "2002:7f00:1::1", "fc00::1", "fe80::1"} {
		if allowedRemoteModelAddress(netip.MustParseAddr(address)) {
			t.Errorf("accepted nonpublic address %s", address)
		}
	}
	provider, err := NewProvider(Config{BaseURL: "https://8.8.8.8/v1", Model: "model", AllowRemoteHTTPS: true})
	if err != nil || provider.endpoint != "https://8.8.8.8/v1/chat/completions" {
		t.Fatalf("could not configure remote HTTPS endpoint: %v", err)
	}
}

func TestRemoteProviderRejectsHostnameResolvingToLoopback(t *testing.T) {
	server := httptest.NewServer(nil)
	t.Cleanup(server.Close)
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	address := net.JoinHostPort("localhost", port)
	provider, err := NewProvider(Config{BaseURL: "https://" + address, Model: "model", AllowRemoteHTTPS: true})
	if err != nil {
		t.Fatal(err)
	}
	transport := provider.client.Transport.(*http.Transport)
	conn, err := transport.DialContext(t.Context(), "tcp", address)
	if conn != nil {
		conn.Close()
	}
	if !errors.Is(err, ErrUnavailable) || conn != nil {
		t.Fatalf("dialed loopback through a hostname: %v", err)
	}
}

func TestRemoteQwenProviderOmitsLocalReasoningOption(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if _, present := request["reasoning_effort"]; present {
			t.Error("remote Qwen request sent a local reasoning option")
		}
		if string(request["model"]) != `"qwen3-8"` || r.Header.Get("Authorization") != "Bearer test-key" {
			t.Error("remote model request omitted its model name or authorization")
		}
		_, _ = io.WriteString(w, `{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"OK"}}]}`)
	}))
	t.Cleanup(server.Close)
	provider, err := NewProvider(Config{BaseURL: "https://8.8.8.8/v1", Model: "qwen3-8", APIKey: "test-key", AllowRemoteHTTPS: true})
	if err != nil {
		t.Fatal(err)
	}
	// Exercise the real request payload against a trusted loopback stand-in for the remote service.
	provider.endpoint = server.URL + "/v1/chat/completions"
	provider.client.Transport = server.Client().Transport
	if answer, err := provider.Generate(t.Context(), "en", "Check the installation", Snapshot{}); err != nil || answer != "OK" {
		t.Fatalf("Generate returned %q, %v", answer, err)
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
