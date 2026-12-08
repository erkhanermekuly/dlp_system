package assistant

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"universitydlp/internal/core"
)

func TestConnectionProbeUsesOnlySyntheticPrompt(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request completionRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/v1/chat/completions" || request.Model != "qwen3:8b" ||
			len(request.Messages) != 2 || request.Messages[0] != (modelMessage{Role: "system", Content: "This is a connection check. Reply with a short confirmation."}) ||
			request.Messages[1] != (modelMessage{Role: "user", Content: "Reply with exactly OK."}) {
			t.Errorf("unexpected model request: %+v", request)
		}
		_, _ = io.WriteString(w, `{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"OK"}}]}`)
	}))
	t.Cleanup(server.Close)
	model, err := NewProvider(Config{BaseURL: server.URL + "/v1", Model: "qwen3:8b"})
	if err != nil {
		t.Fatal(err)
	}
	status := providerStatus{ModelStatus: "configured", Model: "qwen3:8b", Provider: "local"}
	handler := testConnection(model, status, make(chan struct{}, 2))
	// The handler needs no database transaction or installation context to probe the model.
	c := &core.Ctx{R: httptest.NewRequest(http.MethodPost, "/api/v1/assistant/test", nil)}
	result, err := handler(c)
	if want := (providerStatus{ModelStatus: "ready", Model: "qwen3:8b", Provider: "local"}); err != nil || result != want {
		t.Fatalf("connection probe returned %+v, %v; want %+v", result, err, want)
	}
	c.Body = []byte(`{"question":"caller-provided prompt"}`)
	var failure *core.Error
	if _, err := handler(c); !errors.As(err, &failure) || failure.Status != http.StatusBadRequest {
		t.Fatalf("probe accepted a caller-provided body: %v", err)
	}
}
