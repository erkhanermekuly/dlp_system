package core

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAgentHTTPHandler(t *testing.T) {
	app := NewApp(scratchDB(t), &Config{}, "off")
	ok := func(c *Ctx) (any, error) { return M{"ok": true}, nil }
	app.Route("GET /api/v1/health", Public, ok)
	app.Route("POST /api/v1/agents/enroll", Public, ok)
	app.Route("GET /api/v1/agents/policy", Agent, ok)
	app.Route("POST /api/v1/agents/upload/{id}", Agent.Streaming(), ok)
	app.Route("POST /api/v1/auth/login", Public, ok)
	app.Route("GET /api/v1/endpoints", Permission("devices"), ok)
	app.Route("GET /api/v1/agents/console", Public, ok)
	app.Route("GET /api/v1/_test/check", Public, ok)
	app.Route("GET /api/v1/elsewhere", Agent, ok)
	handler := app.AgentHTTPHandler()

	for _, test := range []struct {
		method, path string
		want         int
	}{
		{"GET", "/api/v1/health?probe=1", http.StatusOK},
		{"POST", "/api/v1/agents/enroll", http.StatusOK},
		{"GET", "/api/v1/agents/policy", http.StatusUnauthorized},
		{"POST", "/api/v1/agents/upload/one", http.StatusUnauthorized},
		{"GET", "/", http.StatusNotFound},
		{"GET", "/assets/index.js", http.StatusNotFound},
		{"POST", "/api/v1/auth/login", http.StatusNotFound},
		{"GET", "/api/v1/endpoints", http.StatusNotFound},
		{"GET", "/api/v1/agents/console", http.StatusNotFound},
		{"GET", "/api/v1/_test/check", http.StatusNotFound},
		{"GET", "/api/v1/elsewhere", http.StatusNotFound},
		{"GET", "/api/v1/agents/enroll", http.StatusNotFound},
		{"GET", "/api/v1/agents//policy", http.StatusNotFound},
		{"GET", "/api/v1/agents/./policy", http.StatusNotFound},
		{"GET", "/api/v1/agents/%70olicy", http.StatusNotFound},
		{"POST", "/api/v1/agents/%2e%2e/auth/login", http.StatusNotFound},
		{"POST", "/api/v1/agents/upload/a%2fb", http.StatusNotFound},
	} {
		t.Run(test.method+" "+test.path, func(t *testing.T) {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(test.method, test.path, nil))
			if w.Code != test.want {
				t.Errorf("got status %d, want %d: %s", w.Code, test.want, w.Body)
			}
		})
	}

	w := httptest.NewRecorder()
	app.ServeHTTP(w, httptest.NewRequest("POST", "/api/v1/auth/login", nil))
	if w.Code != http.StatusOK {
		t.Errorf("local console route returned %d: %s", w.Code, w.Body)
	}
}
