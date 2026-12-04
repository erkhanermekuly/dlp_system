package core

import (
	"net/http"
	"path"
	"strings"
)

// AgentHTTPHandler serves the agent API on a listener that does not serve the console.
// Construct it after registering the routes. The shared App still handles authentication and request limits.
func (a *App) AgentHTTPHandler() http.Handler {
	allowed := make(map[string]bool)
	a.mu.Lock()
	for _, route := range a.routes {
		agent := route.auth.kind == Agent.kind && strings.HasPrefix(route.path, "/api/v1/agents/")
		health := route.method == http.MethodGet && route.path == "/api/v1/health"
		enroll := route.method == http.MethodPost && route.path == "/api/v1/agents/enroll"
		if agent || (route.auth.kind == Public.kind && (health || enroll)) {
			allowed[route.method+" "+route.path] = true
		}
	}
	a.mu.Unlock()

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Agent paths use literal, canonical segments. Reject alternate spellings before routing.
		if p := r.URL.Path; p == path.Clean(p) && r.URL.EscapedPath() == p {
			if _, pattern := a.Mux.Handler(r); allowed[pattern] {
				a.ServeHTTP(w, r)
				return
			}
		}
		writeJSON(w, http.StatusNotFound, M{"detail": "Not Found"})
	})
}
