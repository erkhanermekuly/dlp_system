package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestAgentDiagnosticsUsesHeartbeatTimestampOnly(t *testing.T) {
	clock := time.Date(2026, time.December, 8, 12, 0, 0, 0, time.UTC)
	limit := clock.Add(-3 * time.Minute)
	older := limit.Add(-time.Microsecond)
	priorRefusal := clock.Add(-time.Hour)
	for _, item := range []struct {
		name, state         string
		endpoint            Endpoint
		heartbeat, rejected any
	}{
		{"enrollment is not a heartbeat", "missing", Endpoint{
			LastSeen: Stamp(limit), EnrolledAt: limit.In(time.FixedZone("fixture", 5*3600)).Format(time.RFC3339)},
			nil, nil},
		{"invalid timestamps", "missing", Endpoint{LastSeen: "invalid", LastAgentRejectedAt: "invalid"}, nil, nil},
		{"future timestamps", "missing", Endpoint{
			LastSeen: Stamp(clock.Add(time.Second)), LastAgentRejectedAt: Stamp(clock.Add(time.Minute))}, nil, nil},
		{"inclusive threshold", "fresh", Endpoint{LastSeen: Stamp(limit)}, Stamp(limit), nil},
		{"later traffic does not refresh a heartbeat", "stale", Endpoint{
			LastSeen: Stamp(older), LastAgentContactAt: Stamp(clock), LastEventReceived: Stamp(clock), LastAgentRejectedAt: Stamp(priorRefusal)},
			Stamp(older), Stamp(priorRefusal)},
		{"stopping or rejection does not age a heartbeat", "fresh", Endpoint{
			LastSeen: Stamp(limit), LastAgentRejectedAt: Stamp(clock), LastEventType: "agent.stop_authorized", LastEventReceived: Stamp(clock)},
			Stamp(limit), Stamp(clock)},
	} {
		t.Run(item.name, func(t *testing.T) {
			const timeout = 180
			got := AgentDiagnostics(&item.endpoint, timeout, clock)
			if got["heartbeat_state"] != item.state || got["last_heartbeat_at"] != item.heartbeat ||
				got["last_rejected_at"] != item.rejected || got["timeout_seconds"] != timeout {
				t.Errorf("unexpected diagnostics: %+v", got)
			}
		})
	}
}

func TestLegacyRevokedAgentContactRequiresBoundTLSCertificate(t *testing.T) {
	t.Setenv("DLP_EVIDENCE_KEY_FILE", filepath.Join(t.TempDir(), "evidence.key"))
	authorityMu.Lock()
	previousCA := authorityCache
	authorityCache = nil
	authorityMu.Unlock()
	t.Cleanup(func() {
		authorityMu.Lock()
		authorityCache = previousCA
		authorityMu.Unlock()
	})

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	requestDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	db := scratchDB(t)
	if err := db.InTx(func(tx *Tx) error { return PutSetting(tx, "agent_mtls", "required") }); err != nil {
		t.Fatal(err)
	}
	endpoint := Endpoint{ID: UID(), Hostname: "LEGACY-PC", TokenHash: Digest(Token(48)), LastSeen: Stamp(time.Now().Add(-24 * time.Hour))}
	var certificate tls.Certificate
	if err := db.InTx(func(tx *Tx) error {
		certPEM, fingerprint, expires, err := IssueAgentCertificate(tx, &endpoint, requestDER)
		if err != nil {
			return err
		}
		block, _ := pem.Decode([]byte(certPEM))
		certificate = tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: key}
		endpoint.CertSHA256, endpoint.CertExpiresAt = fingerprint, expires
		return Insert(tx, "endpoints", &endpoint)
	}); err != nil {
		t.Fatal(err)
	}

	app := NewApp(db, &Config{}, "off")
	app.Route("GET /api/v1/agents/policy", Agent, func(c *Ctx) (any, error) {
		t.Error("a revoked agent must never reach the policy handler")
		return M{}, nil
	})
	server := httptest.NewUnstartedServer(app)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequestClientCert}
	server.StartTLS()
	defer server.Close()
	client := server.Client()
	transport := client.Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.Certificates = []tls.Certificate{certificate}
	defer transport.CloseIdleConnections()
	withCertificate := &http.Client{Transport: transport}

	contact := func(browser *http.Client, want string) {
		t.Helper()
		request, err := http.NewRequest(http.MethodGet, server.URL+"/api/v1/agents/policy", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer pre-revocation-token-no-longer-known")
		response, err := browser.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status: got %d, want 401", response.StatusCode)
		}
		if err := db.InTx(func(tx *Tx) error {
			saved, err := EndpointByID(tx, endpoint.ID)
			if err != nil {
				return err
			}
			state, _ := agentContactState(saved, 180, time.Now())
			if state != want || saved.LastSeen != endpoint.LastSeen || EndpointReachable(saved, 180, time.Now()) {
				t.Errorf("contact state %s, want %s; accepted heartbeat changed or became reachable", state, want)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	contact(client, "offline")
	contact(withCertificate, "rejected")
}
