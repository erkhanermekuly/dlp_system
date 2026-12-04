package core

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNetworkAgentMTLSDefaultPreservesExistingInstallations(t *testing.T) {
	t.Setenv("DLP_DEFAULT_POLICIES", "off")
	t.Setenv("DLP_AUDIT_KEY", "core-test-audit-key")
	newApp := func() *App {
		return NewApp(scratchDB(t), &Config{AdminPassword: "Synthetic-network-bootstrap-password-123!"}, "required")
	}
	bootstrap := func(app *App, want string) {
		t.Helper()
		if err := Bootstrap(app); err != nil {
			t.Fatal(err)
		}
		if err := app.DB.InTx(func(tx *Tx) error {
			got, err := AgentMTLSMode(tx)
			if err == nil && got != want {
				t.Errorf("agent mTLS mode: got %s, want %s", got, want)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	legacy := newApp()
	t.Setenv("DLP_AGENT_MTLS_DEFAULT", "optional")
	bootstrap(legacy, "optional")
	t.Setenv("DLP_AGENT_MTLS_DEFAULT", "required")
	bootstrap(legacy, "optional")

	fresh := newApp()
	bootstrap(fresh, "required")
	if err := fresh.DB.InTx(func(tx *Tx) error { return PutSetting(tx, "agent_mtls", "off") }); err != nil {
		t.Fatal(err)
	}
	bootstrap(fresh, "off")
}

func TestRequiredAgentMTLSKeepsInitialIssueAndLocalProfile(t *testing.T) {
	db := scratchDB(t)
	if err := db.InTx(func(tx *Tx) error {
		if err := PutSetting(tx, "agent_mtls", "required"); err != nil {
			return err
		}
		for _, test := range []struct {
			name, method, path, fingerprint string
			proxy, accepted                 bool
		}{
			{"local profile", http.MethodGet, "/api/v1/agents/policy", "", false, true},
			{"network backend loopback", http.MethodGet, "/api/v1/agents/policy", "", true, false},
			{"first certificate", http.MethodPost, "/api/v1/agents/certificate", "", true, true},
			{"certificate renewal", http.MethodPost, "/api/v1/agents/certificate", "already-issued", true, false},
		} {
			request := httptest.NewRequest(test.method, test.path, nil)
			request.RemoteAddr = "127.0.0.1:12000"
			ctx := &Ctx{App: &App{Cfg: &Config{TrustProxy: test.proxy}}, R: request, Tx: tx}
			endpoint := &Endpoint{CertSHA256: test.fingerprint}
			if err := checkAgentCertificate(ctx, endpoint); (err == nil) != test.accepted {
				t.Errorf("%s: acceptance %v, want %v (%v)", test.name, err == nil, test.accepted, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
