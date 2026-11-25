package core

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// fakeVault is the KV store of version 2 and AppRole as HashiCorp Vault and OpenBao answer them.
type fakeVault struct {
	sync.Mutex
	data    map[string]string
	version int
	writes  int
	logins  int
}

func (f *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.Lock()
	defer f.Unlock()
	answer := func(status int, body any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	if r.URL.Path == "/v1/auth/approle/login" {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["role_id"] != "role" || body["secret_id"] != "secret" {
			answer(http.StatusBadRequest, M{"errors": []string{"invalid role or secret ID"}})
			return
		}
		f.logins++
		answer(http.StatusOK, M{"auth": M{"client_token": "issued"}})
		return
	}
	if token := r.Header.Get("X-Vault-Token"); token != "root" && token != "issued" {
		answer(http.StatusForbidden, M{"errors": []string{"permission denied"}})
		return
	}
	if r.URL.Path != "/v1/secret/data/university-dlp" {
		answer(http.StatusNotFound, M{"errors": []string{}})
		return
	}
	switch r.Method {
	case http.MethodGet:
		if f.version == 0 {
			answer(http.StatusNotFound, M{"errors": []string{}})
			return
		}
		answer(http.StatusOK, M{"data": M{"data": f.data, "metadata": M{"version": f.version}}})
	case http.MethodPost:
		var body struct {
			Options struct {
				CAS int `json:"cas"`
			} `json:"options"`
			Data map[string]string `json:"data"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Options.CAS != f.version {
			answer(http.StatusBadRequest, M{"errors": []string{"check-and-set parameter did not match the current version"}})
			return
		}
		f.data, f.version, f.writes = body.Data, f.version+1, f.writes+1
		answer(http.StatusOK, M{"data": M{"version": f.version}})
	}
}

func useVault(t *testing.T, vault *fakeVault) {
	t.Helper()
	server := httptest.NewServer(vault)
	t.Cleanup(server.Close)
	t.Setenv("DLP_VAULT_ADDR", server.URL)
	for _, name := range []string{"MFA_ENCRYPTION_KEY", "DLP_KEY_FILE", "DLP_EVIDENCE_KEY", "DLP_EVIDENCE_KEY_FILE", "DLP_AUDIT_KEY", "DLP_AUDIT_KEY_FILE", "DLP_SMTP_PASSWORD", "DLP_VAULT_TOKEN", "DLP_VAULT_ROLE_ID", "DLP_VAULT_SECRET_ID"} {
		t.Setenv(name, "")
	}
	resetVault()
	t.Cleanup(resetVault)
}

func TestKeysAreMadeInTheVaultAndNeverInFiles(t *testing.T) {
	vault := &fakeVault{}
	useVault(t, vault)
	t.Setenv("DLP_VAULT_TOKEN", "root")
	folder := t.TempDir()
	previous, _ := os.Getwd()
	if err := os.Chdir(folder); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(previous) })

	if err := CheckVault(); err != nil {
		t.Fatal(err)
	}
	evidence, err := EvidenceKey()
	if err != nil {
		t.Fatal(err)
	}
	mfa, err := MFAKey()
	if err != nil {
		t.Fatal(err)
	}
	audit, err := AuditKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(evidence) != 44 || len(mfa) != 44 || len(audit) != 64 || string(evidence) == string(mfa) {
		t.Errorf("keys: %d %d %d", len(evidence), len(mfa), len(audit))
	}
	if vault.data["evidence_key"] != string(evidence) || vault.data["mfa_key"] != string(mfa) || vault.data["audit_key"] != string(audit) {
		t.Error("the keys are not those of the vault")
	}
	if _, err := os.Stat(filepath.Join(folder, "data")); !os.IsNotExist(err) {
		t.Error("a key file was written beside the vault")
	}
	// What was encrypted stays readable: a server started again reads the same keys.
	resetVault()
	again, err := EvidenceKey()
	if err != nil || string(again) != string(evidence) {
		t.Errorf("second start: %v", err)
	}
	if vault.writes != 3 {
		t.Errorf("writes: %d", vault.writes)
	}
	// A value in the environment still comes first.
	t.Setenv("DLP_EVIDENCE_KEY", "from-the-environment")
	if key, _ := EvidenceKey(); string(key) != "from-the-environment" {
		t.Error("the environment does not come first")
	}
}

func TestAppRoleAndPasswordsFromTheVault(t *testing.T) {
	vault := &fakeVault{data: map[string]string{"smtp_password": "smtp-секрет", "database_url": "postgresql://dlp:pw@db/dlp", "admin_password": "Admin-From-Vault-1"}, version: 4}
	useVault(t, vault)
	t.Setenv("DLP_VAULT_ROLE_ID", "role")
	secretFile := filepath.Join(t.TempDir(), "secret-id")
	if err := os.WriteFile(secretFile, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DLP_VAULT_SECRET_ID_FILE", secretFile)
	t.Setenv("DATABASE_URL", "")
	t.Setenv("DLP_ADMIN_PASSWORD", "")
	if got := mailConfiguration().password; got != "smtp-секрет" {
		t.Errorf("smtp password: %q", got)
	}
	config, _, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if config.DatabaseURL != "postgresql://dlp:pw@db/dlp" || config.AdminPassword != "Admin-From-Vault-1" {
		t.Errorf("config: %q %q", config.DatabaseURL, config.AdminPassword)
	}
	if vault.logins != 1 {
		t.Errorf("the vault was signed in to %d times", vault.logins)
	}
	description := SecretsDescription()
	if description["store"] != "vault" || strings.Contains(string(ToJSON(description)), "smtp-секрет") {
		t.Errorf("description: %v", description)
	}
}

func TestAVaultThatRefusesStopsTheStart(t *testing.T) {
	useVault(t, &fakeVault{})
	t.Setenv("DLP_VAULT_TOKEN", "wrong")
	if err := CheckVault(); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("a refused token: %v", err)
	}
	if _, err := EvidenceKey(); err == nil {
		t.Error("a key without the vault")
	}
}

func TestTwoServersAgreeOnOneKey(t *testing.T) {
	vault := &fakeVault{data: map[string]string{"evidence_key": "made-by-the-other-server"}, version: 1}
	useVault(t, vault)
	t.Setenv("DLP_VAULT_TOKEN", "root")
	// This server read the secret before the other one wrote its key: its write is refused by check-and-set, it reads
	// again and takes the key of the other one.
	vault.Lock()
	vault.data, vault.version = map[string]string{}, 0
	vault.Unlock()
	if err := loadVaultLocked(); err != nil {
		t.Fatal(err)
	}
	vault.Lock()
	vault.data, vault.version = map[string]string{"evidence_key": "made-by-the-other-server"}, 1
	vault.Unlock()
	key, err := EvidenceKey()
	if err != nil || string(key) != "made-by-the-other-server" {
		t.Errorf("key %q %v", key, err)
	}
}

func loadVaultLocked() error {
	vault.Lock()
	defer vault.Unlock()
	return loadVault()
}

func TestImportOfTheKeysOfAnInstallation(t *testing.T) {
	vault := &fakeVault{data: map[string]string{"audit_key": "kept"}, version: 1}
	useVault(t, vault)
	t.Setenv("DLP_VAULT_TOKEN", "root")
	folder := t.TempDir()
	write := func(name, value string) string {
		path := filepath.Join(folder, name)
		if err := os.WriteFile(path, []byte(value+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	written, err := VaultImport(map[string]string{"mfa_key": write("mfa.key", "mfa-from-file"), "evidence_key": write("evidence.key", "evidence-from-file"),
		"audit_key": write("audit.key", "audit-from-file"), "smtp_password": filepath.Join(folder, "missing")})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(written, ",") != "evidence_key,mfa_key" || vault.data["audit_key"] != "kept" || vault.data["mfa_key"] != "mfa-from-file" {
		t.Errorf("import: %v %v", written, vault.data)
	}
}

// resetVault forgets what was read from the vault, so that each test reads its own.
func resetVault() {
	vault.Lock()
	defer vault.Unlock()
	vault.loaded, vault.values, vault.version, vault.err, vault.token = false, nil, 0, nil, ""
}
