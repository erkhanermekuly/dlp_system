package core

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"universitydlp/internal/cryptomod"
)

// The secrets of the server in a vault (ТЗ 2.1, SC-05): HashiCorp Vault or OpenBao, the KV store of version 2. When
// DLP_VAULT_ADDR is set, the keys the server used to keep in files (the MFA key, the key of the evidence, the key of
// the audit chain) and the passwords it used to take from the environment (the first administrator, SMTP, the relay of
// mail, the tokens of metrics and of backups, the address of the database) are read from one secret of the vault:
//
//	DLP_VAULT_ADDR        https://vault.university.example:8200
//	DLP_VAULT_MOUNT       the KV engine, «secret» by default
//	DLP_VAULT_SECRET      the secret, «university-dlp» by default (read at <mount>/data/<secret>)
//	DLP_VAULT_NAMESPACE   a namespace of Vault Enterprise or OpenBao, when there is one
//	DLP_VAULT_CA_FILE     the certificate of the authority of the vault, when it is not a public one
//	DLP_VAULT_TOKEN[_FILE]                         a token, or
//	DLP_VAULT_ROLE_ID, DLP_VAULT_SECRET_ID[_FILE]  AppRole (DLP_VAULT_APPROLE_MOUNT, «approle» by default)
//
// A value given in the environment (DLP_EVIDENCE_KEY, DLP_SMTP_PASSWORD …) still comes first: that is how a test or an
// emergency overrides one secret. A key the vault does not have yet is made by the server and written to the vault
// (check-and-set, so two servers starting at once agree on one key); a key file is then never written. The secrets
// are read once and kept in memory; the vault is not asked again while the server runs. «dlp-server vault-import»
// moves the keys of an existing installation from their files into the vault.

// SecretNames are the names of the values of the secret in the vault, with the variable each of them replaces.
var SecretNames = map[string]string{
	"mfa_key":             "MFA_ENCRYPTION_KEY",
	"evidence_key":        "DLP_EVIDENCE_KEY",
	"audit_key":           "DLP_AUDIT_KEY",
	"admin_password":      "DLP_ADMIN_PASSWORD",
	"database_url":        "DATABASE_URL",
	"smtp_password":       "DLP_SMTP_PASSWORD",
	"mail_relay_password": "DLP_MAIL_RELAY_PASSWORD",
	"metrics_token":       "DLP_METRICS_TOKEN",
	"backup_report_token": "DLP_BACKUP_REPORT_TOKEN",
}

// generatedSecrets are made by the server when they are missing: 32 random bytes, Fernet or hex as the file had them.
var generatedSecrets = map[string]bool{"mfa_key": true, "evidence_key": true, "audit_key": true}

// VaultConfigured tells whether the secrets come from a vault.
func VaultConfigured() bool { return strings.TrimSpace(os.Getenv("DLP_VAULT_ADDR")) != "" }

var vault = struct {
	sync.Mutex
	loaded  bool
	values  map[string]string
	version int
	err     error
	token   string
}{}

// vaultHTTP is the client of the vault: its own authority when one is named, TLS 1.2 at least, a short timeout.
func vaultHTTP() (*http.Client, error) {
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if path := strings.TrimSpace(os.Getenv("DLP_VAULT_CA_FILE")); path != "" {
		pem, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("vault: the authority file cannot be read: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("vault: the authority file holds no certificate")
		}
		config.RootCAs = pool
	}
	return &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: config, Proxy: http.ProxyFromEnvironment}}, nil
}

func fromFileOrEnv(name string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	if path := strings.TrimSpace(os.Getenv(name + "_FILE")); path != "" {
		if content, err := os.ReadFile(path); err == nil {
			return strings.TrimSpace(string(content))
		}
	}
	return ""
}

func vaultRequest(client *http.Client, method, path, token string, body any) (M, int, error) {
	address := strings.TrimRight(strings.TrimSpace(os.Getenv("DLP_VAULT_ADDR")), "/")
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		reader = bytes.NewReader(encoded)
	}
	request, err := http.NewRequest(method, address+"/v1/"+path, reader)
	if err != nil {
		return nil, 0, err
	}
	if token != "" {
		request.Header.Set("X-Vault-Token", token)
	}
	if namespace := strings.TrimSpace(os.Getenv("DLP_VAULT_NAMESPACE")); namespace != "" {
		request.Header.Set("X-Vault-Namespace", namespace)
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, 0, fmt.Errorf("vault: %s", strings.ReplaceAll(err.Error(), address, "DLP_VAULT_ADDR"))
	}
	defer response.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	out := M{}
	if len(bytes.TrimSpace(data)) > 0 {
		_ = json.Unmarshal(data, &out)
	}
	return out, response.StatusCode, nil
}

func vaultErrors(answer M) string {
	list, _ := answer["errors"].([]any)
	parts := []string{}
	for _, item := range list {
		parts = append(parts, fmt.Sprint(item))
	}
	return strings.Join(parts, "; ")
}

func vaultPath() (mount, secret string) {
	mount = strings.Trim(strings.TrimSpace(os.Getenv("DLP_VAULT_MOUNT")), "/")
	if mount == "" {
		mount = "secret"
	}
	secret = strings.Trim(strings.TrimSpace(os.Getenv("DLP_VAULT_SECRET")), "/")
	if secret == "" {
		secret = "university-dlp"
	}
	return mount, secret
}

// vaultLogin is the token of the server: given, or got with AppRole.
func vaultLogin(client *http.Client) (string, error) {
	if token := fromFileOrEnv("DLP_VAULT_TOKEN"); token != "" {
		return token, nil
	}
	role, secret := fromFileOrEnv("DLP_VAULT_ROLE_ID"), fromFileOrEnv("DLP_VAULT_SECRET_ID")
	if role == "" || secret == "" {
		return "", errors.New("vault: give DLP_VAULT_TOKEN or DLP_VAULT_ROLE_ID with DLP_VAULT_SECRET_ID")
	}
	mount := strings.Trim(strings.TrimSpace(os.Getenv("DLP_VAULT_APPROLE_MOUNT")), "/")
	if mount == "" {
		mount = "approle"
	}
	answer, status, err := vaultRequest(client, http.MethodPost, "auth/"+url.PathEscape(mount)+"/login", "", M{"role_id": role, "secret_id": secret})
	if err != nil {
		return "", err
	}
	auth, _ := answer["auth"].(map[string]any)
	token, _ := auth["client_token"].(string)
	if status != http.StatusOK || token == "" {
		return "", fmt.Errorf("vault: AppRole sign-in refused (%d) %s", status, vaultErrors(answer))
	}
	return token, nil
}

// loadVault reads the secret once. Called with the lock held.
func loadVault() error {
	if vault.loaded {
		return vault.err
	}
	vault.loaded = true
	client, err := vaultHTTP()
	if err == nil {
		vault.token, err = vaultLogin(client)
	}
	if err == nil {
		vault.values, vault.version, err = readVault(client, vault.token)
	}
	vault.err = err
	return err
}

func readVault(client *http.Client, token string) (map[string]string, int, error) {
	mount, secret := vaultPath()
	answer, status, err := vaultRequest(client, http.MethodGet, url.PathEscape(mount)+"/data/"+secretPath(secret), token, nil)
	if err != nil {
		return nil, 0, err
	}
	values := map[string]string{}
	if status == http.StatusNotFound {
		return values, 0, nil // no secret yet: the server makes its keys and writes the first version
	}
	if status != http.StatusOK {
		return nil, 0, fmt.Errorf("vault: the secret %s/%s cannot be read (%d) %s", mount, secret, status, vaultErrors(answer))
	}
	data, _ := answer["data"].(map[string]any)
	inner, _ := data["data"].(map[string]any)
	for key, value := range inner {
		if text, ok := value.(string); ok {
			values[key] = text
		}
	}
	version := 0
	if metadata, ok := data["metadata"].(map[string]any); ok {
		if number, ok := metadata["version"].(float64); ok {
			version = int(number)
		}
	}
	return values, version, nil
}

func secretPath(secret string) string {
	parts := strings.Split(secret, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}

// writeVault adds values to the secret: a new version made only if nobody wrote one since the version read
// (check-and-set). On a conflict the secret is read again and the values it already has are kept.
func writeVault(add map[string]string) error {
	client, err := vaultHTTP()
	if err != nil {
		return err
	}
	mount, secret := vaultPath()
	for attempt := 0; attempt < 3; attempt++ {
		merged := map[string]string{}
		for key, value := range vault.values {
			merged[key] = value
		}
		changed := false
		for key, value := range add {
			if _, present := merged[key]; !present {
				merged[key], changed = value, true
			}
		}
		if !changed {
			return nil
		}
		answer, status, err := vaultRequest(client, http.MethodPost, url.PathEscape(mount)+"/data/"+secretPath(secret), vault.token,
			M{"options": M{"cas": vault.version}, "data": merged})
		if err != nil {
			return err
		}
		if status == http.StatusOK || status == http.StatusNoContent {
			vault.values = merged
			if data, ok := answer["data"].(map[string]any); ok {
				if number, ok := data["version"].(float64); ok {
					vault.version = int(number)
				}
			}
			return nil
		}
		if status != http.StatusBadRequest && status != http.StatusPreconditionFailed {
			return fmt.Errorf("vault: the secret %s/%s cannot be written (%d) %s", mount, secret, status, vaultErrors(answer))
		}
		// Somebody wrote a version meanwhile: read it and try again with what it holds.
		if vault.values, vault.version, err = readVault(client, vault.token); err != nil {
			return err
		}
	}
	return errors.New("vault: the secret changes all the time, the keys were not written")
}

// SecretValue is a secret of the vault by its name in SecretNames; "" without a vault or when it has no such value.
func SecretValue(name string) string {
	if !VaultConfigured() {
		return ""
	}
	vault.Lock()
	defer vault.Unlock()
	if loadVault() != nil {
		return ""
	}
	return vault.values[name]
}

// vaultKey is a key of the server in the vault, made and written there when it is missing.
func vaultKey(name string, fernet bool) ([]byte, error) {
	vault.Lock()
	defer vault.Unlock()
	if err := loadVault(); err != nil {
		return nil, err
	}
	if value := vault.values[name]; value != "" {
		return []byte(value), nil
	}
	if !generatedSecrets[name] {
		return nil, fmt.Errorf("vault: the secret has no value %q", name)
	}
	if err := writeVault(map[string]string{name: freshKey(fernet)}); err != nil {
		return nil, err
	}
	return []byte(vault.values[name]), nil
}

func freshKey(fernet bool) string {
	fresh := cryptomod.RandomBytes(32)
	if fernet {
		return base64.URLEncoding.EncodeToString(fresh)
	}
	return hex.EncodeToString(fresh)
}

// CheckVault reads the secret at the start of the server, so that a vault that cannot be reached stops the start
// instead of the first request that needs a key; it makes the keys the vault does not have yet.
func CheckVault() error {
	if !VaultConfigured() {
		return nil
	}
	for name, fernet := range map[string]bool{"mfa_key": true, "evidence_key": true, "audit_key": false} {
		if os.Getenv(SecretNames[name]) != "" || os.Getenv(SecretNames[name]+"_FILE") != "" || name == "mfa_key" && os.Getenv("DLP_KEY_FILE") != "" {
			continue // given otherwise: the vault is not asked for it
		}
		if _, err := vaultKey(name, fernet); err != nil {
			return err
		}
	}
	return nil
}

// VaultImport writes the keys of an installation from their files into the vault, so that what they encrypted stays
// readable; values the vault has already are kept. It returns the names written.
func VaultImport(files map[string]string) ([]string, error) {
	if !VaultConfigured() {
		return nil, errors.New("DLP_VAULT_ADDR is not set")
	}
	vault.Lock()
	defer vault.Unlock()
	if err := loadVault(); err != nil {
		return nil, err
	}
	add := map[string]string{}
	for name, path := range files {
		if _, present := vault.values[name]; present || path == "" {
			continue
		}
		content, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if value := strings.TrimSpace(string(content)); value != "" {
			add[name] = value
		}
	}
	names := []string{}
	for name := range add {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(add) == 0 {
		return names, nil
	}
	return names, writeVault(add)
}

// SecretsDescription says where the secrets of the server are, for the status of the installation: never a value.
func SecretsDescription() M {
	if !VaultConfigured() {
		return M{"store": "files"}
	}
	mount, secret := vaultPath()
	vault.Lock()
	defer vault.Unlock()
	out := M{"store": "vault", "path": mount + "/" + secret}
	if err := loadVault(); err != nil {
		out["error"] = err.Error()
		return out
	}
	names := []string{}
	for name := range vault.values {
		if _, known := SecretNames[name]; known {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	out["values"], out["version"] = names, vault.version
	return out
}

// resetVault forgets what was read (tests).
func resetVault() {
	vault.Lock()
	defer vault.Unlock()
	vault.loaded, vault.values, vault.version, vault.err, vault.token = false, nil, 0, nil, ""
}
