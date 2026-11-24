package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"universitydlp/internal/recorder"
)

func runArgs(args ...string) (int, string, string) {
	var out, errs bytes.Buffer
	code := run(args, &out, &errs)
	return code, out.String(), errs.String()
}

func TestArguments(t *testing.T) {
	if code, out, _ := runArgs("version"); code != 0 || !strings.Contains(out, recorder.Version) {
		t.Fatal(code, out)
	}
	for _, args := range [][]string{{}, {"record"}, {"status", "extra"}, {"daemon", "--spool-max-mb", "0"}, {"enroll", "--server", "https://x"}} {
		if code, _, _ := runArgs(args...); code != 2 {
			t.Errorf("%v: status %d, want 2", args, code)
		}
	}
}

func TestEnrollAndStatus(t *testing.T) {
	var got map[string]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"endpoint_id":"ep-7","agent_token":"` + got["agent_key"] + `","poll_seconds":60}`))
	}))
	defer server.Close()
	dir := t.TempDir()
	identity := filepath.Join(dir, "recorder.json")
	t.Setenv("DLP_ENROLLMENT_TOKEN", "from-env")
	code, out, errs := runArgs("enroll", "--server", server.URL, "--hostname", "srv-db1", "--identity", identity)
	if code != 0 || !strings.Contains(out, "ep-7") {
		t.Fatal(code, out, errs)
	}
	if got["token"] != "from-env" || got["hostname"] != "srv-db1" || got["agent_version"] != recorder.Version {
		t.Fatalf("%v", got)
	}

	state := filepath.Join(dir, "state")
	if _, err := recorder.OpenSpool(filepath.Join(state, "spool")); err != nil {
		t.Fatal(err)
	}
	status := recorder.Status{LastContact: "2026-11-12T08:00:00.000000+00:00", PolicyKnown: true,
		Sessions: &recorder.Sessions{Scope: "privileged", Accounts: []string{"a.ivanov", "root"}}, OpenLogins: 2, Recording: 1}
	raw, _ := json.Marshal(status)
	if err := os.WriteFile(filepath.Join(state, "status.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ = runArgs("status", "--identity", identity, "--state-dir", state)
	for _, want := range []string{"device ep-7", "2026-11-12T08:00:00", "2 privileged accounts", "2 open, 1 recorded", "0.0 MB in 0 parts"} {
		if !strings.Contains(out, want) {
			t.Errorf("status lacks %q:\n%s", want, out)
		}
	}
	if code != 0 {
		t.Fatalf("status %d:\n%s", code, out)
	}
	if strings.Contains(out, got["agent_key"]) {
		t.Fatal("status shows the device token")
	}
}

func TestCAOutsideTheSandbox(t *testing.T) {
	for path, hidden := range map[string]bool{
		"/root/ca.pem": true, "/home/a.ivanov/ca.pem": true, "/tmp/ca.pem": true, "/var/tmp/x/ca.pem": true,
		"/run/user/1000/ca.pem": true, "/etc/university-dlp/ca.pem": false, "/usr/local/share/ca-certificates/kaztbu.crt": false,
		"/homework/ca.pem": false, "/tmpfiles/ca.pem": false,
	} {
		if got := hiddenFromService(path); got != hidden {
			t.Errorf("%s: hidden %v, want %v", path, got, hidden)
		}
	}
}
