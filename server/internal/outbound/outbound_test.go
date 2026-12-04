package outbound

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"universitydlp/internal/core"
)

var moment = time.Date(2026, 11, 12, 8, 30, 0, 0, time.UTC)

func TestCEFEscapesInjection(t *testing.T) {
	item := Item{Stream: "incidents", Kind: "incident.opened", ID: "i-1", At: moment, Severity: "critical",
		Title: "Утечка | CEF:0|fake", Fields: core.M{"number": "INC-1", "hostname": "pc=1 act=delete", "department": "ИБ\nновая строка", "policy": `a\b`}}
	line := CEF(item)
	if !strings.HasPrefix(line, "CEF:0|KazUTB|University DLP|"+core.Version+"|incident.opened|Утечка \\| CEF:0\\|fake|10|") {
		t.Fatalf("header %q", line)
	}
	if strings.Contains(line, "\n") || !strings.Contains(line, `dhost=pc\=1 act\=delete`) || !strings.Contains(line, `cs2=ИБ\nновая строка`) ||
		!strings.Contains(line, `cs3=a\\b`) {
		t.Fatalf("extension %q", line)
	}
	if !strings.Contains(line, "rt=1794472200000") {
		t.Fatalf("time %q", line)
	}
}

func TestSyslogFrame(t *testing.T) {
	item := Item{Stream: "alarms", Kind: "watch.session_unrecorded", ID: "a-1", At: moment, Severity: "high", Title: "Вход на сервер мимо записи",
		Fields: core.M{"actor": "agent:x", "action": "watch.session_unrecorded"}}
	line := Syslog(item, "cef", "dlp01")
	// authpriv (10) * 8 + error (3)
	if !regexp.MustCompile(`^<83>1 2026-11-12T08:30:00\.000000Z dlp01 university-dlp - watch\.session_unrecorded - \x{FEFF}CEF:0\|`).MatchString(line) {
		t.Fatalf("%q", line)
	}
	if json := Syslog(item, "json", "dlp01"); !strings.Contains(json, `"type":"watch.session_unrecorded"`) || !strings.Contains(json, `"severity":"high"`) {
		t.Fatalf("%q", json)
	}
}

func TestSignatureAndTelegramText(t *testing.T) {
	sig := Signature("key", "1700000000", []byte(`{"items":[]}`))
	if !regexp.MustCompile(`^sha256=[0-9a-f]{64}$`).MatchString(sig) || sig == Signature("other", "1700000000", []byte(`{"items":[]}`)) {
		t.Fatal(sig)
	}
	t.Setenv("DLP_PUBLIC_URL", "https://dlp.kaztbu.edu.kz/")
	text := TelegramText(Item{Stream: "incidents", Kind: "incident.opened", ID: "i-7", At: moment, Severity: "high", Title: "ИИН в письме",
		Fields: core.M{"number": "INC-7", "hostname": "PC-12", "department": "Бухгалтерия"}})
	for _, want := range []string{"Инцидент INC-7: ИИН в письме", "Важность: высокая", "Компьютер: PC-12 (Бухгалтерия)", "https://dlp.kaztbu.edu.kz/#/incidents?open=i-7"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q lacks %q", text, want)
		}
	}
	alarm := TelegramText(Item{Stream: "alarms", Kind: "watch.session_unrecorded", At: moment, Title: "Вход на сервер мимо записи",
		Fields: core.M{"details": map[string]any{"hostname": "srv-db1", "account": "dbadmin", "client_address": "10.0.0.5", "secret": "x"}}})
	if !strings.Contains(alarm, "Сервер: srv-db1") || !strings.Contains(alarm, "Учётная запись: dbadmin") || strings.Contains(alarm, "secret") {
		t.Fatalf("%q", alarm)
	}
	if got := describe(errorString("Post \"https://api.telegram.org/bot123:ABC/sendMessage\": dial tcp")); strings.Contains(got, "123:ABC") {
		t.Fatalf("token in an error: %s", got)
	}
}

func TestHTTPDeliveryUsesConfiguredDestination(t *testing.T) {
	var otherRequests atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		otherRequests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()
	configured := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/webhook" {
			if r.Method != http.MethodPost || r.Header.Get("X-DLP-Signature") == "" {
				t.Error("the configured webhook did not receive a signed POST")
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer configured.Close()
	ctx := context.Background()
	if err := sendWebhook(ctx, configured.URL+"/webhook", "test-key", nil); err != nil {
		t.Fatal(err)
	}
	if err := sendWebhook(ctx, configured.URL+"/elsewhere", "test-key", nil); err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatalf("expected the webhook's redirect status, got %v", err)
	}
	t.Setenv("DLP_TELEGRAM_API", configured.URL)
	if err := sendTelegram(ctx, "synthetic-token", "test-chat", []Item{{At: moment}}); err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatalf("expected the Telegram endpoint's redirect status, got %v", err)
	}
	if got := otherRequests.Load(); got != 0 {
		t.Fatalf("notification requests reached an unconfigured destination: %d", got)
	}
}

type errorString string

func (e errorString) Error() string { return string(e) }
