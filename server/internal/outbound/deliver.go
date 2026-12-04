package outbound

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"universitydlp/internal/core"
	"universitydlp/internal/cryptomod"
)

// Item is one thing to send.
type Item struct {
	Stream   string    // incidents | alarms | audit | events
	Kind     string    // incident.opened, an audit action, an event type, test
	ID       string    // the record's own identifier
	At       time.Time // when it happened
	Severity string    // low | medium | high | critical
	Title    string
	Fields   core.M
}

// alarmActions are the audit records sent on the stream "alarms".
var alarmActions = []string{"watch.session_unrecorded", "watch.session_lost", "watch.session_started", "watch.approved", "watch.ended",
	"rbac.single_role", "audit.integrity_failed", "db.direct_access", "db.audit_disabled", "auth.break_glass", "user.emergency_changed"}

var alarmTitle = map[string]string{
	"watch.session_unrecorded": "Вход на сервер мимо записи",
	"watch.session_lost":       "Запись сеанса прервана",
	"watch.session_started":    "Вход на защищаемый сервер",
	"watch.approved":           "Особый контроль введён в действие",
	"watch.ended":              "Особый контроль снят",
	"rbac.single_role":         "Роли сведены к одной",
	"audit.integrity_failed":   "Нарушена целостность журнала аудита",
	"db.direct_access":         "Прямое обращение к базе данных в обход системы",
	"db.audit_disabled":        "Отключено наблюдение за базой данных",
	"auth.break_glass":         "Аварийное восстановление учётной записи",
	"user.emergency_changed":   "Изменён признак аварийной учётной записи",
	emergencyAlarm:             "Действие аварийной учётной записи",
}

var alarmSeverity = map[string]string{"watch.session_unrecorded": "high", "watch.session_lost": "high", "audit.integrity_failed": "critical",
	"db.direct_access": "high", "db.audit_disabled": "critical", "auth.break_glass": "critical", "user.emergency_changed": "high", emergencyAlarm: "critical"}

// emergencyAlarm names the alarm about any record written on behalf of an emergency account (PV-06).
const emergencyAlarm = "emergency.action"

// isAlarm tells whether an audit record goes on the stream "alarms", and under which name.
func isAlarm(action string, details any) (string, bool) {
	if marked, ok := details.(map[string]any); ok && marked["emergency_account"] == true {
		return emergencyAlarm, true
	}
	return action, slices.Contains(alarmActions, action)
}

var severityRank = map[string]int{"low": 0, "medium": 1, "high": 2, "critical": 3}

// batch bounds what one pass takes from each stream for one recipient.
const batch = 200

func parse(stamp string) time.Time {
	moment, _ := core.ParseTime(stamp)
	return moment.UTC()
}

// collect reads what a recipient has not had yet. settle keeps back records younger than it: a transaction that
// began earlier may still commit a record with an earlier time.
func collect(t *core.Tx, target *Target, settle time.Duration) (items []Item, next Target, err error) {
	next = *target
	var streams []string
	_ = json.Unmarshal([]byte(target.Streams), &streams)
	horizon := core.Stamp(time.Now().Add(-settle))
	want := func(s string) bool { return slices.Contains(streams, s) }

	if want("incidents") {
		type row struct {
			core.Incident
			Hostname   *string `db:"hostname"`
			Department *string `db:"department"`
			PolicyName *string `db:"policy_name"`
		}
		rows, err := core.Select[row](t, `SELECT i.*, e.hostname AS hostname, e.department AS department, p.name AS policy_name
			FROM incidents i LEFT JOIN endpoints e ON e.id=i.endpoint_id LEFT JOIN policies p ON p.id=i.policy_id
			WHERE (i.created_at>? OR (i.created_at=? AND i.id>?)) AND i.created_at<=? ORDER BY i.created_at, i.id LIMIT `+strconv.Itoa(batch),
			target.CursorIncidentAt, target.CursorIncidentAt, target.CursorIncidentID, horizon)
		if err != nil {
			return nil, next, err
		}
		for _, r := range rows {
			next.CursorIncidentAt, next.CursorIncidentID = r.CreatedAt, r.ID
			if severityRank[r.Severity] < severityRank[target.MinSeverity] {
				continue
			}
			items = append(items, Item{Stream: "incidents", Kind: "incident.opened", ID: r.ID, At: parse(r.CreatedAt), Severity: r.Severity,
				Title: r.Title, Fields: core.M{"number": r.Number, "status": r.Status, "hostname": deref(r.Hostname),
					"department": deref(r.Department), "policy": deref(r.PolicyName)}})
		}
	}
	if want("audit") || want("alarms") {
		type row struct {
			Sequence  int64     `db:"sequence"`
			ID        string    `db:"id"`
			CreatedAt string    `db:"created_at"`
			Actor     string    `db:"actor"`
			Action    string    `db:"action"`
			Target    string    `db:"target"`
			Details   core.JSON `db:"details"`
		}
		rows, err := core.Select[row](t, `SELECT s.sequence AS sequence, a.id AS id, a.created_at AS created_at, a.actor AS actor, a.action AS action,
			a.target AS target, a.details AS details FROM audit_seals s JOIN audit_log a ON a.id=s.audit_id
			WHERE s.sequence>? ORDER BY s.sequence LIMIT `+strconv.Itoa(batch), target.CursorAudit)
		if err != nil {
			return nil, next, err
		}
		for _, r := range rows {
			next.CursorAudit = r.Sequence
			var details any
			_ = json.Unmarshal([]byte(r.Details), &details)
			fields := core.M{"sequence": r.Sequence, "actor": r.Actor, "action": r.Action, "target": r.Target, "details": details}
			if want("audit") {
				items = append(items, Item{Stream: "audit", Kind: r.Action, ID: r.ID, At: parse(r.CreatedAt), Severity: "low",
					Title: r.Action, Fields: fields})
			}
			if alarm, is := isAlarm(r.Action, details); want("alarms") && is && !want("audit") {
				severity := alarmSeverity[alarm]
				if severity == "" {
					severity = "medium"
				}
				items = append(items, Item{Stream: "alarms", Kind: alarm, ID: r.ID, At: parse(r.CreatedAt), Severity: severity,
					Title: alarmTitle[alarm], Fields: fields})
			}
		}
	}
	if want("events") {
		rows, err := core.Events().Find(t, core.EventQuery{After: &core.EventCursor{At: target.CursorEventAt, ID: target.CursorEventID},
			ReceivedUntil: horizon, Order: core.ReceivedOrder, Limit: batch})
		if err != nil {
			return nil, next, err
		}
		devices, err := core.EventDevices(t, rows)
		if err != nil {
			return nil, next, err
		}
		for _, r := range rows {
			next.CursorEventAt, next.CursorEventID = r.ReceivedAt, r.ID
			var details, matches any
			_ = json.Unmarshal([]byte(r.Details), &details)
			_ = json.Unmarshal([]byte(r.Matches), &matches)
			severity := r.Severity
			if _, known := severityRank[severity]; !known {
				severity = "low"
			}
			items = append(items, Item{Stream: "events", Kind: r.EventType, ID: r.ID, At: parse(r.OccurredAt), Severity: severity,
				Title: r.EventType, Fields: core.M{"hostname": devices[r.EndpointID].Hostname, "endpoint_id": r.EndpointID, "username": r.Username,
					"outcome": core.EventOutcome(&r), "enforcement_status": core.EnforcementStatus(&r), "received_at": r.ReceivedAt, "details": details, "matches": matches}})
		}
	}
	slices.SortStableFunc(items, func(a, b Item) int { return a.At.Compare(b.At) })
	return items, next, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// RunOnce makes one pass over the enabled recipients and returns how many items were delivered.
func RunOnce(ctx context.Context, app *core.App, settle time.Duration) int {
	var targets []Target
	if err := app.DB.InTx(func(t *core.Tx) (err error) {
		targets, err = core.Select[Target](t, "SELECT * FROM outbound_targets WHERE enabled=? ORDER BY created_at", true)
		return err
	}); err != nil {
		app.Log.Error("outbound: cannot read recipients", "error", err.Error())
		return 0
	}
	delivered := 0
	for i := range targets {
		target := &targets[i]
		var items []Item
		var next Target
		if err := app.DB.InTx(func(t *core.Tx) (err error) {
			items, next, err = collect(t, target, settle)
			return err
		}); err != nil {
			app.Log.Error("outbound: cannot read records", "target", target.ID, "error", err.Error())
			continue
		}
		var sendErr error
		if len(items) > 0 {
			sctx, cancel := context.WithTimeout(ctx, 60*time.Second)
			sendErr = send(sctx, target, items)
			cancel()
		}
		_ = app.DB.InTx(func(t *core.Tx) error {
			// Only the counters and cursors change here; settings changed meanwhile by an administrator stay.
			if sendErr != nil {
				_, err := t.Exec("UPDATE outbound_targets SET failed=failed+1, last_error=?, last_error_at=? WHERE id=?",
					describe(sendErr), core.Now(), target.ID)
				return err
			}
			if len(items) > 0 {
				_, err := t.Exec(`UPDATE outbound_targets SET sent=sent+?, last_ok_at=?, last_error='' WHERE id=?`, len(items), core.Now(), target.ID)
				if err != nil {
					return err
				}
			}
			_, err := t.Exec(`UPDATE outbound_targets SET cursor_audit=?, cursor_event_at=?, cursor_event_id=?, cursor_incident_at=?, cursor_incident_id=?
				WHERE id=? AND cursor_audit=? AND cursor_event_at=? AND cursor_incident_at=?`,
				next.CursorAudit, next.CursorEventAt, next.CursorEventID, next.CursorIncidentAt, next.CursorIncidentID,
				target.ID, target.CursorAudit, target.CursorEventAt, target.CursorIncidentAt)
			return err
		})
		if sendErr == nil {
			delivered += len(items)
		}
	}
	return delivered
}

func background(ctx context.Context, app *core.App) {
	if app.Cfg.TestHooks {
		return // the tests drive the passes through a hook
	}
	app.Go(func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				RunOnce(ctx, app, 2*time.Second)
			}
		}
	})
}

// ---- sending ----

func secretOf(target *Target) (string, error) {
	if target.Secret == "" {
		return "", nil
	}
	key, err := core.EvidenceKey()
	if err != nil {
		return "", err
	}
	plain, err := core.Decrypt(key, []byte(target.Secret))
	if err != nil {
		return "", errors.New("the stored secret cannot be decrypted (was the evidence key replaced?)")
	}
	return string(plain), nil
}

func send(ctx context.Context, target *Target, items []Item) error {
	var settings Settings
	if err := json.Unmarshal([]byte(target.Settings), &settings); err != nil {
		return err
	}
	secret, err := secretOf(target)
	if err != nil {
		return err
	}
	switch target.Kind {
	case "webhook":
		return sendWebhook(ctx, settings.URL, secret, items)
	case "telegram":
		return sendTelegram(ctx, secret, settings.ChatID, items)
	case "syslog":
		return sendSyslog(ctx, &settings, items)
	}
	return fmt.Errorf("unknown kind %q", target.Kind)
}

var client = &http.Client{
	Timeout: 20 * time.Second,
	CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func consoleLink(item Item) string {
	base := strings.TrimRight(os.Getenv("DLP_PUBLIC_URL"), "/")
	if base == "" {
		return ""
	}
	switch item.Stream {
	case "incidents":
		return base + "/#/incidents?open=" + item.ID
	case "events":
		return base + "/#/events?open=" + item.ID
	}
	return base + "/#/audit"
}

func itemJSON(item Item) core.M {
	out := core.M{"stream": item.Stream, "type": item.Kind, "id": item.ID, "at": core.Stamp(item.At), "severity": item.Severity,
		"title": item.Title, "source": "University DLP", "version": core.Version}
	for k, v := range item.Fields {
		out[k] = v
	}
	if link := consoleLink(item); link != "" {
		out["url"] = link
	}
	return out
}

// Signature is the value of X-DLP-Signature: HMAC-SHA256 of "timestamp.body" with the signing key.
func Signature(secret, timestamp string, body []byte) string {
	mac := cryptomod.NewMAC([]byte(secret))
	mac.Write([]byte(timestamp + "."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func sendWebhook(ctx context.Context, address, secret string, items []Item) error {
	list := make([]core.M, len(items))
	for i, item := range items {
		list[i] = itemJSON(item)
	}
	body, err := json.Marshal(core.M{"items": list})
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(body))
	if err != nil {
		return err
	}
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "University-DLP/"+core.Version)
	request.Header.Set("X-DLP-Timestamp", timestamp)
	request.Header.Set("X-DLP-Signature", Signature(secret, timestamp, body))
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return fmt.Errorf("the web hook answered %d", response.StatusCode)
	}
	return nil
}

var severityName = map[string]string{"low": "низкая", "medium": "средняя", "high": "высокая", "critical": "критическая"}

// TelegramText is the message for one item: short, without document content.
func TelegramText(item Item) string {
	var b strings.Builder
	switch item.Stream {
	case "incidents":
		fmt.Fprintf(&b, "Инцидент %s: %s\nВажность: %s", item.Fields["number"], item.Title, severityName[item.Severity])
		if host := item.Fields["hostname"]; host != "" {
			fmt.Fprintf(&b, "\nКомпьютер: %s", host)
			if department := item.Fields["department"]; department != "" {
				fmt.Fprintf(&b, " (%s)", department)
			}
		}
	default:
		b.WriteString(item.Title)
		if details, ok := item.Fields["details"].(map[string]any); ok {
			for _, key := range []string{"hostname", "account", "number", "client_address"} {
				if value, ok := details[key].(string); ok && value != "" {
					fmt.Fprintf(&b, "\n%s: %s", map[string]string{"hostname": "Сервер", "account": "Учётная запись", "number": "Номер",
						"client_address": "Откуда"}[key], value)
				}
			}
		}
		if actor, ok := item.Fields["actor"].(string); ok && actor != "" && item.Kind == "test" {
			fmt.Fprintf(&b, "\nОтправил: %s", actor)
		}
	}
	fmt.Fprintf(&b, "\nВремя: %s UTC", item.At.Format("2006-01-02 15:04"))
	if link := consoleLink(item); link != "" {
		b.WriteString("\n" + link)
	}
	return b.String()
}

func telegramAPI() string {
	if base := os.Getenv("DLP_TELEGRAM_API"); base != "" {
		return strings.TrimRight(base, "/")
	}
	return "https://api.telegram.org"
}

func sendTelegram(ctx context.Context, token, chat string, items []Item) error {
	address := telegramAPI() + "/bot" + token + "/sendMessage"
	for i, item := range items {
		if i > 0 {
			time.Sleep(100 * time.Millisecond) // well below Telegram's limit of messages per second
		}
		body, _ := json.Marshal(core.M{"chat_id": chat, "text": TelegramText(item), "disable_web_page_preview": true})
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(body))
		if err != nil {
			return errors.New("the Telegram request cannot be made")
		}
		request.Header.Set("Content-Type", "application/json")
		response, err := client.Do(request)
		if err != nil {
			var urlErr interface{ Unwrap() error }
			if errors.As(err, &urlErr) {
				return fmt.Errorf("Telegram is unreachable: %v", urlErr.Unwrap())
			}
			return errors.New("Telegram is unreachable")
		}
		answer, _ := io.ReadAll(io.LimitReader(response.Body, 64<<10))
		response.Body.Close()
		if response.StatusCode != http.StatusOK {
			var reply struct {
				Description string `json:"description"`
			}
			_ = json.Unmarshal(answer, &reply)
			return fmt.Errorf("Telegram answered %d: %s", response.StatusCode, core.Truncate(reply.Description, 200))
		}
	}
	return nil
}

// ---- syslog ----

var cefSeverity = map[string]int{"low": 3, "medium": 5, "high": 8, "critical": 10}

// syslogSeverity maps to RFC 5424 severities: notice, warning, error, critical.
var syslogSeverity = map[string]int{"low": 5, "medium": 4, "high": 3, "critical": 2}

func cefHeader(s string) string {
	return strings.NewReplacer(`\`, `\\`, `|`, `\|`, "\r", " ", "\n", " ").Replace(s)
}

func cefValue(s string) string {
	return strings.NewReplacer(`\`, `\\`, `=`, `\=`, "\r\n", `\n`, "\n", `\n`, "\r", `\r`).Replace(s)
}

// CEF renders an item in ArcSight Common Event Format.
func CEF(item Item) string {
	var ext []string
	add := func(key string, value any) {
		text := ""
		switch v := value.(type) {
		case nil:
			return
		case string:
			text = v
		default:
			raw, _ := json.Marshal(v)
			text = string(raw)
		}
		if text != "" {
			ext = append(ext, key+"="+cefValue(text))
		}
	}
	add("rt", strconv.FormatInt(item.At.UnixMilli(), 10))
	add("externalId", item.ID)
	add("cat", item.Stream)
	f := item.Fields
	switch item.Stream {
	case "incidents":
		add("dhost", f["hostname"])
		add("cs1Label", "number")
		add("cs1", f["number"])
		add("cs2Label", "department")
		add("cs2", f["department"])
		add("cs3Label", "policy")
		add("cs3", f["policy"])
	case "events":
		add("dhost", f["hostname"])
		add("duser", f["username"])
		add("outcome", f["outcome"])
		add("cs1Label", "matches")
		add("cs1", f["matches"])
		add("msg", f["details"])
	default:
		add("suser", f["actor"])
		add("act", f["action"])
		add("cs1Label", "target")
		add("cs1", f["target"])
		add("msg", f["details"])
	}
	if link := consoleLink(item); link != "" {
		add("request", link)
	}
	return fmt.Sprintf("CEF:0|KazUTB|University DLP|%s|%s|%s|%d|%s", cefHeader(core.Version), cefHeader(item.Kind),
		cefHeader(item.Title), cefSeverity[item.Severity], strings.Join(ext, " "))
}

// Syslog frames an item as an RFC 5424 message, facility authpriv (10).
func Syslog(item Item, format, hostname string) string {
	message := ""
	if format == "json" {
		raw, _ := json.Marshal(itemJSON(item))
		message = string(raw)
	} else {
		message = CEF(item)
	}
	priority := 10*8 + syslogSeverity[item.Severity]
	msgid := strings.NewReplacer(" ", "_").Replace(core.Truncate(item.Kind, 32))
	return fmt.Sprintf("<%d>1 %s %s university-dlp - %s - \xEF\xBB\xBF%s", priority, item.At.UTC().Format("2006-01-02T15:04:05.000000Z"),
		hostname, msgid, message)
}

func sendSyslog(ctx context.Context, s *Settings, items []Item) error {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "-"
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var conn net.Conn
	var err error
	switch s.Protocol {
	case "udp":
		conn, err = dialer.DialContext(ctx, "udp", s.Address)
	case "tcp":
		conn, err = dialer.DialContext(ctx, "tcp", s.Address)
	case "tls":
		host, _, _ := net.SplitHostPort(s.Address)
		conn, err = (&tls.Dialer{NetDialer: dialer, Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}).DialContext(ctx, "tcp", s.Address)
	default:
		return fmt.Errorf("unknown protocol %q", s.Protocol)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	for _, item := range items {
		message := Syslog(item, s.Format, hostname)
		var frame string
		if s.Protocol == "udp" {
			if len(message) > 8000 {
				message = message[:8000] // a datagram has to stay whole
			}
			frame = message
		} else {
			frame = strconv.Itoa(len(message)) + " " + message // RFC 6587 octet counting
		}
		if _, err := io.WriteString(conn, frame); err != nil {
			return err
		}
	}
	return nil
}
