// Package outbound sends what the platform records to systems outside it (ТЗ 2.1): web hooks (IG-04), Telegram
// (IN-07) and a SIEM over syslog in CEF or JSON (IG-02).
//
// A recipient chooses streams: incidents (newly opened, from a severity up), alarms (logons to protected servers
// past the recorder, interrupted recordings, logons, special control, the integrity of the audit log, direct access
// to the database, emergency accounts), audit (every audit record) and events (every accepted event,
// metadata only — events never carry document content). Every recipient reads the stored records after cursors
// of its own, so delivery is at least once and resumes where it stopped; a new recipient starts from the moment it
// is created, without the history.
package outbound

import (
	"context"
	"encoding/json"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"universitydlp/internal/core"
)

func init() {
	core.RegisterModule(core.Module{Name: "outbound", Routes: register, Background: background})
}

// Target is a recipient.
type Target struct {
	ID               string `db:"id"`
	Name             string `db:"name"`
	Kind             string `db:"kind"`
	Enabled          bool   `db:"enabled"`
	Settings         string `db:"settings"`
	Secret           string `db:"secret"`
	Streams          string `db:"streams"`
	MinSeverity      string `db:"min_severity"`
	CreatedAt        string `db:"created_at"`
	CreatedBy        string `db:"created_by"`
	CursorAudit      int64  `db:"cursor_audit"`
	CursorEventAt    string `db:"cursor_event_at"`
	CursorEventID    string `db:"cursor_event_id"`
	CursorIncidentAt string `db:"cursor_incident_at"`
	CursorIncidentID string `db:"cursor_incident_id"`
	Sent             int64  `db:"sent"`
	Failed           int64  `db:"failed"`
	LastOKAt         string `db:"last_ok_at"`
	LastError        string `db:"last_error"`
	LastErrorAt      string `db:"last_error_at"`
}

// Settings of a recipient, by kind; nothing secret is here.
type Settings struct {
	URL      string `json:"url,omitempty"`      // webhook
	ChatID   string `json:"chat_id,omitempty"`  // telegram
	Address  string `json:"address,omitempty"`  // syslog: host:port
	Protocol string `json:"protocol,omitempty"` // syslog: udp | tcp | tls
	Format   string `json:"format,omitempty"`   // syslog: cef | json
}

var (
	allStreams    = []string{"incidents", "alarms", "audit", "events"}
	kindStreams   = map[string][]string{"webhook": allStreams, "syslog": allStreams, "telegram": {"incidents", "alarms"}}
	severities    = []string{"low", "medium", "high", "critical"}
	telegramToken = regexp.MustCompile(`^[0-9]{5,15}:[A-Za-z0-9_-]{30,60}$`)
	telegramChat  = regexp.MustCompile(`^(-?[0-9]{3,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$`)
)

func register(app *core.App) {
	app.Route("GET /api/v1/outbound", core.Permission("integrations"), listTargets)
	app.Route("POST /api/v1/outbound", core.Permission("integrations"), createTarget)
	app.Route("PATCH /api/v1/outbound/{target_id}", core.Permission("integrations"), changeTarget)
	app.Route("DELETE /api/v1/outbound/{target_id}", core.Permission("integrations"), deleteTarget)
	app.Route("POST /api/v1/outbound/{target_id}/test", core.Permission("integrations"), testTarget)
	if app.Cfg.TestHooks {
		app.Route("POST /api/v1/_test/outbound-run", core.Public, func(c *core.Ctx) (any, error) {
			var body struct {
				Settle float64 `json:"settle_seconds"`
			}
			_ = c.Bind(&body)
			delivered := 0
			err := outsideTx(c, func() {
				delivered = RunOnce(c.R.Context(), c.App, time.Duration(body.Settle*float64(time.Second)))
			})
			return core.M{"delivered": delivered}, err
		})
	}
}

// outsideTx runs work with the request's transaction committed, so a slow recipient never holds the database
// (SQLite has one connection), and continues in a fresh transaction.
func outsideTx(c *core.Ctx, work func()) error {
	if err := c.Tx.Commit(); err != nil {
		return err
	}
	work()
	tx, err := c.App.DB.Begin()
	if err != nil {
		return err
	}
	c.Tx = tx
	return nil
}

func targetJSON(t *Target) core.M {
	var settings Settings
	_ = json.Unmarshal([]byte(t.Settings), &settings)
	var streams []string
	_ = json.Unmarshal([]byte(t.Streams), &streams)
	return core.M{"id": t.ID, "name": t.Name, "kind": t.Kind, "enabled": t.Enabled, "settings": settings, "streams": streams,
		"min_severity": t.MinSeverity, "has_secret": t.Secret != "", "created_at": t.CreatedAt, "created_by": t.CreatedBy,
		"sent": t.Sent, "failed": t.Failed, "last_ok_at": t.LastOKAt, "last_error": t.LastError, "last_error_at": t.LastErrorAt}
}

func listTargets(c *core.Ctx) (any, error) {
	rows, err := core.Select[Target](c.Tx, "SELECT * FROM outbound_targets ORDER BY created_at")
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for i := range rows {
		out = append(out, targetJSON(&rows[i]))
	}
	return out, nil
}

// loopback tells whether a host is this machine: plain http is accepted only there.
func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func checkSettings(v *core.Check, kind string, s *Settings, secret string) {
	switch kind {
	case "webhook":
		u, err := url.Parse(s.URL)
		v.That(err == nil && u.Host != "" && (u.Scheme == "https" || (u.Scheme == "http" && loopback(u.Hostname()))),
			"url", "Адрес веб-хука — https://… (http:// — только для этого компьютера)")
		v.That(u == nil || u.User == nil, "url", "Учётные данные в адресе не допускаются: подпись делается ключом")
		v.Len("url", s.URL, 8, 500)
	case "telegram":
		v.That(telegramChat.MatchString(s.ChatID), "chat_id", "Идентификатор чата — число (у группы с минусом) или @имя_канала")
		v.That(secret == "" || telegramToken.MatchString(secret), "secret", "Токен бота имеет вид 123456789:AA…, его выдаёт @BotFather")
	case "syslog":
		host, port, err := net.SplitHostPort(s.Address)
		n, perr := strconv.Atoi(port)
		v.That(err == nil && host != "" && perr == nil && n > 0 && n < 65536, "address", "Адрес SIEM — узел:порт, например siem.kaztbu.local:6514")
		v.OneOf("protocol", s.Protocol, "udp", "tcp", "tls")
		v.OneOf("format", s.Format, "cef", "json")
	}
}

// createTarget adds a recipient. What it receives leaves the platform (incidents, the audit log), so a new one,
// a change and a removal need the password entered within the last minutes (ASVS 3.7.1).
func createTarget(c *core.Ctx) (any, error) {
	if err := core.RequireConfirmation(c); err != nil {
		return nil, err
	}
	var body struct {
		Name        string   `json:"name"`
		Kind        string   `json:"kind"`
		Settings    Settings `json:"settings"`
		Secret      string   `json:"secret"`
		Streams     []string `json:"streams"`
		MinSeverity string   `json:"min_severity"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	body.Name, body.Secret = strings.TrimSpace(body.Name), strings.TrimSpace(body.Secret)
	if body.MinSeverity == "" {
		body.MinSeverity = "high"
	}
	var v core.Check
	v.Len("name", body.Name, 2, 200)
	v.OneOf("kind", body.Kind, "webhook", "telegram", "syslog")
	v.OneOf("min_severity", body.MinSeverity, severities...)
	v.That(len(body.Streams) > 0, "streams", "Выберите, что отправлять")
	for _, stream := range body.Streams {
		v.That(slices.Contains(kindStreams[body.Kind], stream), "streams", "Этот получатель не принимает поток «"+stream+"»")
	}
	checkSettings(&v, body.Kind, &body.Settings, body.Secret)
	v.That(body.Kind != "telegram" || body.Secret != "", "secret", "Укажите токен бота")
	if err := v.Err(); err != nil {
		return nil, err
	}
	// A webhook gets a signing key of its own when none was given; it is shown once, in this answer.
	shown := ""
	if body.Kind == "webhook" && body.Secret == "" {
		body.Secret, shown = core.Token(32), "generated"
	}
	sealed := ""
	if body.Secret != "" {
		key, err := core.EvidenceKey()
		if err != nil {
			return nil, err
		}
		token, err := core.Encrypt(key, []byte(body.Secret))
		if err != nil {
			return nil, err
		}
		sealed = string(token)
	}
	settings, _ := json.Marshal(body.Settings)
	streams, _ := json.Marshal(body.Streams)
	// Cursors start now: a new recipient gets what happens from here on, not the history.
	audit, err := core.Scalar[int64](c.Tx, "SELECT COALESCE(MAX(sequence), 0) FROM audit_seals")
	if err != nil {
		return nil, err
	}
	now := core.Now()
	target := Target{ID: core.UID(), Name: body.Name, Kind: body.Kind, Enabled: true, Settings: string(settings), Secret: sealed,
		Streams: string(streams), MinSeverity: body.MinSeverity, CreatedAt: now, CreatedBy: c.User.Username,
		CursorAudit: audit, CursorEventAt: now, CursorIncidentAt: now}
	if err := core.Insert(c.Tx, "outbound_targets", &target); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "outbound.created", target.ID, core.M{"name": target.Name, "kind": target.Kind,
		"settings": body.Settings, "streams": body.Streams, "min_severity": body.MinSeverity}); err != nil {
		return nil, err
	}
	out := targetJSON(&target)
	if shown != "" {
		out["signing_key"] = body.Secret
	}
	return core.Created(out), nil
}

func lockTarget(c *core.Ctx) (*Target, error) {
	target, err := core.Get[Target](c.Tx, "SELECT * FROM outbound_targets WHERE id=?"+c.Tx.ForUpdate(), c.Param("target_id"))
	if err != nil {
		return nil, err
	}
	if target == nil {
		return nil, core.NotFound()
	}
	return target, nil
}

func changeTarget(c *core.Ctx) (any, error) {
	if err := core.RequireConfirmation(c); err != nil {
		return nil, err
	}
	var body struct {
		Enabled     *bool    `json:"enabled"`
		Streams     []string `json:"streams"`
		MinSeverity string   `json:"min_severity"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	target, err := lockTarget(c)
	if err != nil {
		return nil, err
	}
	var v core.Check
	if body.MinSeverity != "" {
		v.OneOf("min_severity", body.MinSeverity, severities...)
		target.MinSeverity = body.MinSeverity
	}
	if body.Streams != nil {
		v.That(len(body.Streams) > 0, "streams", "Выберите, что отправлять")
		for _, stream := range body.Streams {
			v.That(slices.Contains(kindStreams[target.Kind], stream), "streams", "Этот получатель не принимает поток «"+stream+"»")
		}
		streams, _ := json.Marshal(body.Streams)
		target.Streams = string(streams)
	}
	if err := v.Err(); err != nil {
		return nil, err
	}
	if body.Enabled != nil && *body.Enabled != target.Enabled {
		target.Enabled = *body.Enabled
		if target.Enabled {
			// Switched on again: what happened while it was off is not sent afterwards.
			if err := restartCursors(c.Tx, target); err != nil {
				return nil, err
			}
		}
	}
	if err := core.Update(c.Tx, "outbound_targets", target); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "outbound.changed", target.ID, core.M{"name": target.Name, "enabled": target.Enabled,
		"streams": target.Streams, "min_severity": target.MinSeverity}); err != nil {
		return nil, err
	}
	return targetJSON(target), nil
}

func restartCursors(t *core.Tx, target *Target) error {
	audit, err := core.Scalar[int64](t, "SELECT COALESCE(MAX(sequence), 0) FROM audit_seals")
	if err != nil {
		return err
	}
	now := core.Now()
	target.CursorAudit, target.CursorEventAt, target.CursorEventID, target.CursorIncidentAt, target.CursorIncidentID = audit, now, "", now, ""
	return nil
}

// deleteTarget removes a recipient; like switching it off, that silences a SIEM, so it is confirmed the same way.
func deleteTarget(c *core.Ctx) (any, error) {
	if err := core.RequireConfirmation(c); err != nil {
		return nil, err
	}
	target, err := lockTarget(c)
	if err != nil {
		return nil, err
	}
	if _, err := c.Tx.Exec("DELETE FROM outbound_targets WHERE id=?", target.ID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "outbound.deleted", target.ID, core.M{"name": target.Name, "kind": target.Kind}); err != nil {
		return nil, err
	}
	return core.M{"deleted": true}, nil
}

// testTarget sends one test message at once and says whether the recipient took it.
func testTarget(c *core.Ctx) (any, error) {
	target, err := lockTarget(c)
	if err != nil {
		return nil, err
	}
	item := Item{Stream: "alarms", Kind: "test", At: time.Now().UTC(), Severity: "low",
		Title: "Проверка связи с University DLP", Fields: core.M{"actor": c.User.Username}}
	ctx, cancel := context.WithTimeout(c.R.Context(), 15*time.Second)
	defer cancel()
	if txErr := outsideTx(c, func() { err = send(ctx, target, []Item{item}) }); txErr != nil {
		return nil, txErr
	}
	if err2 := c.Audit(c.User.Username, "outbound.tested", target.ID, core.M{"name": target.Name, "ok": err == nil}); err2 != nil {
		return nil, err2
	}
	if err != nil {
		return core.M{"ok": false, "error": describe(err)}, nil
	}
	return core.M{"ok": true}, nil
}

// describe is an error as it may be shown and stored: without secrets (a Telegram token sits in the URL).
func describe(err error) string {
	text := err.Error()
	text = telegramTokenInURL.ReplaceAllString(text, "/bot***/")
	return core.Truncate(text, 400)
}

var telegramTokenInURL = regexp.MustCompile(`/bot[^/\s]+/`)
