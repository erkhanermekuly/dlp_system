package watch

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strings"
	"time"

	"universitydlp/internal/core"
)

// Recording of administrators' sessions on protected servers (specification 7.17, PV-01, PV-09): every logon
// to a server marked in the console — RDP or console on Windows, SSH on Linux — is reported to the server at
// once and recorded; information security sees who logged in, where from and when, and replays the session with
// a stated reason. Unlike special control this is a standing rule for servers, not a decision about a person.

func registerSessions(app *core.App) {
	app.Route("GET /api/v1/server-sessions/settings", core.Session, getSessionSettings)
	app.Route("PUT /api/v1/server-sessions/settings", core.Permission("watch_approve"), putSessionSettings)
	app.Route("GET /api/v1/server-sessions/servers", core.Session, listServers)
	app.Route("POST /api/v1/server-sessions/servers", core.Permission("watch_approve"), addServer)
	app.Route("POST /api/v1/server-sessions/servers/{endpoint_id}/remove", core.Permission("watch_approve"), removeServer)
	app.Route("GET /api/v1/server-sessions/accounts", core.Session, listAccounts)
	app.Route("POST /api/v1/server-sessions/accounts", core.Permission("watch_approve"), addAccount)
	app.Route("POST /api/v1/server-sessions/accounts/{account_id}/remove", core.Permission("watch_approve"), removeAccount)
	app.Route("GET /api/v1/server-sessions/attention", core.Session, sessionAttention)
	app.Route("GET /api/v1/server-sessions", core.Session, listSessions)
	app.Route("GET /api/v1/server-sessions/{session_id}", core.Session, getSession)
	app.Route("POST /api/v1/server-sessions/{session_id}/access", core.Permission("recordings"), openSession)
	app.Route("GET /api/v1/server-sessions/{session_id}/access-log", core.Session, sessionAccessLog)
	app.Route("GET /api/v1/server-sessions/{session_id}/timeline", core.Permission("recordings"), sessionTimeline)
	app.Route("GET /api/v1/server-sessions/{session_id}/terminal", core.Permission("recordings"), sessionTerminal)
	app.Route("POST /api/v1/server-sessions/{session_id}/incident", core.Permission("watch"), attachSessionIncident)
	app.Route("GET /api/v1/server-session-frames/{frame_id}", core.Permission("recordings"), sessionFrame)
	app.Route("POST /api/v1/agents/sessions", core.Agent, reportSessions)
	app.Route("POST /api/v1/agents/session-frames", core.Agent, uploadSessionFrame)
	app.Route("POST /api/v1/agents/session-activity", core.Agent, uploadSessionActivity)
	app.Route("POST /api/v1/agents/session-terminal", core.Agent, uploadTerminal)
}

const (
	// A session the device stopped reporting for this long is marked as an interrupted recording.
	sessionSilence = 10 * time.Minute
	// A terminal part is at most this large; the device closes parts of 256 KiB of output or 10 seconds.
	maxTerminalPart = 1 << 20
	// The replay of one session returns at most this much terminal data at once.
	maxTerminalReplay = 32 << 20
)

type adminSession struct {
	ID             string  `db:"id"`
	Number         string  `db:"number"`
	EndpointID     string  `db:"endpoint_id"`
	Username       string  `db:"username"`
	Account        string  `db:"account"`
	Privileged     bool    `db:"privileged"`
	Protocol       string  `db:"protocol"`
	ClientAddress  string  `db:"client_address"`
	ClientName     string  `db:"client_name"`
	StartedAt      string  `db:"started_at"`
	EndedAt        string  `db:"ended_at"`
	EndReason      string  `db:"end_reason"`
	LastSeen       string  `db:"last_seen"`
	Status         string  `db:"status"` // open | closed | lost
	Frames         int     `db:"frames"`
	TerminalParts  int     `db:"terminal_parts"`
	Bytes          int64   `db:"bytes"`
	TerminalWidth  int     `db:"terminal_width"`
	TerminalHeight int     `db:"terminal_height"`
	IncidentID     *string `db:"incident_id"`
	PurgedAt       string  `db:"purged_at"`
	// Unrecorded: "" for an ordinary session; for a login PAM saw and the recorder did not, why: no_recorder (it should
	// have started: an alarm), own_command (sshd gives the account a command of its own), no_shell (no shell).
	Unrecorded string `db:"unrecorded"`
	Detail     string `db:"detail"`      // the command of own_command, the shell of no_shell
	Command    string `db:"command"`     // what the SSH client asked to run; "" for an interactive login
	NoTerminal bool   `db:"no_terminal"` // an SSH login without a terminal, its output recorded as text
}

var sessionIsOver = core.Fail(http.StatusConflict, "Сеанс не записывается: сервер не защищаемый, запись выключена или сеанс неизвестен")

// ---- rules, servers, privileged accounts ----

func sessionSettingsJSON(s *core.SessionSettings) core.M {
	return core.M{"enabled": s.Enabled, "document": s.Document, "approved_on": s.ApprovedOn, "scope": s.Scope,
		"interval_seconds": s.IntervalSeconds, "retention_days": s.RetentionDays, "show_indicator": s.ShowIndicator,
		"notify_email": s.NotifyEmail, "recorded_by": s.RecordedBy, "recorded_at": s.RecordedAt, "active": s.Active()}
}

func getSessionSettings(c *core.Ctx) (any, error) {
	if err := requireAny(c, registerReaders...); err != nil {
		return nil, err
	}
	settings, err := core.SessionRecording(c.Tx)
	if err != nil {
		return nil, err
	}
	return sessionSettingsJSON(&settings), nil
}

func putSessionSettings(c *core.Ctx) (any, error) {
	body, err := core.SessionRecording(c.Tx)
	if err != nil {
		return nil, err
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	body.Document, body.ApprovedOn = strings.TrimSpace(body.Document), strings.TrimSpace(body.ApprovedOn)
	var v core.Check
	v.OneOf("scope", body.Scope, "all", "privileged")
	v.Range("interval_seconds", body.IntervalSeconds, 2, 300)
	v.Range("retention_days", body.RetentionDays, 7, 365)
	v.Len("document", body.Document, 0, 300)
	if body.Enabled {
		v.Len("document", body.Document, 5, 300)
		v.Pattern("approved_on", body.ApprovedOn, dateShape)
	}
	if err := v.Err(); err != nil {
		return nil, err
	}
	if body.ApprovedOn != "" {
		if _, err := time.Parse("2006-01-02", body.ApprovedOn); err != nil {
			return nil, core.Invalid("approved_on", "Укажите дату утверждения")
		}
	}
	body.RecordedBy, body.RecordedAt = c.User.Username, core.Now()
	if err := core.PutSetting(c.Tx, "session_recording", &body); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "watch.sessions_settings_updated", "", core.M{"enabled": body.Enabled, "document": body.Document,
		"approved_on": body.ApprovedOn, "scope": body.Scope, "interval_seconds": body.IntervalSeconds, "retention_days": body.RetentionDays,
		"show_indicator": body.ShowIndicator, "notify_email": body.NotifyEmail}); err != nil {
		return nil, err
	}
	return sessionSettingsJSON(&body), nil
}

type serverRow struct {
	EndpointID   string    `db:"endpoint_id"`
	Comment      string    `db:"comment"`
	AddedBy      string    `db:"added_by"`
	AddedAt      string    `db:"added_at"`
	Hostname     string    `db:"hostname"`
	OS           string    `db:"os"`
	Department   string    `db:"department"`
	LastSeen     string    `db:"last_seen"`
	AgentVersion string    `db:"agent_version"`
	Capabilities core.JSON `db:"capabilities"`
	Enabled      bool      `db:"enabled"`
	Registered   bool      `db:"registered"`
	Open         int       `db:"open_sessions"`
	Total        int       `db:"all_sessions"`
}

func listServers(c *core.Ctx) (any, error) {
	if err := requireAny(c, registerReaders...); err != nil {
		return nil, err
	}
	rows, err := core.Select[serverRow](c.Tx, `SELECT s.endpoint_id, s.comment, s.added_by, s.added_at, x.hostname, x.os, x.department, x.last_seen,
		x.agent_version, x.capabilities, x.enabled, x.registered,
		(SELECT count(*) FROM admin_sessions a WHERE a.endpoint_id = s.endpoint_id AND a.status='open') AS open_sessions,
		(SELECT count(*) FROM admin_sessions a WHERE a.endpoint_id = s.endpoint_id) AS all_sessions
		FROM session_servers s JOIN endpoints x ON x.id = s.endpoint_id ORDER BY x.hostname`)
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for _, row := range rows {
		recorder := ""
		for _, capability := range row.Capabilities.Strings() {
			if capability == "session.screen" || capability == "session.terminal" {
				recorder = capability
			}
		}
		out = append(out, core.M{"endpoint_id": row.EndpointID, "hostname": row.Hostname, "os": row.OS, "department": row.Department,
			"last_seen": row.LastSeen, "agent_version": row.AgentVersion, "recorder": recorder, "enabled": row.Enabled && row.Registered,
			"comment": row.Comment, "added_by": row.AddedBy, "added_at": row.AddedAt, "open_sessions": row.Open, "sessions": row.Total})
	}
	return out, nil
}

func addServer(c *core.Ctx) (any, error) {
	var body struct {
		EndpointID string `json:"endpoint_id"`
		Comment    string `json:"comment"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	body.Comment = strings.TrimSpace(body.Comment)
	var v core.Check
	v.Len("comment", body.Comment, 5, 500)
	if err := v.Err(); err != nil {
		return nil, err
	}
	endpoint, err := core.EndpointByID(c.Tx, body.EndpointID)
	if err != nil {
		return nil, err
	}
	if endpoint == nil || !endpoint.Registered {
		return nil, core.Fail(http.StatusUnprocessableEntity, "Устройство не найдено или его регистрация отозвана")
	}
	known, err := core.Scalar[string](c.Tx, "SELECT endpoint_id FROM session_servers WHERE endpoint_id=?", endpoint.ID)
	if err != nil {
		return nil, err
	}
	if known != "" {
		return nil, core.Fail(http.StatusConflict, "Сервер уже отмечен как защищаемый")
	}
	if _, err := c.Tx.Exec("INSERT INTO session_servers (endpoint_id, comment, added_by, added_at) VALUES (?, ?, ?, ?)",
		endpoint.ID, body.Comment, c.User.Username, core.Now()); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "watch.server_added", endpoint.ID, core.M{"hostname": endpoint.Hostname, "comment": body.Comment}); err != nil {
		return nil, err
	}
	return core.Created(core.M{"endpoint_id": endpoint.ID, "hostname": endpoint.Hostname}), nil
}

func reasonBody(c *core.Ctx) (string, error) {
	var body struct {
		Reason string `json:"reason"`
	}
	if err := c.Bind(&body); err != nil {
		return "", err
	}
	body.Reason = strings.TrimSpace(body.Reason)
	var v core.Check
	v.Len("reason", body.Reason, 5, 1000)
	return body.Reason, v.Err()
}

func removeServer(c *core.Ctx) (any, error) {
	reason, err := reasonBody(c)
	if err != nil {
		return nil, err
	}
	id := c.Param("endpoint_id")
	hostname, err := core.Scalar[string](c.Tx, "SELECT x.hostname FROM session_servers s JOIN endpoints x ON x.id = s.endpoint_id WHERE s.endpoint_id=?", id)
	if err != nil {
		return nil, err
	}
	if hostname == "" {
		return nil, core.NotFound()
	}
	if _, err := c.Tx.Exec("DELETE FROM session_servers WHERE endpoint_id=?", id); err != nil {
		return nil, err
	}
	// Sessions in progress end here; the device stops recording on its next report.
	if _, err := c.Tx.Exec("UPDATE admin_sessions SET status='closed', ended_at=?, end_reason='policy_off' WHERE endpoint_id=? AND status='open'", core.Now(), id); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "watch.server_removed", id, core.M{"hostname": hostname, "reason": reason}); err != nil {
		return nil, err
	}
	return core.M{"removed": true}, nil
}

type accountRow struct {
	ID      string `db:"id"`
	Account string `db:"account"`
	Name    string `db:"name"`
	Comment string `db:"comment"`
	AddedBy string `db:"added_by"`
	AddedAt string `db:"added_at"`
}

var accountShape = regexp.MustCompile(`^[\p{L}\p{N}._$-][\p{L}\p{N} ._$-]{0,199}$`)

func listAccounts(c *core.Ctx) (any, error) {
	if err := requireAny(c, registerReaders...); err != nil {
		return nil, err
	}
	rows, err := core.Select[accountRow](c.Tx, "SELECT * FROM privileged_accounts ORDER BY account")
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for _, row := range rows {
		out = append(out, core.M{"id": row.ID, "account": row.Account, "name": row.Name, "comment": row.Comment, "added_by": row.AddedBy, "added_at": row.AddedAt})
	}
	return out, nil
}

func addAccount(c *core.Ctx) (any, error) {
	var body struct {
		Account string `json:"account"`
		Name    string `json:"name"`
		Comment string `json:"comment"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	account := core.AccountName(body.Account)
	body.Name, body.Comment = strings.TrimSpace(body.Name), strings.TrimSpace(body.Comment)
	var v core.Check
	v.Pattern("account", account, accountShape)
	v.Len("name", body.Name, 0, 200)
	v.Len("comment", body.Comment, 0, 500)
	if err := v.Err(); err != nil {
		return nil, err
	}
	known, err := core.Scalar[string](c.Tx, "SELECT id FROM privileged_accounts WHERE account=?", account)
	if err != nil {
		return nil, err
	}
	if known != "" {
		return nil, core.Fail(http.StatusConflict, "Учётная запись уже в перечне")
	}
	row := accountRow{ID: core.UID(), Account: account, Name: body.Name, Comment: body.Comment, AddedBy: c.User.Username, AddedAt: core.Now()}
	if err := core.Insert(c.Tx, "privileged_accounts", &row); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "watch.account_added", row.ID, core.M{"account": account, "name": body.Name}); err != nil {
		return nil, err
	}
	return core.Created(core.M{"id": row.ID, "account": account, "name": row.Name, "comment": row.Comment, "added_by": row.AddedBy, "added_at": row.AddedAt}), nil
}

func removeAccount(c *core.Ctx) (any, error) {
	reason, err := reasonBody(c)
	if err != nil {
		return nil, err
	}
	row, err := core.Get[accountRow](c.Tx, "SELECT * FROM privileged_accounts WHERE id=?", c.Param("account_id"))
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, core.NotFound()
	}
	// PV-02: nobody takes their own account out of control.
	if row.Account == core.AccountName(c.User.Username) {
		return nil, core.Fail(http.StatusForbidden, "Убрать из перечня собственную учётную запись нельзя: это делает другой сотрудник")
	}
	if _, err := c.Tx.Exec("DELETE FROM privileged_accounts WHERE id=?", row.ID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "watch.account_removed", row.ID, core.M{"account": row.Account, "reason": reason}); err != nil {
		return nil, err
	}
	return core.M{"removed": true}, nil
}

// ---- the list of sessions ----

type sessionRow struct {
	adminSession
	Hostname       string  `db:"hostname"`
	OS             string  `db:"os"`
	Department     string  `db:"department"`
	IncidentNumber *string `db:"incident_number"`
	IncidentStatus *string `db:"incident_status"`
}

const sessionQuery = `SELECT a.*, x.hostname AS hostname, x.os AS os, x.department AS department, i.number AS incident_number, i.status AS incident_status
	FROM admin_sessions a JOIN endpoints x ON x.id = a.endpoint_id LEFT JOIN incidents i ON i.id = a.incident_id `

func sessionJSON(row *sessionRow) core.M {
	end := time.Now()
	if row.EndedAt != "" {
		if moment, err := core.ParseTime(row.EndedAt); err == nil {
			end = moment
		}
	}
	duration := 0
	if started, err := core.ParseTime(row.StartedAt); err == nil && end.After(started) {
		duration = int(end.Sub(started).Seconds())
	}
	kind := "screen"
	if row.Protocol == "ssh" {
		kind = "terminal"
	}
	return core.M{"id": row.ID, "number": row.Number, "endpoint_id": row.EndpointID, "hostname": row.Hostname, "os": row.OS,
		"department": row.Department, "username": row.Username, "account": row.Account, "privileged": row.Privileged, "protocol": row.Protocol,
		"client_address": row.ClientAddress, "client_name": row.ClientName, "started_at": row.StartedAt, "ended_at": row.EndedAt,
		"end_reason": row.EndReason, "last_seen": row.LastSeen, "status": row.Status, "frames": row.Frames, "terminal_parts": row.TerminalParts,
		"bytes": row.Bytes, "kind": kind, "duration_seconds": duration, "incident_id": row.IncidentID, "incident_number": text(row.IncidentNumber),
		"incident_status": text(row.IncidentStatus), "purged_at": row.PurgedAt, "unrecorded": row.Unrecorded,
		"detail": row.Detail, "command": row.Command, "terminal": !row.NoTerminal}
}

func findSession(c *core.Ctx, id string) (*sessionRow, error) {
	row, err := core.Get[sessionRow](c.Tx, sessionQuery+"WHERE a.id=?", id)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, core.NotFound()
	}
	return row, nil
}

func listSessions(c *core.Ctx) (any, error) {
	if err := requireAny(c, registerReaders...); err != nil {
		return nil, err
	}
	where, args := "WHERE 1=1", []any{}
	for _, filter := range []struct{ query, column string }{{"status", "a.status"}, {"endpoint_id", "a.endpoint_id"}, {"protocol", "a.protocol"}} {
		if value := c.Query(filter.query); value != "" {
			where += " AND " + filter.column + "=?"
			args = append(args, value)
		}
	}
	if q := core.Truncate(c.Query("q"), 200); q != "" {
		where += " AND (" + core.Like("a.account", q, &args) + " OR " + core.Like("x.hostname", q, &args) + " OR " + core.Like("a.number", q, &args) +
			" OR " + core.Like("a.client_address", q, &args) + " OR " + core.Like("a.client_name", q, &args) + ")"
	}
	rows, err := core.Select[sessionRow](c.Tx, sessionQuery+where+" ORDER BY a.started_at DESC LIMIT 500", args...)
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for i := range rows {
		out = append(out, sessionJSON(&rows[i]))
	}
	return out, nil
}

func getSession(c *core.Ctx) (any, error) {
	if err := requireAny(c, registerReaders...); err != nil {
		return nil, err
	}
	row, err := findSession(c, c.Param("session_id"))
	if err != nil {
		return nil, err
	}
	return sessionJSON(row), nil
}

// sessionAttention is the figure of the navigation: how many administrators are on protected servers right now.
func sessionAttention(c *core.Ctx) (any, error) {
	out := core.M{"open": 0, "lost": 0, "unrecorded": 0}
	if requireAny(c, registerReaders...) != nil {
		return out, nil
	}
	var err error
	if out["open"], err = core.Scalar[int](c.Tx, "SELECT count(*) FROM admin_sessions WHERE status='open'"); err != nil {
		return nil, err
	}
	if out["lost"], err = core.Scalar[int](c.Tx, "SELECT count(*) FROM admin_sessions WHERE status='lost' AND ended_at>=?", core.Stamp(time.Now().Add(-24*time.Hour))); err != nil {
		return nil, err
	}
	if out["unrecorded"], err = core.Scalar[int](c.Tx, "SELECT count(*) FROM admin_sessions WHERE unrecorded='no_recorder' AND started_at>=?", core.Stamp(time.Now().Add(-24*time.Hour))); err != nil {
		return nil, err
	}
	return out, nil
}

func attachSessionIncident(c *core.Ctx) (any, error) {
	var body struct {
		IncidentID string `json:"incident_id"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	row, err := findSession(c, c.Param("session_id"))
	if err != nil {
		return nil, err
	}
	number, err := core.Scalar[string](c.Tx, "SELECT number FROM incidents WHERE id=?", body.IncidentID)
	if err != nil {
		return nil, err
	}
	if number == "" {
		return nil, core.Fail(http.StatusUnprocessableEntity, "Инцидент не найден")
	}
	if _, err := c.Tx.Exec("UPDATE admin_sessions SET incident_id=? WHERE id=?", body.IncidentID, row.ID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "watch.session_incident_attached", row.ID, core.M{"number": row.Number, "incident": number}); err != nil {
		return nil, err
	}
	row, err = findSession(c, row.ID)
	if err != nil {
		return nil, err
	}
	return sessionJSON(row), nil
}

// ---- intake from the devices ----

type sessionReport struct {
	ID            string `json:"id"`
	Username      string `json:"username"`
	Protocol      string `json:"protocol"`
	ClientAddress string `json:"client_address"`
	ClientName    string `json:"client_name"`
	StartedAt     string `json:"started_at"`
	EndedAt       string `json:"ended_at"`
	EndReason     string `json:"end_reason"`
	// Unrecorded: a login of a Linux server reported by its PAM module, which the recorder did not see start; nothing of
	// it is recorded. "no_recorder" when the recorder should have started (an alarm), "own_command" when sshd gives the
	// account a command of its own (Detail), "no_shell" when the account has no shell (Detail).
	Unrecorded string `json:"unrecorded"`
	Detail     string `json:"detail"`
	Command    string `json:"command"`
	// Terminal is false for an SSH login without a terminal. Devices before it sent nothing: taken as true then.
	Terminal *bool `json:"terminal"`
}

func sessionNotice(row *adminSession, hostname, title, note string) core.M {
	return core.M{"title": title, "number": row.Number, "hostname": hostname, "username": row.Account, "protocol": row.Protocol,
		"client_address": row.ClientAddress, "client_name": row.ClientName, "started_at": row.StartedAt, "note": note}
}

// reportSessions takes the logons a protected server reports: at once when a session starts, then with every
// poll while it lasts, and once more when it ends.
func reportSessions(c *core.Ctx) (any, error) {
	var body struct {
		Sessions []sessionReport `json:"sessions"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.That(len(body.Sessions) >= 1 && len(body.Sessions) <= 50, "sessions", "В пакете должно быть от 1 до 50 сеансов")
	for i := range body.Sessions {
		s := &body.Sessions[i]
		s.ID, s.Username = strings.ToLower(strings.TrimSpace(s.ID)), strings.TrimSpace(s.Username)
		v.That(core.IsUUID(s.ID), "id", "Неверный идентификатор сеанса")
		v.OneOf("protocol", s.Protocol, "rdp", "console", "ssh")
		v.Len("username", s.Username, 1, 200)
		v.Len("client_address", s.ClientAddress, 0, 100)
		v.Len("client_name", s.ClientName, 0, 200)
		v.OneOf("end_reason", s.EndReason, "", "logoff", "disconnect", "agent_stop", "policy_off")
		v.OneOf("unrecorded", s.Unrecorded, "", "no_recorder", "own_command", "no_shell")
		v.That(s.Unrecorded == "" || s.Protocol == "ssh", "unrecorded", "Вход мимо регистратора бывает только по SSH")
		v.Len("detail", s.Detail, 0, 200)
		v.Len("command", s.Command, 0, 1000)
		started, err := core.ParseTime(s.StartedAt)
		v.That(err == nil, "started_at", "Время должно быть в формате ISO 8601 с часовым поясом")
		if err == nil {
			s.StartedAt = core.Stamp(started)
		}
		if s.EndedAt != "" {
			ended, err := core.ParseTime(s.EndedAt)
			v.That(err == nil, "ended_at", "Время должно быть в формате ISO 8601 с часовым поясом")
			if err == nil {
				s.EndedAt = core.Stamp(ended)
				if s.EndReason == "" {
					s.EndReason = "logoff"
				}
			}
		}
	}
	if err := v.Err(); err != nil {
		return nil, err
	}
	t := c.Tx
	settings, err := core.SessionRecording(t)
	if err != nil {
		return nil, err
	}
	listed, err := core.Scalar[string](t, "SELECT endpoint_id FROM session_servers WHERE endpoint_id=?", c.Endpoint.ID)
	if err != nil {
		return nil, err
	}
	accounts, err := core.PrivilegedAccounts(t)
	if err != nil {
		return nil, err
	}
	privileged := map[string]bool{}
	for _, account := range accounts {
		privileged[account] = true
	}
	now := core.Now()
	accepted, refused, notices := 0, []string{}, []core.M{}
	for _, report := range body.Sessions {
		account := core.AccountName(report.Username)
		allowed := settings.Active() && listed != "" && (settings.Scope == "all" || privileged[account])
		existing, err := core.Get[adminSession](t, "SELECT * FROM admin_sessions WHERE id=?"+t.ForUpdate(), report.ID)
		if err != nil {
			return nil, err
		}
		if existing != nil && (existing.EndpointID != c.Endpoint.ID || existing.PurgedAt != "") {
			refused = append(refused, report.ID)
			continue
		}
		if !allowed {
			refused = append(refused, report.ID)
			if existing != nil && existing.Status == "open" {
				if _, err := t.Exec("UPDATE admin_sessions SET status='closed', ended_at=?, end_reason='policy_off', last_seen=? WHERE id=?", now, now, existing.ID); err != nil {
					return nil, err
				}
			}
			continue
		}
		accepted++
		if existing == nil {
			row := adminSession{ID: report.ID, Number: "SES-" + strings.ToUpper(core.UID()[:8]), EndpointID: c.Endpoint.ID, Username: report.Username,
				Account: account, Privileged: privileged[account], Protocol: report.Protocol, ClientAddress: strings.TrimSpace(report.ClientAddress),
				ClientName: strings.TrimSpace(report.ClientName), StartedAt: report.StartedAt, EndedAt: report.EndedAt, EndReason: report.EndReason,
				LastSeen: now, Status: "open", Unrecorded: report.Unrecorded, Detail: strings.TrimSpace(report.Detail),
				Command: report.Command, NoTerminal: report.Protocol == "ssh" && report.Terminal != nil && !*report.Terminal}
			if row.EndedAt != "" {
				row.Status = "closed"
			}
			if err := core.Insert(t, "admin_sessions", &row); err != nil {
				return nil, err
			}
			if row.Unrecorded == "no_recorder" {
				// A login that went past the recorder is a matter for information security whatever the letters setting
				// says about ordinary logins: it is audited apart and always mailed.
				if err := c.Audit("agent:"+c.Endpoint.ID, "watch.session_unrecorded", row.ID, core.M{"number": row.Number, "hostname": c.Endpoint.Hostname,
					"account": account, "client_address": row.ClientAddress, "reason": row.Unrecorded}); err != nil {
					return nil, err
				}
				notices = append(notices, sessionNotice(&row, c.Endpoint.Hostname, "Вход на сервер мимо записи",
					"Модуль PAM сервера сообщил о входе по SSH, но регистратор сеанса не запустился: вывод терминала не записан. "+
						"Возможные причины: изменённый файл запуска оболочки пользователя (~/.bashrc, ~/.zshenv) у учётной записи, "+
						"которой не назначена оболочка входа dlp-shell, или служба регистратора была остановлена. Проверьте, кто и зачем это сделал."))
				continue
			}
			details := core.M{"number": row.Number, "hostname": c.Endpoint.Hostname, "account": account, "protocol": row.Protocol,
				"client_address": row.ClientAddress, "client_name": row.ClientName}
			note := "Сеанс записывается. Запись открывается в разделе «Сеансы на серверах» с указанием основания."
			switch row.Unrecorded {
			case "own_command":
				details["reason"], details["detail"] = row.Unrecorded, row.Detail
				note = "Для этой учётной записи sshd выполняет свою команду (" + row.Detail + "), регистратор сеанса не запускается: " +
					"сеанс не записывается. Так задано в настройке sshd сервера."
			case "no_shell":
				details["reason"], details["detail"] = row.Unrecorded, row.Detail
				note = "У учётной записи нет оболочки (" + row.Detail + "): вход прошёл проверку, но работать на сервере она не может."
			}
			if err := c.Audit("agent:"+c.Endpoint.ID, "watch.session_started", row.ID, details); err != nil {
				return nil, err
			}
			if settings.NotifyEmail {
				notices = append(notices, sessionNotice(&row, c.Endpoint.Hostname, "Вход на сервер", note))
			}
			continue
		}
		switch {
		case report.EndedAt != "" && existing.Status != "closed":
			_, err = t.Exec("UPDATE admin_sessions SET status='closed', ended_at=?, end_reason=?, last_seen=? WHERE id=?", report.EndedAt, report.EndReason, now, existing.ID)
		case report.EndedAt == "" && existing.Status == "lost":
			// The device was out of reach and the session went on: the recording continues where it was.
			if _, err = t.Exec("UPDATE admin_sessions SET status='open', ended_at='', end_reason='', last_seen=? WHERE id=?", now, existing.ID); err == nil {
				err = c.Audit("agent:"+c.Endpoint.ID, "watch.session_resumed", existing.ID, core.M{"number": existing.Number, "hostname": c.Endpoint.Hostname})
			}
		default:
			_, err = t.Exec("UPDATE admin_sessions SET last_seen=? WHERE id=?", now, existing.ID)
		}
		if err != nil {
			return nil, err
		}
	}
	if len(notices) > 0 {
		c.AfterCommit(func() {
			for _, notice := range notices {
				core.MailSessionNotice(notice)
			}
		})
	}
	return core.M{"accepted": accepted, "refused": refused}, nil
}

// sessionAccepts decides whether something a device recorded at a moment belongs to a session: the session is
// this device's, its recordings are not deleted, and the moment lies inside it.
func sessionAccepts(s *adminSession, endpointID, moment string) bool {
	if s == nil || s.PurgedAt != "" || s.EndpointID != endpointID {
		return false
	}
	started, err := core.ParseTime(s.StartedAt)
	if err != nil || moment < core.Stamp(started.Add(-clockTolerance)) {
		return false
	}
	if s.Status == "closed" {
		ended, err := core.ParseTime(s.EndedAt)
		return err == nil && time.Since(ended) <= lateDelivery && moment <= core.Stamp(ended.Add(clockTolerance))
	}
	// Open, or interrupted: the device may still deliver what it recorded while it was out of reach.
	seen, err := core.ParseTime(s.LastSeen)
	return err == nil && time.Since(seen) <= lateDelivery && moment <= core.Stamp(time.Now().Add(clockTolerance))
}

func lockSession(t *core.Tx, id string) (*adminSession, error) {
	return core.Get[adminSession](t, "SELECT * FROM admin_sessions WHERE id=?"+t.ForUpdate(), id)
}

func uploadSessionFrame(c *core.Ctx) (any, error) {
	f, err := readFrame(c, "session_id", "Неверный идентификатор сеанса", "interval", "window", "policy", "media", "print")
	if err != nil {
		return nil, err
	}
	t := c.Tx
	session, err := lockSession(t, f.Owner)
	if err != nil {
		return nil, err
	}
	if !sessionAccepts(session, c.Endpoint.ID, f.Moment) {
		return nil, sessionIsOver
	}
	known, err := core.Scalar[string](t, "SELECT id FROM admin_session_frames WHERE id=?", f.FrameID)
	if err != nil {
		return nil, err
	}
	if known != "" {
		return core.M{"duplicate": true}, nil
	}
	key := "sessions/" + session.ID + "/" + f.Moment[:10] + "/" + f.FrameID + ".bin"
	if err := putRecording(key, f.Image); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(f.Image)
	if _, err := t.Exec("INSERT INTO admin_session_frames (id, session_id, captured_at, trigger_kind, monitor, process, window_title, width, height, size, sha256, storage_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		f.FrameID, session.ID, f.Moment, f.Trigger, f.Monitor, core.Truncate(f.Process, 200), core.Truncate(f.Title, 300), f.Width, f.Height,
		len(f.Image), hex.EncodeToString(sum[:]), key); err != nil {
		return nil, err
	}
	if _, err := t.Exec("UPDATE admin_sessions SET frames=frames+1, bytes=bytes+? WHERE id=?", len(f.Image), session.ID); err != nil {
		return nil, err
	}
	return core.M{"stored": true}, nil
}

func uploadSessionActivity(c *core.Ctx) (any, error) {
	var body struct {
		SessionID string `json:"session_id"`
		Items     []struct {
			ID      string `json:"id"`
			At      string `json:"at"`
			Kind    string `json:"kind"`
			Process string `json:"process"`
			Title   string `json:"title"`
		} `json:"items"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.That(core.IsUUID(strings.ToLower(body.SessionID)), "session_id", "Неверный идентификатор сеанса")
	v.That(len(body.Items) >= 1 && len(body.Items) <= 200, "items", "В пакете должно быть от 1 до 200 записей")
	moments := make([]string, len(body.Items))
	ids := make([]string, len(body.Items))
	for i, item := range body.Items {
		ids[i] = strings.ToLower(item.ID)
		v.That(core.IsUUID(ids[i]), "id", "Неверный идентификатор записи")
		v.That(activityKinds[item.Kind], "kind", "Недопустимое значение")
		moment, err := core.ParseTime(item.At)
		v.That(err == nil, "at", "Время должно быть в формате ISO 8601 с часовым поясом")
		if err == nil {
			moments[i] = core.Stamp(moment)
		}
	}
	if err := v.Err(); err != nil {
		return nil, err
	}
	t := c.Tx
	session, err := lockSession(t, strings.ToLower(body.SessionID))
	if err != nil {
		return nil, err
	}
	list, args := core.In(ids)
	stored, err := core.Column[string](t, "SELECT id FROM admin_session_activity WHERE id IN ("+list+")", args...)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, id := range stored {
		seen[id] = true
	}
	accepted, inForce := 0, false
	for i, item := range body.Items {
		if !sessionAccepts(session, c.Endpoint.ID, moments[i]) {
			continue
		}
		inForce = true
		if seen[ids[i]] {
			continue
		}
		seen[ids[i]] = true
		if _, err := t.Exec("INSERT INTO admin_session_activity (id, session_id, at, kind, process, title) VALUES (?, ?, ?, ?, ?, ?)",
			ids[i], session.ID, moments[i], item.Kind, core.Truncate(strings.TrimSpace(item.Process), 200), core.Truncate(strings.TrimSpace(item.Title), 300)); err != nil {
			return nil, err
		}
		accepted++
	}
	if !inForce {
		return nil, sessionIsOver
	}
	return core.M{"accepted": accepted}, nil
}

var terminalSize = regexp.MustCompile(`^[1-9][0-9]{0,3}x[1-9][0-9]{0,3}$`)

// terminalPart is a stored part of a terminal recording: output and size changes, offsets in seconds from its start.
type terminalPart struct {
	StartedAt string  `json:"started_at"`
	Width     int     `json:"width"`
	Height    int     `json:"height"`
	Events    [][]any `json:"events"`
}

// uploadTerminal takes a part of an SSH session: what the terminal displayed, never what was typed.
func uploadTerminal(c *core.Ctx) (any, error) {
	if len(c.Body) > maxTerminalPart {
		return nil, core.Fail(http.StatusRequestEntityTooLarge, "Часть записи терминала больше 1 МиБ")
	}
	var body struct {
		SessionID string            `json:"session_id"`
		Seq       *int              `json:"seq"`
		StartedAt string            `json:"started_at"`
		Width     int               `json:"width"`
		Height    int               `json:"height"`
		Events    []json.RawMessage `json:"events"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	body.SessionID = strings.ToLower(body.SessionID)
	started, timeErr := core.ParseTime(body.StartedAt)
	var v core.Check
	v.That(core.IsUUID(body.SessionID), "session_id", "Неверный идентификатор сеанса")
	v.That(body.Seq != nil && *body.Seq >= 0 && *body.Seq <= 10_000_000, "seq", "Номер части — целое число от 0")
	v.That(timeErr == nil, "started_at", "Время должно быть в формате ISO 8601 с часовым поясом")
	v.Range("width", body.Width, 1, 1000)
	v.Range("height", body.Height, 1, 1000)
	v.That(len(body.Events) >= 1 && len(body.Events) <= 200_000, "events", "В части должно быть от 1 до 200000 событий")
	if err := v.Err(); err != nil {
		return nil, err
	}
	part := terminalPart{StartedAt: core.Stamp(started), Width: body.Width, Height: body.Height, Events: make([][]any, 0, len(body.Events))}
	last := 0.0
	for _, raw := range body.Events {
		var event []any
		if err := json.Unmarshal(raw, &event); err != nil || len(event) != 3 {
			return nil, core.Invalid("events", "Событие — массив [смещение, код, данные]")
		}
		offset, isNumber := event[0].(float64)
		code, isCode := event[1].(string)
		data, isText := event[2].(string)
		if !isNumber || !isCode || !isText || offset < 0 || offset > 86400 || math.IsNaN(offset) {
			return nil, core.Invalid("events", "Событие — массив [смещение, код, данные]")
		}
		switch code {
		case "o":
		case "r":
			if !terminalSize.MatchString(data) {
				return nil, core.Invalid("events", "Размер терминала записывается как COLSxROWS")
			}
		case "i":
			return nil, core.Invalid("events", "Ввод с клавиатуры не записывается и не принимается")
		default:
			return nil, core.Invalid("events", "Допустимые коды событий: o (вывод) и r (размер)")
		}
		last = math.Max(last, offset)
		part.Events = append(part.Events, []any{offset, code, data})
	}
	t := c.Tx
	session, err := lockSession(t, body.SessionID)
	if err != nil {
		return nil, err
	}
	if !sessionAccepts(session, c.Endpoint.ID, part.StartedAt) {
		return nil, sessionIsOver
	}
	known, err := core.Scalar[int](t, "SELECT count(*) FROM admin_session_terminal WHERE session_id=? AND seq=?", session.ID, *body.Seq)
	if err != nil {
		return nil, err
	}
	if known > 0 {
		return core.M{"duplicate": true}, nil
	}
	sealed, err := json.Marshal(part)
	if err != nil {
		return nil, err
	}
	key := fmt.Sprintf("sessions/%s/terminal/%08d.bin", session.ID, *body.Seq)
	if err := putRecording(key, sealed); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(sealed)
	if _, err := t.Exec("INSERT INTO admin_session_terminal (session_id, seq, started_at, duration_ms, width, height, events, size, sha256, storage_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		session.ID, *body.Seq, part.StartedAt, int(last*1000), body.Width, body.Height, len(part.Events), len(sealed), hex.EncodeToString(sum[:]), key); err != nil {
		return nil, err
	}
	if _, err := t.Exec(`UPDATE admin_sessions SET terminal_parts=terminal_parts+1, bytes=bytes+?,
		terminal_width=CASE WHEN terminal_width=0 THEN ? ELSE terminal_width END, terminal_height=CASE WHEN terminal_height=0 THEN ? ELSE terminal_height END WHERE id=?`,
		len(sealed), body.Width, body.Height, session.ID); err != nil {
		return nil, err
	}
	return core.M{"stored": true}, nil
}

// ---- viewing ----

func openSession(c *core.Ctx) (any, error) {
	reason, err := reasonBody(c)
	if err != nil {
		return nil, err
	}
	if len([]rune(reason)) < 10 {
		return nil, core.Invalid("reason", "Основание — не короче 10 знаков")
	}
	row, err := findSession(c, c.Param("session_id"))
	if err != nil {
		return nil, err
	}
	access := core.UID()
	if _, err := c.Tx.Exec("INSERT INTO admin_session_access_log (id, session_id, viewer, reason, opened_at, items_viewed) VALUES (?, ?, ?, ?, ?, 0)",
		access, row.ID, c.User.Username, reason, core.Now()); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "watch.session_recording_opened", row.ID, core.M{"number": row.Number, "hostname": row.Hostname, "reason": reason}); err != nil {
		return nil, err
	}
	return core.M{"access_id": access, "expires_in": int(viewingTime.Seconds())}, nil
}

func checkSessionAccess(c *core.Ctx, sessionID string) (string, error) {
	access := c.Query("access")
	opened, err := core.Scalar[string](c.Tx, "SELECT opened_at FROM admin_session_access_log WHERE id=? AND session_id=? AND viewer=?", access, sessionID, c.User.Username)
	if err != nil {
		return "", err
	}
	if moment, err := core.ParseTime(opened); opened == "" || err != nil || time.Since(moment) > viewingTime {
		return "", core.Fail(http.StatusForbidden, "Укажите основание просмотра записи")
	}
	return access, nil
}

func sessionAccessLog(c *core.Ctx) (any, error) {
	if err := requireAny(c, registerReaders...); err != nil {
		return nil, err
	}
	rows, err := c.Tx.Query("SELECT id, viewer, reason, opened_at, items_viewed FROM admin_session_access_log WHERE session_id=? ORDER BY opened_at DESC LIMIT 500", c.Param("session_id"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.M{}
	for rows.Next() {
		var id, viewer, reason, opened string
		var items int
		if err := rows.Scan(&id, &viewer, &reason, &opened, &items); err != nil {
			return nil, err
		}
		out = append(out, core.M{"id": id, "viewer": viewer, "reason": reason, "opened_at": opened, "frames_viewed": items})
	}
	return out, rows.Err()
}

// sessionTimeline returns the pictures and the window journal of a session with what the rules saw on that
// server meanwhile; without a span, the whole session.
func sessionTimeline(c *core.Ctx) (any, error) {
	row, err := findSession(c, c.Param("session_id"))
	if err != nil {
		return nil, err
	}
	if _, err := checkSessionAccess(c, row.ID); err != nil {
		return nil, err
	}
	t := c.Tx
	var first, last *string
	var total int
	if err := t.Row("SELECT min(captured_at), max(captured_at), count(*) FROM admin_session_frames WHERE session_id=?", row.ID).Scan(&first, &last, &total); err != nil {
		return nil, err
	}
	from, to := c.Query("from"), c.Query("to")
	if from == "" || to == "" {
		started, _ := core.ParseTime(row.StartedAt)
		end := time.Now()
		if last != nil {
			if moment, err := core.ParseTime(*last); err == nil {
				end = moment
			}
		}
		if end.Sub(started) > 24*time.Hour {
			started = end.Add(-24 * time.Hour)
		}
		from, to = core.Stamp(started.Add(-clockTolerance)), core.Stamp(end.Add(time.Second))
	} else {
		start, errFrom := core.ParseTime(from)
		end, errTo := core.ParseTime(to)
		if errFrom != nil || errTo != nil || end.Sub(start) > 32*24*time.Hour {
			return nil, core.Invalid("from", "Укажите промежуток не длиннее месяца в формате ISO 8601")
		}
		from, to = core.Stamp(start), core.Stamp(end)
	}
	frames, err := core.Select[frameRow](t, `SELECT f.id, f.session_id AS order_id, f.captured_at, f.trigger_kind, f.monitor, f.process, f.window_title, f.width, f.height, '' AS storage_key, '' AS hostname
		FROM admin_session_frames f WHERE f.session_id=? AND f.captured_at>=? AND f.captured_at<? ORDER BY f.captured_at, f.monitor LIMIT ?`, row.ID, from, to, framesAtOnce)
	if err != nil {
		return nil, err
	}
	frameList := []core.M{}
	for _, frame := range frames {
		frameList = append(frameList, core.M{"id": frame.ID, "captured_at": frame.CapturedAt, "trigger": frame.Trigger, "monitor": frame.Monitor,
			"process": frame.Process, "window_title": frame.WindowTitle, "width": frame.Width, "height": frame.Height, "hostname": row.Hostname})
	}
	activity := []core.M{}
	rows, err := t.Query("SELECT at, kind, process, title FROM admin_session_activity WHERE session_id=? AND at>=? AND at<? ORDER BY at LIMIT 5000", row.ID, from, to)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var at, kind, process, title string
		if err := rows.Scan(&at, &kind, &process, &title); err != nil {
			rows.Close()
			return nil, err
		}
		activity = append(activity, core.M{"at": at, "kind": kind, "process": process, "title": title})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	events, err := core.Select[core.Event](t, "SELECT * FROM dlp_events WHERE endpoint_id=? AND occurred_at>=? AND occurred_at<? ORDER BY occurred_at LIMIT 2000", row.EndpointID, from, to)
	if err != nil {
		return nil, err
	}
	eventList := []core.M{}
	for _, event := range events {
		if core.AccountName(event.Username) != row.Account {
			continue
		}
		eventList = append(eventList, core.M{"id": event.ID, "occurred_at": event.OccurredAt, "event_type": event.EventType, "severity": event.Severity,
			"outcome": event.Outcome, "hostname": row.Hostname, "details": event.Details.Map(), "matches": event.Matches.List()})
	}
	incidents, err := core.Select[core.Incident](t, "SELECT * FROM incidents WHERE endpoint_id=? AND created_at>=? AND created_at<? ORDER BY created_at LIMIT 500", row.EndpointID, from, to)
	if err != nil {
		return nil, err
	}
	incidentList := []core.M{}
	for _, incident := range incidents {
		incidentList = append(incidentList, core.M{"id": incident.ID, "number": incident.Number, "title": incident.Title, "severity": incident.Severity,
			"status": incident.Status, "created_at": incident.CreatedAt})
	}
	return core.M{"from": from, "to": to, "first": first, "last": last, "total": total, "truncated": len(frames) == framesAtOnce,
		"frames": frameList, "activity": activity, "events": eventList, "incidents": incidentList}, nil
}

func sessionFrame(c *core.Ctx) (any, error) {
	var sessionID, key string
	err := c.Tx.Row("SELECT session_id, storage_key FROM admin_session_frames WHERE id=?", c.Param("frame_id")).Scan(&sessionID, &key)
	if err != nil {
		return nil, core.NotFound()
	}
	access, err := checkSessionAccess(c, sessionID)
	if err != nil {
		return nil, err
	}
	image, err := getRecording(key)
	if err != nil {
		return nil, core.Fail(http.StatusGone, "Снимок недоступен: файл записи отсутствует или повреждён")
	}
	if _, err := c.Tx.Exec("UPDATE admin_session_access_log SET items_viewed=items_viewed+1 WHERE id=?", access); err != nil {
		return nil, err
	}
	return &core.Response{Raw: image, ContentType: "image/jpeg"}, nil
}

// sessionTerminal joins the parts of an SSH session into one replay: offsets in seconds from the first part.
func sessionTerminal(c *core.Ctx) (any, error) {
	row, err := findSession(c, c.Param("session_id"))
	if err != nil {
		return nil, err
	}
	access, err := checkSessionAccess(c, row.ID)
	if err != nil {
		return nil, err
	}
	keys, err := core.Column[string](c.Tx, "SELECT storage_key FROM admin_session_terminal WHERE session_id=? ORDER BY seq", row.ID)
	if err != nil {
		return nil, err
	}
	out := core.M{"width": row.TerminalWidth, "height": row.TerminalHeight, "started_at": row.StartedAt, "parts": len(keys), "missing": 0, "truncated": false}
	events := [][]any{}
	var origin time.Time
	size, missing, duration := 0, 0, 0.0
	for i, key := range keys {
		sealed, err := getRecording(key)
		var part terminalPart
		if err == nil {
			err = json.Unmarshal(sealed, &part)
		}
		if err != nil {
			missing++
			continue
		}
		if size += len(sealed); size > maxTerminalReplay {
			out["truncated"] = true
			break
		}
		started, err := core.ParseTime(part.StartedAt)
		if err != nil {
			missing++
			continue
		}
		if origin.IsZero() {
			origin = started
			if i == 0 && row.TerminalWidth == 0 {
				out["width"], out["height"] = part.Width, part.Height
			}
		}
		shift := started.Sub(origin).Seconds()
		for _, event := range part.Events {
			offset, _ := event[0].(float64)
			at := math.Round((shift+offset)*1000) / 1000
			// Parts never overlap in time; a clock step on the server must not make the replay run backwards.
			at = math.Max(at, duration)
			duration = at
			events = append(events, []any{at, event[1], event[2]})
		}
	}
	if !origin.IsZero() {
		out["started_at"] = core.Stamp(origin)
	}
	out["events"], out["missing"], out["duration"] = events, missing, duration
	if _, err := c.Tx.Exec("UPDATE admin_session_access_log SET items_viewed=items_viewed+? WHERE id=?", len(keys), access); err != nil {
		return nil, err
	}
	return out, nil
}

// ---- periodic work ----

// runSessions marks sessions whose device fell silent as interrupted and deletes recordings past their retention.
func runSessions(t *core.Tx, clock time.Time) (core.M, []core.M, error) {
	now := core.Stamp(clock)
	settings, err := core.SessionRecording(t)
	if err != nil {
		return nil, nil, err
	}
	notices := []core.M{}
	silent, err := core.Select[sessionRow](t, sessionQuery+"WHERE a.status='open' AND a.last_seen<?", core.Stamp(clock.Add(-sessionSilence)))
	if err != nil {
		return nil, nil, err
	}
	for i := range silent {
		row := &silent[i]
		if _, err := t.Exec("UPDATE admin_sessions SET status='lost', ended_at=last_seen, end_reason='no_contact' WHERE id=? AND status='open'", row.ID); err != nil {
			return nil, nil, err
		}
		if err := core.SignedAudit(t, "system", "watch.session_lost", row.ID, core.M{"number": row.Number, "hostname": row.Hostname, "account": row.Account}); err != nil {
			return nil, nil, err
		}
		if settings.NotifyEmail {
			notices = append(notices, sessionNotice(&row.adminSession, row.Hostname, "Запись сеанса прервана",
				"Сервер перестал сообщать о сеансе больше 10 минут назад: агент или регистратор остановлен, сервер выключен или недоступен по сети."))
		}
	}
	limit := core.Stamp(clock.Add(-time.Duration(settings.RetentionDays) * 24 * time.Hour))
	old, err := core.Select[adminSession](t, "SELECT * FROM admin_sessions WHERE status IN ('closed','lost') AND purged_at='' AND ended_at<=?"+t.ForUpdate(), limit)
	if err != nil {
		return nil, nil, err
	}
	purged := 0
	for i := range old {
		session := &old[i]
		if session.IncidentID != nil {
			status, err := core.Scalar[string](t, "SELECT status FROM incidents WHERE id=?", *session.IncidentID)
			if err != nil {
				return nil, nil, err
			}
			if status == "confirmed" {
				continue
			}
		}
		for _, table := range []string{"admin_session_frames", "admin_session_activity", "admin_session_terminal"} {
			if _, err := t.Exec("DELETE FROM "+table+" WHERE session_id=?", session.ID); err != nil {
				return nil, nil, err
			}
		}
		if err := removeSessionRecordings(session.ID); err != nil {
			return nil, nil, err
		}
		if _, err := t.Exec("UPDATE admin_sessions SET purged_at=? WHERE id=?", now, session.ID); err != nil {
			return nil, nil, err
		}
		if err := core.SignedAudit(t, "system", "watch.session_recording_purged", session.ID, core.M{"number": session.Number, "frames": session.Frames, "terminal_parts": session.TerminalParts}); err != nil {
			return nil, nil, err
		}
		purged++
	}
	return core.M{"sessions_lost": len(silent), "sessions_purged": purged}, notices, nil
}
