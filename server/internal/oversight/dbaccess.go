package oversight

import (
	"strings"
	"time"

	"universitydlp/internal/core"
)

// PV-03: direct access to the database past the server. Three sources fill db_access_log on PostgreSQL:
//
//   - triggers on the tables of events, evidence and the audit log write down every change made by a session that is
//     not the server (once per transaction, table and operation), TRUNCATE included;
//   - an event trigger writes down changes of the structure (when the migration ran as a superuser);
//   - the server looks at pg_stat_activity every few seconds and writes down every session of another program with
//     the query it runs: reads are seen this way, which triggers cannot see.
//
// Every row becomes a sealed audit record «db.direct_access» (or «db.service_access» for the backup tools of the
// installation), which reaches SIEM on the audit stream at once and is an alarm on the stream «alarms». Changing a
// trigger itself is a change of the structure and is recorded; a trigger found switched off is recorded as
// «db.audit_disabled». On SQLite the database is a file of the account that runs the server: nothing to watch.
//
// What the database can show is complete for changes; reads are seen while the session lasts at least one interval
// of the watch. Complete logging of reads is pgaudit, which the installation turns on in PostgreSQL itself
// (deployment/ansible, pgaudit) and which writes to the log of PostgreSQL sent to the log server of the university.

// DatabaseWatchInterval is how often pg_stat_activity is looked at.
const DatabaseWatchInterval = 3 * time.Second

// serviceApplications connect to the database on purpose: backups and replication of the installation.
var serviceApplications = map[string]bool{"pg_dump": true, "pg_dumpall": true, "pg_basebackup": true, "pg_restore": true, "walreceiver": true, "pg_receivewal": true}

// watchedTables are the tables PV-03 names: events, evidence, audit.
var watchedTables = []string{"dlp_events", "evidence", "audit_log", "audit_seals"}

type accessRow struct {
	ID            string `db:"id"`
	ObservedAt    string `db:"observed_at"`
	Kind          string `db:"kind"`
	Operation     string `db:"operation"`
	Object        string `db:"object"`
	Role          string `db:"role"`
	ClientAddress string `db:"client_address"`
	Application   string `db:"application"`
	Query         string `db:"query"`
	SessionKey    string `db:"session_key"`
	Audited       bool   `db:"audited"`
}

const stampSQL = `to_char(%s AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"+00:00"')`

func stamp(column string) string { return strings.Replace(stampSQL, "%s", column, 1) }

// WatchDatabase records the sessions of other programs, checks the triggers and turns new rows into audit records.
// It returns how many rows it audited.
func WatchDatabase(t *core.Tx) (int, error) {
	if !t.Postgres() {
		return 0, nil
	}
	type session struct {
		PID         int64  `db:"pid"`
		Role        string `db:"role"`
		Address     string `db:"address"`
		Application string `db:"application"`
		Started     string `db:"started"`
		QueryStart  string `db:"query_start"`
		Query       string `db:"query"`
	}
	sessions, err := core.Select[session](t, `SELECT pid, coalesce(usename, '') AS role, coalesce(host(client_addr), 'local') AS address,
		coalesce(application_name, '') AS application, coalesce(`+stamp("backend_start")+`, '') AS started,
		coalesce(`+stamp("query_start")+`, '') AS query_start, coalesce(left(query, 4000), '') AS query
		FROM pg_stat_activity WHERE datname = current_database() AND backend_type = 'client backend' AND pid <> pg_backend_pid()
		AND coalesce(application_name, '') <> ?`, core.ApplicationName)
	if err != nil {
		return 0, err
	}
	for _, s := range sessions {
		key := "session:" + itoa(s.PID) + ":" + s.Started + ":" + s.QueryStart
		if _, err := t.Exec(`INSERT INTO db_access_log (id, observed_at, kind, operation, object, role, client_address, application, query, session_key)
			VALUES (?, ?, 'session', 'query', '', ?, ?, ?, ?, ?) ON CONFLICT (session_key) DO NOTHING`,
			core.UID(), core.Now(), core.Truncate(s.Role, 200), core.Truncate(s.Address, 100), core.Truncate(s.Application, 200), s.Query, key); err != nil {
			return 0, err
		}
	}
	// A trigger switched off or dropped is recorded, at most once an hour while it stays so.
	state, err := triggerState(t)
	if err != nil {
		return 0, err
	}
	hour := time.Now().UTC().Format("2006010215")
	for table, enabled := range state.Rows {
		if enabled {
			continue
		}
		if _, err := t.Exec(`INSERT INTO db_access_log (id, observed_at, kind, operation, object, role, client_address, application, query, session_key)
			VALUES (?, ?, 'tamper', 'trigger_off', ?, '', '', '', '', ?) ON CONFLICT (session_key) DO NOTHING`,
			core.UID(), core.Now(), table, "tamper:"+table+":"+hour); err != nil {
			return 0, err
		}
	}
	pending, err := core.Select[accessRow](t, "SELECT * FROM db_access_log WHERE audited=? ORDER BY observed_at LIMIT 500", false)
	if err != nil {
		return 0, err
	}
	for _, row := range pending {
		action := "db.direct_access"
		switch {
		case row.Kind == "tamper":
			action = "db.audit_disabled"
		case serviceApplications[row.Application]:
			action = "db.service_access"
		}
		if err := core.SignedAudit(t, "database", action, row.Object, core.M{"kind": row.Kind, "operation": row.Operation, "object": row.Object,
			"role": row.Role, "client_address": row.ClientAddress, "application": row.Application, "query": core.Truncate(row.Query, 1000),
			"observed_at": row.ObservedAt, "record": row.ID}); err != nil {
			return 0, err
		}
		if _, err := t.Exec("UPDATE db_access_log SET audited=? WHERE id=?", true, row.ID); err != nil {
			return 0, err
		}
	}
	return len(pending), nil
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	negative := n < 0
	if negative {
		n = -n
	}
	var digits []byte
	for ; n > 0; n /= 10 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
	}
	if negative {
		digits = append([]byte{'-'}, digits...)
	}
	return string(digits)
}

type watchState struct {
	Rows           map[string]bool `json:"tables"`
	StructureWatch bool            `json:"structure_watch"`
	QueriesVisible bool            `json:"queries_visible"`
	PGAudit        bool            `json:"pgaudit"`
}

// triggerState tells which watched tables have their trigger on, and what else the database can show.
func triggerState(t *core.Tx) (watchState, error) {
	state := watchState{Rows: map[string]bool{}}
	for _, table := range watchedTables {
		state.Rows[table] = false
	}
	type trigger struct {
		Table   string `db:"relname"`
		Enabled string `db:"tgenabled"`
	}
	list, in := core.In(watchedTables)
	found, err := core.Select[trigger](t, `SELECT c.relname AS relname, t.tgenabled::text AS tgenabled FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
		WHERE t.tgname = 'dlp_direct_rows' AND c.relname IN (`+list+`)`, in...)
	if err != nil {
		return state, err
	}
	for _, row := range found {
		state.Rows[row.Table] = row.Enabled != "D"
	}
	if state.StructureWatch, err = core.Scalar[bool](t, "SELECT EXISTS (SELECT 1 FROM pg_event_trigger WHERE evtname = 'dlp_direct_ddl' AND evtenabled <> 'D')"); err != nil {
		return state, err
	}
	if state.QueriesVisible, err = core.Scalar[bool](t, `SELECT rolsuper OR pg_has_role(current_user, 'pg_read_all_stats', 'MEMBER') FROM pg_roles WHERE rolname = current_user`); err != nil {
		return state, err
	}
	state.PGAudit, err = core.Scalar[bool](t, "SELECT current_setting('shared_preload_libraries') LIKE '%pgaudit%'")
	return state, err
}

func dbAccessList(c *core.Ctx) (any, error) {
	out := core.M{"database": c.Tx.Dialect(), "items": []core.M{}}
	if !c.Tx.Postgres() {
		out["note"] = "Локальная база SQLite — файл учётной записи, под которой работает сервер; прямые обращения к ней не наблюдаются. Наблюдение действует в сетевой установке с PostgreSQL."
		return out, nil
	}
	state, err := triggerState(c.Tx)
	if err != nil {
		return nil, err
	}
	out["watch"] = state
	rows, err := core.Select[accessRow](c.Tx, "SELECT * FROM db_access_log ORDER BY observed_at DESC LIMIT 500")
	if err != nil {
		return nil, err
	}
	items := []core.M{}
	for _, row := range rows {
		items = append(items, core.M{"id": row.ID, "observed_at": row.ObservedAt, "kind": row.Kind, "operation": row.Operation, "object": row.Object,
			"role": row.Role, "client_address": row.ClientAddress, "application": row.Application, "query": row.Query,
			"service": serviceApplications[row.Application]})
	}
	out["items"] = items
	return out, nil
}
