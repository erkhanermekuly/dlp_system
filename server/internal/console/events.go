package console

import (
	"net/http"
	"sort"
	"strings"
	"time"

	"universitydlp/internal/core"
)

type eventRow struct {
	core.Event
	Hostname   string `db:"hostname"`
	Department string `db:"department"`
}

const eventColumns = "e.id, e.endpoint_id, e.event_type, e.occurred_at, e.received_at, e.username, e.severity, e.outcome, e.details, e.matches, x.hostname AS hostname, x.department AS department"

// eventFilter builds the FROM ... WHERE part shared by the event list and its CSV export.
func eventFilter(c *core.Ctx) (string, []any) {
	from, args := "FROM dlp_events e JOIN endpoints x ON e.endpoint_id = x.id WHERE 1=1", []any{}
	if q := core.Truncate(c.Query("q"), 200); q != "" {
		from += " AND (" + core.Like("e.username", q, &args) + " OR " + core.Like("x.hostname", q, &args) + " OR " + core.Like("e.event_type", q, &args) + ")"
	}
	add := func(condition, value string) {
		if value != "" {
			from += " AND " + condition
			args = append(args, value)
		}
	}
	add("e.severity=?", c.Query("severity"))
	if channel := core.Truncate(c.Query("channel"), 20); channel != "" {
		add("e.event_type LIKE ?", channel+".%")
	}
	add("x.department=?", c.Query("department"))
	add("e.endpoint_id=?", c.Query("endpoint_id"))
	add("e.occurred_at>=?", c.Query("since"))
	add("e.occurred_at<=?", c.Query("until"))
	return from, args
}

func listEvents(c *core.Ctx) (any, error) {
	offset, err := c.QueryInt("offset", 0)
	if err != nil {
		return nil, err
	}
	limit, err := c.QueryInt("limit", 100)
	if err != nil {
		return nil, err
	}
	from, args := eventFilter(c)
	total, err := core.Scalar[int](c.Tx, "SELECT count(*) "+from, args...)
	if err != nil {
		return nil, err
	}
	rows, err := core.Select[eventRow](c.Tx, "SELECT "+eventColumns+" "+from+" ORDER BY e.occurred_at DESC LIMIT ? OFFSET ?",
		append(args, min(max(limit, 1), 500), max(0, offset))...)
	if err != nil {
		return nil, err
	}
	items := []core.M{}
	for i := range rows {
		items = append(items, core.EventJSON(&rows[i].Event, rows[i].Hostname, rows[i].Department))
	}
	return core.M{"items": items, "total": total}, nil
}

type incidentRow struct {
	core.Incident
	Hostname   string `db:"hostname"`
	Department string `db:"department"`
}

const incidentColumns = "i.id, i.number, i.title, i.endpoint_id, i.policy_id, i.severity, i.status, i.assignee, i.created_at, i.updated_at, i.resolution, i.event_ids, i.history, x.hostname AS hostname, x.department AS department"

func listIncidents(c *core.Ctx) (any, error) {
	where, args := "WHERE 1=1", []any{}
	if severity := c.Query("severity"); severity != "" {
		where += " AND i.severity=?"
		args = append(args, severity)
	}
	if status := c.Query("status"); status != "" {
		where += " AND i.status=?"
		args = append(args, status)
	}
	if q := core.Truncate(c.Query("q"), 200); q != "" {
		where += " AND (" + core.Like("i.title", q, &args) + " OR " + core.Like("i.number", q, &args) + ")"
	}
	rows, err := core.Select[incidentRow](c.Tx, "SELECT "+incidentColumns+" FROM incidents i JOIN endpoints x ON i.endpoint_id = x.id "+where+" ORDER BY i.created_at DESC LIMIT 500", args...)
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for i := range rows {
		out = append(out, core.IncidentJSON(&rows[i].Incident, rows[i].Hostname, rows[i].Department))
	}
	return out, nil
}

func incidentWithDevice(c *core.Ctx, where string, args ...any) (*incidentRow, error) {
	return core.Get[incidentRow](c.Tx, "SELECT "+incidentColumns+" FROM incidents i JOIN endpoints x ON i.endpoint_id = x.id WHERE "+where, args...)
}

func incidentDetail(c *core.Ctx) (any, error) {
	row, err := incidentWithDevice(c, "i.id=?", c.Param("incident_id"))
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, core.NotFound()
	}
	list, args := core.In(row.EventIDs.Strings())
	events, err := core.Select[core.Event](c.Tx, "SELECT * FROM dlp_events WHERE id IN ("+list+")", args...)
	if err != nil {
		return nil, err
	}
	items := []core.M{}
	for i := range events {
		items = append(items, core.EventJSON(&events[i], row.Hostname, row.Department))
	}
	out := core.IncidentJSON(&row.Incident, row.Hostname, row.Department)
	out["events"] = items
	return out, nil
}

func incidentAction(c *core.Ctx) (any, error) {
	var body struct {
		Status  string `json:"status"`
		Comment string `json:"comment"`
		// Omitted fields keep the stored value; an explicit empty string clears it.
		Resolution *string `json:"resolution"`
		Assignee   *string `json:"assignee"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.OneOf("status", body.Status, "new", "assigned", "investigating", "waiting", "confirmed", "false_positive", "closed")
	v.Len("comment", body.Comment, 1, 5000)
	if body.Resolution != nil {
		v.Len("resolution", *body.Resolution, 0, 5000)
	}
	if body.Assignee != nil {
		v.Len("assignee", *body.Assignee, 0, 200)
	}
	if err := v.Err(); err != nil {
		return nil, err
	}
	incident, err := core.Get[core.Incident](c.Tx, "SELECT * FROM incidents WHERE id=?"+c.Tx.ForUpdate(), c.Param("incident_id"))
	if err != nil {
		return nil, err
	}
	if incident == nil {
		return nil, core.NotFound()
	}
	assignee, resolution := incident.Assignee, incident.Resolution
	if body.Assignee != nil {
		assignee = strings.TrimSpace(*body.Assignee)
	}
	if body.Resolution != nil {
		resolution = strings.TrimSpace(*body.Resolution)
	}
	if body.Status == "closed" && resolution == "" {
		return nil, core.Fail(http.StatusUnprocessableEntity, "Для закрытия требуется итог расследования")
	}
	if body.Status == "assigned" && assignee == "" {
		return nil, core.Fail(http.StatusUnprocessableEntity, "Выберите ответственного")
	}
	stamp := core.Now()
	incident.Status, incident.Assignee, incident.Resolution, incident.UpdatedAt = body.Status, assignee, resolution, stamp
	incident.History = core.ToJSON(append(incident.History.List(), core.M{"at": stamp, "actor": c.User.Name, "status": body.Status, "comment": body.Comment, "resolution": resolution, "assignee": assignee}))
	if err := core.Update(c.Tx, "incidents", incident); err != nil {
		return nil, err
	}
	if err := core.Insert(c.Tx, "incident_actions", &core.IncidentAction{ID: core.UID(), IncidentID: incident.ID, At: stamp, Actor: c.User.Name, Status: body.Status, Comment: body.Comment, Resolution: resolution, Assignee: assignee}); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "incident.action", incident.ID, core.M{"status": body.Status, "comment": body.Comment, "resolution": body.Resolution, "assignee": body.Assignee}); err != nil {
		return nil, err
	}
	row, err := incidentWithDevice(c, "i.id=?", incident.ID)
	if err != nil || row == nil {
		return nil, err
	}
	return core.IncidentJSON(&row.Incident, row.Hostname, row.Department), nil
}

func auditLog(c *core.Ctx) (any, error) {
	where, args := "WHERE 1=1", []any{}
	if q := core.Truncate(c.Query("q"), 200); q != "" {
		where += " AND (" + core.Like("actor", q, &args) + " OR " + core.Like("action", q, &args) + ")"
	}
	// Records about special control are shown to those who may read its register.
	if sees, err := core.SeesWatch(c.Tx, c.User); err != nil {
		return nil, err
	} else if !sees {
		where += " AND action NOT LIKE 'watch.%'"
	}
	rows, err := core.Select[core.Audit](c.Tx, "SELECT * FROM audit_log "+where+" ORDER BY created_at DESC LIMIT 500", args...)
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for _, row := range rows {
		out = append(out, core.M{"id": row.ID, "created_at": row.CreatedAt, "actor": row.Actor, "action": row.Action, "target": row.Target, "details": row.Details.Map()})
	}
	return out, nil
}

// counts runs "SELECT key, count(*) ... GROUP BY key" and returns the result as a map.
func counts(c *core.Ctx, query string, args ...any) (map[string]int, error) {
	rows, err := c.Tx.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var key string
		var count int
		if err := rows.Scan(&key, &count); err != nil {
			return nil, err
		}
		out[key] = count
	}
	return out, rows.Err()
}

// summary is the overview of the console. Everything is aggregated in the database: the page polls it
// every minute, so events are never loaded one by one. Events, warnings and incidents are counted separately.
func summary(c *core.Ctx) (any, error) {
	days, err := c.QueryInt("days", 7)
	if err != nil {
		return nil, err
	}
	days = min(max(days, 1), 90)
	t := c.Tx
	clock := time.Now().UTC()
	cutoff := core.Stamp(clock.AddDate(0, 0, -days))
	canAudit, err := core.Can(t, c.User, "audit")
	if err != nil {
		return nil, err
	}
	department, limited, err := core.DepartmentScope(t, c.User)
	if err != nil {
		return nil, err
	}
	scope, scopeArgs, deviceTail := "", []any{}, ""
	var deviceArgs []any
	if limited {
		scope, scopeArgs = " AND x.department=?", []any{department}
		deviceTail, deviceArgs = "WHERE department=?", []any{department}
	}
	endpoints, err := core.LoadEndpoints(t, deviceTail, deviceArgs...)
	if err != nil {
		return nil, err
	}
	offline, err := core.OfflineSeconds(t)
	if err != nil {
		return nil, err
	}
	target, err := core.TargetVersion(t)
	if err != nil {
		return nil, err
	}
	states := map[string]int{}
	outdated := 0
	departments := map[string]bool{}
	for i := range endpoints {
		states[core.EndpointStatus(&endpoints[i], offline)]++
		departments[endpoints[i].Department] = true
		if endpoints[i].Registered && core.CompareVersions(endpoints[i].AgentVersion, target) < 0 {
			outdated++
		}
	}
	events := "FROM dlp_events e JOIN endpoints x ON e.endpoint_id = x.id WHERE e.occurred_at>=?" + scope
	eventArgs := append([]any{cutoff}, scopeArgs...)
	byDay, err := counts(c, "SELECT substr(e.occurred_at, 1, 10), count(*) "+events+" GROUP BY substr(e.occurred_at, 1, 10)", eventArgs...)
	if err != nil {
		return nil, err
	}
	byType, err := counts(c, "SELECT e.event_type, count(*) "+events+" GROUP BY e.event_type", eventArgs...)
	if err != nil {
		return nil, err
	}
	byDepartment, err := counts(c, "SELECT x.department, count(*) "+events+" GROUP BY x.department", eventArgs...)
	if err != nil {
		return nil, err
	}
	type recentIncident struct {
		Severity   string `db:"severity"`
		CreatedAt  string `db:"created_at"`
		Department string `db:"department"`
	}
	recent, err := core.Select[recentIncident](t, "SELECT i.severity AS severity, i.created_at AS created_at, x.department AS department FROM incidents i JOIN endpoints x ON i.endpoint_id = x.id WHERE i.created_at>=?"+scope, eventArgs...)
	if err != nil {
		return nil, err
	}
	openIncidents, err := core.Scalar[int](t, "SELECT count(*) FROM incidents i JOIN endpoints x ON i.endpoint_id = x.id WHERE i.status NOT IN ('closed','false_positive')"+scope, scopeArgs...)
	if err != nil {
		return nil, err
	}
	severity := core.M{"critical": 0, "high": 0, "medium": 0, "low": 0}
	incidentsByDay, incidentsByDepartment := map[string]int{}, map[string]int{}
	for _, incident := range recent {
		if count, known := severity[incident.Severity].(int); known {
			severity[incident.Severity] = count + 1
		}
		incidentsByDay[core.Truncate(incident.CreatedAt, 10)]++
		incidentsByDepartment[incident.Department]++
	}
	trend := []core.M{}
	totalEvents := 0
	for _, count := range byDay {
		totalEvents += count
	}
	for j := days - 1; j >= 0; j-- {
		date := clock.AddDate(0, 0, -j).Format("2006-01-02")
		trend = append(trend, core.M{"date": date, "events": byDay[date], "incidents": incidentsByDay[date]})
	}
	policies := []core.M{}
	if !limited {
		hits := map[string]int{}
		// Only events that matched a rule are read, and only their match list.
		matched, err := core.Column[core.JSON](t, "SELECT e.matches "+events+" AND CAST(e.matches AS TEXT) <> '[]'", eventArgs...)
		if err != nil {
			return nil, err
		}
		for _, list := range matched {
			seen := map[string]bool{}
			for _, entry := range list.List() {
				if match, ok := entry.(core.M); ok {
					if id, _ := match["id"].(string); !seen[id] {
						seen[id] = true
						hits[id]++
					}
				}
			}
		}
		all, err := core.Select[core.Policy](t, "SELECT * FROM policies")
		if err != nil {
			return nil, err
		}
		for _, policy := range all {
			policies = append(policies, core.M{"id": policy.ID, "name": policy.Name, "matches": hits[policy.ID]})
		}
		sort.SliceStable(policies, func(i, j int) bool { return policies[i]["matches"].(int) > policies[j]["matches"].(int) })
	}
	adminActions := []core.M{}
	if canAudit {
		list, args := core.In(core.ServiceActors)
		rows, err := core.Select[core.Audit](t, "SELECT * FROM audit_log WHERE actor NOT IN ("+list+") AND actor NOT LIKE 'agent:%' AND action NOT LIKE 'auth.%' AND action NOT LIKE 'watch.%' ORDER BY created_at DESC LIMIT 8", args...)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			adminActions = append(adminActions, core.M{"created_at": row.CreatedAt, "actor": row.Actor, "action": row.Action, "target": row.Target})
		}
	}
	channels := core.M{}
	for _, channel := range []string{"usb", "file", "web", "email", "print", "app"} {
		total := 0
		for kind, count := range byType {
			if strings.HasPrefix(kind, channel+".") {
				total += count
			}
		}
		channels[channel] = total
	}
	departmentRows := []core.M{}
	for _, name := range core.Keys(departments) {
		departmentRows = append(departmentRows, core.M{"name": name, "events": byDepartment[name], "incidents": incidentsByDepartment[name]})
	}
	return core.M{
		"days": days, "endpoints": len(endpoints),
		"active": states["active"], "offline": states["offline"], "agent_stopped": states["agent_stopped"], "attention": states["attention"], "disabled": states["disabled"], "unregistered": states["unregistered"],
		"outdated": outdated, "agent_target_version": target,
		"events": totalEvents, "incidents": len(recent), "open_incidents": openIncidents,
		"severity": severity, "trend": trend, "channels": channels, "departments": departmentRows,
		"policies": policies, "admin_actions": adminActions,
		"limitations": []string{
			"USB Block: требует локального включения и протокола физического испытания",
			"Почта, веб, печать: журнальные адаптеры, без перехвата передачи",
			"Обновления: ECDSA и Authenticode, ключи организации требуются для установки",
		},
	}, nil
}

func exportEvents(c *core.Ctx) (any, error) {
	from, args := eventFilter(c)
	rows, err := core.Select[eventRow](c.Tx, "SELECT "+eventColumns+" "+from+" ORDER BY e.occurred_at DESC LIMIT 10000", args...)
	if err != nil {
		return nil, err
	}
	lines := make([][]string, 0, len(rows))
	for _, row := range rows {
		lines = append(lines, []string{row.ID, row.OccurredAt, row.Hostname, row.Department, row.Username, row.EventType, row.Severity, row.Outcome})
	}
	if err := c.Audit(c.User.Username, "report.exported", "events.csv", core.M{"rows": len(rows)}); err != nil {
		return nil, err
	}
	return core.CSV("events.csv", []string{"ID", "Время UTC", "Компьютер", "Подразделение", "Пользователь", "Событие", "Критичность", "Результат"}, lines), nil
}

func health(c *core.Ctx) (any, error) {
	if _, err := core.Scalar[int](c.Tx, "SELECT 1"); err != nil {
		return nil, err
	}
	return core.M{"status": "ok", "version": core.Version}, nil
}

func metrics(c *core.Ctx) (any, error) {
	var out strings.Builder
	for _, item := range [][2]string{{"endpoints_total", "endpoints"}, {"events_total", "dlp_events"}, {"incidents_total", "incidents"}} {
		count, err := core.Scalar[int](c.Tx, "SELECT count(*) FROM "+item[1])
		if err != nil {
			return nil, err
		}
		out.WriteString("dlp_" + item[0] + " " + itoa(count) + "\n")
	}
	return &core.Response{Raw: []byte(out.String()), ContentType: "text/plain; charset=utf-8"}, nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for ; n > 0; n /= 10 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
	}
	return string(digits)
}
