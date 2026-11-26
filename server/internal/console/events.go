package console

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"universitydlp/internal/core"
	"universitydlp/internal/pdfdoc"
)

// eventFilter reads the search of the event list and its exports (UI-03): text, user, computer, department,
// channel, policy, severity, period and file hash. The period is two moments with their time zone: the console sends
// the local midnights of the days chosen.
func eventFilter(c *core.Ctx) (core.EventQuery, error) {
	q := core.EventQuery{
		Severity: c.Query("severity"), Channel: core.Truncate(c.Query("channel"), 20), Username: core.Truncate(c.Query("username"), 200),
		Policy: core.Truncate(c.Query("policy_id"), 64),
	}
	var err error
	if q.OccurredFrom, err = c.QueryMoment("since"); err != nil {
		return q, err
	}
	if q.OccurredUntil, err = c.QueryMoment("until"); err != nil {
		return q, err
	}
	if text := core.Truncate(c.Query("q"), 200); text != "" {
		q.Text = text
		named, err := core.EndpointsNamed(c.Tx, text)
		if err != nil {
			return q, err
		}
		q.TextEndpoints = named
	}
	if hash := strings.TrimSpace(c.Query("hash")); hash != "" {
		if !core.IsFileHash(hash) {
			return q, core.Invalid("hash", "Хеш файла — SHA-256 в шестнадцатеричном виде или его первые 8 и более знаков")
		}
		q.Hash = hash
	}
	if endpoint := c.Query("endpoint_id"); endpoint != "" {
		q.ByEndpoint, q.Endpoints = true, []string{endpoint}
	}
	if department := c.Query("department"); department != "" {
		ids, err := core.EndpointsOfDepartment(c.Tx, department)
		if err != nil {
			return q, err
		}
		if q.ByEndpoint {
			ids = intersect(q.Endpoints, ids)
		}
		q.ByEndpoint, q.Endpoints = true, ids
	}
	return q, core.HideRestricted(c.Tx, &q)
}

func intersect(a, b []string) []string {
	in := map[string]bool{}
	for _, item := range b {
		in[item] = true
	}
	out := []string{}
	for _, item := range a {
		if in[item] {
			out = append(out, item)
		}
	}
	return out
}

// eventItems is the public form of events with their computers.
func eventItems(t *core.Tx, events []core.Event) ([]core.M, error) {
	devices, err := core.EventDevices(t, events)
	if err != nil {
		return nil, err
	}
	items := []core.M{}
	for i := range events {
		device := devices[events[i].EndpointID]
		items = append(items, core.EventJSON(&events[i], device.Hostname, device.Department))
	}
	return items, nil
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
	q, err := eventFilter(c)
	if err != nil {
		return nil, err
	}
	total, err := core.Events().Count(c.Tx, q)
	if err != nil {
		return nil, err
	}
	q.Limit, q.Offset = min(max(limit, 1), 500), max(0, offset)
	events, err := core.Events().Find(c.Tx, q)
	if err != nil {
		return nil, err
	}
	items, err := eventItems(c.Tx, events)
	if err != nil {
		return nil, err
	}
	return core.M{"items": items, "total": total}, nil
}

type incidentRow struct {
	core.Incident
	Hostname   string `db:"hostname"`
	Department string `db:"department"`
}

const incidentColumns = "i.id, i.number, i.title, i.endpoint_id, i.policy_id, i.severity, i.status, i.assignee, i.created_at, i.updated_at, i.resolution, i.event_ids, i.history, i.username, x.hostname AS hostname, x.department AS department"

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
	if endpoint := c.Query("endpoint_id"); endpoint != "" {
		where += " AND i.endpoint_id=?"
		args = append(args, endpoint)
	}
	if q := core.Truncate(c.Query("q"), 200); q != "" {
		where += " AND (" + core.Like("i.title", q, &args) + " OR " + core.Like("i.number", q, &args) + ")"
	}
	restricted, restrictedArgs, err := core.RestrictedIncidents(c.Tx, "i")
	if err != nil {
		return nil, err
	}
	where, args = where+restricted, append(args, restrictedArgs...)
	// The views of the list: open is every incident still being dealt with, unassigned those of them nobody has taken,
	// mine those of the person (or the token) asking, all every one.
	views := map[string]string{"open": " AND i.status NOT IN ('closed', 'false_positive')", "all": ""}
	views["unassigned"] = views["open"] + " AND i.assignee=''"
	views["mine"] = views["open"] + " AND i.assignee=?"
	argsOf := func(view string) []any {
		if view == "mine" {
			return append(append([]any{}, args...), c.User.Name)
		}
		return args
	}
	view := c.Query("view")
	if view == "" {
		view = "all"
	}
	if _, known := views[view]; !known {
		return nil, core.Invalid("view", "Вид списка: open, unassigned, mine или all")
	}
	from := " FROM incidents i JOIN endpoints x ON i.endpoint_id = x.id " + where
	count := func(view string) (int, error) {
		return core.Scalar[int](c.Tx, "SELECT count(*)"+from+views[view], argsOf(view)...)
	}
	paged := c.Query("limit") != "" || c.Query("offset") != ""
	limit, offset := 500, 0
	if paged {
		var err error
		if limit, err = c.QueryInt("limit", 50); err != nil {
			return nil, err
		}
		if offset, err = c.QueryInt("offset", 0); err != nil {
			return nil, err
		}
		limit, offset = min(max(limit, 1), 500), max(offset, 0)
	}
	rows, err := core.Select[incidentRow](c.Tx, "SELECT "+incidentColumns+from+views[view]+" ORDER BY i.created_at DESC, i.id DESC LIMIT ? OFFSET ?",
		append(argsOf(view), limit, offset)...)
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for i := range rows {
		out = append(out, core.IncidentJSON(&rows[i].Incident, rows[i].Hostname, rows[i].Department))
	}
	if !paged {
		// The answer of the first releases: the newest 500 as a list. How many match in all is told in a header, so
		// that an external system knows when the list is cut; the console asks page by page (limit, offset).
		total, err := count(view)
		if err != nil {
			return nil, err
		}
		return &core.Response{Body: out, Headers: map[string]string{"X-Total-Count": strconv.Itoa(total)}}, nil
	}
	counts := core.M{}
	for name := range views {
		number, err := count(name)
		if err != nil {
			return nil, err
		}
		counts[name] = number
	}
	return core.M{"items": out, "total": counts[view], "counts": counts, "offset": offset, "limit": limit}, nil
}

func incidentWithDevice(c *core.Ctx, where string, args ...any) (*incidentRow, error) {
	return core.Get[incidentRow](c.Tx, "SELECT "+incidentColumns+" FROM incidents i JOIN endpoints x ON i.endpoint_id = x.id WHERE "+where, args...)
}

// incidentEventsPage is how many events of an incident its card holds: an incident of a whole folder copied to a stick
// gathers tens of thousands within its hour.
const incidentEventsPage = 500

// incidentDetail is an incident with its events, the newest first: a page of them (events_offset, events_limit; the
// newest 500 by default) and how many there are in all (events_total).
func incidentDetail(c *core.Ctx) (any, error) {
	offset, err := c.QueryInt("events_offset", 0)
	if err != nil {
		return nil, err
	}
	limit, err := c.QueryInt("events_limit", incidentEventsPage)
	if err != nil {
		return nil, err
	}
	row, err := incidentWithDevice(c, "i.id=?", c.Param("incident_id"))
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, core.NotFound()
	}
	linked := core.EventQuery{Incident: row.ID}
	total, err := core.Events().Count(c.Tx, linked)
	if err != nil {
		return nil, err
	}
	linked.Limit, linked.Offset = min(max(limit, 1), incidentEventsPage), max(offset, 0)
	events, err := core.Events().Find(c.Tx, linked)
	if err != nil {
		return nil, err
	}
	items := []core.M{}
	for i := range events {
		items = append(items, core.EventJSON(&events[i], row.Hostname, row.Department))
	}
	out := core.IncidentJSON(&row.Incident, row.Hostname, row.Department)
	out["events"], out["events_total"] = items, total
	return out, nil
}

// incidentException answers a false positive (ТЗ 2.1, IN-06): the exception the officer names is added to the rule
// that opened the incident as a new draft version, which is reviewed and published as usual; the incident keeps a
// record of it.
func incidentException(c *core.Ctx) (any, error) {
	var body struct {
		Exception string `json:"exception"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	body.Exception = strings.TrimSpace(body.Exception)
	var v core.Check
	v.Len("exception", body.Exception, 2, 300)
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
	if incident.Status != "false_positive" {
		return nil, core.Fail(http.StatusConflict, "Исключение предлагается для инцидента, отмеченного как ложное срабатывание")
	}
	policy, err := core.Get[core.Policy](c.Tx, "SELECT * FROM policies WHERE id=?"+c.Tx.ForUpdate(), incident.PolicyID)
	if err != nil {
		return nil, err
	}
	if policy == nil {
		return nil, core.Fail(http.StatusConflict, "Правило, открывшее инцидент, удалено")
	}
	config := core.ParsePolicy(policy.Config)
	for _, known := range config.Exceptions {
		if strings.EqualFold(strings.TrimSpace(known), body.Exception) {
			return nil, core.Fail(http.StatusConflict, "Такое исключение в правиле уже есть")
		}
	}
	config.Exceptions = append(config.Exceptions, body.Exception)
	if err := config.Validate(); err != nil {
		return nil, err
	}
	policy.Name, policy.Config = config.Name, core.ToJSON(config)
	if err := saveVersion(c, policy); err != nil {
		return nil, err
	}
	stamp := core.Now()
	comment := "Предложено исключение «" + body.Exception + "» в правило «" + policy.Name + "»: черновик v" + strconv.Itoa(policy.Version) + ", до публикации не действует"
	incident.UpdatedAt = stamp
	incident.History = core.ToJSON(append(incident.History.List(), core.M{"at": stamp, "actor": c.User.Name, "status": incident.Status, "comment": comment,
		"resolution": incident.Resolution, "assignee": incident.Assignee}))
	if err := core.Update(c.Tx, "incidents", incident); err != nil {
		return nil, err
	}
	if err := core.Insert(c.Tx, "incident_actions", &core.IncidentAction{ID: core.UID(), IncidentID: incident.ID, At: stamp, Actor: c.User.Name, Status: incident.Status,
		Comment: comment, Resolution: incident.Resolution, Assignee: incident.Assignee}); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "policy.exception_proposed", policy.ID, core.M{"incident": incident.ID, "number": incident.Number, "exception": body.Exception,
		"version": policy.Version}); err != nil {
		return nil, err
	}
	return core.M{"policy_id": policy.ID, "name": policy.Name, "version": policy.Version}, nil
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

// auditLog lists the latest records. Each says whether it is sealed; a record without a seal is either one of the
// first releases (legacy) or one that breaks the integrity of the log (see core.AuditIntegrity).
func auditLog(c *core.Ctx) (any, error) {
	where, args := "WHERE 1=1", []any{}
	if q := core.Truncate(c.Query("q"), 200); q != "" {
		where += " AND (" + core.Like("a.actor", q, &args) + " OR " + core.Like("a.action", q, &args) + ")"
	}
	// Records about special control are shown to those who may read its register.
	if sees, err := core.SeesWatch(c.Tx, c.User); err != nil {
		return nil, err
	} else if !sees {
		where += " AND a.action NOT LIKE 'watch.%'"
	}
	type record struct {
		core.Audit
		Sealed bool `db:"sealed"`
		Legacy bool `db:"legacy"`
	}
	rows, err := core.Select[record](c.Tx, `SELECT a.*, s.audit_id IS NOT NULL AS sealed, l.audit_id IS NOT NULL AS legacy FROM audit_log a
		LEFT JOIN audit_seals s ON s.audit_id = a.id LEFT JOIN audit_legacy l ON l.audit_id = a.id `+where+" ORDER BY a.created_at DESC LIMIT 500", args...)
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for _, row := range rows {
		out = append(out, core.M{"id": row.ID, "created_at": row.CreatedAt, "actor": row.Actor, "action": row.Action, "target": row.Target, "details": row.Details.Map(),
			"sealed": row.Sealed, "legacy": !row.Sealed && row.Legacy})
	}
	return out, nil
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
	// The period is whole calendar days, today included: exactly the dates of the chart. A window of
	// days×24 hours reached into one more date, so the totals counted events the chart did not show.
	today := time.Date(clock.Year(), clock.Month(), clock.Day(), 0, 0, 0, 0, time.UTC)
	cutoff := core.Stamp(today.AddDate(0, 0, -(days - 1)))
	canAudit, err := core.Can(t, c.User, "audit")
	if err != nil {
		return nil, err
	}
	department, limited, err := core.DepartmentScope(t, c.User)
	if err != nil {
		return nil, err
	}
	scope, scopeArgs, deviceTail := "", []any{}, "WHERE "+core.Computers
	var deviceArgs []any
	if limited {
		scope, scopeArgs = " AND x.department=?", []any{department}
		deviceTail, deviceArgs = deviceTail+" AND department=?", []any{department}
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
	period := core.EventQuery{OccurredFrom: cutoff}
	departmentOf := map[string]string{}
	for i := range endpoints {
		departmentOf[endpoints[i].ID] = endpoints[i].Department
	}
	if limited {
		period.ByEndpoint = true
		for i := range endpoints {
			period.Endpoints = append(period.Endpoints, endpoints[i].ID)
		}
	}
	eventArgs := append([]any{cutoff}, scopeArgs...)
	byDay, err := core.Events().CountBy(t, period, core.ByDay)
	if err != nil {
		return nil, err
	}
	byType, err := core.Events().CountBy(t, period, core.ByType)
	if err != nil {
		return nil, err
	}
	byComputer, err := core.Events().CountBy(t, period, core.ByComputer)
	if err != nil {
		return nil, err
	}
	byDepartment := map[string]int{}
	for id, count := range byComputer {
		if department, known := departmentOf[id]; known {
			byDepartment[department] += count
		}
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
		hits, err := core.Events().CountBy(t, period, core.ByPolicy)
		if err != nil {
			return nil, err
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
		rows, err := core.Select[core.Audit](t, "SELECT * FROM audit_log WHERE actor NOT IN ("+list+") AND actor NOT LIKE 'agent:%' AND action NOT LIKE 'auth.%' AND action NOT LIKE 'watch.%' AND action NOT LIKE 'live.%' ORDER BY created_at DESC LIMIT 8", args...)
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

// exportEvents serves the filtered events as CSV or PDF (UI-05); the download is written to the audit log. A file holds
// the newest events, at most 10 000 (a PDF 2000), and says so when more of them matched (core.ExportCut).
func exportEvents(format string) core.Handler {
	return func(c *core.Ctx) (any, error) {
		q, err := eventFilter(c)
		if err != nil {
			return nil, err
		}
		q.Limit = 10000
		if format == "pdf" {
			q.Limit = 2000 // a document of this many rows is already some hundred pages
		}
		rows, err := core.Events().Find(c.Tx, q)
		if err != nil {
			return nil, err
		}
		total := int64(len(rows))
		if len(rows) == q.Limit {
			if total, err = core.Events().Count(c.Tx, q); err != nil {
				return nil, err
			}
		}
		devices, err := core.EventDevices(c.Tx, rows)
		if err != nil {
			return nil, err
		}
		lines := make([][]string, 0, len(rows))
		for _, row := range rows {
			device := devices[row.EndpointID]
			lines = append(lines, []string{row.ID, row.OccurredAt, device.Hostname, device.Department, row.Username, row.EventType, row.Severity, row.Outcome,
				core.EnforcementStatus(&row)})
		}
		header := []string{"ID", "Время UTC", "Компьютер", "Подразделение", "Пользователь", "Событие", "Критичность", "Результат", "enforcement_status"}
		if err := c.Audit(c.User.Username, "report.exported", "events."+format, core.M{"rows": len(rows), "total": total}); err != nil {
			return nil, err
		}
		if format == "csv" {
			return core.CutCSV("events.csv", header, lines, total), nil
		}
		doc := pdfdoc.New("События", core.ExportRows(len(lines), total), true)
		doc.Table(header, []float64{2.2, 1.5, 1.1, 1.2, 1.2, 1.4, 0.8, 0.9, 1}, lines)
		if note := core.ExportCut(len(lines), total); note != "" {
			doc.Paragraph(note)
		}
		data, err := doc.Bytes()
		if err != nil {
			return nil, err
		}
		return core.File("events.pdf", "application/pdf", data), nil
	}
}

func health(c *core.Ctx) (any, error) {
	if _, err := core.Scalar[int](c.Tx, "SELECT 1"); err != nil {
		return nil, err
	}
	return core.M{"status": "ok", "version": core.Version}, nil
}

func metrics(c *core.Ctx) (any, error) {
	var out strings.Builder
	for _, item := range [][2]string{{"endpoints_total", "endpoints"}, {"events_total", ""}, {"incidents_total", "incidents"}} {
		var count int64
		var err error
		if item[1] == "" {
			count, err = core.Events().Count(c.Tx, core.EventQuery{})
		} else {
			count, err = core.Scalar[int64](c.Tx, "SELECT count(*) FROM "+item[1])
		}
		if err != nil {
			return nil, err
		}
		out.WriteString("dlp_" + item[0] + " " + itoa(int(count)) + "\n")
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
