package console

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"universitydlp/internal/core"
)

// eventFilter reads the search of the event list and its exports (UI-03): text, user, computer, department,
// channel, policy, severity, period and file hash. The period is two moments with their time zone: the console sends
// the local midnights of the days chosen.
func eventFilter(c *core.Ctx) (core.EventQuery, error) {
	q := core.EventQuery{
		Severity: c.Query("severity"), Channel: core.Truncate(c.Query("channel"), 20), Username: core.Truncate(c.Query("username"), 200),
		Policy: core.Truncate(c.Query("policy_id"), 64),
	}
	period, err := core.ReadReportBounds(c)
	if err != nil {
		return q, err
	}
	q.OccurredFrom, q.OccurredUntil = period.Since, period.Until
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
	department, limited, err := core.DepartmentScope(c.Tx, c.User)
	if err != nil {
		return q, err
	}
	if limited {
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

// fileHistory relates observations of the same bytes, in event time (offline agents may
// report late). Reuse the event list's scope and restrictions before counting anything.
func fileHistory(c *core.Ctx) (any, error) {
	hash := strings.ToLower(strings.TrimSpace(c.Query("hash")))
	if len(hash) != 64 || !core.IsFileHash(hash) {
		return nil, core.Invalid("hash", "Укажите полный SHA-256 файла из 64 шестнадцатеричных знаков")
	}
	q, err := eventFilter(c)
	if err != nil {
		return nil, err
	}
	q.Hash, q.FileSHA256, q.Order = "", hash, core.OldestFirst
	offset, err := c.QueryInt("offset", 0)
	if err != nil {
		return nil, err
	}
	limit, err := c.QueryInt("limit", 50)
	if err != nil {
		return nil, err
	}
	computers, err := core.Events().CountBy(c.Tx, q, core.ByComputer)
	if err != nil {
		return nil, err
	}
	total := 0
	for _, n := range computers {
		total += n
	}
	accounts, err := core.Events().CountBy(c.Tx, q, core.ByUser)
	if err != nil {
		return nil, err
	}
	q.Limit, q.Offset = min(max(limit, 1), 200), max(0, offset)
	events, err := core.Events().Find(c.Tx, q)
	if err != nil {
		return nil, err
	}
	items, err := eventItems(c.Tx, events)
	if err != nil {
		return nil, err
	}
	return core.M{"sha256": hash, "items": items, "total": total, "devices": len(computers), "accounts": len(accounts)}, nil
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
	period, err := core.ReadReportBounds(c)
	if err != nil {
		return nil, err
	}
	timeFilter, timeArgs := period.SQL("i.created_at")
	where, args = where+timeFilter, append(args, timeArgs...)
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
	filter, args, err := core.RestrictedIncidents(c.Tx, "i")
	if err != nil {
		return nil, err
	}
	row, err := incidentWithDevice(c, "i.id=?"+filter, append([]any{c.Param("incident_id")}, args...)...)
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
	incident, err := core.AccessibleIncident(c.Tx, c.Param("incident_id"), true)
	if err != nil {
		return nil, err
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
	incident, err := core.AccessibleIncident(c.Tx, c.Param("incident_id"), true)
	if err != nil {
		return nil, err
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
// auditFilter is the condition of the audit journal a request asks for: the text of the search, and what this account
// may see.
func auditFilter(c *core.Ctx, period core.ReportBounds) (where string, args []any, err error) {
	where, args = "WHERE 1=1", []any{}
	if q := core.Truncate(c.Query("q"), 200); q != "" {
		where += " AND (" + core.Like("a.actor", q, &args) + " OR " + core.Like("a.action", q, &args) + ")"
	}
	// Records about special control are shown to those who may read its register.
	sees, err := core.SeesWatch(c.Tx, c.User)
	if err != nil {
		return "", nil, err
	}
	if !sees {
		where += " AND a.action NOT LIKE 'watch.%'"
	}
	condition, values := period.SQL("a.created_at")
	where, args = where+condition, append(args, values...)
	return where, args, nil
}

func auditLog(c *core.Ctx) (any, error) {
	period, err := core.ReadReportBounds(c)
	if err != nil {
		return nil, err
	}
	where, args, err := auditFilter(c, period)
	if err != nil {
		return nil, err
	}
	type record struct {
		core.Audit
		Sealed bool `db:"sealed"`
		Legacy bool `db:"legacy"`
	}
	rows, err := core.Select[record](c.Tx, `SELECT a.*, s.audit_id IS NOT NULL AS sealed, l.audit_id IS NOT NULL AS legacy FROM audit_log a
		LEFT JOIN audit_seals s ON s.audit_id = a.id LEFT JOIN audit_legacy l ON l.audit_id = a.id `+where+" ORDER BY a.created_at DESC, a.id DESC LIMIT 500", args...)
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
	clock := time.Now()
	requisites, err := core.ReadRequisites(t)
	if err != nil {
		return nil, err
	}
	zone := requisites.Zone()
	bounds, first, days, err := core.SelectedReportBounds(c, clock, days, 365, zone)
	if err != nil {
		return nil, err
	}
	canAudit, err := core.Can(t, c.User, "audit")
	if err != nil {
		return nil, err
	}
	department, limited, err := core.DepartmentScope(t, c.User)
	if err != nil {
		return nil, err
	}
	requested := c.Query("department")
	if limited && requested != "" && requested != department {
		return nil, core.Fail(http.StatusForbidden, "Нет доступа к запрошенному подразделению")
	}
	if requested != "" {
		department = requested
	}
	filtered := limited || requested != ""
	scope, scopeArgs, deviceTail := "", []any{}, "WHERE "+core.Computers
	var deviceArgs []any
	if filtered {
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
	period := core.EventQuery{OccurredFrom: bounds.Since, OccurredUntil: bounds.Until, DayUTCOffset: requisites.UTCOffset}
	departmentOf := map[string]string{}
	for i := range endpoints {
		departmentOf[endpoints[i].ID] = endpoints[i].Department
	}
	if filtered {
		period.ByEndpoint = true
		for i := range endpoints {
			period.Endpoints = append(period.Endpoints, endpoints[i].ID)
		}
	}
	timeFilter, timeArgs := bounds.SQL("i.created_at")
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
		PolicyID   string `db:"policy_id"`
	}
	recent, err := core.Select[recentIncident](t, "SELECT i.severity AS severity, i.created_at AS created_at, x.department AS department, COALESCE(i.policy_id, '') AS policy_id FROM incidents i JOIN endpoints x ON i.endpoint_id = x.id WHERE 1=1"+timeFilter+scope,
		append(timeArgs, scopeArgs...)...)
	if err != nil {
		return nil, err
	}
	openIncidents, err := core.Scalar[int](t, "SELECT count(*) FROM incidents i JOIN endpoints x ON i.endpoint_id = x.id WHERE i.status NOT IN ('closed','false_positive')"+scope, scopeArgs...)
	if err != nil {
		return nil, err
	}
	stored, err := core.Select[core.Policy](t, "SELECT * FROM policies")
	if err != nil {
		return nil, err
	}
	channelOf := map[string]string{}
	for _, policy := range stored {
		channelOf[policy.ID], _ = policy.Config.Map()["channel"].(string)
	}
	severity := core.M{"critical": 0, "high": 0, "medium": 0, "low": 0}
	// The new incidents of a channel by severity. An incident without a policy, or of a policy that is gone, has no channel.
	incidentsByChannel := map[string]map[string]int{}
	incidentsByDay, incidentsByDepartment := map[string]int{}, map[string]int{}
	for _, incident := range recent {
		if count, known := severity[incident.Severity].(int); known {
			severity[incident.Severity] = count + 1
		}
		date := core.Truncate(incident.CreatedAt, 10)
		if created, err := core.ParseTime(incident.CreatedAt); err == nil {
			date = created.In(zone).Format("2006-01-02")
		}
		incidentsByDay[date]++
		incidentsByDepartment[incident.Department]++
		if channel := channelOf[incident.PolicyID]; channel != "" {
			if incidentsByChannel[channel] == nil {
				incidentsByChannel[channel] = map[string]int{}
			}
			incidentsByChannel[channel][incident.Severity]++
		}
	}
	trend := []core.M{}
	totalEvents := 0
	for _, count := range byDay {
		totalEvents += count
	}
	for j := range days {
		date := first.AddDate(0, 0, j).Format("2006-01-02")
		trend = append(trend, core.M{"date": date, "events": byDay[date], "incidents": incidentsByDay[date]})
	}
	policies := []core.M{}
	if !limited {
		hits, err := core.Events().CountBy(t, period, core.ByPolicy)
		if err != nil {
			return nil, err
		}
		for _, policy := range stored {
			policies = append(policies, core.M{"id": policy.ID, "name": policy.Name, "matches": hits[policy.ID]})
		}
		sort.SliceStable(policies, func(i, j int) bool { return policies[i]["matches"].(int) > policies[j]["matches"].(int) })
	}
	adminActions := []core.M{}
	if canAudit && !filtered {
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
	for _, channel := range core.PolicyChannels() {
		total := 0
		for kind, count := range byType {
			if core.EventChannel(kind) == channel {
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
		"days": days, "since": bounds.Since, "until": bounds.Until, "utc_offset_hours": requisites.UTCOffset, "endpoints": len(endpoints),
		"active": states["active"], "offline": states["offline"], "agent_stopped": states["agent_stopped"], "attention": states["attention"], "disabled": states["disabled"], "unregistered": states["unregistered"],
		"outdated": outdated, "agent_target_version": target,
		"events": totalEvents, "incidents": len(recent), "open_incidents": openIncidents,
		"severity": severity, "trend": trend, "channels": channels, "channel_incidents": incidentsByChannel, "departments": departmentRows,
		"policies": policies, "admin_actions": adminActions,
		"limitations": []string{
			"USB Block: требует локального включения и протокола физического испытания",
			"Блокировка почты и веб-отправки зависит от подключения почтового шлюза и расширения браузера",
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
			lines = append(lines, []string{row.ID, row.OccurredAt, device.Hostname, device.Department, row.Username, row.EventType, row.Severity, core.EventOutcome(&row),
				core.EnforcementStatus(&row)})
		}
		header := []string{"ID", "Время UTC", "Компьютер", "Подразделение", "Пользователь", "Событие", "Критичность", "Результат", "enforcement_status"}
		details := core.M{"rows": len(rows), "total": total}
		if format == "csv" {
			if err := c.Audit(c.User.Username, "report.exported", "events.csv", details); err != nil {
				return nil, err
			}
			return core.CutCSV("events.csv", header, lines, total), nil
		}
		// The document is an extract of the journal of events: the words and the time of the organisation instead of the
		// codes, and the first characters of the identifier, by which the event is found in the console.
		conditions, err := eventConditions(c)
		if err != nil {
			return nil, err
		}
		issue := core.Issue{Series: core.SeriesJournal, Kind: "journal.events", Title: "Выписка из журнала событий", File: "Журнал событий",
			Action: "report.exported", Target: "events.pdf", Details: details}
		return core.IssueDocument(c, issue, func(p core.Paper) ([]byte, error) {
			// As a journal reads: the earliest record first (the list of the console shows the newest first).
			written := make([][]string, 0, len(rows))
			for i := len(rows) - 1; i >= 0; i-- {
				row := &rows[i]
				device := devices[row.EndpointID]
				written = append(written, []string{p.Moment(row.OccurredAt), device.Hostname + "\n" + device.Department, row.Username, core.EventTitle(row.EventType),
					core.SeverityTitle(row.Severity), core.OutcomeTitle(core.EventOutcome(row)), core.Truncate(row.ID, 8)})
			}
			return p.Records(core.Records{Title: "ЖУРНАЛ СОБЫТИЙ DLP-СИСТЕМЫ", Subject: p.Extract(), Footer: "Выписка из журнала событий",
				Lines:   []string{p.AsOf(), conditions},
				Columns: []string{"Дата и время", "Компьютер, подразделение", "Пользователь", "Событие", "Критичность", "Результат", "Код события"},
				Widths:  []float64{24, 36, 32, 60, 26, 44, 22}, Rows: written, Total: total, Signer: "Выписка верна. Специалист по ИБ"})
		})
	}
}

var channelTitles = map[string]string{"usb": "съёмные носители", "file": "файлы", "web": "веб и облака", "download": "скачивание файлов", "email": "электронная почта", "print": "печать",
	"app": "программы", "screen": "снимки экрана", "clipboard": "буфер обмена"}

// eventConditions says in words which events a request selected: the line «Условия отбора» of the document.
func eventConditions(c *core.Ctx) (string, error) {
	conditions := []string{}
	add := func(name, value string) {
		if value != "" {
			conditions = append(conditions, name+" — "+value)
		}
	}
	requisites, err := core.ReadRequisites(c.Tx)
	if err != nil {
		return "", err
	}
	zone := requisites.Zone()
	add("с", core.OfficialMoment(c.Query("since"), zone))
	add("по", core.OfficialMoment(c.Query("until"), zone))
	add("подразделение", core.Truncate(c.Query("department"), 100))
	department, limited, err := core.DepartmentScope(c.Tx, c.User)
	if err != nil {
		return "", err
	}
	if limited && c.Query("department") == "" {
		add("подразделение", department)
	}
	if severity := c.Query("severity"); severity != "" {
		add("критичность", strings.ToLower(core.SeverityTitle(severity)))
	}
	if channel := core.Truncate(c.Query("channel"), 20); channel != "" {
		if title := channelTitles[channel]; title != "" {
			channel = title
		}
		add("канал", channel)
	}
	add("пользователь", core.Truncate(c.Query("username"), 100))
	if c.Query("endpoint_id") != "" {
		query, args := "SELECT COALESCE(MAX(hostname), '') FROM endpoints WHERE id=?", []any{c.Query("endpoint_id")}
		if limited {
			query, args = query+" AND department=?", append(args, department)
		}
		name, err := core.Scalar[string](c.Tx, query, args...)
		if err != nil {
			return "", err
		}
		if name == "" {
			name = "указанный в запросе"
		}
		add("компьютер", name)
	}
	if c.Query("policy_id") != "" {
		if name, err := core.Scalar[string](c.Tx, "SELECT COALESCE(MAX(name), '') FROM policies WHERE id=?", c.Query("policy_id")); err == nil {
			add("политика", name)
		}
	}
	add("хеш файла", core.Truncate(strings.TrimSpace(c.Query("hash")), 64))
	if text := core.Truncate(c.Query("q"), 100); text != "" {
		add("поиск", "«"+text+"»")
	}
	if len(conditions) == 0 {
		return "Условия отбора: все записи", nil
	}
	return "Условия отбора: " + strings.Join(conditions, "; "), nil
}

// auditJournal is the audit journal as a document: an extract of the newest records the search matches, at most 2000.
// The record of this very export is written after the extract is read, so the extract does not hold it.
func auditJournal(c *core.Ctx) (any, error) {
	period, err := core.ReadReportBounds(c)
	if err != nil {
		return nil, err
	}
	where, args, err := auditFilter(c, period)
	if err != nil {
		return nil, err
	}
	conditions := []string{}
	if q := core.Truncate(c.Query("q"), 100); q != "" {
		conditions = append(conditions, "поиск — «"+q+"»")
	}
	const most = 2000
	rows, err := core.Select[core.Audit](c.Tx, "SELECT a.* FROM audit_log a "+where+" ORDER BY a.created_at DESC, a.id DESC LIMIT "+strconv.Itoa(most), args...)
	if err != nil {
		return nil, err
	}
	total := int64(len(rows))
	if len(rows) == most {
		if total, err = core.Scalar[int64](c.Tx, "SELECT count(*) FROM audit_log a "+where, args...); err != nil {
			return nil, err
		}
	}
	issue := core.Issue{Series: core.SeriesJournal, Kind: "journal.audit", Title: "Выписка из журнала аудита", File: "Журнал аудита",
		Action: "report.exported", Target: "audit.pdf", Details: core.M{"rows": len(rows), "total": total}}
	return core.IssueDocument(c, issue, func(p core.Paper) ([]byte, error) {
		written := make([][]string, 0, len(rows))
		for i := len(rows) - 1; i >= 0; i-- {
			row := &rows[i]
			written = append(written, []string{p.Moment(row.CreatedAt), core.ActorTitle(row.Actor), core.AuditTitle(row.Action), core.Truncate(row.Target, 120)})
		}
		selected := "Условия отбора: все записи"
		selection := append([]string{}, conditions...)
		if period.Since != "" {
			selection = append(selection, "с — "+p.Moment(period.Since))
		}
		if period.Until != "" {
			selection = append(selection, "по — "+p.Moment(period.Until))
		}
		if len(selection) > 0 {
			selected = "Условия отбора: " + strings.Join(selection, "; ")
		}
		return p.Records(core.Records{Title: "ЖУРНАЛ АУДИТА DLP-СИСТЕМЫ", Subject: p.Extract(), Footer: "Выписка из журнала аудита",
			Lines:   []string{p.AsOf(), selected},
			Columns: []string{"Дата и время", "Учётная запись", "Действие", "Объект"},
			Widths:  []float64{26, 40, 100, 80}, Rows: written, Total: total, Signer: "Выписка верна. Специалист по ИБ"})
	})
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
