// Package reports serves the operational report and its CSV downloads. A role limited to a department
// (a department head) only ever receives rows of that department.
package reports

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"universitydlp/internal/core"
)

func init() {
	core.RegisterModule(core.Module{Name: "reports", Routes: register})
}

func register(app *core.App) {
	app.Route("GET /api/v1/reports/operational", core.Permission("reports"), operational)
	app.Route("GET /api/v1/reports/incidents.csv", core.Permission("export"), exported(incidentTable, "csv"))
	app.Route("GET /api/v1/reports/incidents.pdf", core.Permission("export"), exported(incidentTable, "pdf"))
	app.Route("GET /api/v1/reports/endpoints.csv", core.Permission("export"), exported(endpointTable, "csv"))
	app.Route("GET /api/v1/reports/endpoints.pdf", core.Permission("export"), exported(endpointTable, "pdf"))
	app.Route("GET /api/v1/reports/operational.pdf", core.Permission("export"), operationalPDF)
}

type departmentScope struct {
	name              string
	filtered, limited bool
}

// scopedEndpoints returns computers for the requested department within the account's allowed scope.
func scopedEndpoints(c *core.Ctx) ([]core.Endpoint, departmentScope, error) {
	department, limited, err := core.DepartmentScope(c.Tx, c.User)
	if err != nil {
		return nil, departmentScope{}, err
	}
	requested := c.Query("department")
	if limited && requested != "" && requested != department {
		return nil, departmentScope{}, core.Fail(403, "Нет доступа к запрошенному подразделению")
	}
	if requested != "" {
		department = requested
	}
	scope := departmentScope{name: department, filtered: limited || requested != "", limited: limited}
	if scope.filtered {
		endpoints, err := core.LoadEndpoints(c.Tx, "WHERE "+core.Computers+" AND department=?", scope.name)
		return endpoints, scope, err
	}
	endpoints, err := core.LoadEndpoints(c.Tx, "WHERE "+core.Computers)
	return endpoints, scope, err
}

// tenth rounds to one decimal place the way the figures of the report were always rounded (half to even on the exact value).
func tenth(value float64) float64 {
	rounded, _ := strconv.ParseFloat(strconv.FormatFloat(value, 'f', 1, 64), 64)
	return rounded
}

// hours is a figure with one decimal place that is always written with it (0.0, 12.5), as release 0.5.0 wrote it.
type hours float64

func (h hours) MarshalJSON() ([]byte, error) {
	return strconv.AppendFloat(nil, float64(h), 'f', 1, 64), nil
}

func hoursBetween(start, end string) (float64, error) {
	from, err := core.ParseTime(start)
	if err != nil {
		return 0, err
	}
	to, err := core.ParseTime(end)
	if err != nil {
		return 0, err
	}
	return to.Sub(from).Hours(), nil
}

// truthy tells whether a value reported by an agent counts as given: null, false, 0 and empty text, lists and objects do not.
// reported: the agent said the policy failed or is not supported (not just «no confirmation yet»).
func reported(failure core.M) bool {
	status, _ := failure["delivery_state"].(string)
	return status == "failed" || status == "unsupported" || status == "no_browser_extension"
}

func truthy(value any) bool {
	switch v := value.(type) {
	case nil:
		return false
	case bool:
		return v
	case float64:
		return v != 0
	case string:
		return v != ""
	case []any:
		return len(v) > 0
	case core.M:
		return len(v) > 0
	}
	return true
}

type incidentRow struct {
	core.Incident
	Hostname   string `db:"hostname"`
	Department string `db:"department"`
}

const incidentColumns = "i.id, i.number, i.title, i.policy_id, i.severity, i.status, i.assignee, i.created_at, i.updated_at, i.resolution, x.hostname AS hostname, x.department AS department"

func operational(c *core.Ctx) (any, error) {
	days, err := c.QueryInt("days", 30)
	if err != nil {
		return nil, err
	}
	days = min(max(days, 1), 365)
	t := c.Tx
	clock := time.Now().UTC()
	requisites, err := core.ReadRequisites(t)
	if err != nil {
		return nil, err
	}
	zone := requisites.Zone()
	period, firstDay, days, err := core.SelectedReportBounds(c, clock, days, 365, zone)
	if err != nil {
		return nil, err
	}
	canAudit, err := core.Can(t, c.User, "audit")
	if err != nil {
		return nil, err
	}
	endpoints, department, err := scopedEndpoints(c)
	if err != nil {
		return nil, err
	}
	offlineSeconds, err := core.OfflineSeconds(t)
	if err != nil {
		return nil, err
	}
	target, err := core.TargetVersion(t)
	if err != nil {
		return nil, err
	}
	// Silent: not on line, whether the computer is merely off or its agent was stopped or removed.
	reachable := map[string]bool{}
	offline, outdated := []core.M{}, []core.M{}
	for i := range endpoints {
		endpoint := &endpoints[i]
		reachable[endpoint.ID] = core.EndpointReachable(endpoint, offlineSeconds, clock)
		if endpoint.Enabled && endpoint.Registered && !reachable[endpoint.ID] {
			offline = append(offline, core.M{"endpoint_id": endpoint.ID, "hostname": endpoint.Hostname, "department": endpoint.Department, "last_seen": endpoint.LastSeen})
		}
		if endpoint.Registered && core.CompareVersions(endpoint.AgentVersion, target) < 0 {
			outdated = append(outdated, core.M{"endpoint_id": endpoint.ID, "hostname": endpoint.Hostname, "department": endpoint.Department, "agent_version": endpoint.AgentVersion})
		}
	}

	// Policy delivery: what the server published against what each reachable agent confirmed.
	// A role limited to a department does not see which rules exist, exactly as in the summary.
	application, failures := []core.M{}, []core.M{}
	if !department.limited {
		published, err := core.ActivePolicies(t, true)
		if err != nil {
			return nil, err
		}
		for i := range published {
			policy := &published[i]
			if !core.InEffect(&policy.Config, clock) {
				continue
			}
			targeted, confirmed := 0, 0
			for j := range endpoints {
				endpoint := &endpoints[j]
				if !endpoint.Enabled || !endpoint.Registered || !core.Assigned(&policy.Config, endpoint) {
					continue
				}
				targeted++
				receipt, _ := endpoint.PolicyState.Map()[policy.ID].(core.M)
				delivery := core.PolicyDeliveryState(policy, receipt, endpoint, reachable[endpoint.ID])
				if delivery == core.ExpectedPolicyReceipt(&policy.Config) {
					confirmed++
				} else if reachable[endpoint.ID] {
					status := receipt["status"]
					if !truthy(status) {
						status = "нет подтверждения"
					}
					failures = append(failures, core.M{"endpoint_id": endpoint.ID, "policy_id": policy.ID, "hostname": endpoint.Hostname, "department": endpoint.Department, "policy": policy.Name,
						"expected_version": policy.Version, "reported_version": receipt["version"], "reported_status": status, "delivery_state": delivery})
				}
			}
			if !department.filtered || targeted > 0 {
				application = append(application, core.M{"policy_id": policy.ID, "policy": policy.Name, "version": policy.Version, "mode": policy.Config.Mode,
					"targeted": targeted, "confirmed": confirmed, "configuration_only": core.NativeUSBPolicy(&policy.Config)})
			}
		}
		// The report keeps 500 rows: errors an agent reported come before computers that have not confirmed yet.
		sort.SliceStable(failures, func(i, j int) bool { return reported(failures[i]) && !reported(failures[j]) })
	}

	// Investigation outcomes come from the action log of the incidents. The closed incidents of a person under a
	// restriction of processing (DT-05) leave the report as they leave the list and the exports of incidents.
	timeFilter, args := period.SQL("i.created_at")
	where := "WHERE 1=1" + timeFilter
	if department.filtered {
		where += " AND x.department=?"
		args = append(args, department.name)
	}
	restricted, restrictedArgs, err := core.RestrictedIncidents(t, "i")
	if err != nil {
		return nil, err
	}
	where, args = where+restricted, append(args, restrictedArgs...)
	type investigation struct {
		incidentRow
		ClosedAt string `db:"closed_at"`
	}
	incidents, err := core.Select[investigation](t, "SELECT "+incidentColumns+`, COALESCE((SELECT a.at FROM incident_actions a
		WHERE a.incident_id=i.id AND a.status=i.status AND a.status IN ('closed','false_positive') ORDER BY a.at DESC, a.id DESC LIMIT 1), '') AS closed_at
		FROM incidents i JOIN endpoints x ON i.endpoint_id = x.id `+where, args...)
	if err != nil {
		return nil, err
	}
	type outcome struct {
		incident *investigation
		hours    float64
	}
	byStatus := map[string]int{}
	finished := []outcome{}
	sum := 0.0
	for i := range incidents {
		incident := &incidents[i]
		byStatus[incident.Status]++
		if incident.ClosedAt == "" {
			continue
		}
		hours, err := hoursBetween(incident.CreatedAt, incident.ClosedAt)
		if err != nil {
			return nil, err
		}
		sum += hours
		finished = append(finished, outcome{incident, hours})
	}
	var average any
	if len(finished) > 0 {
		average = hours(tenth(sum / float64(len(finished))))
	}
	sort.Slice(finished, func(i, j int) bool {
		if finished[i].incident.ClosedAt != finished[j].incident.ClosedAt {
			return finished[i].incident.ClosedAt > finished[j].incident.ClosedAt
		}
		return finished[i].incident.ID < finished[j].incident.ID
	})
	results := []core.M{}
	for _, item := range finished[:min(len(finished), 100)] {
		results = append(results, core.M{"incident_id": item.incident.ID, "number": item.incident.Number, "title": item.incident.Title, "severity": item.incident.Severity,
			"status": item.incident.Status, "department": item.incident.Department, "assignee": item.incident.Assignee,
			"resolution": item.incident.Resolution, "closed_at": item.incident.ClosedAt, "hours_to_close": hours(tenth(item.hours))})
	}

	// UI-04: incidents by severity and by department, events by day, the share of false positives of every policy.
	bySeverity, byDepartment := map[string]int{}, map[string]int{}
	type verdicts struct{ incidents, falsePositive, decided int }
	perPolicy := map[string]*verdicts{}
	for i := range incidents {
		incident := &incidents[i]
		bySeverity[incident.Severity]++
		byDepartment[incident.Department]++
		tally := perPolicy[incident.PolicyID]
		if tally == nil {
			tally = &verdicts{}
			perPolicy[incident.PolicyID] = tally
		}
		tally.incidents++
		switch incident.Status {
		case "false_positive":
			tally.falsePositive++
			tally.decided++
		case "confirmed", "closed":
			tally.decided++
		}
	}
	falsePositives := []core.M{}
	if !department.limited {
		named, err := core.Select[core.Policy](t, "SELECT id, name FROM policies")
		if err != nil {
			return nil, err
		}
		names := map[string]string{}
		for _, policy := range named {
			names[policy.ID] = policy.Name
		}
		for id, tally := range perPolicy {
			var share any
			if tally.decided > 0 {
				share = tenth(100 * float64(tally.falsePositive) / float64(tally.decided))
			}
			name := names[id]
			if name == "" {
				name = id
			}
			falsePositives = append(falsePositives, core.M{"policy_id": id, "policy": name, "incidents": tally.incidents, "decided": tally.decided,
				"false_positive": tally.falsePositive, "share_percent": share})
		}
		sort.Slice(falsePositives, func(i, j int) bool {
			left, right := falsePositives[i], falsePositives[j]
			if left["incidents"] != right["incidents"] {
				return left["incidents"].(int) > right["incidents"].(int)
			}
			return left["policy_id"].(string) < right["policy_id"].(string)
		})
	}
	scopeQuery := core.EventQuery{OccurredFrom: period.Since, OccurredUntil: period.Until, DayUTCOffset: requisites.UTCOffset}
	if department.filtered {
		scopeQuery.ByEndpoint = true
		for i := range endpoints {
			scopeQuery.Endpoints = append(scopeQuery.Endpoints, endpoints[i].ID)
		}
	}
	eventsByDay, err := core.Events().CountBy(t, scopeQuery, core.ByDay)
	if err != nil {
		return nil, err
	}
	eventDays := []core.M{}
	for j := range days {
		date := firstDay.AddDate(0, 0, j).Format("2006-01-02")
		eventDays = append(eventDays, core.M{"date": date, "events": eventsByDay[date]})
	}

	admin := []core.M{}
	if canAudit && !department.filtered {
		if admin, err = adminActions(t, period); err != nil {
			return nil, err
		}
	}
	scope := "Все подразделения"
	if department.filtered {
		scope = department.name
		if scope == "" {
			scope = "Подразделение не указано"
		}
	}
	return core.M{
		"days":                    days,
		"generated_at":            core.Stamp(clock),
		"since":                   period.Since,
		"until":                   period.Until,
		"utc_offset_hours":        requisites.UTCOffset,
		"scope":                   scope,
		"agent_target_version":    target,
		"offline":                 offline[:min(len(offline), 500)],
		"offline_total":           len(offline),
		"outdated":                outdated[:min(len(outdated), 500)],
		"outdated_total":          len(outdated),
		"policy_application":      application,
		"policy_errors":           failures[:min(len(failures), 500)],
		"policy_errors_total":     len(failures),
		"investigations":          core.M{"total": len(incidents), "by_status": byStatus, "average_hours_to_close": average, "results": results, "results_total": len(finished)},
		"incidents_by_severity":   bySeverity,
		"incidents_by_department": byDepartment,
		"events_by_day":           eventDays,
		"false_positives":         falsePositives,
		"admin_actions":           admin,
		"note":                    "Подтверждение политики агентом означает доставку конфигурации, а не доказанное предотвращение действия.",
	}, nil
}

// adminActions counts what people (not the platform itself or the agents) did since the cutoff:
// per person the total and the five most frequent actions.
func adminActions(t *core.Tx, period core.ReportBounds) ([]core.M, error) {
	list, args := core.In(core.ServiceActors)
	timeFilter, timeArgs := period.SQL("created_at")
	rows, err := t.Query("SELECT actor, action, count(*) FROM audit_log WHERE actor NOT IN ("+list+") AND actor NOT LIKE 'agent:%'"+timeFilter+" GROUP BY actor, action ORDER BY actor, action",
		append(args, timeArgs...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type tally struct {
		action string
		count  int
	}
	type person struct {
		actor   string
		total   int
		actions []tally
	}
	people := []*person{}
	index := map[string]*person{}
	for rows.Next() {
		var actor, action string
		var count int
		if err := rows.Scan(&actor, &action, &count); err != nil {
			return nil, err
		}
		entry := index[actor]
		if entry == nil {
			entry = &person{actor: actor}
			index[actor] = entry
			people = append(people, entry)
		}
		entry.total += count
		entry.actions = append(entry.actions, tally{action, count})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.SliceStable(people, func(i, j int) bool { return people[i].total > people[j].total })
	out := []core.M{}
	for _, entry := range people {
		sort.SliceStable(entry.actions, func(i, j int) bool { return entry.actions[i].count > entry.actions[j].count })
		top := [][]any{}
		for _, item := range entry.actions[:min(len(entry.actions), 5)] {
			top = append(top, []any{item.action, item.count})
		}
		out = append(out, core.M{"actor": entry.actor, "total": entry.total, "top_actions": top})
	}
	return out, nil
}

// table is an export (UI-05). As CSV it holds the values as the system keeps them, for a program to read. As PDF it is
// an official document — an extract of a journal or a list: records says how it is headed and what its rows are in the
// words and the time of the organisation. total is how many rows matched, more than the rows when the export holds
// only the newest of them.
type table struct {
	name    string
	header  []string
	rows    [][]string
	total   int64
	issue   core.Issue
	records func(p core.Paper) core.Records
}

// exported serves a table as CSV or PDF; the download is written to the audit log either way, and a document is
// registered in the journal of issued documents.
func exported(build func(c *core.Ctx) (*table, error), format string) core.Handler {
	return func(c *core.Ctx) (any, error) {
		out, err := build(c)
		if err != nil {
			return nil, err
		}
		total := max(out.total, int64(len(out.rows)))
		file := out.name + "." + format
		details := core.M{"rows": len(out.rows), "total": total}
		if format == "csv" {
			if err := c.Audit(c.User.Username, "report.exported", file, details); err != nil {
				return nil, err
			}
			return core.CutCSV(file, out.header, out.rows, total), nil
		}
		issue := out.issue
		issue.Action, issue.Target, issue.Details = "report.exported", file, details
		return core.IssueDocument(c, issue, func(p core.Paper) ([]byte, error) {
			records := out.records(p)
			records.Total = total
			return p.Records(records)
		})
	}
}

// selection is the line of a document that says which records it holds: «Условия отбора: критичность — высокий».
func selection(conditions []string) string {
	if len(conditions) == 0 {
		return "Условия отбора: все записи"
	}
	return "Условия отбора: " + strings.Join(conditions, "; ")
}

func incidentTable(c *core.Ctx) (*table, error) {
	t := c.Tx
	department, limited, err := core.DepartmentScope(t, c.User)
	if err != nil {
		return nil, err
	}
	where, args := "WHERE 1=1", []any{}
	period, err := core.ReadReportBounds(c)
	if err != nil {
		return nil, err
	}
	timeFilter, timeArgs := period.SQL("i.created_at")
	where, args = where+timeFilter, append(args, timeArgs...)
	conditions := []string{}
	add := func(condition, value string) {
		where += " AND " + condition
		args = append(args, value)
	}
	if limited {
		add("x.department=?", department)
		conditions = append(conditions, "подразделение — "+department)
	}
	if severity := c.Query("severity"); severity != "" {
		add("i.severity=?", severity)
		conditions = append(conditions, "критичность — "+strings.ToLower(core.SeverityTitle(severity)))
	}
	if status := c.Query("status"); status != "" {
		add("i.status=?", status)
		conditions = append(conditions, "состояние — "+strings.ToLower(core.IncidentStatusTitle(status)))
	}
	if endpoint := c.Query("endpoint_id"); endpoint != "" {
		add("i.endpoint_id=?", endpoint)
		deviceQuery, deviceArgs := "SELECT COALESCE(MAX(hostname), '') FROM endpoints WHERE id=?", []any{endpoint}
		if limited {
			deviceQuery, deviceArgs = deviceQuery+" AND department=?", append(deviceArgs, department)
		}
		name, err := core.Scalar[string](t, deviceQuery, deviceArgs...)
		if err != nil {
			return nil, err
		}
		if name == "" {
			name = "указанный в запросе"
		}
		conditions = append(conditions, "компьютер — "+name)
	}
	if department := c.Query("department"); department != "" {
		add("x.department=?", department)
		conditions = append(conditions, "подразделение — "+department)
	}
	if q := core.Truncate(c.Query("q"), 200); q != "" {
		where += " AND (" + core.Like("i.title", q, &args) + " OR " + core.Like("i.number", q, &args) + ")"
		conditions = append(conditions, "поиск — «"+q+"»")
	}
	view := c.Query("view")
	switch view {
	case "", "all":
	case "open", "unassigned", "mine":
		where += " AND i.status NOT IN ('closed', 'false_positive')"
		conditions = append(conditions, "вид — открытые")
		if view == "unassigned" {
			where += " AND i.assignee=''"
			conditions[len(conditions)-1] = "вид — без ответственного"
		} else if view == "mine" {
			add("i.assignee=?", c.User.Name)
			conditions[len(conditions)-1] = "вид — мои открытые"
		}
	default:
		return nil, core.Invalid("view", "Вид списка: open, unassigned, mine или all")
	}
	restricted, restrictedArgs, err := core.RestrictedIncidents(t, "i")
	if err != nil {
		return nil, err
	}
	where, args = where+restricted, append(args, restrictedArgs...)
	const most = 10000
	from := " FROM incidents i JOIN endpoints x ON i.endpoint_id = x.id " + where
	type exportRow struct {
		incidentRow
		EventCount int `db:"event_count"`
	}
	rows, err := core.Select[exportRow](t, "SELECT "+incidentColumns+", (SELECT count(*) FROM incident_events l WHERE l.incident_id=i.id) AS event_count"+from+
		" ORDER BY i.created_at DESC, i.id DESC LIMIT "+strconv.Itoa(most), args...)
	if err != nil {
		return nil, err
	}
	total := int64(len(rows))
	if len(rows) == most {
		if total, err = core.Scalar[int64](t, "SELECT count(*)"+from, args...); err != nil {
			return nil, err
		}
	}
	policies, err := core.Select[core.Policy](t, "SELECT id, name FROM policies")
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, policy := range policies {
		names[policy.ID] = policy.Name
	}
	policyOf := func(row *exportRow) string {
		if policy, known := names[row.PolicyID]; known {
			return policy
		}
		return row.Title
	}
	lines := make([][]string, 0, len(rows))
	for i := range rows {
		row := &rows[i]
		lines = append(lines, []string{row.Number, row.CreatedAt, row.Hostname, row.Department, policyOf(row), row.Severity, row.Status,
			row.Assignee, row.Resolution, strconv.Itoa(row.EventCount), row.UpdatedAt})
	}
	return &table{name: "incidents", header: []string{"Номер", "Создан UTC", "Компьютер", "Подразделение", "Политика", "Критичность", "Статус",
		"Ответственный", "Итог расследования", "Событий", "Обновлён UTC"}, rows: lines, total: total,
		issue: core.Issue{Series: core.SeriesJournal, Kind: "journal.incidents", Title: "Выписка из журнала учёта инцидентов", File: "Журнал инцидентов"},
		records: func(p core.Paper) core.Records {
			selected := append([]string{}, conditions...)
			if period.Since != "" {
				selected = append(selected, "с — "+p.Moment(period.Since))
			}
			if period.Until != "" {
				selected = append(selected, "по — "+p.Moment(period.Until))
			}
			// As a journal reads: the earliest record first (the list of the console shows the newest first).
			written := make([][]string, 0, len(rows))
			for i := len(rows) - 1; i >= 0; i-- {
				row := &rows[i]
				written = append(written, []string{row.Number, p.Moment(row.CreatedAt), row.Hostname + "\n" + row.Department, policyOf(row), core.SeverityTitle(row.Severity),
					core.IncidentStatusTitle(row.Status), row.Assignee, row.Resolution, strconv.Itoa(row.EventCount)})
			}
			return core.Records{Title: "ЖУРНАЛ УЧЁТА ИНЦИДЕНТОВ DLP-СИСТЕМЫ", Subject: p.Extract(), Footer: "Выписка из журнала учёта инцидентов",
				Lines:   []string{p.AsOf(), selection(selected)},
				Columns: []string{"Номер инцидента", "Дата регистрации", "Компьютер, подразделение", "Правило (политика)", "Критичность", "Состояние", "Ответственный", "Итог расследования", "Событий"},
				Widths:  []float64{30, 26, 34, 35, 26, 28, 30, 30, 20}, Rows: written, Signer: "Выписка верна. Специалист по ИБ"}
		}}, nil
}

func endpointTable(c *core.Ctx) (*table, error) {
	filter, err := core.ReadComputerFilter(c)
	if err != nil {
		return nil, err
	}
	offlineSeconds, err := core.OfflineSeconds(c.Tx)
	if err != nil {
		return nil, err
	}
	endpoints, err := filter.Load(c.Tx, offlineSeconds, 0)
	if err != nil {
		return nil, err
	}
	target, err := core.TargetVersion(c.Tx)
	if err != nil {
		return nil, err
	}
	sort.SliceStable(endpoints, func(i, j int) bool { return endpoints[i].Hostname < endpoints[j].Hostname })
	statusOf := func(endpoint *core.Endpoint) string {
		if filter.Status != "" {
			return filter.Status
		}
		return core.EndpointStatus(endpoint, offlineSeconds)
	}
	groupsOf := func(endpoint *core.Endpoint) string {
		groups := append([]string{}, endpoint.GroupNames()...)
		sort.Strings(groups)
		return strings.Join(groups, "; ")
	}
	stale := func(endpoint *core.Endpoint) string {
		if endpoint.Registered && core.CompareVersions(endpoint.AgentVersion, target) < 0 {
			return "да"
		}
		return "нет"
	}
	// The unit of a computer and, under it, the groups it is in.
	placed := func(endpoint *core.Endpoint) string {
		if groups := groupsOf(endpoint); groups != "" {
			return endpoint.Department + "\nГруппы: " + groups
		}
		return endpoint.Department
	}
	versioned := func(endpoint *core.Endpoint) string {
		if stale(endpoint) == "да" {
			return endpoint.AgentVersion + "\n(требует обновления)"
		}
		return endpoint.AgentVersion
	}
	lines := make([][]string, 0, len(endpoints))
	for i := range endpoints {
		endpoint := &endpoints[i]
		lines = append(lines, []string{endpoint.Hostname, endpoint.Department, groupsOf(endpoint), statusOf(endpoint),
			endpoint.Username, endpoint.IP, endpoint.OS, endpoint.AgentVersion, stale(endpoint), endpoint.EnrolledAt, endpoint.LastSeen})
	}
	conditions := []string{}
	if filter.ByDepartment {
		conditions = append(conditions, "подразделение — "+filter.Department)
	}
	if filter.Search != "" {
		conditions = append(conditions, "поиск — «"+filter.Search+"»")
	}
	if filter.Group != "" {
		conditions = append(conditions, "группа — "+filter.Group)
	}
	if filter.Status != "" {
		conditions = append(conditions, "состояние — "+strings.ToLower(core.EndpointStatusTitle(filter.Status)))
	}
	return &table{name: "endpoints", header: []string{"Компьютер", "Подразделение", "Группы", "Статус", "Пользователь", "IP", "ОС", "Версия агента",
		"Устарела", "Зарегистрирован UTC", "Последняя связь UTC"}, rows: lines,
		issue: core.Issue{Series: core.SeriesList, Kind: "list.endpoints", Title: "Перечень защищаемых компьютеров", File: "Перечень компьютеров"},
		records: func(p core.Paper) core.Records {
			written := make([][]string, 0, len(endpoints))
			for i := range endpoints {
				endpoint := &endpoints[i]
				written = append(written, []string{endpoint.Hostname, placed(endpoint), core.EndpointStatusTitle(statusOf(endpoint)),
					endpoint.Username, endpoint.IP, endpoint.OS, versioned(endpoint), p.Moment(endpoint.EnrolledAt), p.Moment(endpoint.LastSeen)})
			}
			return core.Records{Title: p.Registered("ПЕРЕЧЕНЬ"), Subject: "защищаемых компьютеров", Footer: "Перечень защищаемых компьютеров",
				Lines:   []string{p.AsOf(), selection(conditions)},
				Columns: []string{"Компьютер", "Подразделение, группы", "Состояние", "Пользователь", "IP-адрес", "Операционная система", "Версия агента", "Дата регистрации", "Последняя связь"},
				Widths:  []float64{28, 36, 28, 28, 28, 30, 28, 26, 24}, Rows: written, Signer: "Специалист по ИБ"}
		}}, nil
}

// counted are the rows of a breakdown: every name of the order given (also with no incidents), then the names the
// order does not know, each with its count.
func counted(m map[string]int, order []string, title func(string) string) [][]string {
	rows, seen := [][]string{}, map[string]bool{}
	for _, key := range order {
		rows, seen[key] = append(rows, []string{title(key), strconv.Itoa(m[key])}), true
	}
	rest := make([]string, 0, len(m))
	for key := range m {
		if !seen[key] {
			rest = append(rest, key)
		}
	}
	sort.Strings(rest)
	for _, key := range rest {
		name := title(key)
		if name == "" {
			name = "—"
		}
		rows = append(rows, []string{name, strconv.Itoa(m[key])})
	}
	return rows
}

// deliveryTitle is what an agent said about a policy, as a document writes it.
func deliveryTitle(status any) string {
	switch status {
	case "failed":
		return "ошибка применения"
	case "unsupported":
		return "не поддерживается агентом"
	}
	return fmt.Sprint(status)
}

func displayedRows(shown, total int) string {
	if shown < total {
		return fmt.Sprintf("Показано строк: %d из %d.", shown, total)
	}
	return ""
}

// operationalPDF is the operational report as a document (UI-04, UI-05): «Отчёт о работе DLP-системы».
func operationalPDF(c *core.Ctx) (any, error) {
	answer, err := operational(c)
	if err != nil {
		return nil, err
	}
	report := answer.(core.M)
	days := report["days"].(int)
	since, until := report["since"].(string), report["until"].(string)
	issue := core.Issue{Series: core.SeriesReport, Kind: "report.operational", Title: fmt.Sprintf("Отчёт о работе DLP-системы за %d дн.", days),
		File: "Отчёт о работе DLP-системы", Action: "report.exported", Target: "operational.pdf",
		Details: core.M{"days": days, "since": since, "until": until, "scope": report["scope"]}}
	return core.IssueDocument(c, issue, func(p core.Paper) ([]byte, error) {
		doc := p.Open(p.Registered("ОТЧЁТ"), "о работе DLP-системы", "Отчёт о работе DLP-системы",
			[]string{fmt.Sprintf("за период с %s по %s (%s)", p.Moment(since), p.Moment(until), p.ZoneName()), p.AsOf()}, false)
		investigations := report["investigations"].(core.M)
		// No incident closed in the period: there is no average, and Fields prints «—» for the empty value.
		average := ""
		if value, closed := investigations["average_hours_to_close"].(hours); closed {
			average = strings.Replace(strconv.FormatFloat(float64(value), 'f', 1, 64), ".", ",", 1)
		}
		doc.Heading("1. Общие сведения")
		doc.Fields([][2]string{{"Подразделения", fmt.Sprint(report["scope"])},
			{"Инцидентов зарегистрировано за период", strconv.Itoa(investigations["total"].(int))},
			{"Среднее время до закрытия, ч", average},
			{"Компьютеров без связи", strconv.Itoa(report["offline_total"].(int))},
			{"Компьютеров с устаревшим агентом", strconv.Itoa(report["outdated_total"].(int))},
			{"Целевая версия агента", fmt.Sprint(report["agent_target_version"])}})
		doc.Heading("2. Инциденты по уровню критичности")
		doc.Table([]string{"Критичность", "Инцидентов"}, []float64{2, 1},
			counted(report["incidents_by_severity"].(map[string]int), []string{"critical", "high", "medium", "low"}, core.SeverityTitle))
		doc.Heading("3. Инциденты по подразделениям")
		doc.Table([]string{"Подразделение", "Инцидентов"}, []float64{2, 1}, counted(report["incidents_by_department"].(map[string]int), nil, func(name string) string { return name }))
		doc.Heading("4. Состояние расследований")
		doc.Table([]string{"Состояние", "Инцидентов"}, []float64{2, 1},
			counted(investigations["by_status"].(map[string]int), []string{"new", "assigned", "investigating", "waiting", "confirmed", "false_positive", "closed"}, core.IncidentStatusTitle))
		doc.Paragraph("Состояние расследований и компьютеров приведено на момент формирования отчёта.")
		resultRows := [][]string{}
		for _, row := range investigations["results"].([]core.M) {
			resultRows = append(resultRows, []string{fmt.Sprint(row["number"]), core.IncidentStatusTitle(row["status"].(string)),
				fmt.Sprint(row["assignee"]), p.Moment(row["closed_at"].(string)), strings.Replace(strconv.FormatFloat(float64(row["hours_to_close"].(hours)), 'f', 1, 64), ".", ",", 1)})
		}
		if len(resultRows) > 0 {
			doc.Table([]string{"Инцидент", "Решение", "Ответственный", "Дата и время", "Часов"}, []float64{1.2, 1.4, 1.5, 1.2, 0.6}, resultRows)
			if note := displayedRows(len(resultRows), investigations["results_total"].(int)); note != "" {
				doc.Paragraph(note)
			}
		}
		doc.Heading("5. События по дням")
		dayRows := [][]string{}
		for _, day := range report["events_by_day"].([]core.M) {
			dayRows = append(dayRows, []string{p.Day(day["date"].(string)), strconv.Itoa(day["events"].(int))})
		}
		doc.Table([]string{"Дата", "Событий"}, []float64{2, 1}, dayRows)
		doc.Heading("6. Ложные срабатывания по политикам")
		fpRows := [][]string{}
		for _, row := range report["false_positives"].([]core.M) {
			share := "—"
			if value, ok := row["share_percent"].(float64); ok {
				share = strings.Replace(strconv.FormatFloat(value, 'f', 1, 64), ".", ",", 1)
			}
			fpRows = append(fpRows, []string{row["policy"].(string), strconv.Itoa(row["incidents"].(int)), strconv.Itoa(row["decided"].(int)),
				strconv.Itoa(row["false_positive"].(int)), share})
		}
		doc.Table([]string{"Политика", "Инцидентов", "Решено", "Ложных", "Доля ложных, %"}, []float64{3, 1, 1, 1, 1.1}, fpRows)
		doc.Heading("7. Компьютеры без связи")
		offlineRows := [][]string{}
		for _, row := range report["offline"].([]core.M) {
			offlineRows = append(offlineRows, []string{fmt.Sprint(row["hostname"]), fmt.Sprint(row["department"]), p.Moment(fmt.Sprint(row["last_seen"]))})
		}
		doc.Table([]string{"Компьютер", "Подразделение", "Последняя связь"}, []float64{1.5, 1.5, 1.2}, offlineRows)
		if note := displayedRows(len(offlineRows), report["offline_total"].(int)); note != "" {
			doc.Paragraph(note)
		}
		doc.Heading("8. Ошибки применения политик")
		errorRows := [][]string{}
		for _, row := range report["policy_errors"].([]core.M) {
			errorRows = append(errorRows, []string{fmt.Sprint(row["hostname"]), fmt.Sprint(row["policy"]), fmt.Sprint(row["expected_version"]), deliveryTitle(row["reported_status"])})
		}
		doc.Table([]string{"Компьютер", "Политика", "Ожидаемая версия", "Ответ агента"}, []float64{1.3, 2, 0.9, 1.5}, errorRows)
		if note := displayedRows(len(errorRows), report["policy_errors_total"].(int)); note != "" {
			doc.Paragraph(note)
		}
		doc.Heading("9. Действия администраторов")
		adminRows := [][]string{}
		for _, row := range report["admin_actions"].([]core.M) {
			top := []string{}
			for _, item := range row["top_actions"].([][]any) {
				top = append(top, fmt.Sprintf("%s — %v", core.AuditTitle(fmt.Sprint(item[0])), item[1]))
			}
			adminRows = append(adminRows, []string{fmt.Sprint(row["actor"]), strconv.Itoa(row["total"].(int)), strings.Join(top, "; ")})
		}
		doc.Table([]string{"Учётная запись", "Действий", "Наиболее частые действия"}, []float64{1.1, 0.7, 3.6}, adminRows)
		doc.Heading("10. Доставка политик")
		applicationRows := [][]string{}
		for _, row := range report["policy_application"].([]core.M) {
			applicationRows = append(applicationRows, []string{fmt.Sprint(row["policy"]), strconv.Itoa(row["version"].(int)),
				strconv.Itoa(row["targeted"].(int)), strconv.Itoa(row["confirmed"].(int))})
		}
		doc.Table([]string{"Политика", "Версия", "Назначено компьютеров", "Подтверждено"}, []float64{2.5, 0.7, 1.4, 1.2}, applicationRows)
		doc.Paragraph("Доставка подтверждается по ответам агентов на связи. Для системного запрета USB подтверждение относится к настройке Windows; фактический запрет проверяется отдельно.")
		doc.Heading("11. Компьютеры с устаревшим агентом")
		outdatedRows := [][]string{}
		for _, row := range report["outdated"].([]core.M) {
			outdatedRows = append(outdatedRows, []string{fmt.Sprint(row["hostname"]), fmt.Sprint(row["department"]), fmt.Sprint(row["agent_version"])})
		}
		doc.Table([]string{"Компьютер", "Подразделение", "Версия агента"}, []float64{1.5, 1.5, 1.2}, outdatedRows)
		if note := displayedRows(len(outdatedRows), report["outdated_total"].(int)); note != "" {
			doc.Paragraph(note)
		}
		doc.Space(0.3)
		doc.Paragraph("Примечание. " + fmt.Sprint(report["note"]))
		p.Close(doc, [2]string{"Специалист по ИБ", p.Specialist}, [2]string{"Директор ЦИТ", p.Head})
		return doc.Bytes()
	})
}
