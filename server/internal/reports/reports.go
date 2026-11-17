// Package reports serves the operational report and its CSV downloads. A role limited to a department
// (a department head) only ever receives rows of that department.
package reports

import (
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
	app.Route("GET /api/v1/reports/incidents.csv", core.Permission("export"), incidentsCSV)
	app.Route("GET /api/v1/reports/endpoints.csv", core.Permission("export"), endpointsCSV)
}

// scopedEndpoints returns the devices the user may see and the department limit that was applied.
func scopedEndpoints(c *core.Ctx) (endpoints []core.Endpoint, department string, limited bool, err error) {
	if department, limited, err = core.DepartmentScope(c.Tx, c.User); err != nil {
		return nil, "", false, err
	}
	if limited {
		endpoints, err = core.LoadEndpoints(c.Tx, "WHERE department=?", department)
	} else {
		endpoints, err = core.LoadEndpoints(c.Tx, "")
	}
	return endpoints, department, limited, err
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
	return tenth(float64(to.Sub(from).Microseconds()) / 1e6 / 3600), nil
}

// truthy tells whether a value reported by an agent counts as given: null, false, 0 and empty text, lists and objects do not.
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

const incidentColumns = "i.id, i.number, i.title, i.endpoint_id, i.policy_id, i.severity, i.status, i.assignee, i.created_at, i.updated_at, i.resolution, i.event_ids, i.history, x.hostname AS hostname, x.department AS department"

func operational(c *core.Ctx) (any, error) {
	days, err := c.QueryInt("days", 30)
	if err != nil {
		return nil, err
	}
	days = min(max(days, 1), 365)
	t := c.Tx
	clock := time.Now().UTC()
	cutoff := core.Stamp(clock.AddDate(0, 0, -days))
	canAudit, err := core.Can(t, c.User, "audit")
	if err != nil {
		return nil, err
	}
	endpoints, department, limited, err := scopedEndpoints(c)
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
	silent := map[string]bool{}
	offline, outdated := []core.M{}, []core.M{}
	for i := range endpoints {
		endpoint := &endpoints[i]
		status := core.EndpointStatus(endpoint, offlineSeconds)
		silent[endpoint.ID] = status == "offline" || status == "agent_stopped"
		if silent[endpoint.ID] {
			offline = append(offline, core.M{"hostname": endpoint.Hostname, "department": endpoint.Department, "last_seen": endpoint.LastSeen})
		}
		if endpoint.Registered && core.CompareVersions(endpoint.AgentVersion, target) < 0 {
			outdated = append(outdated, core.M{"hostname": endpoint.Hostname, "department": endpoint.Department, "agent_version": endpoint.AgentVersion})
		}
	}

	// Policy delivery: what the server published against what each reachable agent confirmed.
	// A role limited to a department does not see which rules exist, exactly as in the summary.
	application, failures := []core.M{}, []core.M{}
	if !limited {
		published, err := core.ActivePolicies(t, false)
		if err != nil {
			return nil, err
		}
		for i := range published {
			policy := &published[i]
			targeted, confirmed := 0, 0
			for j := range endpoints {
				endpoint := &endpoints[j]
				if !endpoint.Enabled || !endpoint.Registered || !core.Assigned(&policy.Config, endpoint) {
					continue
				}
				targeted++
				receipt, _ := endpoint.PolicyState.Map()[policy.ID].(core.M)
				version, numeric := receipt["version"].(float64)
				if numeric && version == float64(policy.Version) && receipt["status"] != "failed" && receipt["status"] != "unsupported" {
					confirmed++
				} else if !silent[endpoint.ID] {
					status := receipt["status"]
					if !truthy(status) {
						status = "нет подтверждения"
					}
					failures = append(failures, core.M{"hostname": endpoint.Hostname, "department": endpoint.Department, "policy": policy.Name,
						"expected_version": policy.Version, "reported_version": receipt["version"], "reported_status": status})
				}
			}
			application = append(application, core.M{"policy": policy.Name, "version": policy.Version, "mode": policy.Config.Mode, "targeted": targeted, "confirmed": confirmed})
		}
	}

	// Investigation outcomes come from the action log of the incidents.
	where, args := "WHERE i.created_at>=?", []any{cutoff}
	if limited {
		where += " AND x.department=?"
		args = append(args, department)
	}
	incidents, err := core.Select[incidentRow](t, "SELECT "+incidentColumns+" FROM incidents i JOIN endpoints x ON i.endpoint_id = x.id "+where, args...)
	if err != nil {
		return nil, err
	}
	closing := map[string]*core.IncidentAction{}
	for start := 0; start < len(incidents); start += 500 {
		ids := []string{}
		for _, incident := range incidents[start:min(start+500, len(incidents))] {
			ids = append(ids, incident.ID)
		}
		list, values := core.In(ids)
		actions, err := core.Select[core.IncidentAction](t, "SELECT * FROM incident_actions WHERE incident_id IN ("+list+") AND status IN ('closed','false_positive','confirmed') ORDER BY at", values...)
		if err != nil {
			return nil, err
		}
		for j := range actions {
			closing[actions[j].IncidentID] = &actions[j] // the last decisive action wins
		}
	}
	type outcome struct {
		incident *incidentRow
		action   *core.IncidentAction
		hours    float64
	}
	byStatus := map[string]int{}
	finished := []outcome{}
	sum := 0.0
	for i := range incidents {
		incident := &incidents[i]
		byStatus[incident.Status]++
		action := closing[incident.ID]
		if action == nil || (incident.Status != "closed" && incident.Status != "false_positive") {
			continue
		}
		hours, err := hoursBetween(incident.CreatedAt, action.At)
		if err != nil {
			return nil, err
		}
		sum += hours
		finished = append(finished, outcome{incident, action, hours})
	}
	var average any
	if len(finished) > 0 {
		average = hours(tenth(sum / float64(len(finished))))
	}
	sort.SliceStable(finished, func(i, j int) bool { return finished[i].action.At > finished[j].action.At })
	results := []core.M{}
	for _, item := range finished[:min(len(finished), 100)] {
		results = append(results, core.M{"number": item.incident.Number, "title": item.incident.Title, "severity": item.incident.Severity,
			"status": item.incident.Status, "department": item.incident.Department, "assignee": item.incident.Assignee,
			"resolution": item.incident.Resolution, "closed_at": item.action.At, "hours_to_close": hours(item.hours)})
	}

	admin := []core.M{}
	if canAudit {
		if admin, err = adminActions(t, cutoff); err != nil {
			return nil, err
		}
	}
	scope := "Все подразделения"
	if limited && department != "" {
		scope = department
	}
	return core.M{
		"days":                 days,
		"generated_at":         core.Stamp(clock),
		"scope":                scope,
		"agent_target_version": target,
		"offline":              offline[:min(len(offline), 500)],
		"outdated":             outdated[:min(len(outdated), 500)],
		"policy_application":   application,
		"policy_errors":        failures[:min(len(failures), 500)],
		"investigations":       core.M{"total": len(incidents), "by_status": byStatus, "average_hours_to_close": average, "results": results},
		"admin_actions":        admin,
		"note":                 "Подтверждение политики агентом означает доставку конфигурации, а не доказанное предотвращение действия.",
	}, nil
}

// adminActions counts what people (not the platform itself or the agents) did since the cutoff:
// per person the total and the five most frequent actions.
func adminActions(t *core.Tx, cutoff string) ([]core.M, error) {
	list, args := core.In(core.ServiceActors)
	rows, err := t.Query("SELECT actor, action, count(*) FROM audit_log WHERE created_at>=? AND actor NOT IN ("+list+") AND actor NOT LIKE 'agent:%' GROUP BY actor, action",
		append([]any{cutoff}, args...)...)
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

func incidentsCSV(c *core.Ctx) (any, error) {
	t := c.Tx
	department, limited, err := core.DepartmentScope(t, c.User)
	if err != nil {
		return nil, err
	}
	where, args := "WHERE 1=1", []any{}
	add := func(condition, value string) {
		where += " AND " + condition
		args = append(args, value)
	}
	if limited {
		add("x.department=?", department)
	}
	if severity := c.Query("severity"); severity != "" {
		add("i.severity=?", severity)
	}
	if status := c.Query("status"); status != "" {
		add("i.status=?", status)
	}
	rows, err := core.Select[incidentRow](t, "SELECT "+incidentColumns+" FROM incidents i JOIN endpoints x ON i.endpoint_id = x.id "+where+" ORDER BY i.created_at DESC LIMIT 10000", args...)
	if err != nil {
		return nil, err
	}
	policies, err := core.Select[core.Policy](t, "SELECT id, name FROM policies")
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, policy := range policies {
		names[policy.ID] = policy.Name
	}
	if err := c.Audit(c.User.Username, "report.exported", "incidents.csv", core.M{"rows": len(rows)}); err != nil {
		return nil, err
	}
	lines := make([][]string, 0, len(rows))
	for _, row := range rows {
		policy, known := names[row.PolicyID]
		if !known {
			policy = row.Title
		}
		lines = append(lines, []string{row.Number, row.CreatedAt, row.Hostname, row.Department, policy, row.Severity, row.Status,
			row.Assignee, row.Resolution, strconv.Itoa(len(row.EventIDs.List())), row.UpdatedAt})
	}
	return core.CSV("incidents.csv", []string{"Номер", "Создан UTC", "Компьютер", "Подразделение", "Политика", "Критичность", "Статус",
		"Ответственный", "Итог расследования", "Событий", "Обновлён UTC"}, lines), nil
}

func endpointsCSV(c *core.Ctx) (any, error) {
	endpoints, _, _, err := scopedEndpoints(c)
	if err != nil {
		return nil, err
	}
	offlineSeconds, err := core.OfflineSeconds(c.Tx)
	if err != nil {
		return nil, err
	}
	target, err := core.TargetVersion(c.Tx)
	if err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "report.exported", "endpoints.csv", core.M{"rows": len(endpoints)}); err != nil {
		return nil, err
	}
	sort.SliceStable(endpoints, func(i, j int) bool { return endpoints[i].Hostname < endpoints[j].Hostname })
	lines := make([][]string, 0, len(endpoints))
	for i := range endpoints {
		endpoint := &endpoints[i]
		groups := append([]string{}, endpoint.GroupNames()...)
		sort.Strings(groups)
		stale := "нет"
		if core.CompareVersions(endpoint.AgentVersion, target) < 0 {
			stale = "да"
		}
		lines = append(lines, []string{endpoint.Hostname, endpoint.Department, strings.Join(groups, "; "), core.EndpointStatus(endpoint, offlineSeconds),
			endpoint.Username, endpoint.IP, endpoint.OS, endpoint.AgentVersion, stale, endpoint.EnrolledAt, endpoint.LastSeen})
	}
	return core.CSV("endpoints.csv", []string{"Компьютер", "Подразделение", "Группы", "Статус", "Пользователь", "IP", "ОС", "Версия агента",
		"Устарела", "Зарегистрирован UTC", "Последняя связь UTC"}, lines), nil
}
