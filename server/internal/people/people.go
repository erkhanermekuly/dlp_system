// Package people is the picture of one person across everything the system saw of them: how many of their actions
// matched rules and of what severity, what was refused, which incidents they are in, from which computers they work —
// and a level of risk worked out of that, so the security officer sees whom to look at first.
//
// The level is arithmetic over a period, not a judgement: every number it is made of is shown beside it. An account is
// what the events name («DOMAIN\user», «user@domain» and «user» are one); a person who works under two accounts is two
// rows. A person whose processing is restricted (DT-05) is shown only by what stays visible of them.
package people

import (
	"sort"
	"strings"
	"time"

	"universitydlp/internal/core"
)

func init() { core.RegisterModule(core.Module{Name: "people", Routes: register}) }

func register(app *core.App) {
	app.Route("GET /api/v1/people", core.Permission("read"), list)
	app.Route("GET /api/v1/people/{account}", core.Permission("read"), card)
}

// The points of the level of risk.
var matchPoints = map[string]int{"low": 1, "medium": 3, "high": 8, "critical": 15}

const (
	// matchCap is the most the matches of a period add: a rule that only registers (a point an event) must not
	// outweigh incidents by sheer volume.
	matchCap = 100
	// An incident still being dealt with, and one confirmed as a violation. A false positive and an incident closed
	// without confirmation add nothing.
	openIncidentPoints      = 10
	confirmedIncidentPoints = 30
)

// levels are the lowest scores of the levels, highest first.
var levels = []struct {
	name string
	from int
}{{"critical", 120}, {"high", 60}, {"medium", 20}, {"low", 1}}

// Level names the level of a score: «none» when nothing of the person matched a rule.
func Level(score int) string {
	for _, level := range levels {
		if score >= level.from {
			return level.name
		}
	}
	return "none"
}

// Score works the level of risk out of the matched events by severity and the incidents. It returns the score, the part
// of it the matches gave (after the cap) and the part the incidents gave.
func Score(matches map[string]int, open, confirmed int) (score, byMatches, byIncidents int) {
	for severity, count := range matches {
		byMatches += matchPoints[severity] * count
	}
	byMatches = min(byMatches, matchCap)
	byIncidents = open*openIncidentPoints + confirmed*confirmedIncidentPoints
	return byMatches + byIncidents, byMatches, byIncidents
}

// model is how the level is worked out, for the console to show beside the numbers.
func model() core.M {
	from := core.M{}
	for _, level := range levels {
		from[level.name] = level.from
	}
	return core.M{"match_points": matchPoints, "match_cap": matchCap, "incident_open": openIncidentPoints, "incident_confirmed": confirmedIncidentPoints, "level_from": from}
}

type computer struct {
	ID         string `json:"id"`
	Hostname   string `json:"hostname"`
	Department string `json:"department"`
	Events     int    `json:"events"`
}

type person struct {
	Account            string         `json:"account"`
	Score              int            `json:"score"`
	Level              string         `json:"level"`
	ScoreMatches       int            `json:"score_matches"`
	ScoreIncidents     int            `json:"score_incidents"`
	Events             int            `json:"events"`
	Matches            int            `json:"matches"`
	Blocked            int            `json:"blocked"`
	MatchesBySeverity  map[string]int `json:"matches_by_severity"`
	Incidents          int            `json:"incidents"`
	IncidentsOpen      int            `json:"incidents_open"`
	IncidentsConfirmed int            `json:"incidents_confirmed"`
	Computers          []computer     `json:"computers"`
	Departments        []string       `json:"departments"`
	LastEventAt        string         `json:"last_event_at"`
	Privileged         bool           `json:"privileged"`
	Watched            bool           `json:"watched"`
}

// period reads «days» of the request: how far back the events and incidents are looked at.
func period(c *core.Ctx) (int, string, error) {
	days, err := c.QueryInt("days", 30)
	if err != nil {
		return 0, "", err
	}
	if days < 1 || days > 365 {
		return 0, "", core.Invalid("days", "Период — от 1 до 365 дней")
	}
	return days, core.Stamp(time.Now().Add(-time.Duration(days) * 24 * time.Hour)), nil
}

type incidentCount struct {
	Username string `db:"username"`
	Status   string `db:"status"`
	Count    int    `db:"n"`
}

// incidentsInView is the condition on the incidents a period concerns: those opened in it, and those still being dealt
// with whenever they were opened.
const incidentsInView = "i.username<>'' AND (i.created_at>=? OR i.status NOT IN ('closed','false_positive'))"

func isOpen(status string) bool {
	return status != "closed" && status != "false_positive" && status != "confirmed"
}

// gather builds the people of a period; account, when given, restricts to one of them (in the form of AccountName).
func gather(t *core.Tx, since, account string) ([]person, error) {
	q := core.EventQuery{OccurredFrom: since, Username: account}
	if err := core.HideRestricted(t, &q); err != nil {
		return nil, err
	}
	activity, err := core.Events().People(t, q)
	if err != nil {
		return nil, err
	}
	people := map[string]*person{}
	of := func(name string) *person {
		found := people[name]
		if found == nil {
			found = &person{Account: name, MatchesBySeverity: map[string]int{}, Computers: []computer{}, Departments: []string{}}
			people[name] = found
		}
		return found
	}
	computerIDs := map[string]bool{}
	for _, seen := range activity {
		one := of(seen.Account)
		one.Events, one.Matches, one.Blocked, one.LastEventAt = seen.Events, seen.Matched, seen.Blocked, seen.Last
		for severity, count := range seen.BySeverity {
			one.MatchesBySeverity[severity] = count
		}
		for id, count := range seen.Computers {
			one.Computers = append(one.Computers, computer{ID: id, Events: count})
			computerIDs[id] = true
		}
	}

	where, args := "WHERE "+incidentsInView, []any{since}
	if account != "" {
		where += " AND i.username=?"
		args = append(args, account)
	}
	restricted, restrictedArgs, err := core.RestrictedIncidents(t, "i")
	if err != nil {
		return nil, err
	}
	counts, err := core.Select[incidentCount](t, "SELECT i.username AS username, i.status AS status, count(*) AS n FROM incidents i "+where+restricted+
		" GROUP BY i.username, i.status", append(args, restrictedArgs...)...)
	if err != nil {
		return nil, err
	}
	for _, row := range counts {
		name := core.AccountName(row.Username)
		if name == "" {
			continue
		}
		one := of(name)
		one.Incidents += row.Count
		switch {
		case row.Status == "confirmed":
			one.IncidentsConfirmed += row.Count
		case isOpen(row.Status):
			one.IncidentsOpen += row.Count
		}
	}

	type device struct {
		ID         string `db:"id"`
		Hostname   string `db:"hostname"`
		Department string `db:"department"`
	}
	devices := map[string]device{}
	ids := core.Keys(computerIDs)
	for start := 0; start < len(ids); start += 500 {
		chunk, values := core.In(ids[start:min(start+500, len(ids))])
		rows, err := core.Select[device](t, "SELECT id, hostname, department FROM endpoints WHERE id IN ("+chunk+")", values...)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			devices[row.ID] = row
		}
	}
	privileged, err := core.PrivilegedAccounts(t)
	if err != nil {
		return nil, err
	}
	watchedNames, err := core.Column[string](t, "SELECT username FROM watch_orders WHERE status='active' AND expires_at>?", core.Now())
	if err != nil {
		return nil, err
	}
	watched := map[string]bool{}
	for _, name := range watchedNames {
		watched[core.AccountName(name)] = true
	}

	out := make([]person, 0, len(people))
	for _, one := range people {
		departments := map[string]bool{}
		for i := range one.Computers {
			known := devices[one.Computers[i].ID]
			one.Computers[i].Hostname, one.Computers[i].Department = known.Hostname, known.Department
			if known.Department != "" {
				departments[known.Department] = true
			}
		}
		sort.Slice(one.Computers, func(i, j int) bool {
			if one.Computers[i].Events != one.Computers[j].Events {
				return one.Computers[i].Events > one.Computers[j].Events
			}
			return one.Computers[i].Hostname < one.Computers[j].Hostname
		})
		one.Departments = core.Keys(departments)
		sort.Strings(one.Departments)
		one.Score, one.ScoreMatches, one.ScoreIncidents = Score(one.MatchesBySeverity, one.IncidentsOpen, one.IncidentsConfirmed)
		one.Level = Level(one.Score)
		one.Privileged, one.Watched = privileged[one.Account], watched[one.Account]
		out = append(out, *one)
	}
	// The riskiest first; among equals the one seen last, then by name: the order never jumps between two requests.
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		if out[i].LastEventAt != out[j].LastEventAt {
			return out[i].LastEventAt > out[j].LastEventAt
		}
		return out[i].Account < out[j].Account
	})
	return out, nil
}

func list(c *core.Ctx) (any, error) {
	days, since, err := period(c)
	if err != nil {
		return nil, err
	}
	offset, err := c.QueryInt("offset", 0)
	if err != nil {
		return nil, err
	}
	limit, err := c.QueryInt("limit", 50)
	if err != nil {
		return nil, err
	}
	level := c.Query("level")
	if level != "" && level != "none" && matchLevel(level) < 0 {
		return nil, core.Invalid("level", "Уровень риска: critical, high, medium, low или none")
	}
	everyone, err := gather(c.Tx, since, "")
	if err != nil {
		return nil, err
	}
	text := strings.ToLower(strings.TrimSpace(core.Truncate(c.Query("q"), 200)))
	department := c.Query("department")
	counts := core.M{"all": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "none": 0}
	shown := []person{}
	for _, one := range everyone {
		if text != "" && !strings.Contains(one.Account, text) && !namesComputer(one, text) {
			continue
		}
		if department != "" && !contains(one.Departments, department) {
			continue
		}
		counts["all"] = counts["all"].(int) + 1
		counts[one.Level] = counts[one.Level].(int) + 1
		if level == "" || one.Level == level {
			shown = append(shown, one)
		}
	}
	total := len(shown)
	offset, limit = min(max(offset, 0), total), min(max(limit, 1), 500)
	return core.M{"items": shown[offset:min(offset+limit, total)], "total": total, "counts": counts, "offset": offset, "limit": limit, "days": days, "model": model()}, nil
}

func matchLevel(name string) int {
	for i, level := range levels {
		if level.name == name {
			return i
		}
	}
	return -1
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

// namesComputer tells whether the text is a part of the name of a computer the person works at.
func namesComputer(one person, text string) bool {
	for _, device := range one.Computers {
		if strings.Contains(strings.ToLower(device.Hostname), text) {
			return true
		}
	}
	return false
}

type incidentRow struct {
	ID        string `db:"id" json:"id"`
	Number    string `db:"number" json:"number"`
	Title     string `db:"title" json:"title"`
	Severity  string `db:"severity" json:"severity"`
	Status    string `db:"status" json:"status"`
	CreatedAt string `db:"created_at" json:"created_at"`
	Hostname  string `db:"hostname" json:"hostname"`
}

type policyName struct {
	ID   string `db:"id"`
	Name string `db:"name"`
}

// card is one person: the row of the list and what it is made of — the channels, the days, the rules, the incidents
// and the latest events that matched a rule.
func card(c *core.Ctx) (any, error) {
	days, since, err := period(c)
	if err != nil {
		return nil, err
	}
	account := core.AccountName(c.Param("account"))
	if account == "" {
		return nil, core.NotFound()
	}
	found, err := gather(c.Tx, since, account)
	if err != nil {
		return nil, err
	}
	if len(found) == 0 {
		return nil, core.NotFound()
	}
	one := found[0]
	t := c.Tx
	q := core.EventQuery{OccurredFrom: since, Username: account}
	if err := core.HideRestricted(t, &q); err != nil {
		return nil, err
	}
	matched := q
	matched.Matched = true

	// By channel: the part of the event type before the dot.
	channels := map[string]*struct{ events, matches int }{}
	fold := func(query core.EventQuery, add func(entry *struct{ events, matches int }, count int)) error {
		byType, err := core.Events().CountBy(t, query, core.ByType)
		if err != nil {
			return err
		}
		for kind, count := range byType {
			channel, _, _ := strings.Cut(kind, ".")
			if channels[channel] == nil {
				channels[channel] = &struct{ events, matches int }{}
			}
			add(channels[channel], count)
		}
		return nil
	}
	if err := fold(q, func(entry *struct{ events, matches int }, count int) { entry.events += count }); err != nil {
		return nil, err
	}
	if err := fold(matched, func(entry *struct{ events, matches int }, count int) { entry.matches += count }); err != nil {
		return nil, err
	}
	byChannel := []core.M{}
	for channel, entry := range channels {
		byChannel = append(byChannel, core.M{"channel": channel, "events": entry.events, "matches": entry.matches})
	}
	sort.Slice(byChannel, func(i, j int) bool {
		if byChannel[i]["matches"].(int) != byChannel[j]["matches"].(int) {
			return byChannel[i]["matches"].(int) > byChannel[j]["matches"].(int)
		}
		if byChannel[i]["events"].(int) != byChannel[j]["events"].(int) {
			return byChannel[i]["events"].(int) > byChannel[j]["events"].(int)
		}
		return byChannel[i]["channel"].(string) < byChannel[j]["channel"].(string)
	})

	// By day: every day of the period, the quiet ones too, so the bars stand on a scale of time.
	eventsByDay, err := core.Events().CountBy(t, q, core.ByDay)
	if err != nil {
		return nil, err
	}
	matchesByDay, err := core.Events().CountBy(t, matched, core.ByDay)
	if err != nil {
		return nil, err
	}
	trend := []core.M{}
	today := time.Now().UTC()
	for back := days - 1; back >= 0; back-- {
		date := today.AddDate(0, 0, -back).Format("2006-01-02")
		trend = append(trend, core.M{"date": date, "events": eventsByDay[date], "matches": matchesByDay[date]})
	}

	// The rules that matched most.
	byPolicy, err := core.Events().CountBy(t, q, core.ByPolicy)
	if err != nil {
		return nil, err
	}
	policyIDs := make([]string, 0, len(byPolicy))
	for id := range byPolicy {
		policyIDs = append(policyIDs, id)
	}
	sort.Slice(policyIDs, func(i, j int) bool {
		if byPolicy[policyIDs[i]] != byPolicy[policyIDs[j]] {
			return byPolicy[policyIDs[i]] > byPolicy[policyIDs[j]]
		}
		return policyIDs[i] < policyIDs[j]
	})
	policyIDs = policyIDs[:min(len(policyIDs), 8)]
	names := map[string]string{}
	if len(policyIDs) > 0 {
		in, values := core.In(policyIDs)
		rows, err := core.Select[policyName](t, "SELECT id, name FROM policies WHERE id IN ("+in+")", values...)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			names[row.ID] = row.Name
		}
	}
	policies := []core.M{}
	for _, id := range policyIDs {
		policies = append(policies, core.M{"id": id, "name": names[id], "matches": byPolicy[id]})
	}

	restricted, restrictedArgs, err := core.RestrictedIncidents(t, "i")
	if err != nil {
		return nil, err
	}
	incidents, err := core.Select[incidentRow](t, "SELECT i.id AS id, i.number AS number, i.title AS title, i.severity AS severity, i.status AS status, i.created_at AS created_at, x.hostname AS hostname"+
		" FROM incidents i JOIN endpoints x ON i.endpoint_id = x.id WHERE "+incidentsInView+" AND i.username=?"+restricted+" ORDER BY i.created_at DESC, i.id DESC LIMIT 20",
		append([]any{since, account}, restrictedArgs...)...)
	if err != nil {
		return nil, err
	}

	latest := matched
	latest.Limit = 20
	recent, err := core.Events().Find(t, latest)
	if err != nil {
		return nil, err
	}
	devices, err := core.EventDevices(t, recent)
	if err != nil {
		return nil, err
	}
	events := []core.M{}
	for i := range recent {
		device := devices[recent[i].EndpointID]
		events = append(events, core.EventJSON(&recent[i], device.Hostname, device.Department))
	}

	hidden, err := core.RestrictedAccounts(t)
	if err != nil {
		return nil, err
	}
	return core.M{"person": one, "days": days, "model": model(), "channels": byChannel, "trend": trend, "policies": policies,
		"incidents": incidents, "events": events, "restricted": contains(hidden, account)}, nil
}
