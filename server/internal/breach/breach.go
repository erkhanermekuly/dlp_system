// Package breach prepares, for an incident, the information for notifying the authorised body of a breach of the
// security of personal data (ТЗ, IN-08): what happened, when, the volume and the measures taken. The server fills
// what its records show — the kinds of personal data the agents found, how many values, files and events, the
// moments, the computer and the user, what was blocked and what the investigation did; the officer adds what only a
// person knows (the description, the consequences, the measures, the contact person) and downloads the result as PDF.
// The university checks the information and submits the notice through its established procedure.
package breach

import (
	"sort"
	"strconv"
	"strings"

	"universitydlp/internal/core"
)

func init() {
	core.RegisterModule(core.Module{Name: "breach", Routes: func(app *core.App) {
		app.Route("GET /api/v1/incidents/{incident_id}/breach-notice", core.Permission("investigate"), notice)
		app.Route("PUT /api/v1/incidents/{incident_id}/breach-notice", core.Permission("investigate"), saveNotice)
	}})
}

// Officer is what the officer writes; every field is optional.
type Officer struct {
	Organization string `json:"organization"`
	Description  string `json:"description"`
	Consequences string `json:"consequences"`
	Measures     string `json:"measures"`
	Subjects     string `json:"subjects"`
	Contact      string `json:"contact"`
}

var channelLabel = map[string]string{"usb": "съёмный носитель", "file": "файлы на компьютере", "web": "веб-сайт или облако", "email": "электронная почта",
	"print": "печать", "app": "программа или мессенджер", "discovery": "данные в покое", "agent": "агент", "screen": "снимок экрана"}

var statusLabel = map[string]string{"new": "новый", "assigned": "назначен", "investigating": "расследуется", "waiting": "ожидает", "confirmed": "подтверждён",
	"false_positive": "ложное срабатывание", "closed": "закрыт"}

var outcomeLabel = map[string]string{"blocked": "заблокировано", "audit": "зарегистрировано без блокировки", "unverified": "блокировка не подтверждена",
	"failed": "блокировка не удалась", "allowed": "разрешено", "approval_pending": "ожидает согласования"}

func number(value any) int64 {
	switch v := value.(type) {
	case float64:
		return int64(v)
	case int:
		return int64(v)
	case int64:
		return v
	}
	return 0
}

func label(id string) string {
	for _, item := range core.Catalog {
		if item.ID == id {
			return item.Name
		}
	}
	return id
}

// prepare reads the incident and its events into the information of the notice.
func prepare(c *core.Ctx) (core.M, *core.Incident, error) {
	incident, err := core.AccessibleIncident(c.Tx, c.Param("incident_id"), false)
	if err != nil {
		return nil, nil, err
	}
	// Through the links of the incident: it may hold more events than one statement may list.
	events, err := core.Events().Find(c.Tx, core.EventQuery{Incident: incident.ID, Order: core.OldestFirst})
	if err != nil {
		return nil, nil, err
	}
	devices, err := core.EventDevices(c.Tx, events)
	if err != nil {
		return nil, nil, err
	}
	kinds := map[string]int64{}
	other := map[string]int64{}
	channels, outcomes, users, computers := map[string]int{}, map[string]int{}, map[string]bool{}, map[string]bool{}
	files := map[string]bool{}
	first, last := "", ""
	for i := range events {
		event := &events[i]
		if first == "" || event.OccurredAt < first {
			first = event.OccurredAt
		}
		if event.OccurredAt > last {
			last = event.OccurredAt
		}
		channels[strings.SplitN(event.EventType, ".", 2)[0]]++
		outcomes[core.EventOutcome(event)]++
		if event.Username != "" {
			users[event.Username] = true
		}
		if device := devices[event.EndpointID]; device.Hostname != "" {
			computers[device.Hostname+" ("+device.Department+")"] = true
		}
		details := event.Details.Map()
		for _, key := range []string{"path", "filename", "file", "name"} {
			if name, _ := details[key].(string); name != "" {
				files[name] = true
				break
			}
		}
		for _, entry := range anyList(details["classifications"]) {
			found, _ := entry.(core.M)
			id, _ := found["id"].(string)
			if count := number(found["count"]); id != "" && count > 0 {
				if core.PersonalData[id] {
					kinds[id] += count
				} else {
					other[id] += count
				}
			}
		}
	}
	kindList := []core.M{}
	var values int64
	for id, count := range kinds {
		kindList = append(kindList, core.M{"id": id, "name": label(id), "count": count})
		values += count
	}
	sort.Slice(kindList, func(i, j int) bool {
		a, b := kindList[i], kindList[j]
		if a["count"] != b["count"] {
			return a["count"].(int64) > b["count"].(int64)
		}
		return field(a, "id") < field(b, "id")
	})
	otherList := []core.M{}
	for id, count := range other {
		otherList = append(otherList, core.M{"id": id, "name": label(id), "count": count})
	}
	sort.Slice(otherList, func(i, j int) bool { return field(otherList[i], "id") < field(otherList[j], "id") })
	channelList := []string{}
	for channel, count := range channels {
		name := channelLabel[channel]
		if name == "" {
			name = channel
		}
		channelList = append(channelList, name+": "+strconv.Itoa(count))
	}
	sort.Strings(channelList)
	outcomeList := []string{}
	for outcome, count := range outcomes {
		name := outcomeLabel[outcome]
		if name == "" {
			name = outcome
		}
		outcomeList = append(outcomeList, name+": "+strconv.Itoa(count))
	}
	sort.Strings(outcomeList)
	history := []core.M{}
	for _, entry := range incident.History.List() {
		if step, ok := entry.(core.M); ok {
			status, _ := step["status"].(string)
			history = append(history, core.M{"at": step["at"], "actor": step["actor"], "status": statusLabel[status], "comment": step["comment"]})
		}
	}
	var officer Officer
	saved, err := core.Get[struct {
		Fields    core.JSON `db:"fields"`
		UpdatedBy string    `db:"updated_by"`
		UpdatedAt string    `db:"updated_at"`
	}](c.Tx, "SELECT fields, updated_by, updated_at FROM breach_notices WHERE incident_id=?", incident.ID)
	if err != nil {
		return nil, nil, err
	}
	updated := core.M{}
	if saved != nil {
		_ = saved.Fields.Decode(&officer)
		updated = core.M{"by": saved.UpdatedBy, "at": saved.UpdatedAt}
	}
	if officer.Organization == "" {
		requisites, err := core.ReadRequisites(c.Tx)
		if err != nil {
			return nil, nil, err
		}
		officer.Organization = requisites.Organization
	}
	return core.M{
		"incident": core.M{"id": incident.ID, "number": incident.Number, "title": incident.Title, "severity": incident.Severity,
			"status": statusLabel[incident.Status], "created_at": incident.CreatedAt, "resolution": incident.Resolution},
		"what": core.M{"personal_data": kindList, "other_data": otherList, "channels": channelList, "users": core.Keys(users),
			"computers": core.Keys(computers)},
		"when": core.M{"first_event": first, "last_event": last, "detected": incident.CreatedAt},
		"volume": core.M{"events": len(events), "files": len(files), "personal_data_values": values,
			"note": "Число найденных значений, а не число людей: одно значение может встретиться в нескольких файлах."},
		"measures":            core.M{"outcomes": outcomeList, "history": history},
		"personal_data_found": len(kindList) > 0,
		"officer":             officer, "updated": updated,
	}, incident, nil
}

func anyList(value any) []any {
	list, _ := value.([]any)
	return list
}

func notice(c *core.Ctx) (any, error) {
	format := c.Query("format")
	if format != "" && format != "json" && format != "pdf" {
		return nil, core.Invalid("format", "Допустимые форматы: json, pdf")
	}
	out, incident, err := prepare(c)
	if err != nil {
		return nil, err
	}
	if format != "pdf" {
		return out, nil
	}
	issue := core.Issue{Series: core.SeriesNotice, Kind: "notice.breach", Title: "Сведения о нарушении безопасности персональных данных: инцидент " + incident.Number,
		File: "Сведения о нарушении " + incident.Number, Action: "incident.breach_notice_exported", Target: incident.ID, Details: core.M{"incident": incident.Number}}
	return core.IssueDocument(c, issue, func(p core.Paper) ([]byte, error) { return document(p, out) })
}

func saveNotice(c *core.Ctx) (any, error) {
	var body Officer
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	for field, value := range map[string]string{"organization": body.Organization, "description": body.Description, "consequences": body.Consequences,
		"measures": body.Measures, "subjects": body.Subjects, "contact": body.Contact} {
		v.Len(field, value, 0, 5000)
	}
	if err := v.Err(); err != nil {
		return nil, err
	}
	incident, err := core.AccessibleIncident(c.Tx, c.Param("incident_id"), true)
	if err != nil {
		return nil, err
	}
	changed, err := c.Tx.Exec("UPDATE breach_notices SET fields=?, updated_by=?, updated_at=? WHERE incident_id=?", core.ToJSON(body), c.User.Username, core.Now(), incident.ID)
	if err != nil {
		return nil, err
	}
	if changed == 0 {
		if _, err := c.Tx.Exec("INSERT INTO breach_notices (incident_id, fields, updated_by, updated_at) VALUES (?, ?, ?, ?)", incident.ID, core.ToJSON(body), c.User.Username, core.Now()); err != nil {
			return nil, err
		}
	}
	if err := c.Audit(c.User.Username, "incident.breach_notice_saved", incident.ID, nil); err != nil {
		return nil, err
	}
	out, _, err := prepare(c)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func field(m core.M, key string) string {
	value, _ := m[key].(string)
	return value
}

func section(m core.M, key string) core.M {
	inner, _ := m[key].(core.M)
	if inner == nil {
		inner = core.M{}
	}
	return inner
}

// document writes the information as an official document.
func document(p core.Paper, info core.M) ([]byte, error) {
	incident, what, when, volume, measures := section(info, "incident"), section(info, "what"), section(info, "when"), section(info, "volume"), section(info, "measures")
	officer, _ := info["officer"].(Officer)
	doc := p.Open(p.Registered("СВЕДЕНИЯ"), "о нарушении безопасности персональных данных", "Сведения о нарушении безопасности персональных данных",
		[]string{"Инцидент " + field(incident, "number")}, false)
	organization := officer.Organization
	if organization == "" {
		organization = p.Organization
	}
	doc.Fields([][2]string{{"Организация (оператор)", organization}, {"Инцидент", field(incident, "number") + " — " + field(incident, "title")},
		{"Состояние расследования", core.IncidentStatusTitle(field(incident, "status"))}, {"Контактное лицо", officer.Contact}})
	doc.Heading("1. Что произошло")
	kinds := []string{}
	for _, item := range anyMaps(what["personal_data"]) {
		kinds = append(kinds, field(item, "name")+" — "+strconv.FormatInt(number(item["count"]), 10))
	}
	if len(kinds) == 0 {
		kinds = append(kinds, "агентами не найдены (проверьте содержимое вручную)")
	}
	doc.Fields([][2]string{{"Описание", officer.Description}, {"Категории персональных данных (найдено значений)", strings.Join(kinds, "\n")},
		{"Каналы событий", strings.Join(strings0(what["channels"]), "\n")}, {"Пользователи", strings.Join(strings0(what["users"]), ", ")},
		{"Компьютеры", strings.Join(strings0(what["computers"]), ", ")}, {"Субъекты персональных данных", officer.Subjects}})
	doc.Heading("2. Когда")
	doc.Fields([][2]string{{"Первое событие", p.Moment(field(when, "first_event"))}, {"Последнее событие", p.Moment(field(when, "last_event"))},
		{"Обнаружено системой", p.Moment(field(when, "detected"))}})
	doc.Heading("3. Объём")
	doc.Fields([][2]string{{"События", strconv.Itoa(intOf(volume["events"]))}, {"Файлы", strconv.Itoa(intOf(volume["files"]))},
		{"Значения персональных данных", strconv.FormatInt(number(volume["personal_data_values"]), 10)}, {"Примечание", field(volume, "note")}})
	doc.Heading("4. Последствия и принятые меры")
	steps := []string{}
	for _, step := range anyMaps(measures["history"]) {
		line := p.Moment(field(step, "at")) + ", " + field(step, "actor") + ": " + strings.ToLower(core.IncidentStatusTitle(field(step, "status")))
		if comment := field(step, "comment"); comment != "" {
			line += " — " + comment
		}
		steps = append(steps, line)
	}
	doc.Fields([][2]string{{"Последствия", officer.Consequences}, {"Принятые меры", officer.Measures},
		{"Действия системы", strings.Join(strings0(measures["outcomes"]), "\n")}, {"Ход расследования", strings.Join(steps, "\n")},
		{"Итог расследования", field(incident, "resolution")}})
	p.Close(doc, [2]string{"Специалист по ИБ", p.Specialist}, [2]string{"Руководитель организации", ""})
	return doc.Bytes()
}

func anyMaps(value any) []core.M {
	switch v := value.(type) {
	case []core.M:
		return v
	case []any:
		out := []core.M{}
		for _, item := range v {
			if m, ok := item.(core.M); ok {
				out = append(out, m)
			}
		}
		return out
	}
	return nil
}

func strings0(value any) []string {
	switch v := value.(type) {
	case []string:
		return v
	case []any:
		out := []string{}
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func intOf(value any) int {
	switch v := value.(type) {
	case int:
		return v
	case float64:
		return int(v)
	}
	return 0
}
