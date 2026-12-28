// Package registry serves the directories of the console: departments, device groups, the registration
// lifecycle and the history of a device, the inventory of removable devices, agent versions and the role catalogue.
package registry

import (
	"database/sql"
	"net/http"
	"sort"
	"strings"

	"universitydlp/internal/core"
)

func init() {
	core.RegisterModule(core.Module{Name: "registry", Routes: register})
}

func register(app *core.App) {
	app.Route("GET /api/v1/departments", core.Permission("read"), departments)
	app.Route("POST /api/v1/departments", core.Permission("devices"), createDepartment)
	app.Route("GET /api/v1/endpoint-groups", core.Permission("read"), groups)
	app.Route("POST /api/v1/endpoint-groups", core.Permission("devices"), createGroup)
	app.Route("PUT /api/v1/endpoints/{endpoint_id}/groups", core.Permission("devices"), setEndpointGroups)
	app.Route("POST /api/v1/endpoints/{endpoint_id}/unregister", core.Permission("devices"), unregister)
	app.Route("GET /api/v1/endpoints/{endpoint_id}/history", core.Permission("read"), history)
	app.Route("GET /api/v1/device-inventory", core.Permission("read"), inventory)
	app.Route("GET /api/v1/agent-versions", core.Permission("read"), agentVersions)
	app.Route("PUT /api/v1/agent-versions/target", core.Permission("updates"), setTargetVersion)
	app.Route("GET /api/v1/roles", core.Permission("users"), roles)
}

// counts runs "SELECT key, count(*) ... GROUP BY key" and returns the result as a map.
func counts(t *core.Tx, query string, args ...any) (map[string]int, error) {
	rows, err := t.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var key sql.NullString
		var count int
		if err := rows.Scan(&key, &count); err != nil {
			return nil, err
		}
		out[key.String] = count
	}
	return out, rows.Err()
}

func departments(c *core.Ctx) (any, error) {
	devices, err := counts(c.Tx, "SELECT department, count(*) FROM endpoints WHERE "+core.Computers+" GROUP BY department")
	if err != nil {
		return nil, err
	}
	people, err := counts(c.Tx, "SELECT department, count(*) FROM users GROUP BY department")
	if err != nil {
		return nil, err
	}
	rows, err := core.Select[core.Department](c.Tx, "SELECT * FROM departments ORDER BY name")
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for _, row := range rows {
		out = append(out, core.M{"id": row.ID, "name": row.Name, "endpoints": devices[row.Name], "users": people[row.Name]})
	}
	return out, nil
}

type nameInput struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// bindName reads the body of the two "create a directory entry" routes; the name comes back trimmed.
func bindName(c *core.Ctx) (*nameInput, error) {
	var body nameInput
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Len("name", body.Name, 1, 200)
	v.Len("description", body.Description, 0, 2000)
	body.Name = strings.TrimSpace(body.Name)
	return &body, v.Err()
}

func createDepartment(c *core.Ctx) (any, error) {
	body, err := bindName(c)
	if err != nil {
		return nil, err
	}
	if body.Name == "" {
		return nil, core.Fail(http.StatusUnprocessableEntity, "Укажите название подразделения")
	}
	known, err := core.Scalar[string](c.Tx, "SELECT id FROM departments WHERE name=?", body.Name)
	if err != nil {
		return nil, err
	}
	if known != "" {
		return nil, core.Fail(http.StatusConflict, "Подразделение уже существует")
	}
	id, err := core.EnsureDepartment(c.Tx, body.Name)
	if err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "department.created", body.Name, nil); err != nil {
		return nil, err
	}
	return core.Created(core.M{"id": id, "name": body.Name}), nil
}

func groups(c *core.Ctx) (any, error) {
	members, err := counts(c.Tx, "SELECT group_id, count(*) FROM endpoint_group_members GROUP BY group_id")
	if err != nil {
		return nil, err
	}
	rows, err := core.Select[core.EndpointGroup](c.Tx, "SELECT * FROM endpoint_groups ORDER BY name")
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for _, row := range rows {
		out = append(out, core.M{"id": row.ID, "name": row.Name, "description": row.Description, "endpoints": members[row.ID]})
	}
	return out, nil
}

func createGroup(c *core.Ctx) (any, error) {
	body, err := bindName(c)
	if err != nil {
		return nil, err
	}
	if body.Name == "" {
		return nil, core.Fail(http.StatusUnprocessableEntity, "Укажите название группы")
	}
	known, err := core.Scalar[string](c.Tx, "SELECT id FROM endpoint_groups WHERE name=?", body.Name)
	if err != nil {
		return nil, err
	}
	if known != "" {
		return nil, core.Fail(http.StatusConflict, "Группа уже существует")
	}
	id, err := core.EnsureGroup(c.Tx, body.Name)
	if err != nil {
		return nil, err
	}
	if _, err := c.Tx.Exec("UPDATE endpoint_groups SET description=? WHERE id=?", body.Description, id); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "group.created", body.Name, nil); err != nil {
		return nil, err
	}
	return core.Created(core.M{"id": id, "name": body.Name}), nil
}

func sorted(items []string) []string {
	out := append([]string{}, items...)
	sort.Strings(out)
	return out
}

func setEndpointGroups(c *core.Ctx) (any, error) {
	var body struct {
		Groups []string `json:"groups"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.That(len(body.Groups) >= 1, "groups", "Поле обязательно")
	v.Max("groups", len(body.Groups), 20)
	if err := v.Err(); err != nil {
		return nil, err
	}
	endpoint, err := core.EndpointByID(c.Tx, c.Param("endpoint_id"))
	if err != nil {
		return nil, err
	}
	if endpoint == nil {
		return nil, core.NotFound()
	}
	before := sorted(endpoint.GroupNames())
	names, err := core.SetGroups(c.Tx, endpoint, body.Groups)
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		// Names of spaces only: the error answer rolls the emptied memberships back.
		return nil, core.Fail(http.StatusUnprocessableEntity, "Укажите хотя бы одну группу")
	}
	if err := c.Audit(c.User.Username, "agent.groups_changed", endpoint.ID, core.M{"before": before, "after": names}); err != nil {
		return nil, err
	}
	return core.M{"groups": sorted(names), "primary": endpoint.Group, "note": "Политики, назначенные группам, применяются с очередным опросом агента."}, nil
}

// unregister revokes the registration itself: the stored agent credential is destroyed and the computer must enroll again.
// The agent keeps running there; an order to remove it stays in force and still reaches it (core.CurrentAgent).
func unregister(c *core.Ctx) (any, error) {
	var body struct {
		Reason string `json:"reason"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Len("reason", body.Reason, 5, 1000)
	if err := v.Err(); err != nil {
		return nil, err
	}
	endpoint, err := core.EndpointByID(c.Tx, c.Param("endpoint_id"))
	if err != nil {
		return nil, err
	}
	if endpoint == nil {
		return nil, core.NotFound()
	}
	if !endpoint.Registered {
		return nil, core.Fail(http.StatusConflict, "Регистрация уже отозвана")
	}
	updated, err := c.Tx.Exec("UPDATE endpoints SET registered=?, token_hash=?, revoked_agent_contact_key=? WHERE id=? AND registered=?",
		false, core.Digest(core.Token(48)), core.RevokedAgentContactKey(endpoint.TokenHash), endpoint.ID, true)
	if err != nil {
		return nil, err
	}
	if updated == 0 {
		return nil, core.Fail(http.StatusConflict, "Регистрация уже отозвана")
	}
	if err := c.Audit(c.User.Username, "agent.unregistered", endpoint.ID, core.M{"hostname": endpoint.Hostname, "reason": body.Reason}); err != nil {
		return nil, err
	}
	return core.M{"ok": true, "status": "unregistered", "note": "Запись сохранена для истории. Для возврата компьютера выпустите новый токен регистрации."}, nil
}

// Audit actions that change the state of a device, as the history names them.
var lifecycleLabels = map[string]string{
	"agent.enrolled":            "Зарегистрирован",
	"agent.revoked":             "Отключён администратором",
	"agent.enabled":             "Включён администратором",
	"agent.unregistered":        "Регистрация отозвана",
	"agent.groups_changed":      "Изменены группы",
	"agent.uninstall_allowed":   "Отправлена команда удаления агента",
	"agent.uninstall_cancelled": "Отменена команда удаления агента",
	"agent.uninstall_claimed":   "Агент принял команду удаления",
}

// Steps of an "agent is silent" alert of the operational monitor, as the history names them.
var connectionLabels = map[string]string{
	"opened":            "Нет связи с агентом",
	"reopened":          "Связь снова потеряна",
	"condition_cleared": "Связь восстановлена",
}

// history is the page of one device: what administrators and the monitor did to it, and its latest events.
func history(c *core.Ctx) (any, error) {
	t := c.Tx
	endpoint, err := core.EndpointByID(t, c.Param("endpoint_id"))
	if err != nil {
		return nil, err
	}
	if endpoint == nil {
		return nil, core.NotFound()
	}
	actions := make([]string, 0, len(lifecycleLabels))
	for action := range lifecycleLabels {
		actions = append(actions, action)
	}
	list, args := core.In(actions)
	records, err := core.Select[core.Audit](t, "SELECT * FROM audit_log WHERE target=? AND action IN ("+list+") ORDER BY created_at DESC LIMIT 200", append([]any{endpoint.ID}, args...)...)
	if err != nil {
		return nil, err
	}
	changes := []core.M{}
	for _, record := range records {
		details := core.M{}
		for key, value := range record.Details.Map() {
			if key == "reason" || key == "before" || key == "after" {
				details[key] = value
			}
		}
		changes = append(changes, core.M{"at": record.CreatedAt, "change": lifecycleLabels[record.Action], "actor": record.Actor, "details": details})
	}
	alerts, err := core.Column[core.JSON](t, "SELECT history FROM operational_alerts WHERE endpoint_id=? AND kind=?", endpoint.ID, "agent_offline")
	if err != nil {
		return nil, err
	}
	for _, alert := range alerts {
		steps := alert.List()
		for _, step := range steps[max(0, len(steps)-100):] {
			entry, _ := step.(core.M)
			action, _ := entry["action"].(string)
			label, known := connectionLabels[action]
			if !known {
				continue
			}
			actor, present := entry["actor"]
			if !present {
				actor = "monitor"
			}
			changes = append(changes, core.M{"at": entry["at"], "change": label, "actor": actor, "details": core.M{}})
		}
	}
	moment := func(row core.M) string {
		at, _ := row["at"].(string)
		return at
	}
	sort.SliceStable(changes, func(i, j int) bool { return moment(changes[i]) > moment(changes[j]) })
	if len(changes) > 200 {
		changes = changes[:200]
	}
	ofComputer := core.EventQuery{ByEndpoint: true, Endpoints: []string{endpoint.ID}}
	recent, err := core.Events().Find(t, core.EventQuery{ByEndpoint: true, Endpoints: []string{endpoint.ID}, Limit: 50})
	if err != nil {
		return nil, err
	}
	events := []core.M{}
	for i := range recent {
		events = append(events, core.EventJSON(&recent[i], endpoint.Hostname, endpoint.Department))
	}
	total, err := core.Events().Count(t, ofComputer)
	if err != nil {
		return nil, err
	}
	return core.M{"status_changes": changes, "events": events, "events_total": total}, nil
}

type inventoryRow struct {
	core.DeviceInventory
	Hostname   string `db:"hostname"`
	Department string `db:"department"`
}

func inventory(c *core.Ctx) (any, error) {
	query, args := "SELECT d.*, x.hostname AS hostname, x.department AS department FROM device_inventory d JOIN endpoints x ON d.endpoint_id = x.id WHERE 1=1", []any{}
	if q := core.Truncate(c.Query("q"), 200); q != "" {
		query += " AND (" + core.Like("d.serial", q, &args) + " OR " + core.Like("d.model", q, &args) + " OR " + core.Like("x.hostname", q, &args) + ")"
	}
	if endpoint := c.Query("endpoint_id"); endpoint != "" {
		query += " AND d.endpoint_id=?"
		args = append(args, endpoint)
	}
	if trusted := c.Query("trusted"); trusted == "true" || trusted == "false" {
		query += " AND d.trusted=?"
		args = append(args, trusted == "true")
	}
	rows, err := core.Select[inventoryRow](c.Tx, query+" ORDER BY d.last_seen DESC LIMIT 500", args...)
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for _, row := range rows {
		out = append(out, core.M{
			"id": row.ID, "endpoint_id": row.EndpointID, "serial": row.Serial, "model": row.Model, "vendor": row.Vendor,
			"pnp_device_id": row.PnpDeviceID, "device_type": row.DeviceType, "first_seen": row.FirstSeen, "last_seen": row.LastSeen,
			"connections": row.Connections, "trusted": row.Trusted, "hostname": row.Hostname, "department": row.Department,
		})
	}
	return out, nil
}
