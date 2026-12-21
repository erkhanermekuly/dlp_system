// Package operations keeps the installation itself under watch: the operational monitor and its alerts,
// reports of the backup service, the readiness snapshot, and the change of a user's access rights.
package operations

import (
	"net/http"
	"regexp"
	"strings"

	"universitydlp/internal/core"
)

func init() {
	core.RegisterModule(core.Module{Name: "operations", Routes: register, Background: background})
}

func register(app *core.App) {
	app.Route("PUT /api/v1/users/{user_id}/access", core.Permission("users"), editAccess)
	app.Route("GET /api/v1/operations/alerts", core.Permission("read"), listAlerts)
	app.Route("GET /api/v1/operations/behavior", core.Permission("read"), behaviorView)
	app.Route("POST /api/v1/operations/check", core.Permission("settings"), check)
	app.Route("POST /api/v1/operations/alerts/{alert_id}/acknowledge", core.Permission("investigate"), acknowledge)
	app.Route("GET /api/v1/operations/monitor-config", core.Permission("settings"), monitorConfig)
	app.Route("PUT /api/v1/operations/monitor-config", core.Permission("settings"), setMonitorConfig)
	app.Route("GET /api/v1/operations/backups", core.Permission("settings"), listBackups)
	app.Route("POST /api/v1/operations/backups/report", core.Public, backupReport)
	app.Route("GET /api/v1/operations/readiness", core.Permission("audit"), readinessView)
	app.Route("GET /api/v1/operations/coverage-map", core.Permission("audit"), coverageMap)
	app.Route("GET /api/v1/operations/readiness/download", core.Permission("export"), readinessDownload)
	app.Route("POST /api/v1/operations/readiness/verify", core.Permission("audit"), readinessVerify)

	if app.Cfg.TestHooks {
		registerHooks(app)
	}
}

var versionShape = regexp.MustCompile(`^[a-f0-9]{64}$`)

// editAccess changes the name, the department and the roles of another user. The console sends the
// access version it showed; a change made meanwhile is refused instead of being overwritten.
func editAccess(c *core.Ctx) (any, error) {
	if err := core.RequireConfirmation(c); err != nil {
		return nil, err
	}
	var body struct {
		Role            *string  `json:"role"`
		Department      string   `json:"department"`
		Name            string   `json:"name"`
		ExpectedVersion string   `json:"expected_version"`
		Reason          string   `json:"reason"`
		ExtraRoles      []string `json:"extra_roles"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	if body.Role != nil {
		v.OneOf("role", *body.Role, core.RoleOrder...)
	}
	v.Len("department", body.Department, 0, 200)
	v.Len("name", body.Name, 2, 200)
	v.Pattern("expected_version", body.ExpectedVersion, versionShape)
	v.Len("reason", body.Reason, 5, 1000)
	v.Max("extra_roles", len(body.ExtraRoles), 5)
	for _, role := range body.ExtraRoles {
		v.OneOf("extra_roles", role, core.RoleOrder...)
	}
	department, name := strings.TrimSpace(body.Department), strings.TrimSpace(body.Name)
	v.That(len([]rune(name)) >= 2, "", "Укажите имя пользователя")
	if err := v.Err(); err != nil {
		return nil, err
	}
	t := c.Tx
	// Every administrator is locked in a stable order before any of them changes.
	administrators, err := core.Column[string](t, "SELECT id FROM users WHERE enabled=? AND role=? ORDER BY id"+t.ForUpdate(), true, core.AdminRole)
	if err != nil {
		return nil, err
	}
	actor, err := core.Get[core.User](t, "SELECT * FROM users WHERE id=?"+t.ForUpdate(), c.User.ID)
	if err != nil {
		return nil, err
	}
	allowed := false
	if actor != nil && actor.Enabled {
		if allowed, err = core.Can(t, actor, "users"); err != nil {
			return nil, err
		}
	}
	if !allowed {
		return nil, core.Fail(http.StatusForbidden, "Полномочия администратора уже отозваны")
	}
	user, err := core.Get[core.User](t, "SELECT * FROM users WHERE id=?"+t.ForUpdate(), c.Param("user_id"))
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, core.NotFound()
	}
	version, err := core.AccessVersion(t, user)
	if err != nil {
		return nil, err
	}
	role := user.Role
	if body.Role != nil {
		role = *body.Role
	}
	switch {
	case body.ExpectedVersion != version:
		return nil, core.Fail(http.StatusConflict, "Права уже изменились. Обновите список пользователей.")
	case user.Enabled && user.Role == core.AdminRole && role != core.AdminRole && len(administrators) <= 1:
		return nil, core.Fail(http.StatusConflict, "Нельзя убрать последнего действующего администратора")
	}
	held, _, err := core.Effective(t, user)
	if err != nil {
		return nil, err
	}
	roles := core.Keys(held)
	before := core.M{"role": user.Role, "department": user.Department, "name": user.Name, "roles": roles}
	user.Role, user.Department, user.Name = role, department, name
	if _, err := t.Exec("UPDATE users SET role=?, department=?, name=? WHERE id=?", user.Role, user.Department, user.Name, user.ID); err != nil {
		return nil, err
	}
	if body.Role != nil || body.ExtraRoles != nil {
		roles, err = core.SetRoles(t, user, body.ExtraRoles)
		if err != nil {
			return nil, err
		}
	}
	if _, err := core.EnsureDepartment(t, user.Department); err != nil {
		return nil, err
	}
	if err := core.BumpAccessRevision(t, user.ID); err != nil {
		return nil, err
	}
	// The user signs in again and gets the new rights; an open console must not keep the old ones.
	if _, err := t.Exec("DELETE FROM sessions WHERE user_id=?", user.ID); err != nil {
		return nil, err
	}
	err = c.Audit(c.User.Username, "user.access_changed", user.Username, core.M{
		"before":           before,
		"after":            core.M{"role": user.Role, "roles": roles, "department": user.Department, "name": user.Name},
		"reason":           body.Reason,
		"sessions_revoked": true,
	})
	if err != nil {
		return nil, err
	}
	return core.UserJSON(c, user)
}
