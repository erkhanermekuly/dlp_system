package console

import (
	"strings"
	"time"

	"universitydlp/internal/core"
)

// Self-protection of the agents (ТЗ 2.1, SP-01, AG-08): the uninstall password of the DLP administrator and the
// permission to remove the agent from one computer, given from the console.

func registerProtection(app *core.App) {
	app.Route("GET /api/v1/settings/agent-protection", core.Permission("settings"), getProtection)
	app.Route("PUT /api/v1/settings/agent-protection", core.Permission("settings"), putProtection)
	app.Route("POST /api/v1/endpoints/{endpoint_id}/allow-uninstall", core.Permission("devices"), allowUninstall)
}

func protectionState(c *core.Ctx) (core.M, error) {
	secret, err := core.GetUninstallSecret(c.Tx)
	if err != nil {
		return nil, err
	}
	if secret == nil {
		return core.M{"has_password": false}, nil
	}
	return core.M{"has_password": true, "set_by": secret.SetBy, "set_at": secret.SetAt}, nil
}

func getProtection(c *core.Ctx) (any, error) { return protectionState(c) }

func putProtection(c *core.Ctx) (any, error) {
	if err := core.RequireConfirmation(c); err != nil {
		return nil, err
	}
	var body struct {
		Password string `json:"password"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Len("password", body.Password, 12, 200)
	v.That(strings.TrimSpace(body.Password) == body.Password, "password", "Без пробелов в начале и в конце")
	v.Password("password", body.Password, "")
	if err := v.Err(); err != nil {
		return nil, err
	}
	if err := core.SetUninstallPassword(c.Tx, body.Password, c.User.Username); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "settings.agent_uninstall_password", "agent_protection", core.M{}); err != nil {
		return nil, err
	}
	return protectionState(c)
}

// allowUninstall lets one agent be stopped and removed without the password for some minutes (AG-08: «или командой
// с сервера»). The agent learns it with its policies.
func allowUninstall(c *core.Ctx) (any, error) {
	if err := core.RequireConfirmation(c); err != nil {
		return nil, err
	}
	var body struct {
		Minutes int `json:"minutes"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Range("minutes", body.Minutes, 0, 1440)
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
	until := ""
	if body.Minutes > 0 {
		until = core.Stamp(time.Now().Add(time.Duration(body.Minutes) * time.Minute))
	}
	if _, err := c.Tx.Exec("UPDATE endpoints SET uninstall_allowed_until=? WHERE id=?", until, endpoint.ID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "agent.uninstall_allowed", endpoint.ID, core.M{"hostname": endpoint.Hostname, "until": until}); err != nil {
		return nil, err
	}
	return core.M{"uninstall_allowed_until": until}, nil
}

// protectionForAgent is the part of the policies of an agent about its own protection: the hash of the uninstall
// password (checked on the computer, also without the server) and the permission given from the console.
func protectionForAgent(c *core.Ctx) (core.M, error) {
	secret, err := core.GetUninstallSecret(c.Tx)
	if err != nil {
		return nil, err
	}
	out := core.M{"uninstall_allowed_until": c.Endpoint.UninstallAllowedUntil}
	if secret != nil {
		out["password"] = core.M{"salt": secret.Salt, "iterations": secret.Iterations, "hash": secret.Hash}
	}
	return out, nil
}
