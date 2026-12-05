package console

import (
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"universitydlp/internal/core"
	"universitydlp/internal/cryptomod"
)

const consoleUninstallCapability = "selfprotect.console_uninstall"

// Older agents open their local uninstall gate if the password field is absent. Give them a
// well-formed verifier with no known password so a policy poll closes that legacy path.
var retiredUninstallVerifier = core.M{
	"salt":       base64.StdEncoding.EncodeToString(cryptomod.RandomBytes(16)),
	"iterations": 200000,
	"hash":       base64.StdEncoding.EncodeToString(cryptomod.RandomBytes(32)),
}

func registerProtection(app *core.App) {
	app.Route("POST /api/v1/endpoints/{endpoint_id}/allow-uninstall", core.SessionPermission(core.AgentUninstallPermission), allowUninstall)
	app.Route("POST /api/v1/agents/uninstall/claim", core.Agent, claimUninstall)
}

func allowUninstall(c *core.Ctx) (any, error) {
	if err := core.RequireConfirmation(c); err != nil {
		return nil, err
	}
	var body struct {
		Minutes *int   `json:"minutes"`
		Reason  string `json:"reason"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	if body.Minutes == nil {
		return nil, core.Invalid("minutes", "Поле обязательно")
	}
	reason := strings.TrimSpace(body.Reason)
	var v core.Check
	v.Range("minutes", *body.Minutes, 0, 60)
	v.Len("reason", reason, 3, 500)
	if err := v.Err(); err != nil {
		return nil, err
	}
	endpoint, err := core.Get[core.Endpoint](c.Tx, "SELECT * FROM endpoints WHERE id=?"+c.Tx.ForUpdate(), c.Param("endpoint_id"))
	if err != nil {
		return nil, err
	}
	if endpoint == nil {
		return nil, core.NotFound()
	}
	now := time.Now()
	until, claimedAt := "", endpoint.UninstallClaimedAt
	action := "agent.uninstall_cancelled"
	if *body.Minutes > 0 {
		if !endpoint.Registered || !endpoint.Enabled || !endpoint.HasCapability(consoleUninstallCapability) {
			return nil, core.Fail(http.StatusConflict, "Удаление требует включённого зарегистрированного агента с поддержкой удаления из консоли")
		}
		if endpoint.UninstallAllowedUntil > core.Stamp(now) {
			return nil, core.Fail(http.StatusConflict, "Уже есть ожидающая команда на удаление агента")
		}
		until, claimedAt = core.Stamp(now.Add(time.Duration(*body.Minutes)*time.Minute)), ""
		action = "agent.uninstall_allowed"
	} else if endpoint.UninstallAllowedUntil == "" {
		if claimedAt != "" {
			return nil, core.Fail(http.StatusConflict, "Агент уже принял команду удаления")
		}
		return core.M{"uninstall_allowed_until": "", "uninstall_claimed_at": claimedAt}, nil
	}
	if _, err := c.Tx.Exec("UPDATE endpoints SET uninstall_allowed_until=?, uninstall_claimed_at=? WHERE id=?", until, claimedAt, endpoint.ID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, action, endpoint.ID, core.M{"hostname": endpoint.Hostname, "until": until, "reason": reason}); err != nil {
		return nil, err
	}
	return core.M{"uninstall_allowed_until": until, "uninstall_claimed_at": claimedAt}, nil
}

func claimUninstall(c *core.Ctx) (any, error) {
	var body map[string]any
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	if body == nil || len(body) != 0 {
		return nil, core.Invalid("", "Ожидается пустой объект JSON")
	}
	now := core.Now()
	changed, err := c.Tx.Exec(`UPDATE endpoints SET uninstall_allowed_until='', uninstall_claimed_at=?
		WHERE id=? AND registered=? AND enabled=? AND token_hash=? AND uninstall_allowed_until>?`,
		now, c.Endpoint.ID, true, true, c.Endpoint.TokenHash, now)
	if err != nil {
		return nil, err
	}
	if changed != 1 {
		return nil, core.Fail(http.StatusConflict, "Нет действующей команды на удаление агента")
	}
	if err := c.Audit("agent", "agent.uninstall_claimed", c.Endpoint.ID, core.M{"hostname": c.Endpoint.Hostname}); err != nil {
		return nil, err
	}
	return core.M{"authorized": true}, nil
}

func protectionForAgent(endpoint *core.Endpoint) core.M {
	return core.M{
		"password":                retiredUninstallVerifier,
		"uninstall_allowed_until": "",
		"remove_pending":          endpoint.HasCapability(consoleUninstallCapability) && endpoint.UninstallAllowedUntil > core.Now(),
	}
}
