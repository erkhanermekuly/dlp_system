package console

import (
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"universitydlp/internal/core"
	"universitydlp/internal/cryptomod"
)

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

// allowUninstall orders the removal of the agent of a computer, or takes a waiting order back («minutes»: 0). The order
// needs no registration in force: a revoked or switched-off agent still runs on its computer and gets it at its next
// contact (core.CurrentAgent). Without a term it waits core.RemovalTerm; the reason is for the audit log.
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
	minutes := int(core.RemovalTerm / time.Minute)
	if body.Minutes != nil {
		minutes = *body.Minutes
	}
	reason := strings.TrimSpace(body.Reason)
	var v core.Check
	v.Range("minutes", minutes, 0, int(core.RemovalTerm/time.Minute))
	v.Len("reason", reason, 0, 500)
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
	if minutes > 0 {
		if endpoint.OS != "" && !core.IsWindowsOS(endpoint.OS) {
			return nil, core.Fail(http.StatusConflict, "Из консоли удаляется только агент Windows")
		}
		if endpoint.RemovalPending(now) {
			return nil, core.Fail(http.StatusConflict, "Уже есть ожидающая команда на удаление агента")
		}
		until, claimedAt = core.Stamp(now.Add(time.Duration(minutes)*time.Minute)), ""
		action = "agent.uninstall_allowed"
	} else if endpoint.UninstallAllowedUntil == "" {
		if claimedAt != "" {
			return nil, core.Fail(http.StatusConflict, "Агент уже принял команду удаления")
		}
		return removalAnswer(endpoint, now), nil
	}
	if _, err := c.Tx.Exec("UPDATE endpoints SET uninstall_allowed_until=?, uninstall_claimed_at=? WHERE id=?", until, claimedAt, endpoint.ID); err != nil {
		return nil, err
	}
	details := core.M{"hostname": endpoint.Hostname, "until": until}
	if reason != "" {
		details["reason"] = reason
	}
	if err := c.Audit(c.User.Username, action, endpoint.ID, details); err != nil {
		return nil, err
	}
	endpoint.UninstallAllowedUntil, endpoint.UninstallClaimedAt = until, claimedAt
	return removalAnswer(endpoint, now), nil
}

func removalAnswer(endpoint *core.Endpoint, clock time.Time) core.M {
	return core.M{"uninstall_allowed_until": endpoint.UninstallAllowedUntil, "uninstall_claimed_at": endpoint.UninstallClaimedAt,
		"removal_state": core.RemovalState(endpoint, clock)}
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
		now, c.Endpoint.ID, c.Endpoint.Registered, c.Endpoint.Enabled, c.Endpoint.TokenHash, now)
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
		"remove_pending":          endpoint.RemovalDeliverable(time.Now()),
	}
}
