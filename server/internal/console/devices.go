package console

import (
	"net/http"
	"regexp"
	"time"

	"universitydlp/internal/core"
)

func enrollmentToken(c *core.Ctx) (any, error) {
	body := struct {
		Department string `json:"department"`
		Group      string `json:"group"`
	}{Group: "Общая"}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Len("department", body.Department, 1, 200)
	v.Len("group", body.Group, 0, 200)
	if err := v.Err(); err != nil {
		return nil, err
	}
	token := core.Token(32)
	if err := core.Insert(c.Tx, "enrollment_tokens", &core.Enrollment{TokenHash: core.Digest(token), Department: body.Department, Group: body.Group, Expires: time.Now().Unix() + 3600}); err != nil {
		return nil, err
	}
	if _, err := core.EnsureDepartment(c.Tx, body.Department); err != nil {
		return nil, err
	}
	if _, err := core.EnsureGroup(c.Tx, body.Group); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "agent.token_created", body.Department, nil); err != nil {
		return nil, err
	}
	return core.M{"token": token, "expires_in": 3600, "single_use": true}, nil
}

var agentKeyShape = regexp.MustCompile(`^(|[A-Za-z0-9_-]{43,200})$`)

// enroll registers a computer with a one-time token. An agent that sends its own key and repeats the
// request (the answer was lost on the way) gets the same registration back instead of an error.
func enroll(c *core.Ctx) (any, error) {
	body := struct {
		Token        string `json:"token"`
		Hostname     string `json:"hostname"`
		Username     string `json:"username"`
		OS           string `json:"os"`
		AgentVersion string `json:"agent_version"`
		AgentKey     string `json:"agent_key"`
	}{AgentVersion: "0.1.0"}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Len("token", body.Token, 0, 200)
	v.Len("hostname", body.Hostname, 1, 200)
	v.Len("username", body.Username, 0, 200)
	v.Len("os", body.OS, 0, 200)
	v.Len("agent_version", body.AgentVersion, 0, 50)
	v.Pattern("agent_key", body.AgentKey, agentKeyShape)
	if err := v.Err(); err != nil {
		return nil, err
	}
	t := c.Tx
	now := time.Now().Unix()
	tokenHash := core.Digest(body.Token)
	receipt, err := core.Get[core.EnrollmentReceipt](t, "SELECT * FROM enrollment_receipts WHERE token_hash=?", tokenHash)
	if err != nil {
		return nil, err
	}
	if receipt != nil && receipt.Expires >= now && body.AgentKey != "" {
		existing, err := core.EndpointByID(t, receipt.EndpointID)
		if err != nil {
			return nil, err
		}
		if existing != nil && existing.Enabled && existing.Registered && core.SameText(existing.TokenHash, core.Digest(body.AgentKey)) {
			return core.Created(core.M{"endpoint_id": existing.ID, "agent_token": body.AgentKey, "poll_seconds": 60}), nil
		}
	}
	token, err := core.Get[core.Enrollment](t, "SELECT * FROM enrollment_tokens WHERE token_hash=?", tokenHash)
	if err != nil {
		return nil, err
	}
	if token == nil || token.Used || token.Expires < now {
		return nil, core.Fail(http.StatusUnauthorized, "Регистрационный токен недействителен")
	}
	consumed, err := t.Exec("UPDATE enrollment_tokens SET used=? WHERE token_hash=? AND used=? AND expires>=?", true, tokenHash, false, now)
	if err != nil {
		return nil, err
	}
	if consumed != 1 {
		return nil, core.Fail(http.StatusConflict, "Токен уже использован")
	}
	secret := body.AgentKey
	if secret == "" {
		secret = core.Token(48)
	}
	endpoint := core.Endpoint{ID: core.UID(), Hostname: body.Hostname, Username: body.Username, IP: c.ClientIP(), OS: body.OS, AgentVersion: body.AgentVersion,
		Department: token.Department, Group: token.Group, EnrolledAt: core.Now(), LastSeen: core.Now(), Enabled: true, TokenHash: core.Digest(secret),
		PolicyState: core.ToJSON(core.M{}), Capabilities: core.ToJSON([]string{}), Registered: true}
	if err := core.Insert(t, "endpoints", &endpoint); err != nil {
		return nil, err
	}
	if _, err := core.SetGroups(t, &endpoint, []string{token.Group}); err != nil {
		return nil, err
	}
	if _, err := core.EnsureDepartment(t, token.Department); err != nil {
		return nil, err
	}
	if err := core.NoteVersion(t, body.AgentVersion); err != nil {
		return nil, err
	}
	if body.AgentKey != "" {
		if err := core.Insert(t, "enrollment_receipts", &core.EnrollmentReceipt{TokenHash: tokenHash, EndpointID: endpoint.ID, Expires: now + 86400}); err != nil {
			return nil, err
		}
	}
	if err := c.Audit("agent", "agent.enrolled", endpoint.ID, core.M{"hostname": endpoint.Hostname}); err != nil {
		return nil, err
	}
	return core.Created(core.M{"endpoint_id": endpoint.ID, "agent_token": secret, "poll_seconds": 60}), nil
}

func listEndpoints(c *core.Ctx) (any, error) {
	where, args := "WHERE 1=1", []any{}
	if q := core.Truncate(c.Query("q"), 200); q != "" {
		where += " AND " + core.Like("hostname", q, &args)
	}
	if department := c.Query("department"); department != "" {
		where += " AND department=?"
		args = append(args, department)
	}
	if group := c.Query("group"); group != "" {
		where += ` AND (id IN (SELECT m.endpoint_id FROM endpoint_group_members m JOIN endpoint_groups g ON g.id = m.group_id WHERE g.name=?) OR "group"=?)`
		args = append(args, group, group)
	}
	endpoints, err := core.LoadEndpoints(c.Tx, where+" ORDER BY last_seen DESC LIMIT 1000", args...)
	if err != nil {
		return nil, err
	}
	offline, err := core.OfflineSeconds(c.Tx)
	if err != nil {
		return nil, err
	}
	status := c.Query("status")
	out := []core.M{}
	for i := range endpoints {
		if item := core.EndpointJSON(&endpoints[i], offline); status == "" || item["status"] == status {
			out = append(out, item)
		}
	}
	return out, nil
}

func endpointDetail(c *core.Ctx) (any, error) {
	endpoint, err := core.EndpointByID(c.Tx, c.Param("endpoint_id"))
	if err != nil {
		return nil, err
	}
	if endpoint == nil {
		return nil, core.NotFound()
	}
	offline, err := core.OfflineSeconds(c.Tx)
	if err != nil {
		return nil, err
	}
	assigned, err := core.AssignedPolicies(c.Tx, endpoint)
	if err != nil {
		return nil, err
	}
	policies := []core.M{}
	for i := range assigned {
		policies = append(policies, assigned[i].JSON())
	}
	out := core.EndpointJSON(endpoint, offline)
	out["policies"] = policies
	return out, nil
}

func enableEndpoint(c *core.Ctx) (any, error) {
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	if body.Enabled == nil {
		return nil, core.Invalid("enabled", "Поле обязательно")
	}
	endpoint, err := core.EndpointByID(c.Tx, c.Param("endpoint_id"))
	if err != nil {
		return nil, err
	}
	if endpoint == nil {
		return nil, core.NotFound()
	}
	endpoint.Enabled = *body.Enabled
	if _, err := c.Tx.Exec("UPDATE endpoints SET enabled=? WHERE id=?", endpoint.Enabled, endpoint.ID); err != nil {
		return nil, err
	}
	action := "agent.enabled"
	if !endpoint.Enabled {
		action = "agent.revoked"
	}
	if err := c.Audit(c.User.Username, action, endpoint.ID, nil); err != nil {
		return nil, err
	}
	offline, err := core.OfflineSeconds(c.Tx)
	if err != nil {
		return nil, err
	}
	return core.EndpointJSON(endpoint, offline), nil
}

// Capabilities an agent may report. "file.quarantine": the agent can take a file off a removable medium into its
// quarantine; what happened to each file is still judged per event (see Ingest).
var knownCapabilities = map[string]bool{"usb.audit": true, "file.audit": true, "usb.policy": true, "file.classification": true, "user.notice": true, "removable.write.audit": true, "file.quarantine": true, "web.upload": true, "media.eject": true, "watch.screen": true,
	"session.screen": true, "session.terminal": true, "live.screen": true}

func heartbeat(c *core.Ctx) (any, error) {
	body := struct {
		Username     string   `json:"username"`
		AgentVersion string   `json:"agent_version"`
		PolicyState  core.M   `json:"policy_state"`
		Capabilities []string `json:"capabilities"`
	}{AgentVersion: "0.1.0"}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Len("username", body.Username, 0, 200)
	v.Len("agent_version", body.AgentVersion, 0, 50)
	v.Max("policy_state", len(body.PolicyState), 200)
	v.Max("capabilities", len(body.Capabilities), 20)
	if err := v.Err(); err != nil {
		return nil, err
	}
	if body.PolicyState == nil {
		body.PolicyState = core.M{}
	}
	capabilities := []string{}
	for _, capability := range body.Capabilities {
		if knownCapabilities[capability] {
			capabilities = append(capabilities, capability)
		}
	}
	if _, err := c.Tx.Exec("UPDATE endpoints SET last_seen=?, username=?, agent_version=?, policy_state=?, capabilities=?, ip=? WHERE id=?",
		core.Now(), body.Username, body.AgentVersion, core.ToJSON(body.PolicyState), core.ToJSON(capabilities), c.ClientIP(), c.Endpoint.ID); err != nil {
		return nil, err
	}
	if err := core.NoteVersion(c.Tx, body.AgentVersion); err != nil {
		return nil, err
	}
	return core.M{"server_time": core.Now(), "poll_seconds": 60}, nil
}

func agentPolicy(c *core.Ctx) (any, error) {
	assigned, err := core.AssignedPolicies(c.Tx, c.Endpoint)
	if err != nil {
		return nil, err
	}
	policies := []core.M{}
	var trusted []string
	for i := range assigned {
		policy := assigned[i].JSON()
		// A rule that blocks on removable media is decided by the agent on the spot; it needs the trusted list.
		if config := assigned[i].Config; config.BlocksOnRemovable() && (config.Location == "untrusted_removable" || config.Condition == "untrusted") {
			if trusted == nil {
				if trusted, err = core.TrustedSerials(c.Tx, c.Endpoint); err != nil {
					return nil, err
				}
			}
			policy["trusted_serials"] = trusted
		}
		// A rule that keeps unapproved media away: the agent decides at once, also without the server, so it gets
		// the allowed media of its computer with the time each stays allowed.
		if assigned[i].Config.DeniesUntrustedMedia() {
			allowed, err := core.AllowedMedia(c.Tx, c.Endpoint)
			if err != nil {
				return nil, err
			}
			policy["trusted_media"] = allowed
		}
		policies = append(policies, policy)
	}
	// Orders of special control travel with the policies: the agent records the screen only while one is in force.
	watch, err := core.WatchForAgent(c.Tx, c.Endpoint)
	if err != nil {
		return nil, err
	}
	// A protected server also learns whose logon sessions it records (specification 7.17).
	sessions, err := core.SessionsForAgent(c.Tx, c.Endpoint)
	if err != nil {
		return nil, err
	}
	return core.M{"policies": policies, "watch": watch, "sessions": sessions, "server_time": core.Now()}, nil
}

func ingest(c *core.Ctx) (any, error) {
	var batch core.BatchInput
	if err := c.Bind(&batch); err != nil {
		return nil, err
	}
	if err := batch.Validate(); err != nil {
		return nil, err
	}
	return core.Ingest(c, c.Endpoint, &batch)
}

func updateStatus(c *core.Ctx) (any, error) {
	var body struct {
		Version string `json:"version"`
		Status  string `json:"status"`
		Message string `json:"message"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Len("version", body.Version, 0, 50)
	v.OneOf("status", body.Status, "downloaded", "verified", "installed", "failed", "unsupported")
	v.Len("message", body.Message, 0, 1000)
	if err := v.Err(); err != nil {
		return nil, err
	}
	report := core.M{"version": body.Version, "status": body.Status, "message": body.Message}
	if err := c.Audit("agent:"+c.Endpoint.ID, "agent.update_status", body.Version, report); err != nil {
		return nil, err
	}
	state := core.M{"version": body.Version, "status": body.Status, "message": body.Message, "at": core.Now()}
	if _, err := c.Tx.Exec("UPDATE endpoints SET update_state=? WHERE id=?", core.ToJSON(state), c.Endpoint.ID); err != nil {
		return nil, err
	}
	return core.M{"ok": true}, nil
}
