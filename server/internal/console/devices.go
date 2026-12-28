package console

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"time"

	"universitydlp/internal/core"
)

// enrollmentToken issues a token that registers computers. By default it is the one-time token of an hour (AG-02);
// max_uses and valid_hours make a token for a package rolled out by group policy, which cannot carry a token per
// computer (acceptance test 2: 50 stations without anybody at them).
func enrollmentToken(c *core.Ctx) (any, error) {
	body := struct {
		Department string `json:"department"`
		Group      string `json:"group"`
		MaxUses    int    `json:"max_uses"`
		ValidHours int    `json:"valid_hours"`
	}{Group: "Общая", MaxUses: 1, ValidHours: 1}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Len("department", body.Department, 1, 200)
	v.Len("group", body.Group, 0, 200)
	v.Range("max_uses", body.MaxUses, 1, 1000)
	v.Range("valid_hours", body.ValidHours, 1, 720)
	if err := v.Err(); err != nil {
		return nil, err
	}
	token := core.Token(32)
	lifetime := int64(body.ValidHours) * 3600
	issued := core.Enrollment{TokenHash: core.Digest(token), Department: body.Department, Group: body.Group, Expires: time.Now().Unix() + lifetime,
		ID: core.UID(), MaxUses: body.MaxUses, CreatedAt: core.Now(), CreatedBy: c.User.Username}
	if err := core.Insert(c.Tx, "enrollment_tokens", &issued); err != nil {
		return nil, err
	}
	if _, err := core.EnsureDepartment(c.Tx, body.Department); err != nil {
		return nil, err
	}
	if _, err := core.EnsureGroup(c.Tx, body.Group); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "agent.token_created", body.Department, core.M{"token_id": issued.ID, "max_uses": body.MaxUses, "valid_hours": body.ValidHours}); err != nil {
		return nil, err
	}
	return core.M{"token": token, "expires_in": lifetime, "single_use": body.MaxUses == 1, "id": issued.ID, "max_uses": body.MaxUses}, nil
}

// enrollmentTokens lists the tokens that can still register a computer: for whom, how many registrations are left
// and until when. The tokens themselves are not kept, only their hashes.
func enrollmentTokens(c *core.Ctx) (any, error) {
	rows, err := core.Select[core.Enrollment](c.Tx, "SELECT * FROM enrollment_tokens WHERE id<>'' AND used=? AND revoked_at='' AND expires>=? ORDER BY created_at DESC LIMIT 200",
		false, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for _, row := range rows {
		out = append(out, core.M{"id": row.ID, "department": row.Department, "group": row.Group, "max_uses": row.MaxUses, "uses": row.Uses,
			"uses_left": row.MaxUses - row.Uses, "single_use": row.MaxUses == 1, "expires_at": core.Stamp(time.Unix(row.Expires, 0)),
			"created_at": row.CreatedAt, "created_by": row.CreatedBy})
	}
	return out, nil
}

// revokeEnrollmentToken ends a token before its term: a package that carries it registers nobody any more. The
// computers it has registered stay.
func revokeEnrollmentToken(c *core.Ctx) (any, error) {
	token, err := core.Get[core.Enrollment](c.Tx, "SELECT * FROM enrollment_tokens WHERE id=?"+c.Tx.ForUpdate(), c.Param("token_id"))
	if err != nil {
		return nil, err
	}
	if token == nil {
		return nil, core.NotFound()
	}
	if token.RevokedAt == "" {
		if _, err := c.Tx.Exec("UPDATE enrollment_tokens SET revoked_at=? WHERE id=?", core.Now(), token.ID); err != nil {
			return nil, err
		}
		if err := c.Audit(c.User.Username, "agent.token_revoked", token.Department, core.M{"token_id": token.ID, "uses": token.Uses, "max_uses": token.MaxUses}); err != nil {
			return nil, err
		}
	}
	return core.M{"ok": true}, nil
}

var agentKeyShape = regexp.MustCompile(`^(|[A-Za-z0-9_-]{43,200})$`)

// receiptKey names the registration an agent made with a token, so that a repeated request finds it: a one-time
// token made one registration, a token of many computers one per agent key.
func receiptKey(tokenHash, agentKey string, manyComputers bool) string {
	if manyComputers {
		return core.Digest(tokenHash + ":" + agentKey)
	}
	return tokenHash
}

// enroll registers a computer with a token: one registration takes one use of it. An agent that sends its own key
// and repeats the request (the answer was lost on the way) gets the same registration back instead of an error,
// and no further use is taken.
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
	receipt, err := core.Get[core.EnrollmentReceipt](t, "SELECT * FROM enrollment_receipts WHERE token_hash IN (?, ?)",
		receiptKey(tokenHash, body.AgentKey, false), receiptKey(tokenHash, body.AgentKey, true))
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
	if token == nil || token.Used || token.Expires < now || token.RevokedAt != "" {
		return nil, core.Fail(http.StatusUnauthorized, "Регистрационный токен недействителен")
	}
	// LC-05: past the number or the term of the licence a new computer is not registered (the token stays unused).
	if err := core.LicenseAllowsEnrollment(t); err != nil {
		return nil, err
	}
	// One use is taken in one statement: of two computers that come for the last use at once, one is refused.
	consumed, err := t.Exec("UPDATE enrollment_tokens SET uses=uses+1 WHERE token_hash=? AND used=? AND uses<max_uses AND revoked_at='' AND expires>=?", tokenHash, false, now)
	if err != nil {
		return nil, err
	}
	if consumed != 1 {
		return nil, core.Fail(http.StatusConflict, "Токен уже использован")
	}
	if _, err := t.Exec("UPDATE enrollment_tokens SET used=? WHERE token_hash=? AND uses>=max_uses", true, tokenHash); err != nil {
		return nil, err
	}
	secret := body.AgentKey
	if secret == "" {
		secret = core.Token(48)
	}
	enrolledAt := core.Now()
	endpoint := core.Endpoint{ID: core.UID(), Hostname: body.Hostname, Username: body.Username, IP: c.ClientIP(), OS: body.OS, AgentVersion: body.AgentVersion,
		Department: token.Department, Group: token.Group, EnrolledAt: enrolledAt, LastSeen: enrolledAt, Enabled: true, TokenHash: core.Digest(secret),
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
		if err := core.Insert(t, "enrollment_receipts", &core.EnrollmentReceipt{TokenHash: receiptKey(tokenHash, body.AgentKey, token.MaxUses > 1), EndpointID: endpoint.ID, Expires: now + 86400}); err != nil {
			return nil, err
		}
	}
	if err := c.Audit("agent", "agent.enrolled", endpoint.ID, core.M{"hostname": endpoint.Hostname}); err != nil {
		return nil, err
	}
	return core.Created(core.M{"endpoint_id": endpoint.ID, "agent_token": secret, "poll_seconds": 60}), nil
}

func listEndpoints(c *core.Ctx) (any, error) {
	filter, err := core.ReadComputerFilter(c)
	if err != nil {
		return nil, err
	}
	offline, err := core.OfflineSeconds(c.Tx)
	if err != nil {
		return nil, err
	}
	endpoints, err := filter.Load(c.Tx, offline, 1000)
	if err != nil {
		return nil, err
	}
	captures, err := watchCaptureStatus(c, endpoints, offline)
	if err != nil {
		return nil, err
	}
	out := make([]core.M, 0, len(endpoints))
	for i := range endpoints {
		item := core.EndpointJSON(&endpoints[i], offline)
		item["screen_recording"] = captures[endpoints[i].ID]
		if filter.Status != "" {
			item["status"] = filter.Status
		}
		out = append(out, item)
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
	out := core.EndpointJSON(endpoint, offline)
	out["agent_diagnostics"] = core.AgentDiagnostics(endpoint, offline, time.Now())
	captures, err := watchCaptureStatus(c, []core.Endpoint{*endpoint}, offline)
	if err != nil {
		return nil, err
	}
	out["screen_recording"] = captures[endpoint.ID]
	reachable, _ := out["agent_reachable"].(bool)
	state := endpoint.PolicyState.Map()
	policies := []core.M{}
	for i := range assigned {
		policy := &assigned[i]
		row := policy.JSON()
		receipt, _ := state[policy.ID].(core.M)
		row["delivery_state"] = core.PolicyDeliveryState(policy, receipt, endpoint, reachable)
		policies = append(policies, row)
	}
	out["policies"] = policies
	return out, nil
}

func watchCaptureStatus(c *core.Ctx, endpoints []core.Endpoint, offline int) (map[string]core.M, error) {
	allowed, err := core.SeesWatch(c.Tx, c.User)
	if err != nil || !allowed {
		return nil, err
	}
	return core.EndpointWatchCapture(c.Tx, endpoints, offline, time.Now())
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
	// A waiting order to remove the agent stays: switched off, the agent still runs and still has to go.
	endpoint.Enabled = *body.Enabled
	if _, err := c.Tx.Exec("UPDATE endpoints SET enabled=? WHERE id=?", endpoint.Enabled, endpoint.ID); err != nil {
		return nil, err
	}
	action := "agent.enabled"
	if !endpoint.Enabled {
		action = "agent.revoked"
		if _, err := c.Tx.Exec("DELETE FROM watch_capture_reports WHERE endpoint_id=?", endpoint.ID); err != nil {
			return nil, err
		}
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

// Capabilities an agent may report, 40 at most. "file.quarantine": the agent can take a file off a removable medium
// into its quarantine; what happened to each file is still judged per event (see Ingest).
var knownCapabilities = map[string]bool{"usb.audit": true, "file.audit": true, "usb.policy": true, "file.classification": true, "user.notice": true, "removable.write.audit": true, "file.quarantine": true, "web.upload": true, "media.eject": true, "watch.screen": true, "watch.hourly": true,
	"session.screen": true, "session.terminal": true, "live.screen": true,
	// phones, Bluetooth and disc drives that come and go (US-08); commands of privileged accounts (PV-07)
	"device.audit": true, "command.audit": true,
	// search for data at rest (DS-01); the key of the client certificate in the TPM or in software (AG-02, AG-03)
	"discovery.scan": true, "mtls.tpm": true, "mtls.software": true,
	// self-protection of the agent, its hardened service descriptor and the service that watches over it (SP-01 … SP-04, AG-08)
	"selfprotect": true, "selfprotect.service": true, "selfprotect.guard": true, core.ConsoleUninstallCapability: true,
	// forbidden programs are closed (MS-03); the operations are intercepted with the standard mechanisms of the
	// system, without a driver (AR-03)
	"app.control": true, "intercept.standard": true,
	// desktop AI rules, system-wide clipboard text and screenshots handled inside the Windows session
	"clipboard.ai": true, core.ClipboardCapability: true, "screen.capture": true,
	// the process of a file operation from the events of the kernel and the files opened by messengers (FL-02, MS-02),
	// media that are not allowed are not installed by Windows at all (US-02)
	"file.process": true, "app.file_transfer": true, "usb.install_policy": true,
	// a file in quarantine is given back to its medium when the officer decides so; the folders of cloud storage
	// (OneDrive, Google Drive, Dropbox, Yandex Disk) are watched as a place of their own
	"file.quarantine.release": true, "file.cloud": true, core.DownloadCapability: true,
	core.DefenderCapability: true, core.DefenderLiveCapability: true, core.DefenderRealTime: true,
	"defender.cfa_audit": true, "defender.cfa_block": true,
	core.RansomwareCapability: true, "ransomware.behavior_live": true,
	// many files within a short time on a medium, in a cloud folder or through the browser are a mass export the agent
	// stops (owner, 30.11.2026)
	core.BulkCapability: true}

func heartbeat(c *core.Ctx) (any, error) {
	body := struct {
		Username          string            `json:"username"`
		UserGroups        []string          `json:"user_groups"`
		AgentVersion      string            `json:"agent_version"`
		PolicyState       core.M            `json:"policy_state"`
		Capabilities      []string          `json:"capabilities"`
		WatchRecordings   []json.RawMessage `json:"watch_recordings"`
		QuarantineStorage json.RawMessage   `json:"quarantine_storage"`
		BrowserExtensions json.RawMessage   `json:"browser_extensions"`
	}{AgentVersion: "0.1.0"}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Len("username", body.Username, 0, 200)
	v.Len("agent_version", body.AgentVersion, 0, 50)
	v.Max("policy_state", len(body.PolicyState), 200)
	v.Max("capabilities", len(body.Capabilities), 40)
	v.Max("user_groups", len(body.UserGroups), 500)
	if err := v.Err(); err != nil {
		return nil, err
	}
	// PL-02: the groups of the person at the computer; an agent that does not tell them leaves none known.
	groups := []string{}
	for _, group := range body.UserGroups {
		if group = strings.TrimSpace(group); group != "" && len(group) <= 256 {
			groups = append(groups, group)
		}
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
	now := core.Now()
	if c.Endpoint.RemovalOnly {
		// Of an agent that is only to be removed the server takes what the removal needs: that it is there, its version
		// after an update, and whether it can carry the order out. Nothing about the person or the computer.
		if _, err := c.Tx.Exec(`UPDATE endpoints SET agent_version=?, capabilities=?,
			last_agent_contact_at=CASE WHEN last_agent_contact_at<? THEN ? ELSE last_agent_contact_at END WHERE id=? AND token_hash=?`,
			body.AgentVersion, core.ToJSON(capabilities), now, now, c.Endpoint.ID, c.Endpoint.TokenHash); err != nil {
			return nil, err
		}
		return core.M{"server_time": core.Now(), "poll_seconds": 60}, nil
	}
	browsers := core.BrowserSnapshot(c.Endpoint.OS, body.BrowserExtensions)
	updated, err := c.Tx.Exec(`UPDATE endpoints SET last_seen=?, username=?, user_groups=?, agent_version=?, policy_state=?, capabilities=?, ip=?, browser_extensions=?,
		last_agent_contact_at=CASE WHEN last_agent_contact_at<? THEN ? ELSE last_agent_contact_at END
		WHERE id=? AND enabled=? AND registered=? AND token_hash=? AND last_seen<=?`,
		now, body.Username, core.ToJSON(groups), body.AgentVersion, core.ToJSON(body.PolicyState), core.ToJSON(capabilities), c.ClientIP(), browsers, now, now,
		c.Endpoint.ID, true, true, c.Endpoint.TokenHash, now)
	if err != nil {
		return nil, err
	}
	if updated != 0 {
		if err := core.StoreWatchCaptureReports(c.Tx, c.Endpoint.ID, now, body.WatchRecordings); err != nil {
			return nil, err
		}
		if err := core.StoreQuarantineStorageHeartbeat(c.Tx, c.Endpoint.ID, c.Endpoint.OS, now, body.QuarantineStorage); err != nil {
			return nil, err
		}
		if body.Capabilities != nil {
			if err := core.StoreProtectionHeartbeat(c.Tx, c.Endpoint.ID, c.Endpoint.OS, body.AgentVersion, now, capabilities); err != nil {
				return nil, err
			}
		}
	}
	if err := core.NoteVersion(c.Tx, body.AgentVersion); err != nil {
		return nil, err
	}
	return core.M{"server_time": core.Now(), "poll_seconds": 60}, nil
}

func agentPolicy(c *core.Ctx) (any, error) {
	if c.Endpoint.RemovalOnly {
		// The officer took this computer out of the system and ordered the agent away: no rule applies there any more,
		// also while the agent still waits for the update it needs to remove itself.
		return core.M{"policies": []core.M{}, "watch": []core.M{}, "content_sets": "", "bulk_export": core.M{"enabled": false},
			"protection": protectionForAgent(c.Endpoint), "server_time": core.Now()}, nil
	}
	assigned, err := core.AssignedPolicies(c.Tx, c.Endpoint)
	if err != nil {
		return nil, err
	}
	policies := []core.M{}
	var trusted []string
	for i := range assigned {
		policy := assigned[i].JSON()
		// WB-04: the agent gets the sites of a rule as domains, its categories expanded.
		if sites := assigned[i].Config.Sites; len(sites) > 0 {
			policy["site_domains"] = core.SiteDomains(sites)
		}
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
	// Reference documents and exports of exact data the policies name: the agent fetches them when this version changes.
	configs := make([]core.PolicyConfig, len(assigned))
	for i := range assigned {
		configs[i] = assigned[i].Config
	}
	sets, err := core.ContentSetsVersion(c.Tx, core.ReferencedContentSets(configs))
	if err != nil {
		return nil, err
	}
	answer := core.M{"policies": policies, "watch": watch, "sessions": sessions, "content_sets": sets,
		"protection": protectionForAgent(c.Endpoint), "server_time": core.Now()}
	if err := core.AddAgentPolicyParts(c.Tx, c.Endpoint, answer); err != nil {
		return nil, err
	}
	return answer, nil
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
	// «rolled_back»: the new version did not start and the agent restored the previous one (AG-07).
	v.OneOf("status", body.Status, "downloaded", "verified", "installed", "failed", "unsupported", "rolled_back")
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
	if err := core.RecordUpdateReport(c.Tx, c.Endpoint, body.Version, body.Status, body.Message); err != nil {
		return nil, err
	}
	return core.M{"ok": true}, nil
}
