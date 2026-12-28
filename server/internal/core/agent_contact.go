package core

import "time"

// RevokedAgentContactKey derives a fingerprint from the token hash of a revoked registration: the agent that still holds
// the token is told apart from a stranger, for the time of its last contact and for its ordered removal (removalAccess).
func RevokedAgentContactKey(tokenHash string) string {
	return Digest("revoked-agent-contact:" + tokenHash)
}

func agentContactRequest(path string) bool {
	switch path {
	case "/api/v1/agents/heartbeat", "/api/v1/agents/policy", "/api/v1/agents/events:batch":
		return true
	}
	return false
}

func recordAgentContact(c *Ctx) error {
	now := Now()
	_, err := c.Tx.Exec("UPDATE endpoints SET last_agent_contact_at=? WHERE id=? AND registered=? AND enabled=? AND token_hash=? AND last_agent_contact_at<?",
		now, c.Endpoint.ID, c.Endpoint.Registered, c.Endpoint.Enabled, c.Endpoint.TokenHash, now)
	return err
}

// revokedAgentContact identifies a revoked record for reporting. It authorizes no request of an agent.
func revokedAgentContact(c *Ctx, tokenHash string) (*Endpoint, error) {
	const revoked = "SELECT id, cert_sha256 FROM endpoints WHERE registered=? AND "
	rows, err := Select[Endpoint](c.Tx, revoked+"revoked_agent_contact_key=? AND revoked_agent_contact_key<>'' LIMIT 2",
		false, RevokedAgentContactKey(tokenHash))
	if err != nil {
		return nil, err
	}
	if len(rows) == 1 {
		if err := checkAgentCertificate(c, &rows[0]); err != nil {
			return nil, err
		}
		return &rows[0], nil
	}
	mode, err := AgentMTLSMode(c.Tx)
	if err != nil || mode == "off" {
		return nil, err
	}
	fingerprint, presented, err := presentedCertificate(c)
	if err != nil || !presented {
		return nil, err
	}
	rows, err = Select[Endpoint](c.Tx, revoked+"cert_sha256=? LIMIT 2", false, fingerprint)
	if err != nil || len(rows) != 1 {
		return nil, err
	}
	return &rows[0], nil
}

// Rejected contact is kept apart from accepted heartbeats, policy receipts and endpoint metadata.
func rememberRejectedAgentContact(c *Ctx, endpoint *Endpoint) {
	clock := time.Now()
	stamp := Stamp(clock)
	changed, err := c.Tx.Exec(`UPDATE endpoints SET last_agent_rejected_at=? WHERE id=? AND (registered=? OR enabled=?)
		AND last_agent_rejected_at<? AND (last_agent_rejected_at<? OR last_agent_rejected_at<last_seen OR last_agent_rejected_at<last_agent_contact_at)`,
		stamp, endpoint.ID, false, false, stamp, Stamp(clock.Add(-5*time.Second)))
	if err == nil && changed > 0 {
		err = c.FinishTransaction()
	}
	if err != nil {
		c.App.Log.Warn("could not record rejected agent contact", "id", c.ID)
	}
}

func agentContactTime(value string, clock time.Time) time.Time {
	at, err := ParseTime(value)
	if err != nil || at.After(clock) {
		return time.Time{}
	}
	return at
}

func agentHeartbeatTime(endpoint *Endpoint, clock time.Time) (time.Time, bool) {
	heartbeat := agentContactTime(endpoint.LastSeen, clock)
	// Enrollment sets a compatibility timestamp for the registry before the first heartbeat.
	return heartbeat, !heartbeat.IsZero() && !heartbeat.Equal(agentContactTime(endpoint.EnrolledAt, clock))
}

// AgentDiagnostics describes heartbeat freshness and the latest recorded refusal independently of registration.
func AgentDiagnostics(endpoint *Endpoint, offlineSeconds int, clock time.Time) M {
	result := M{"heartbeat_state": "missing", "last_heartbeat_at": nil, "last_rejected_at": nil, "timeout_seconds": offlineSeconds}
	if heartbeat, known := agentHeartbeatTime(endpoint, clock); known {
		state := "fresh"
		if clock.Sub(heartbeat) > time.Duration(offlineSeconds)*time.Second {
			state = "stale"
		}
		result["heartbeat_state"] = state
		result["last_heartbeat_at"] = Stamp(heartbeat)
	}
	if rejected := agentContactTime(endpoint.LastAgentRejectedAt, clock); !rejected.IsZero() {
		result["last_rejected_at"] = Stamp(rejected)
	}
	return result
}

func agentContactState(endpoint *Endpoint, offlineSeconds int, clock time.Time) (string, *string) {
	heartbeat, known := agentHeartbeatTime(endpoint, clock)
	received := agentContactTime(endpoint.LastEventReceived, clock)
	accepted := heartbeat
	if !known {
		accepted = time.Time{}
	}
	for _, at := range []time.Time{agentContactTime(endpoint.LastAgentContactAt, clock), received} {
		if at.After(accepted) {
			accepted = at
		}
	}
	rejected := agentContactTime(endpoint.LastAgentRejectedAt, clock)
	freshness := time.Duration(offlineSeconds) * time.Second
	if rejected.After(accepted) {
		stamp := Stamp(rejected)
		if clock.Sub(rejected) <= freshness {
			return "rejected", &stamp
		}
		return "offline", &stamp
	}
	if accepted.IsZero() {
		return "unknown", nil
	}
	stamp := Stamp(accepted)
	switch endpoint.LastEventType {
	case "agent.stop_authorized", "agent.tamper.stopped", "agent.tamper.killed":
		stopped, err := ParseTime(endpoint.LastEventAt)
		if err == nil && !received.IsZero() && !accepted.After(received) && !heartbeat.After(stopped) {
			return "stopped", &stamp
		}
	}
	if clock.Sub(accepted) > freshness {
		return "offline", &stamp
	}
	return "online", &stamp
}
