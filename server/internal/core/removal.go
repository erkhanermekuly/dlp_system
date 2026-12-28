package core

import (
	"strings"
	"time"
)

const (
	// ConsoleUninstallCapability is reported by an agent that can remove itself at an order of the console: installed
	// from the MSI, with the address and the certificate of its server pinned.
	ConsoleUninstallCapability = "selfprotect.console_uninstall"

	// RemovalSince is the first version that carries an ordered removal through: agents 0.9.16–0.9.24 refuse their own
	// removal inside the transaction of Windows Installer and report it as tampering once a minute.
	RemovalSince = "0.9.25"

	// RemovalTerm is how long an order waits for its computer when the officer names no term: a computer that is
	// switched off or away gets it when it is back.
	RemovalTerm = 30 * 24 * time.Hour

	// removalTime is how long Windows Installer is given after the agent took the order.
	removalTime = 10 * time.Minute
)

// The states of an ordered removal, as the console names them (removalLabels).
const (
	RemovalNone        = ""
	RemovalWaiting     = "waiting"      // the order waits for the computer
	RemovalNeedsUpdate = "needs_update" // the agent is too old to carry it out: a signed update comes first
	RemovalUnsupported = "unsupported"  // the agent told that it cannot be removed from the console
	RemovalRunning     = "running"      // the agent took the order minutes ago
	RemovalDone        = "removed"      // it took the order and has been silent since
	RemovalFailed      = "failed"       // it took the order and still talks to the server
)

// RemovalPending reports whether an order to remove the agent waits for the computer.
func (endpoint *Endpoint) RemovalPending(clock time.Time) bool {
	return endpoint.UninstallAllowedUntil > Stamp(clock)
}

// RemovalNeedsUpdate reports whether the agent has to be updated before it can carry the waiting order out.
func (endpoint *Endpoint) RemovalNeedsUpdate(clock time.Time) bool {
	return endpoint.RemovalPending(clock) && CompareVersions(endpoint.AgentVersion, RemovalSince) < 0
}

// RemovalDeliverable reports whether the agent is told to remove itself now.
func (endpoint *Endpoint) RemovalDeliverable(clock time.Time) bool {
	return endpoint.RemovalPending(clock) && !endpoint.RemovalNeedsUpdate(clock) && endpoint.HasCapability(ConsoleUninstallCapability)
}

// RemovalState tells how far an ordered removal has come.
func RemovalState(endpoint *Endpoint, clock time.Time) string {
	if endpoint.RemovalPending(clock) {
		switch {
		case endpoint.RemovalNeedsUpdate(clock):
			return RemovalNeedsUpdate
		case !endpoint.HasCapability(ConsoleUninstallCapability) && len(endpoint.Capabilities.List()) > 0:
			return RemovalUnsupported
		}
		return RemovalWaiting
	}
	claimed, err := ParseTime(endpoint.UninstallClaimedAt)
	if err != nil {
		return RemovalNone
	}
	settled := claimed.Add(removalTime)
	for _, contact := range []string{endpoint.LastSeen, endpoint.LastAgentContactAt, endpoint.LastAgentRejectedAt} {
		if agentContactTime(contact, clock).After(settled) {
			return RemovalFailed
		}
	}
	if clock.Before(settled) {
		return RemovalRunning
	}
	return RemovalDone
}

// AgentRemoved reports whether the silence of the computer is what the officer ordered.
func AgentRemoved(endpoint *Endpoint, clock time.Time) bool {
	state := RemovalState(endpoint, clock)
	return state == RemovalRunning || state == RemovalDone
}

// removalRequest reports whether an agent whose registration is not in force may make the request while an order to
// remove it waits: it learns of the order, takes the signed update it may need for it, tells its version and claims the
// one-time authorization. Nothing else is served to it, and no event is taken from it.
func removalRequest(path string) bool {
	switch path {
	case "/api/v1/agents/policy", "/api/v1/agents/heartbeat", "/api/v1/agents/update", "/api/v1/agents/update-status", "/api/v1/agents/uninstall/claim":
		return true
	}
	return strings.HasPrefix(path, "/api/v1/agents/update/") && strings.HasSuffix(path, "/package")
}

// removalAccess admits an agent that was switched off or whose registration was revoked for its removal only. The agent
// has proved who it is before: with the token of its registration (a revoked one is known by RevokedAgentContactKey) and,
// where it has one, its certificate. nil without an order, and for any other request.
func removalAccess(c *Ctx, endpoint *Endpoint) *Endpoint {
	if endpoint == nil || !endpoint.RemovalPending(time.Now()) || !removalRequest(c.R.URL.Path) {
		return nil
	}
	endpoint.RemovalOnly = true
	return endpoint
}

// revokedAgent finds the computer whose revoked registration the presented token belonged to; the certificate pinned
// for it is checked as it was while the registration was in force.
func revokedAgent(c *Ctx, tokenHash string) (*Endpoint, error) {
	endpoint, err := FindEndpoint(c.Tx, "revoked_agent_contact_key=? AND revoked_agent_contact_key<>'' AND registered=?",
		RevokedAgentContactKey(tokenHash), false)
	if err != nil || endpoint == nil {
		return nil, err
	}
	if err := checkAgentCertificate(c, endpoint); err != nil {
		return nil, err
	}
	return endpoint, nil
}
