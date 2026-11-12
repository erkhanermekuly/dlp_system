package core

import (
	"strings"
	"time"
)

// Removable media are closed by default. A policy of the channel «usb» with the condition «untrusted» in the mode
// Block makes the agent take away (eject) every removable medium that is not allowed on its computer. A medium is
// allowed there when it is on the trusted list for the department or group of the computer, or when the security
// officer has opened it on that very computer for a time (a grant), usually on a request the person sent from
// the computer. An allowed medium is still watched: file rules for removable media apply to it.

// EjectMechanism is how the agent keeps a medium that is not allowed away: it ejects the device.
const EjectMechanism = "agent.removable.eject"

// MediaGrant opens one medium on one computer until a moment.
type MediaGrant struct {
	ID         string `db:"id"`
	Serial     string `db:"serial"`
	EndpointID string `db:"endpoint_id"`
	GrantedBy  string `db:"granted_by"`
	Reason     string `db:"reason"`
	RequestID  string `db:"request_id"`
	CreatedAt  string `db:"created_at"`
	ExpiresAt  string `db:"expires_at"`
	RevokedAt  string `db:"revoked_at"`
	RevokedBy  string `db:"revoked_by"`
}

// DeniesUntrustedMedia tells whether the rule keeps removable media that are not allowed away from the computer.
func (p *PolicyConfig) DeniesUntrustedMedia() bool {
	return p.Channel == "usb" && p.Mode == "block" && p.Condition == "untrusted"
}

// AllowedMedium is a medium the computer may keep connected, and until when.
type AllowedMedium struct {
	Serial    string `json:"serial"`
	ExpiresAt string `json:"expires_at"`
}

// AllowedMedia lists the media allowed on a computer now: the trusted list in its scope and the grants in force.
func AllowedMedia(t *Tx, endpoint *Endpoint) ([]AllowedMedium, error) {
	now := Now()
	out := []AllowedMedium{}
	devices, err := Select[TrustedDevice](t, "SELECT * FROM trusted_devices WHERE enabled=? AND expires_at>? ORDER BY serial", true, now)
	if err != nil {
		return nil, err
	}
	for _, device := range devices {
		if (device.Department == "" || device.Department == endpoint.Department) && (device.Group == "" || endpoint.InGroup(device.Group)) {
			out = append(out, AllowedMedium{Serial: device.Serial, ExpiresAt: device.ExpiresAt})
		}
	}
	grants, err := Select[MediaGrant](t, "SELECT * FROM media_grants WHERE endpoint_id=? AND revoked_at='' AND expires_at>? ORDER BY serial", endpoint.ID, now)
	if err != nil {
		return nil, err
	}
	for _, grant := range grants {
		out = append(out, AllowedMedium{Serial: grant.Serial, ExpiresAt: grant.ExpiresAt})
	}
	return out, nil
}

// granted tells whether a grant in force opens the medium on the computer.
func granted(t *Tx, serial string, endpoint *Endpoint) (bool, error) {
	count, err := Scalar[int](t, "SELECT count(*) FROM media_grants WHERE serial=? AND endpoint_id=? AND revoked_at='' AND expires_at>?", serial, endpoint.ID, Now())
	return count > 0, err
}

// RequestMediaAccess records that a person asks to use a medium on a computer (sent by the agent when it has taken
// the medium away). One open request per medium and computer: asking again changes nothing. It returns the id of
// the request and whether it is a new one.
func RequestMediaAccess(t *Tx, endpoint *Endpoint, serial, model, username string) (string, bool, error) {
	serial = strings.TrimSpace(serial)
	if serial == "" {
		return "", false, nil // a medium without a serial number cannot be told from another: nothing to open
	}
	now := time.Now()
	open, err := Scalar[string](t, "SELECT id FROM approval_requests WHERE serial=? AND endpoint_id=? AND status='pending' AND expires_at>?", serial, endpoint.ID, Stamp(now))
	if err != nil || open != "" {
		return open, false, err
	}
	who := strings.TrimSpace(username)
	if who == "" {
		who = endpoint.Username
	}
	request := Approval{ID: UID(), Serial: Truncate(serial, 200), Department: endpoint.Department,
		Reason:    "Запрос с компьютера " + endpoint.Hostname + ": открыть съёмный носитель",
		Requester: Truncate(who, 100), Status: "pending", CreatedAt: Stamp(now), ExpiresAt: Stamp(now.Add(72 * time.Hour)),
		Decision: ToJSON(M{}), EndpointID: endpoint.ID, Details: ToJSON(M{"model": Truncate(model, 200), "hostname": endpoint.Hostname, "from_agent": true})}
	if err := Insert(t, "approval_requests", &request); err != nil {
		return "", false, err
	}
	if err := SignedAudit(t, "agent", "media.access_requested", request.ID, M{"serial": request.Serial, "endpoint_id": endpoint.ID, "hostname": endpoint.Hostname, "user": who}); err != nil {
		return "", false, err
	}
	return request.ID, true, nil
}
