package enterprise

import (
	"net/http"
	"regexp"
	"strings"

	"universitydlp/internal/core"
)

var serialShape = regexp.MustCompile(`^[a-zA-Z0-9._&\\/-]+$`)

// ---- trusted removable media ----

func trustedDevices(c *core.Ctx) (any, error) {
	devices, err := core.Select[core.TrustedDevice](c.Tx, "SELECT * FROM trusted_devices")
	if err != nil {
		return nil, err
	}
	now := core.Now()
	out := []core.M{}
	for _, device := range devices {
		out = append(out, core.M{"id": device.ID, "serial": device.Serial, "name": device.Name, "department": device.Department, "group": device.Group,
			"expires_at": device.ExpiresAt, "approved_by": device.ApprovedBy, "reason": device.Reason, "enabled": device.Enabled, "expired": device.ExpiresAt <= now})
	}
	return out, nil
}

// deviceBySerial returns the trust record of a medium, or a new one that is not stored yet.
func deviceBySerial(t *core.Tx, serial string) (device *core.TrustedDevice, fresh bool, err error) {
	device, err = core.Get[core.TrustedDevice](t, "SELECT * FROM trusted_devices WHERE serial=?", serial)
	if err != nil || device != nil {
		return device, false, err
	}
	return &core.TrustedDevice{ID: core.UID(), Serial: serial}, true, nil
}

func saveDevice(t *core.Tx, device *core.TrustedDevice, fresh bool) error {
	if fresh {
		return core.Insert(t, "trusted_devices", device)
	}
	return core.Update(t, "trusted_devices", device)
}

// trustDevice puts a medium on the trusted list, or renews it, for a limited time and an optional department and group.
func trustDevice(c *core.Ctx) (any, error) {
	var body struct {
		Serial     string `json:"serial"`
		Name       string `json:"name"`
		Department string `json:"department"`
		Group      string `json:"group"`
		ExpiresAt  string `json:"expires_at"`
		Reason     string `json:"reason"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Len("serial", body.Serial, 2, 200)
	v.Pattern("serial", body.Serial, serialShape)
	v.Len("name", body.Name, 2, 200)
	v.Len("department", body.Department, 0, 200)
	v.Len("group", body.Group, 0, 200)
	expires := moment(&v, "expires_at", body.ExpiresAt)
	v.Len("reason", body.Reason, 5, 2000)
	if err := v.Err(); err != nil {
		return nil, err
	}
	expiry, err := future(expires)
	if err != nil {
		return nil, err
	}
	device, fresh, err := deviceBySerial(c.Tx, body.Serial)
	if err != nil {
		return nil, err
	}
	device.Name, device.Department, device.Group = body.Name, strings.TrimSpace(body.Department), strings.TrimSpace(body.Group)
	device.ExpiresAt, device.Reason, device.ApprovedBy, device.Enabled = expiry, body.Reason, c.User.Username, true
	if err := saveDevice(c.Tx, device, fresh); err != nil {
		return nil, err
	}
	if _, err := core.EnsureDepartment(c.Tx, device.Department); err != nil {
		return nil, err
	}
	if _, err := core.EnsureGroup(c.Tx, device.Group); err != nil {
		return nil, err
	}
	details := core.M{"expires_at": expiry, "reason": body.Reason, "department": device.Department, "group": device.Group}
	if err := c.Audit(c.User.Username, "usb.trust_granted", body.Serial, details); err != nil {
		return nil, err
	}
	return core.Created(core.M{"id": device.ID, "serial": device.Serial, "name": device.Name, "department": device.Department, "group": device.Group,
		"expires_at": device.ExpiresAt, "enabled": device.Enabled}), nil
}

func toggleTrust(c *core.Ctx) (any, error) {
	enabled, err := bindEnabled(c)
	if err != nil {
		return nil, err
	}
	device, err := core.Get[core.TrustedDevice](c.Tx, "SELECT * FROM trusted_devices WHERE id=?", c.Param("device_id"))
	if err != nil {
		return nil, err
	}
	if device == nil {
		return nil, core.NotFound()
	}
	if _, err := c.Tx.Exec("UPDATE trusted_devices SET enabled=? WHERE id=?", enabled, device.ID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "usb.trust_changed", device.Serial, core.M{"enabled": enabled}); err != nil {
		return nil, err
	}
	return core.M{"ok": true}, nil
}

// ---- requests to trust a medium ----

func approvals(c *core.Ctx) (any, error) {
	rows, err := core.Select[core.Approval](c.Tx, "SELECT * FROM approval_requests ORDER BY created_at DESC LIMIT 500")
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for _, row := range rows {
		out = append(out, core.M{"id": row.ID, "serial": row.Serial, "department": row.Department, "reason": row.Reason, "requester": row.Requester,
			"status": row.Status, "created_at": row.CreatedAt, "expires_at": row.ExpiresAt, "decision": row.Decision.Map()})
	}
	return out, nil
}

func requestApproval(c *core.Ctx) (any, error) {
	var body struct {
		Serial     string `json:"serial"`
		Department string `json:"department"`
		Reason     string `json:"reason"`
		ExpiresAt  string `json:"expires_at"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Len("serial", body.Serial, 2, 200)
	v.Pattern("serial", body.Serial, serialShape)
	v.Len("department", body.Department, 0, 200)
	v.Len("reason", body.Reason, 5, 2000)
	expires := moment(&v, "expires_at", body.ExpiresAt)
	if err := v.Err(); err != nil {
		return nil, err
	}
	expiry, err := future(expires)
	if err != nil {
		return nil, err
	}
	approval := core.Approval{ID: core.UID(), Serial: body.Serial, Department: body.Department, Reason: body.Reason, Requester: c.User.Username,
		Status: "pending", CreatedAt: core.Now(), ExpiresAt: expiry, Decision: core.ToJSON(core.M{})}
	if err := core.Insert(c.Tx, "approval_requests", &approval); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "approval.requested", approval.ID, nil); err != nil {
		return nil, err
	}
	return core.Created(core.M{"id": approval.ID}), nil
}

// decideApproval closes a request. The one who decides must not be the one who asked; an approval
// puts the medium on the trusted list until the requested date.
func decideApproval(c *core.Ctx) (any, error) {
	var body struct {
		Decision string `json:"decision"`
		Comment  string `json:"comment"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.OneOf("decision", body.Decision, "approved", "rejected")
	v.Len("comment", body.Comment, 5, 2000)
	if err := v.Err(); err != nil {
		return nil, err
	}
	t := c.Tx
	approval, err := core.Get[core.Approval](t, "SELECT * FROM approval_requests WHERE id=?"+t.ForUpdate(), c.Param("approval_id"))
	if err != nil {
		return nil, err
	}
	switch {
	case approval == nil:
		return nil, core.NotFound()
	case approval.Status != "pending" || approval.ExpiresAt <= core.Now():
		return nil, core.Fail(http.StatusConflict, "Запрос уже обработан или истёк")
	case approval.Requester == c.User.Username:
		return nil, core.Fail(http.StatusConflict, "Согласующий должен отличаться от заявителя")
	}
	decision := core.M{"by": c.User.Username, "at": core.Now(), "comment": body.Comment}
	if _, err := t.Exec("UPDATE approval_requests SET status=?, decision=? WHERE id=?", body.Decision, core.ToJSON(decision), approval.ID); err != nil {
		return nil, err
	}
	if body.Decision == "approved" {
		device, fresh, err := deviceBySerial(t, approval.Serial)
		if err != nil {
			return nil, err
		}
		device.Name, device.Department, device.ExpiresAt = approval.Serial, approval.Department, approval.ExpiresAt
		device.ApprovedBy, device.Reason, device.Enabled = c.User.Username, approval.Reason, true
		if err := saveDevice(t, device, fresh); err != nil {
			return nil, err
		}
	}
	if err := c.Audit(c.User.Username, "approval."+body.Decision, approval.ID, core.M{"comment": body.Comment}); err != nil {
		return nil, err
	}
	return core.M{"ok": true, "note": "Разрешение доверия не отменяет внешние запреты Windows и не выполняет системные команды."}, nil
}

// ---- notification centre ----

func notifications(c *core.Ctx) (any, error) {
	seen, err := core.Column[string](c.Tx, "SELECT notification_id FROM notification_reads WHERE user_id=?", c.User.ID)
	if err != nil {
		return nil, err
	}
	read := map[string]bool{}
	for _, id := range seen {
		read[id] = true
	}
	rows, err := core.Select[core.Notification](c.Tx, "SELECT * FROM notifications ORDER BY created_at DESC LIMIT 100")
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for _, row := range rows {
		out = append(out, core.M{"id": row.ID, "incident_id": row.IncidentID, "title": row.Title, "severity": row.Severity, "created_at": row.CreatedAt, "read": read[row.ID]})
	}
	return out, nil
}

func markRead(c *core.Ctx) (any, error) {
	id := c.Param("notification_id")
	known, err := core.Scalar[string](c.Tx, "SELECT id FROM notifications WHERE id=?", id)
	if err != nil {
		return nil, err
	}
	if known == "" {
		return nil, core.NotFound()
	}
	already, err := core.Scalar[string](c.Tx, "SELECT notification_id FROM notification_reads WHERE user_id=? AND notification_id=?", c.User.ID, id)
	if err != nil {
		return nil, err
	}
	if already == "" {
		if err := core.Insert(c.Tx, "notification_reads", &core.NotificationRead{UserID: c.User.ID, NotificationID: id}); err != nil {
			return nil, err
		}
	}
	return core.M{"ok": true}, nil
}
