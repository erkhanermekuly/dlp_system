package enterprise

import (
	"strings"
	"time"

	"universitydlp/internal/core"
)

// The licence of the installation (ТЗ 2.1, LC-05): its state for the console and the offline activation — the vendor's
// signed file is pasted or uploaded, the server checks the signature and keeps it.

func licenseState(c *core.Ctx) (any, error) {
	agents, err := core.RegisteredAgents(c.Tx)
	if err != nil {
		return nil, err
	}
	out := core.M{"installed": false, "required": core.LicenseRequired(), "agents": agents, "key_configured": core.LicenseKeyConfigured()}
	license, err := core.InstalledLicense(c.Tx)
	if err != nil || license == nil {
		return out, err
	}
	expired := license.Expired(time.Now())
	out["installed"], out["id"], out["licensee"], out["max_agents"] = true, license.ID, license.Licensee, license.MaxAgents
	out["issued_at"], out["expires_at"], out["expired"], out["full"] = license.IssuedAt, license.ExpiresAt, expired, agents >= license.MaxAgents
	return out, nil
}

func installLicense(c *core.Ctx) (any, error) {
	if err := core.RequireConfirmation(c); err != nil {
		return nil, err
	}
	var body struct {
		License string `json:"license"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Len("license", strings.TrimSpace(body.License), 10, 20000)
	if err := v.Err(); err != nil {
		return nil, err
	}
	license, err := core.VerifyLicense(body.License)
	if err != nil {
		return nil, err
	}
	if err := core.InstallLicense(c.Tx, license); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "license.installed", license.ID, core.M{"licensee": license.Licensee, "max_agents": license.MaxAgents,
		"expires_at": license.ExpiresAt}); err != nil {
		return nil, err
	}
	return licenseState(c)
}
