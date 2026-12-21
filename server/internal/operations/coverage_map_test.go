package operations

import (
	"slices"
	"testing"
	"time"

	"universitydlp/internal/core"
)

func TestCoverageMatchesPolicyVersionCapabilitiesAndUSBTest(t *testing.T) {
	now := time.Now()
	e := &core.Endpoint{ID: "pc", OS: "Windows 11", AgentVersion: "0.9.23", Registered: true, Enabled: true, LastSeen: core.Stamp(now),
		Department: "math", Groups: []string{"lab"}, Capabilities: core.ToJSON([]string{"usb.policy", "usb.audit", "file.cloud", "file.quarantine", "file.download"}),
		PolicyState: core.ToJSON(core.M{
			"usb":       core.M{"version": 1, "status": "configured_pending_test"},
			"cloud":     core.M{"version": 2, "status": "quarantine"},
			"downloads": core.M{"version": 1, "status": "download"},
			"bad":       core.M{"version": 1, "status": "audit"},
		}),
	}
	policies := []core.ActivePolicy{
		{ID: "usb", Version: 1, Config: core.PolicyConfig{Channel: "usb", Mode: "block", Condition: "any", USBAction: "deny_write"}},
		{ID: "cloud", Version: 2, Config: core.PolicyConfig{Channel: "file", Mode: "block", Location: "cloud", Group: "lab"}},
		{ID: "downloads", Version: 1, Config: core.PolicyConfig{Channel: "download", Mode: "block", Department: "math"}},
		{ID: "excluded", Version: 1, Config: core.PolicyConfig{Channel: "clipboard", Group: "admin"}},
	}
	info := &coverageEvidence{}
	check := func(channel, want string) {
		t.Helper()
		cell := info.device(e, policies, 300, now).Channels[channel]
		if cell.State != want {
			t.Fatalf("%s = %+v, want %s", channel, cell, want)
		}
	}
	check("usb", "partial")
	check("file", "confirmed")
	check("download", "confirmed")
	check("clipboard", "unassigned")

	mechanism := core.EnforcementMechanism(&policies[0].Config)
	info.tested = map[string]map[string]core.EnforcementTest{"pc": {mechanism: {OS: e.OS, AgentVersion: e.AgentVersion}}}
	check("usb", "confirmed")
	e.AgentVersion = "0.9.24"
	check("usb", "partial")
	policies = append(policies, core.ActivePolicy{ID: "bad", Version: 2, Config: core.PolicyConfig{Channel: "file", Mode: "audit", Location: "removable"}})
	file := info.device(e, policies, 300, now).Channels["file"]
	if file.State != "partial" || file.Assigned != 2 || file.Acknowledged != 1 || !slices.Contains(file.Reasons, "version_mismatch") || !slices.Contains(file.Reasons, "observer_missing") {
		t.Fatalf("expected one current rule and one stale rule with no watcher, got %+v", file)
	}
	e.LastEventType, e.LastEventAt, e.LastEventReceived = "agent.stop_authorized", e.LastSeen, e.LastSeen
	check("usb", "offline")
}

func TestCoverageExternalSourceIsNotLocalConfirmation(t *testing.T) {
	now := time.Now()
	e := &core.Endpoint{ID: "pc", Department: "math", Enabled: true, Registered: true, LastSeen: core.Stamp(now),
		PolicyState: core.ToJSON(core.M{"print": core.M{"version": 1, "status": "audit"}})}
	policies := []core.ActivePolicy{
		{ID: "mail", Version: 1, Config: core.PolicyConfig{Channel: "email", Mode: "audit", Department: "math"}},
		{ID: "print", Version: 1, Config: core.PolicyConfig{Channel: "print", Mode: "audit"}},
		{ID: "web", Version: 1, Config: core.PolicyConfig{Channel: "web", Mode: "audit"}},
	}
	info := &coverageEvidence{gateways: []core.Endpoint{{ID: "gateway"}}, integrations: map[string]map[string]bool{
		"print": {"other": true}, "web": {"pc": true},
	}}
	cells := info.device(e, policies, 300, now).Channels
	if cells["email"].State != "missing" || cells["print"].State != "partial" || cells["web"].State != "external" {
		t.Fatalf("source assigned elsewhere counted as local coverage: %+v %+v %+v", cells["email"], cells["print"], cells["web"])
	}
	policies[0].Config.Department = ""
	info.integrations["print"]["pc"] = true
	cells = info.device(e, policies, 300, now).Channels
	if cells["email"].State != "external" || cells["print"].State != "external" || !slices.Contains(cells["email"].Reasons, "mail_gateway") {
		t.Fatalf("expected external source: %+v %+v", cells["email"], cells["print"])
	}
}
