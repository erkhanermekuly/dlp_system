package operations

import (
	"slices"
	"strings"
	"time"

	"universitydlp/internal/core"
)

// The channel totals in readiness measure different populations. This map reconciles
// scope, current receipts and observation on the same computer at the same instant.
type coverageCell struct {
	State        string   `json:"state"`
	Assigned     int      `json:"assigned"`
	Acknowledged int      `json:"acknowledged"`
	Reasons      []string `json:"reasons,omitempty"`
}

func (cell *coverageCell) reason(code string) {
	if !slices.Contains(cell.Reasons, code) {
		cell.Reasons = append(cell.Reasons, code)
	}
}

type coverageDevice struct {
	ID                string                   `json:"id"`
	Hostname          string                   `json:"hostname"`
	Department        string                   `json:"department"`
	AgentVersion      string                   `json:"agent_version"`
	LastSeen          string                   `json:"last_seen"`
	Reachable         bool                     `json:"reachable"`
	Enabled           bool                     `json:"enabled"`
	Channels          map[string]*coverageCell `json:"channels"`
	BrowserExtensions []core.BrowserExtension  `json:"browser_extensions"`
}

type coverageEvidence struct {
	integrations map[string]map[string]bool
	gateways     []core.Endpoint
	tested       map[string]map[string]core.EnforcementTest
}

func loadCoverageEvidence(t *core.Tx, clock time.Time) (*coverageEvidence, error) {
	info := &coverageEvidence{integrations: map[string]map[string]bool{}, tested: map[string]map[string]core.EnforcementTest{}}
	sources, err := core.Select[core.Integration](t, "SELECT channel, endpoint_ids FROM integrations WHERE enabled=?", true)
	if err != nil {
		return nil, err
	}
	for _, s := range sources {
		if info.integrations[s.Channel] == nil {
			info.integrations[s.Channel] = map[string]bool{}
		}
		for _, id := range s.EndpointIDs.Strings() {
			info.integrations[s.Channel][id] = true
		}
	}
	// The mail gateway evaluates policies as its own endpoint, not under the
	// department, user or groups of the sender's PC.
	info.gateways, err = core.LoadEndpoints(t, "WHERE id IN (SELECT endpoint_id FROM mail_gateways WHERE enabled=?)", true)
	if err != nil {
		return nil, err
	}
	tests, err := core.Select[core.EnforcementTest](t, "SELECT endpoint_id, mechanism, os, agent_version FROM enforcement_tests WHERE expires_at>? ORDER BY tested_at", core.Stamp(clock))
	if err != nil {
		return nil, err
	}
	for _, test := range tests {
		if info.tested[test.EndpointID] == nil {
			info.tested[test.EndpointID] = map[string]core.EnforcementTest{}
		}
		info.tested[test.EndpointID][test.Mechanism] = test
	}
	return info, nil
}

// The downloads observer is a file watcher independent of the browser extension.
// For file policies the relevant watcher depends on where the file was written.
func policyObserver(config *core.PolicyConfig, caps map[string]bool) bool {
	switch config.Channel {
	case "web":
		return caps["web.upload"]
	case "file":
		if (config.BlocksOnRemovable() || config.BlocksInCloud()) && !caps["file.quarantine"] {
			return false
		}
		switch config.Location {
		case "cloud":
			return caps["file.cloud"]
		case "removable", "untrusted_removable":
			return caps["removable.write.audit"]
		}
		return caps["file.audit"] && (!config.InspectContent || caps["file.classification"])
	case "usb":
		return caps["usb.audit"] && (!config.DeniesUntrustedMedia() || caps["media.eject"])
	default:
		watcher := observer(config.Channel)
		return watcher != "" && caps[watcher]
	}
}

func (info *coverageEvidence) channel(e *core.Endpoint, channel string, policies []*core.ActivePolicy, live bool,
	receipts core.M, caps map[string]bool, extensions []core.BrowserExtension) *coverageCell {
	cell := &coverageCell{State: "unassigned", Assigned: len(policies)}
	if !e.Enabled {
		cell.State = "disabled"
		return cell
	}
	if len(policies) == 0 {
		return cell
	}
	external := info.integrations[channel][e.ID]
	if external {
		cell.reason("integration")
	}
	if channel == "email" {
		// A configured gateway or collector is not proof this computer sent mail through it.
		for _, p := range policies {
			for i := range info.gateways {
				if core.Assigned(&p.Config, &info.gateways[i]) {
					external = true
					cell.reason("mail_gateway")
					break
				}
			}
		}
		cell.State = "missing"
		if external {
			cell.State = "external"
		} else {
			cell.reason("no_source")
		}
		return cell
	}
	if !live {
		cell.State = "offline"
		if external {
			cell.State = "external"
		}
		cell.reason("agent_unavailable")
		return cell
	}
	observed := 0
	for _, p := range policies {
		receipt, _ := receipts[p.ID].(core.M)
		state := core.PolicyDeliveryState(p, receipt, e, true)
		if state == core.ExpectedPolicyReceipt(&p.Config) {
			cell.Acknowledged++
		} else {
			cell.reason(state)
		}
		if policyObserver(&p.Config, caps) {
			observed++
		}
		if core.NativeUSBPolicy(&p.Config) {
			test, ok := info.tested[e.ID][core.EnforcementMechanism(&p.Config)]
			if !ok || test.OS != e.OS || test.AgentVersion != e.AgentVersion {
				cell.reason("usb_test")
			}
		}
	}
	// No independent print watcher readiness is advertised. A print receipt
	// alone does not establish whether the spooler log can be read.
	if channel == "print" {
		cell.State = "missing"
		cell.reason("print_unverified")
		if external {
			cell.State = "external"
		} else if cell.Acknowledged > 0 {
			cell.State = "partial"
		}
		return cell
	}
	if observed < cell.Assigned {
		cell.reason("observer_missing")
	}
	if channel == "web" {
		switch {
		case extensions == nil:
			cell.reason("browser_unreported")
		case len(extensions) == 0:
			cell.State = "idle"
			cell.Reasons = []string{"no_browser"}
			if external {
				cell.reason("integration")
			}
			return cell
		default:
			active := 0
			for _, browser := range extensions {
				if browser.Status == "active" {
					active++
				}
			}
			if active < len(extensions) {
				cell.reason("browser_incomplete")
			}
			if active == 0 {
				observed = 0
			}
		}
	}
	switch {
	case observed == 0 && external:
		cell.State = "external"
	case observed == 0:
		cell.State = "missing"
	case observed < cell.Assigned || cell.Acknowledged < cell.Assigned ||
		slices.Contains(cell.Reasons, "usb_test") || slices.Contains(cell.Reasons, "browser_unreported") || slices.Contains(cell.Reasons, "browser_incomplete"):
		cell.State = "partial"
	default:
		cell.State = "confirmed"
	}
	return cell
}

func (info *coverageEvidence) device(e *core.Endpoint, policies []core.ActivePolicy, offline int, clock time.Time) coverageDevice {
	row := coverageDevice{ID: e.ID, Hostname: e.Hostname, Department: e.Department, AgentVersion: e.AgentVersion,
		LastSeen: e.LastSeen, Reachable: core.EndpointReachable(e, offline, clock), Enabled: e.Enabled,
		Channels: map[string]*coverageCell{}, BrowserExtensions: core.BrowserExtensions(e)}
	scoped := map[string][]*core.ActivePolicy{}
	for i := range policies {
		policy := &policies[i]
		if core.Assigned(&policy.Config, e) {
			channel := policy.Config.Channel
			scoped[channel] = append(scoped[channel], policy)
		}
	}
	caps := map[string]bool{}
	for _, cap := range e.Capabilities.Strings() {
		caps[cap] = true
	}
	receipts := e.PolicyState.Map()
	for _, channel := range core.PolicyChannels() {
		row.Channels[channel] = info.channel(e, channel, scoped[channel], row.Reachable, receipts, caps, row.BrowserExtensions)
	}
	return row
}

func coverageMap(c *core.Ctx) (any, error) {
	if err := c.Require("read"); err != nil {
		return nil, err
	}
	offset, err := c.QueryInt("offset", 0)
	if err != nil {
		return nil, err
	}
	limit, err := c.QueryInt("limit", 25)
	if err != nil {
		return nil, err
	}
	offset, limit = max(0, offset), min(100, max(1, limit))
	channel, state := c.Query("channel"), c.Query("state")
	var check core.Check
	check.OneOf("channel", channel, append(core.PolicyChannels(), "")...)
	check.OneOf("state", state, "", "confirmed", "partial", "missing", "external", "offline", "disabled", "idle", "unassigned")
	if err := check.Err(); err != nil {
		return nil, err
	}
	offline, err := core.OfflineSeconds(c.Tx)
	if err != nil {
		return nil, err
	}
	clock := rightNow()
	policies, err := core.ActivePolicies(c.Tx, false)
	if err != nil {
		return nil, err
	}
	info, err := loadCoverageEvidence(c.Tx, clock)
	if err != nil {
		return nil, err
	}
	endpoints, err := core.LoadEndpoints(c.Tx, "WHERE registered=? AND "+core.Computers+" ORDER BY hostname,id", true)
	if err != nil {
		return nil, err
	}
	search := foldCase.String(core.Truncate(strings.TrimSpace(c.Query("q")), 200))
	items := []coverageDevice{}
	total := 0
	for i := range endpoints {
		e := &endpoints[i]
		if search != "" && !strings.Contains(foldCase.String(e.Hostname), search) && !strings.Contains(foldCase.String(e.Department), search) {
			continue
		}
		// Without a state filter we can count the other pages without decoding
		// all their receipts, browser reports and capability lists.
		if state == "" && (total < offset || len(items) == limit) {
			total++
			continue
		}
		row := info.device(e, policies, offline, clock)
		if state != "" {
			match := false
			for name, cell := range row.Channels {
				if (channel == "" || channel == name) && cell.State == state {
					match = true
					break
				}
			}
			if !match {
				continue
			}
		}
		if total >= offset && len(items) < limit {
			items = append(items, row)
		}
		total++
	}
	return core.M{"generated_at": core.Stamp(clock), "items": items, "total": total, "offline_seconds": offline}, nil
}
