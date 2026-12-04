package operations

import (
	"bytes"
	"encoding/json"
	"sort"

	"universitydlp/internal/core"
)

// report is the readiness snapshot ("university-dlp.readiness.v1"): what the server observes about
// itself at one moment. It states observations; it does not certify that nothing leaked.
type report struct {
	Schema        string `json:"schema"`
	GeneratedAt   string `json:"generated_at"`
	ServerVersion string `json:"server_version"`
	State         string `json:"state"`
	Fleet         struct {
		Registered int `json:"registered"`
		Enabled    int `json:"enabled"`
		Online     int `json:"online"`
		Offline    int `json:"offline"`
		Disabled   int `json:"disabled"`
	} `json:"fleet"`
	Security struct {
		MFAEnforced       bool   `json:"mfa_enforced"`
		MFAMode           string `json:"mfa_mode"`
		PrivilegedEnabled int    `json:"enabled_privileged_accounts"`
		PrivilegedNoMFA   int    `json:"privileged_without_mfa"`
		SecureCookies     bool   `json:"secure_cookies"`
	} `json:"security"`
	Coverage      []channelCoverage `json:"coverage"`
	FindingsTotal int               `json:"operational_findings_total"`
	Findings      []findingSummary  `json:"operational_findings"`
	Backups       struct {
		Backup  *backupView `json:"backup"`
		Restore *backupView `json:"restore"`
	} `json:"backups"`
	MonitorLastRun            core.JSON `json:"monitor_last_run"`
	Audit                     core.M    `json:"audit"`
	ExternalAcceptancePending []string  `json:"external_acceptance_pending"`
	Note                      string    `json:"note"`
}

type channelCoverage struct {
	Channel             string `json:"channel"`
	PublishedPolicies   int    `json:"published_policies"`
	TargetedEndpoints   int    `json:"targeted_endpoints"`
	OnlineObservers     int    `json:"online_agent_observers"`
	EnabledIntegrations int    `json:"enabled_integrations"`
	LastEventReceived   any    `json:"last_event_received"`
	Enforcement         string `json:"enforcement"`
}

type findingSummary struct {
	Kind     string `json:"kind"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
}

var findingOrder = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}

// clipboardObserver counts an online agent only after the clipboard helper acknowledges an assigned current policy.
func clipboardObserver(endpoint *core.Endpoint, publications []core.ActivePolicy) bool {
	if !core.SupportsClipboard(endpoint) {
		return false
	}
	state := endpoint.PolicyState.Map()
	for i := range publications {
		policy := &publications[i]
		if policy.Config.Channel != "clipboard" || !core.Assigned(&policy.Config, endpoint) {
			continue
		}
		receipt, _ := state[policy.ID].(core.M)
		if core.PolicyDeliveryState(policy, receipt, endpoint, true) == core.ExpectedPolicyReceipt(&policy.Config) {
			return true
		}
	}
	return false
}

func readiness(c *core.Ctx) (*report, error) {
	t := c.Tx
	config, err := core.MonitorConfiguration(t)
	if err != nil {
		return nil, err
	}
	clock := rightNow()
	out := &report{Schema: "university-dlp.readiness.v1", GeneratedAt: core.Stamp(clock), ServerVersion: core.Version}

	// The fleet is the registered computers, as the monitor and the licence count them: a record whose registration was
	// revoked stays for the history (enabled, with its last contact) but is no agent, neither enabled nor silent.
	endpoints, err := core.LoadEndpoints(t, "WHERE registered=?", true)
	if err != nil {
		return nil, err
	}
	var enabled, online []*core.Endpoint
	for i := range endpoints {
		e := &endpoints[i]
		if !e.Enabled {
			continue
		}
		enabled = append(enabled, e)
		if core.EndpointReachable(e, config["offline_seconds"], clock) {
			online = append(online, e)
		}
	}
	out.Fleet.Registered, out.Fleet.Enabled, out.Fleet.Online = len(endpoints), len(enabled), len(online)
	out.Fleet.Offline, out.Fleet.Disabled = len(enabled)-len(online), len(endpoints)-len(enabled)

	published, err := core.ActivePolicies(t, true)
	if err != nil {
		return nil, err
	}
	publications := []core.ActivePolicy{}
	for _, policy := range published {
		if core.InEffect(&policy.Config, clock) {
			publications = append(publications, policy)
		}
	}
	// targeted counts the enabled computers that at least one policy of the channel applies to ("" = any channel).
	targeted := func(channel string) int {
		count := 0
		for _, e := range enabled {
			for i := range publications {
				if (channel == "" || publications[i].Config.Channel == channel) && core.Assigned(&publications[i].Config, e) {
					count++
					break
				}
			}
		}
		return count
	}
	sources, err := core.Column[string](t, "SELECT channel FROM integrations WHERE enabled=?", true)
	if err != nil {
		return nil, err
	}
	// A mail server that asks the DLP server about every letter is the source of the channel «email» (EM-01).
	gateways, err := core.Scalar[int](t, "SELECT count(*) FROM mail_gateways WHERE enabled=?", true)
	if err != nil {
		return nil, err
	}
	for range gateways {
		sources = append(sources, "email")
	}
	for _, channel := range core.PolicyChannels() {
		row := channelCoverage{Channel: channel, TargetedEndpoints: targeted(channel),
			Enforcement: "Требует отдельного подтверждения; показатели назначения/наблюдения не доказывают предотвращение"}
		for i := range publications {
			if publications[i].Config.Channel == channel {
				row.PublishedPolicies++
			}
		}
		watcher := observer(channel)
		if channel == "web" {
			// Browser extensions provide agent observations for web traffic. Sites can also use a log collector.
			watcher = "web.upload"
		}
		for _, e := range online {
			if channel == "clipboard" {
				if clipboardObserver(e, publications) {
					row.OnlineObservers++
				}
				continue
			}
			if watcher != "" && e.HasCapability(watcher) {
				row.OnlineObservers++
			}
		}
		for _, source := range sources {
			if source == channel {
				row.EnabledIntegrations++
			}
		}
		latest, err := core.Events().Newest(t, core.EventQuery{Channel: channel})
		if err != nil {
			return nil, err
		}
		if latest != "" {
			row.LastEventReceived = latest
		}
		out.Coverage = append(out.Coverage, row)
	}

	issues, err := conditions(t, clock, core.Stamp)
	if err != nil {
		return nil, err
	}
	out.FindingsTotal = len(issues.items)
	sort.SliceStable(issues.items, func(i, j int) bool {
		return findingOrder[issues.items[i].severity] < findingOrder[issues.items[j].severity]
	})
	out.Findings = []findingSummary{}
	for _, item := range issues.items[:min(len(issues.items), 200)] {
		out.Findings = append(out.Findings, findingSummary{item.kind, item.title, item.severity})
	}

	roles, args := core.In(core.Keys(core.Privileged))
	admins, err := core.Select[core.User](t, "SELECT * FROM users WHERE enabled=? AND (role IN ("+roles+") OR id IN (SELECT user_id FROM user_roles WHERE role_id IN ("+roles+")))",
		append(append([]any{true}, args...), args...)...)
	if err != nil {
		return nil, err
	}
	out.Security.MFAEnforced, out.Security.MFAMode, out.Security.SecureCookies = c.App.MFARequired(), c.App.MFAMode(), c.App.Cfg.CookieSecure
	out.Security.PrivilegedEnabled = len(admins)
	for i := range admins {
		if !admins[i].MFAEnabled {
			out.Security.PrivilegedNoMFA++
		}
	}
	switch {
	case len(enabled) == 0:
		out.State = "unknown"
	case len(issues.items) > 0 || targeted("") < len(enabled) || !out.Security.MFAEnforced || out.Security.PrivilegedNoMFA > 0:
		out.State = "requires_attention"
	default:
		out.State = "checks_passed_with_external_acceptance_pending"
	}

	lastSuccess := func(kind string) (*backupView, error) {
		latest, err := core.Get[core.BackupRun](t, "SELECT * FROM backup_runs WHERE kind=? AND status='succeeded' ORDER BY occurred_at DESC LIMIT 1", kind)
		if err != nil || latest == nil {
			return nil, err
		}
		return backupJSON(latest), nil
	}
	if out.Backups.Backup, err = lastSuccess("backup"); err != nil {
		return nil, err
	}
	if out.Backups.Restore, err = lastSuccess("restore"); err != nil {
		return nil, err
	}
	if out.MonitorLastRun, _, err = core.GetSetting(t, "monitor_last_run"); err != nil {
		return nil, err
	}
	if out.Audit, err = core.AuditIntegrity(t); err != nil {
		return nil, err
	}
	out.ExternalAcceptancePending = []string{
		"Физическая USB-блокировка и откат на целевых Windows",
		"Установка подписанного агента и обновлений как службы",
		"Проверка реальных шлюзов, сети, Proxmox и эксплуатационных показателей",
	}
	out.Note = "Снимок наблюдаемых данных. Сведения о резервировании сообщаются службой/оператором; содержимое архива сервер не проверяет. Отсутствие тревог не удостоверяет отсутствие утечки."
	return out, nil
}

// seal signs a report with the audit key. The prefix keeps the signature from being valid for anything else the key signs.
func seal(report any) (string, error) {
	key, err := core.AuditKey()
	if err != nil {
		return "", err
	}
	return core.HMACHex(key, append([]byte("readiness-report:v1:"), core.Canonical(report)...)), nil
}

func readinessView(c *core.Ctx) (any, error) { return readiness(c) }

// readinessDownload hands out the snapshot together with its signature, so that a copy kept elsewhere
// can later be checked for changes (readinessVerify).
func readinessDownload(c *core.Ctx) (any, error) {
	// The snapshot is the view of «Покрытие защиты» (audit) taken out of the system (export, the right of the
	// route): both are needed, as the console shows the button only to whom holds both.
	if err := c.Require("audit"); err != nil {
		return nil, err
	}
	snapshot, err := readiness(c)
	if err != nil {
		return nil, err
	}
	signature, err := seal(snapshot)
	if err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "operations.readiness_exported", "", core.M{"generated_at": snapshot.GeneratedAt}); err != nil {
		return nil, err
	}
	var file bytes.Buffer
	encoder := json.NewEncoder(&file)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	err = encoder.Encode(struct {
		Report    *report `json:"report"`
		Signature string  `json:"hmac_sha256"`
	}{snapshot, signature})
	if err != nil {
		return nil, err
	}
	return core.File("dlp-readiness.json", "application/json", bytes.TrimRight(file.Bytes(), "\n")), nil
}

func readinessVerify(c *core.Ctx) (any, error) {
	// Numbers keep their written form, so the signature is computed over what was signed.
	decoder := json.NewDecoder(bytes.NewReader(c.Body))
	decoder.UseNumber()
	var body map[string]any
	if err := decoder.Decode(&body); err != nil || body == nil {
		return nil, core.Invalid("", "Требуется объект JSON")
	}
	content, present := body["report"]
	if !present {
		content = core.M{}
	}
	expected, err := seal(content)
	if err != nil {
		return nil, err
	}
	received, _ := body["hmac_sha256"].(string)
	return core.M{
		"valid": core.SameText(expected, received),
		"note":  "Проверка целостности снимка не удостоверяет актуальность или промышленную готовность.",
	}, nil
}
