package core

import (
	"strconv"
	"strings"
	"time"
)

// AgentTargetDefault is the agent version built from this source tree. Administrators change the target in the console.
const AgentTargetDefault = "0.9.16"

// ---- endpoints ----

func fillGroups(t *Tx, endpoints []Endpoint) error {
	if len(endpoints) == 0 {
		return nil
	}
	query := "SELECT m.endpoint_id, g.name FROM endpoint_group_members m JOIN endpoint_groups g ON g.id = m.group_id"
	var args []any
	if len(endpoints) <= 50 {
		ids := make([]string, len(endpoints))
		for i := range endpoints {
			ids[i] = endpoints[i].ID
		}
		list, values := In(ids)
		query, args = query+" WHERE m.endpoint_id IN ("+list+")", values
	}
	rows, err := t.Query(query+" ORDER BY g.name", args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	groups := map[string][]string{}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return err
		}
		groups[id] = append(groups[id], name)
	}
	for i := range endpoints {
		endpoints[i].Groups = groups[endpoints[i].ID]
	}
	return rows.Err()
}

// endpointRow is a device as it is read: its row, and whether an incident of self-protection of the computer is
// open. The registry status depends on that (DR-02); read with the row itself, it costs a list no query more.
type endpointRow struct {
	Endpoint
	Protection bool `db:"protection_incident"`
}

const endpointRows = "SELECT endpoints.*, EXISTS (SELECT 1 FROM incidents i WHERE i.endpoint_id = endpoints.id AND i.policy_id = '" + SelfProtectionPolicyID +
	"' AND i.status IN ('new','assigned','investigating','waiting')) AS protection_incident FROM endpoints "

// Computers is the condition of the endpoint records of computers: a mail server that asks about letters speaks for an
// endpoint record of its own (internal/mailgate), which is no computer and is not listed with them.
const Computers = "id NOT IN (SELECT endpoint_id FROM mail_gateways)"

// LoadEndpoints returns devices with their group memberships. tail is what follows "FROM endpoints":
// "", "WHERE department=?", "ORDER BY last_seen DESC LIMIT 1000" and so on.
func LoadEndpoints(t *Tx, tail string, args ...any) ([]Endpoint, error) {
	rows, err := Select[endpointRow](t, endpointRows+tail, args...)
	if err != nil {
		return nil, err
	}
	endpoints := make([]Endpoint, len(rows))
	for i := range rows {
		endpoints[i] = rows[i].Endpoint
		endpoints[i].ProtectionIncident = rows[i].Protection
	}
	return endpoints, fillGroups(t, endpoints)
}

// FindEndpoint returns the first device matching a condition, or nil.
func FindEndpoint(t *Tx, where string, args ...any) (*Endpoint, error) {
	endpoints, err := LoadEndpoints(t, "WHERE "+where+" LIMIT 1", args...)
	if err != nil || len(endpoints) == 0 {
		return nil, err
	}
	return &endpoints[0], nil
}

// EndpointByID returns a device, or nil.
func EndpointByID(t *Tx, id string) (*Endpoint, error) { return FindEndpoint(t, "id=?", id) }

// IsWindowsOS recognises Windows as named by the agents at registration.
func IsWindowsOS(value string) bool {
	os := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(value)), "microsoft ")
	return os == "windows" || strings.HasPrefix(os, "windows ")
}

// stopEvents are the events after which the agent no longer runs: a stop or a removal the officer authorised, or the
// service stopped, killed or removed against the rules of self-protection.
var stopEvents = map[string]bool{"agent.stop_authorized": true, "agent.tamper.stopped": true, "agent.tamper.killed": true, "agent.tamper.uninstall_denied": true}

// EndpointReachable reports whether recent agent data can be used as current telemetry.
// An explicit authorised stop supersedes a heartbeat until the agent sends another one.
func EndpointReachable(endpoint *Endpoint, offlineSeconds int, clock time.Time) bool {
	if endpoint == nil || !endpoint.Registered || !endpoint.Enabled {
		return false
	}
	seen, err := ParseTime(endpoint.LastSeen)
	if err != nil || clock.Sub(seen) > time.Duration(offlineSeconds)*time.Second {
		return false
	}
	if endpoint.LastEventType == "agent.stop_authorized" {
		stopped, err := ParseTime(endpoint.LastEventAt)
		received, receiptErr := ParseTime(endpoint.LastEventReceived)
		if err == nil && receiptErr == nil && !seen.After(stopped) && !seen.After(received) {
			return false
		}
	}
	return true
}

func (endpoint *Endpoint) HasCapability(capability string) bool {
	for _, name := range endpoint.Capabilities.Strings() {
		if name == capability {
			return true
		}
	}
	return false
}

// EndpointStatus is the state shown in the registry.
func EndpointStatus(endpoint *Endpoint, offlineSeconds int) string {
	switch {
	case !endpoint.Registered:
		return "unregistered"
	case !endpoint.Enabled:
		return "disabled"
	}
	if seen, err := ParseTime(endpoint.LastSeen); err != nil || time.Since(seen).Seconds() > float64(offlineSeconds) {
		// Silent, and the last that is known of its agent is that it was stopped or removed (DR-02): the latest event
		// of the agent says so and no heartbeat came after it, or an incident of self-protection is still open.
		if endpoint.ProtectionIncident || stopEvents[endpoint.LastEventType] && endpoint.LastSeen <= endpoint.LastEventReceived {
			return "agent_stopped"
		}
		return "offline"
	}
	for _, state := range endpoint.PolicyState.Map() {
		if entry, ok := state.(M); ok && (entry["status"] == "failed" || entry["status"] == "unsupported" || entry["status"] == "no_browser_extension") {
			return "attention"
		}
	}
	return "active"
}

// EndpointJSON is the public form of a device.
func EndpointJSON(endpoint *Endpoint, offlineSeconds int) M {
	clock := time.Now()
	contactState, lastContact := agentContactState(endpoint, offlineSeconds, clock)
	return M{
		"id": endpoint.ID, "hostname": endpoint.Hostname, "username": endpoint.Username, "ip": endpoint.IP, "os": endpoint.OS,
		"agent_version": endpoint.AgentVersion, "department": endpoint.Department, "group": endpoint.Group,
		"enrolled_at": endpoint.EnrolledAt, "last_seen": endpoint.LastSeen, "enabled": endpoint.Enabled, "registered": endpoint.Registered,
		"policy_state": endpoint.PolicyState.Map(), "capabilities": endpoint.Capabilities.List(), "user_groups": endpoint.UserGroups.Strings(), "update_state": endpoint.UpdateState,
		"status": EndpointStatus(endpoint, offlineSeconds), "groups": endpoint.GroupNames(),
		"browser_extensions":      BrowserExtensions(endpoint),
		"agent_reachable":         EndpointReachable(endpoint, offlineSeconds, clock),
		"agent_contact_state":     contactState,
		"agent_last_contact_at":   lastContact,
		"certificate":             M{"issued": endpoint.CertSHA256 != "", "expires_at": endpoint.CertExpiresAt},
		"uninstall_allowed_until": endpoint.UninstallAllowedUntil,
		"uninstall_claimed_at":    endpoint.UninstallClaimedAt,
		"removal_state":           RemovalState(endpoint, clock),
	}
}

// EnforcementStatuses are the values of «enforcement_status» in the API (ТЗ, AP-05).
var EnforcementStatuses = []string{"audit", "allowed", "blocked", "approval_pending", "failed", "not_inspected"}

// EventOutcome interprets historical reports of a complete mass export using the evidence that was recorded.
// The stored event remains available without rewriting the incident history.
func EventOutcome(event *Event) string {
	if event.EventType == BulkExportEvent && event.Outcome == "blocked" {
		return bulkRecovery(event.Details.Map())
	}
	return event.Outcome
}

// EnforcementStatus is what was done about an event, in the vocabulary of AP-05: «blocked» only when a block
// mechanism confirmed it (the outcome the server recorded), «failed» when enforcement failed, «approval_pending» while a
// person waits for the officer, «not_inspected» when the content could not be read, «audit» when a rule recorded the
// action without stopping it, «allowed» when no rule was concerned. The stored outcome stays as it was («unverified»:
// the agent claimed a block no published rule asked for; it reads as «audit» here).
func EnforcementStatus(event *Event) string {
	details := event.Details.Map()
	outcome := EventOutcome(event)
	switch event.EventType {
	case DefenderThreatEvent, DefenderFolderEvent, RansomwareEvent:
		return outcome
	}
	switch {
	case outcome == "blocked":
		return "blocked"
	case outcome == "held":
		// A letter the mail server holds until the officer decides (PL-04): an approval that waits.
		return "approval_pending"
	case outcome == "failed":
		return "failed"
	case event.EventType == "usb.access_requested" || details["enforcement_status"] == "approval_pending":
		return "approval_pending"
	case event.EventType == BulkExportEvent || (outcome == "unverified" && bulkEvent(event.EventType, details)):
		return "audit"
	case details["inspection_status"] == "not_inspected" && text(details["reason"]) != "":
		return "not_inspected"
	case len(event.Matches.List()) == 0:
		return "allowed"
	}
	return "audit"
}

// EventJSON is the public form of an event with the device it came from.
func EventJSON(event *Event, hostname, department string) M {
	return M{
		"id": event.ID, "endpoint_id": event.EndpointID, "event_type": event.EventType, "occurred_at": event.OccurredAt,
		"received_at": event.ReceivedAt, "username": event.Username, "severity": event.Severity, "outcome": EventOutcome(event),
		"enforcement_status": EnforcementStatus(event), "details": event.Details.Map(), "matches": event.Matches.List(), "hostname": hostname, "department": department,
	}
}

// IncidentJSON is the public form of an incident with the device it concerns.
func IncidentJSON(incident *Incident, hostname, department string) M {
	return M{
		"id": incident.ID, "number": incident.Number, "title": incident.Title, "endpoint_id": incident.EndpointID,
		"policy_id": incident.PolicyID, "severity": incident.Severity, "status": incident.Status, "assignee": incident.Assignee,
		"created_at": incident.CreatedAt, "updated_at": incident.UpdatedAt, "resolution": incident.Resolution,
		"event_ids": incident.EventIDs.List(), "history": incident.History.List(), "hostname": hostname, "department": department, "username": incident.Username,
	}
}

// PolicyJSON is a policy as the console and the agents read it: the configuration plus identity and state.
func PolicyJSON(id, name, status string, version int, config JSON, updatedAt string) M {
	out := config.Map()
	out["id"], out["name"], out["status"], out["version"], out["updated_at"] = id, name, status, version, updatedAt
	return out
}

// ---- settings ----

// GetSetting returns the stored value of a setting; found is false when it was never saved.
func GetSetting(t *Tx, key string) (value JSON, found bool, err error) {
	row, err := Get[Setting](t, "SELECT * FROM settings WHERE "+quote("key")+"=?", key)
	if err != nil || row == nil {
		return nil, false, err
	}
	return row.Value, true, nil
}

// PutSetting saves a setting.
func PutSetting(t *Tx, key string, value any) error {
	changed, err := t.Exec("UPDATE settings SET value=? WHERE "+quote("key")+"=?", ToJSON(value), key)
	if err != nil || changed > 0 {
		return err
	}
	_, err = t.Exec("INSERT INTO settings ("+quote("key")+", value) VALUES (?, ?)", key, ToJSON(value))
	return err
}

// MonitorDefaults are the thresholds of the operational monitor until an administrator changes them.
var MonitorDefaults = map[string]int{
	"offline_seconds":        180,
	"delivery_grace_seconds": 180,
	"backup_max_hours":       24,
	"restore_max_days":       100, // DP-05: the restore check runs every quarter; a quarter and a few days
	"critical_minutes":       240,
	"high_minutes":           1440,
	"medium_minutes":         4320,
	"low_minutes":            10080,
	// IN-02: events of one user under one policy within this many minutes are gathered into one open incident.
	"incident_group_minutes": 60,
	// DP-06: free share of a disk of the installation below which an alert opens, and the delay of events
	// (the median over the computers) above which it does.
	"disk_free_percent":   10,
	"event_delay_seconds": 600,
	// DR-03: silence of an agent is counted only in working hours when work_hours_enabled is 1. The working day runs
	// from work_day_start_minute to work_day_end_minute (minutes after midnight) on the days of work_days_mask
	// (bit 0 Monday … bit 6 Sunday), local time UTC + work_utc_offset_minutes (Kazakhstan: +5 hours).
	"work_hours_enabled":      0,
	"work_day_start_minute":   480,
	"work_day_end_minute":     1140,
	"work_days_mask":          31,
	"work_utc_offset_minutes": 300,
	// IN-09: an alert opens when a person sent more files in the last 24 hours (removable media, sites, mail, desktop
	// messengers, print) than volume_anomaly_factor times their daily average over the 30 days before, and at least
	// volume_anomaly_min_files of them; 0 switches the rule off.
	"volume_anomaly_factor":    3,
	"volume_anomaly_min_files": 50,
}

// WorkingElapsed is how much of [from, to) falls in the working hours of the configuration; the whole span when
// working hours are not set (DR-03).
func WorkingElapsed(config map[string]int, from, to time.Time) time.Duration {
	if !to.After(from) {
		return 0
	}
	if config["work_hours_enabled"] != 1 {
		return to.Sub(from)
	}
	zone := time.FixedZone("work", config["work_utc_offset_minutes"]*60)
	start, end, mask := config["work_day_start_minute"], config["work_day_end_minute"], config["work_days_mask"]
	if end <= start || mask&127 == 0 {
		return 0
	}
	local, until := from.In(zone), to.In(zone)
	total := time.Duration(0)
	// Day by day; a silence of a year is 366 steps.
	for day := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, zone); day.Before(until); day = day.AddDate(0, 0, 1) {
		weekday := (int(day.Weekday()) + 6) % 7 // Monday 0 … Sunday 6
		if mask&(1<<weekday) == 0 {
			continue
		}
		open := day.Add(time.Duration(start) * time.Minute)
		shut := day.Add(time.Duration(end) * time.Minute)
		if open.Before(local) {
			open = local
		}
		if shut.After(until) {
			shut = until
		}
		if shut.After(open) {
			total += shut.Sub(open)
		}
	}
	return total
}

// MonitorConfiguration returns the thresholds in force (setting "operational_monitor" over the defaults).
func MonitorConfiguration(t *Tx) (map[string]int, error) {
	out := map[string]int{}
	for key, value := range MonitorDefaults {
		out[key] = value
	}
	stored, _, err := GetSetting(t, "operational_monitor")
	if err != nil {
		return nil, err
	}
	for key, value := range stored.Map() {
		if number, ok := value.(float64); ok {
			out[key] = int(number)
		}
	}
	return out, nil
}

// OfflineSeconds is how long an agent may stay silent before the device counts as offline.
func OfflineSeconds(t *Tx) (int, error) {
	config, err := MonitorConfiguration(t)
	return config["offline_seconds"], err
}

// ---- published policies ----

// ActivePolicy is the published version of a policy: what agents enforce and what events are judged by.
type ActivePolicy struct {
	ID        string
	Name      string
	Version   int
	Raw       JSON
	Config    PolicyConfig
	UpdatedAt string
	Author    string
}

// JSON is the policy as delivered to agents.
func (p *ActivePolicy) JSON() M {
	return PolicyJSON(p.ID, p.Name, "active", p.Version, p.Raw, p.UpdatedAt)
}

// InEffect is false while a published policy still waits for its start date.
func InEffect(config *PolicyConfig, clock time.Time) bool {
	if config.EffectiveFrom == "" {
		return true
	}
	start, err := ParseTime(config.EffectiveFrom)
	return err != nil || !start.After(clock)
}

// ActivePolicies returns the enabled publications. includeScheduled also returns those whose start date is still ahead.
func ActivePolicies(t *Tx, includeScheduled bool) ([]ActivePolicy, error) {
	rows, err := Select[Publication](t, "SELECT * FROM policy_publications WHERE enabled=?", true)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	out := []ActivePolicy{}
	for _, row := range rows {
		config := ParsePolicy(row.Config)
		if includeScheduled || InEffect(&config, now) {
			out = append(out, ActivePolicy{ID: row.PolicyID, Name: config.Name, Version: row.Version, Raw: row.Config, Config: config, UpdatedAt: row.PublishedAt, Author: row.Author})
		}
	}
	return out, nil
}

// AssignedPolicies returns the active policies that apply to a device.
func AssignedPolicies(t *Tx, endpoint *Endpoint) ([]ActivePolicy, error) {
	all, err := ActivePolicies(t, false)
	if err != nil {
		return nil, err
	}
	out := []ActivePolicy{}
	for _, policy := range all {
		if Assigned(&policy.Config, endpoint) {
			out = append(out, policy)
		}
	}
	return out, nil
}

// Publish makes the current version of a policy the published one.
func Publish(t *Tx, policy *Policy, author string) error {
	changed, err := t.Exec("UPDATE policy_publications SET version=?, config=?, author=?, enabled=?, published_at=? WHERE policy_id=?",
		policy.Version, policy.Config, author, true, Now(), policy.ID)
	if err != nil {
		return err
	}
	if changed == 0 {
		if err := Insert(t, "policy_publications", &Publication{PolicyID: policy.ID, Version: policy.Version, Config: policy.Config, Enabled: true, PublishedAt: Now(), Author: author}); err != nil {
			return err
		}
	}
	config := ParsePolicy(policy.Config)
	return ReplaceAssignments(t, policy.ID, policy.Version, &config)
}

// InitializePublications gives every active policy a publication (installations that predate publications).
func InitializePublications(t *Tx) error {
	policies, err := Select[Policy](t, "SELECT * FROM policies WHERE status='active' AND id NOT IN (SELECT policy_id FROM policy_publications)")
	if err != nil {
		return err
	}
	for i := range policies {
		if err := Insert(t, "policy_publications", &Publication{PolicyID: policies[i].ID, Version: policies[i].Version, Config: policies[i].Config, Enabled: true, PublishedAt: Now(), Author: "migration-0.2.0"}); err != nil {
			return err
		}
		config := ParsePolicy(policies[i].Config)
		if err := ReplaceAssignments(t, policies[i].ID, policies[i].Version, &config); err != nil {
			return err
		}
	}
	return nil
}

// ReplaceAssignments rewrites the scope rows of a policy; a nil config only removes them.
// Rows of one policy are combined with AND, exactly as rule evaluation does.
func ReplaceAssignments(t *Tx, policyID string, version int, config *PolicyConfig) error {
	if _, err := t.Exec("DELETE FROM policy_assignments WHERE policy_id=?", policyID); err != nil {
		return err
	}
	if config == nil {
		return nil
	}
	type target struct{ kind, value string }
	var targets []target
	if config.Department != "" {
		targets = append(targets, target{"department", config.Department})
	}
	if config.Group != "" {
		targets = append(targets, target{"group", config.Group})
	}
	for _, id := range config.EndpointIDs {
		targets = append(targets, target{"endpoint", id})
	}
	if len(targets) == 0 {
		targets = []target{{"all", ""}}
	}
	for _, item := range targets {
		if err := Insert(t, "policy_assignments", &PolicyAssignment{ID: UID(), PolicyID: policyID, Version: version, TargetType: item.kind, Target: Truncate(item.value, 200), CreatedAt: Now()}); err != nil {
			return err
		}
	}
	return nil
}

// QuarantineMechanism is the block of a file on a removable medium: the agent moves the file that matched into its
// quarantine folder on the computer and reports for each file what really happened.
const QuarantineMechanism = "agent.removable.quarantine"

// BlocksOnRemovable tells whether the rule asks the agent to take matching files off removable media.
func (p *PolicyConfig) BlocksOnRemovable() bool {
	return p.Channel == "file" && p.Mode == "block" && (p.Location == "removable" || p.Location == "untrusted_removable")
}

// CloudMechanism is the block of a file in a folder a client of cloud storage synchronises: the agent moves the file
// that matched out of the folder into its quarantine, as it does on a removable medium.
const CloudMechanism = "agent.cloud.quarantine"

// BlocksInCloud tells whether the rule asks the agent to take matching files out of the folders of cloud storage.
func (p *PolicyConfig) BlocksInCloud() bool {
	return p.Channel == "file" && p.Mode == "block" && p.Location == "cloud"
}

// BlocksDownloads tells whether the rule asks the agent to remove matching browser downloads.
func (p *PolicyConfig) BlocksDownloads() bool { return p.Channel == "download" && p.Mode == "block" }

// BrowserMechanism is the block of a file on its way to a site: the browser extension holds the file, the agent
// inspects it and refuses it before the page ever receives it.
const BrowserMechanism = "browser.extension"

// ClipboardMechanism is used when the agent clears protected text from the system clipboard and when an existing
// web rule removes clipboard contents while a desktop AI application is in front.
const ClipboardMechanism = "agent.clipboard"

// ClipboardCopyEvent reports the text decision without including the clipboard contents.
const ClipboardCopyEvent = "clipboard.copy"

// ClipboardCapability is advertised by agents able to inspect clipboard text across applications.
const ClipboardCapability = "clipboard.copy"

// BlocksClipboard is the channel that applies at copy time regardless of the current application.
func (p *PolicyConfig) BlocksClipboard() bool { return p.Channel == "clipboard" && p.Mode == "block" }

// BlocksInBrowser tells whether the rule asks to refuse matching files and text sent through a browser — and, by the
// same rule, pasted into the desktop application of the service.
func (p *PolicyConfig) BlocksInBrowser() bool { return p.Channel == "web" && p.Mode == "block" }

// HoldsInBrowser tells whether the rule holds matching files and text sent through a browser until the officer lets
// them through (the mode «approval» of the channel «web», PL-04): what matched does not leave the browser, and the
// person may ask for it from the window that says so.
func (p *PolicyConfig) HoldsInBrowser() bool { return p.Channel == "web" && p.Mode == "approval" }

// ScreenMechanism is the block of a screenshot: the agent reads the text of a picture that reached the clipboard
// (PrintScreen, Win+Shift+S, the snipping tool, any program) or of a file in the screenshot folder, and takes a
// refused one away — off the clipboard for good, the file deleted.
const ScreenMechanism = "agent.screen"

// BlocksScreenshots tells whether the rule asks to take matching screenshots away.
func (p *PolicyConfig) BlocksScreenshots() bool { return p.Channel == "screen" && p.Mode == "block" }

// ProgramMechanism is the block of a program a policy forbids to run (MS-03): the agent closes it as soon as it
// starts and reports for every launch what really happened.
const ProgramMechanism = "agent.process.terminate"

// BlocksPrograms tells whether the rule asks the agent to close the programs it lists.
func (p *PolicyConfig) BlocksPrograms() bool { return p.Channel == "app" && p.Mode == "block" }

// InstallMechanism is the refusal of Windows to install a USB storage device that is not allowed on the computer:
// the agent keeps the device installation restrictions in line with the media allowed there (US-02).
const InstallMechanism = "windows.device_install"

// MailMechanism is the decision of the mail server about a letter one of the university's people sends (EM-01 …
// EM-03): the mail server asks the DLP server about every letter before it takes it, and refuses or holds it on the
// answer. The event carries what the mail server was told to do and whether it enforces answers.
const MailMechanism = "mail.gateway"

// BlocksInMail tells whether the rule asks the mail server to refuse matching letters.
func (p *PolicyConfig) BlocksInMail() bool { return p.Channel == "email" && p.Mode == "block" }

// HoldsInMail tells whether the rule asks the mail server to hold matching letters until the officer lets them go or
// refuses them (the mode «approval» of the channel «email», PL-04).
func (p *PolicyConfig) HoldsInMail() bool { return p.Channel == "email" && p.Mode == "approval" }

// AgentReceipt is the status with which an agent confirms a blocking rule it carries out itself: the quarantine of
// files on removable media, the refusal of files in the browser, the ejection of media that are not allowed, the
// closing of forbidden programs. It is "" for every other rule: one that only registers, and the Windows prohibition
// of removable storage, which is admitted by the protocol of a physical test.
func AgentReceipt(config *PolicyConfig) string {
	switch {
	case config.BlocksOnRemovable() || config.BlocksInCloud():
		return "quarantine"
	case config.BlocksDownloads():
		return "download"
	case config.BlocksInBrowser() || config.HoldsInBrowser():
		return "browser"
	case config.BlocksScreenshots():
		return "screen"
	case config.BlocksClipboard():
		return "clipboard"
	case config.DeniesUntrustedMedia():
		return "eject"
	case config.BlocksPrograms():
		return "program"
	case config.BlocksInMail() || config.HoldsInMail():
		return "mail"
	}
	return ""
}

// EnforcementMechanism is the mechanism a Block policy asks for: the quarantine of files on removable media, the
// refusal of files in the browser, the closing of a forbidden program, or one of the Windows Removable Storage
// Access prohibitions.
func EnforcementMechanism(config *PolicyConfig) string {
	if config.BlocksOnRemovable() {
		return QuarantineMechanism
	}
	if config.BlocksInCloud() {
		return CloudMechanism
	}
	if config.BlocksDownloads() {
		return DownloadMechanism
	}
	if config.BlocksInBrowser() || config.HoldsInBrowser() {
		return BrowserMechanism
	}
	if config.BlocksPrograms() {
		return ProgramMechanism
	}
	if config.BlocksScreenshots() {
		return ScreenMechanism
	}
	if config.BlocksClipboard() {
		return ClipboardMechanism
	}
	if config.BlocksInMail() || config.HoldsInMail() {
		return MailMechanism
	}
	if config.DeniesUntrustedMedia() {
		return EjectMechanism
	}
	if config.USBAction == "deny_all" {
		return "windows.removable_storage.deny_all"
	}
	return "windows.removable_storage.deny_write"
}

// BlockPublishError explains why a policy may not be published as blocking, or returns "".
// Block is admitted only where the actual prohibition was tested on that very device, OS and agent version.
func BlockPublishError(t *Tx, config *PolicyConfig) (string, error) {
	if config.Channel == "email" && (config.Mode == "block" || config.Mode == "approval") {
		// Carried out by the mail server, which asks the DLP server about every letter and refuses or holds it on the
		// answer (Почтовые сервисы → Проверка писем). Content rules read the letter on the server.
		if (config.Condition == "keyword" || config.Condition == "regex" || config.Condition == "classifier") && !config.InspectContent {
			return "Чтобы блокировать или задерживать письма по содержимому, разрешите проверку содержимого этой политикой.", nil
		}
		if config.Condition == "untrusted" {
			return "Условие «носитель не в списке доверенных» не относится к почте.", nil
		}
		return "", nil
	}
	if config.HoldsInBrowser() {
		// Carried out like a block in the browser — by the extension together with the agent — with the difference that
		// the person may ask the officer to let the held file or text through (Согласования отправки).
		if (config.Condition == "keyword" || config.Condition == "regex" || config.Condition == "classifier") && !config.InspectContent {
			return "Чтобы задерживать по содержимому, разрешите агенту проверять содержимое файлов этой политикой.", nil
		}
		if config.Condition == "untrusted" {
			return "Условие «носитель не в списке доверенных» не относится к отправке через браузер.", nil
		}
		return "", nil
	}
	if config.Mode == "approval" {
		return "Approval задерживает письма на почтовом сервере (канал «Электронная почта») и отправку через браузер (канал «Веб и облака»); носители согласуются по запросу с компьютера. Для других каналов этот режим нельзя публиковать как блокировку.", nil
	}
	if config.Mode != "block" {
		return "", nil
	}
	if config.BlocksDownloads() {
		if (config.Condition == "keyword" || config.Condition == "regex") && !config.InspectContent {
			return "Чтобы блокировать скачивание по содержимому, разрешите проверку содержимого этой политикой.", nil
		}
		return "", nil
	}
	if config.Channel == "file" {
		// The agent carries this block out itself and says for every file whether it worked, so no protocol of a
		// physical test is asked for. It works only where the file can be taken away: on removable media.
		switch {
		case !config.BlocksOnRemovable() && !config.BlocksInCloud():
			return "Block для файлов действует только на съёмных носителях и в папках облачных дисков: выберите «Только запись на съёмный носитель», «Только запись на недоверенный носитель» или «Только папки облачных дисков». Файл, записанный туда, перемещается в карантин на компьютере.", nil
		case (config.Condition == "keyword" || config.Condition == "regex" || config.Condition == "classifier") && !config.InspectContent:
			return "Чтобы блокировать по содержимому, разрешите агенту проверять содержимое файлов этой политикой.", nil
		}
		return "", nil
	}
	if config.Channel == "web" {
		// Carried out by the browser extension together with the agent, which reports every file it refused. A
		// computer without the extension says so in the receipt of the policy.
		if (config.Condition == "keyword" || config.Condition == "regex" || config.Condition == "classifier") && !config.InspectContent {
			return "Чтобы блокировать по содержимому, разрешите агенту проверять содержимое файлов этой политикой.", nil
		}
		if config.Condition == "untrusted" {
			return "Условие «носитель не в списке доверенных» не относится к отправке через браузер.", nil
		}
		return "", nil
	}
	if config.Channel == "app" {
		// Carried out by the agent itself: it closes a listed program when it starts and reports every launch.
		return "", nil
	}
	if config.BlocksClipboard() {
		return "", nil // the agent clears matching text and reports the result itself
	}
	if config.Channel == "screen" {
		// Carried out by the agent itself (0.9.6 and newer): it reads the text of every screenshot and takes away a
		// refused one, and reports it.
		if (config.Condition == "keyword" || config.Condition == "regex" || config.Condition == "classifier") && !config.InspectContent {
			return "Чтобы убирать снимки экрана по тексту на них, разрешите агенту проверять содержимое этой политикой.", nil
		}
		return "", nil
	}
	if config.DeniesUntrustedMedia() {
		// Carried out by the agent itself: it ejects a medium that is not allowed and reports each one.
		return "", nil
	}
	if config.Channel != "usb" || config.Condition != "any" || (config.USBAction != "deny_write" && config.USBAction != "deny_all") || len(config.Exceptions) > 0 || len(config.EndpointIDs) == 0 {
		return "Block для USB: либо условие «носитель не в списке доверенных» — агент извлекает носители, не разрешённые на компьютере; либо любое событие с deny_write или deny_all без исключений и с явно перечисленными испытанными устройствами — запрет Windows на все съёмные диски.", nil
	}
	mechanism := EnforcementMechanism(config)
	for _, id := range config.EndpointIDs {
		endpoint, err := EndpointByID(t, id)
		if err != nil {
			return "", err
		}
		test, err := Get[EnforcementTest](t, "SELECT * FROM enforcement_tests WHERE endpoint_id=? AND mechanism=? AND expires_at>? ORDER BY tested_at DESC LIMIT 1", id, mechanism, Now())
		if err != nil {
			return "", err
		}
		capable := false
		if endpoint != nil {
			for _, capability := range endpoint.Capabilities.Strings() {
				capable = capable || capability == "usb.policy"
			}
		}
		if endpoint == nil || !endpoint.Enabled || !capable || test == nil || test.OS != endpoint.OS || test.AgentVersion != endpoint.AgentVersion {
			return "Для каждого целевого устройства нужен действующий протокол фактического запрета именно этим механизмом на этой ОС и версии агента.", nil
		}
	}
	return "", nil
}

// TrustedSerials lists the media trusted for this device now. The agent needs the list to decide a blocking rule
// that spares trusted media: it acts before the server sees the event.
func TrustedSerials(t *Tx, endpoint *Endpoint) ([]string, error) {
	allowed, err := AllowedMedia(t, endpoint)
	if err != nil {
		return nil, err
	}
	serials := []string{}
	for _, medium := range allowed {
		serials = append(serials, medium.Serial)
	}
	return serials, nil
}

// Trusted reports whether a medium is on the trusted list for this device: inside the department and
// group scope of the permission and before its expiry.
func Trusted(t *Tx, serial string, endpoint *Endpoint) (bool, error) {
	device, err := Get[TrustedDevice](t, "SELECT * FROM trusted_devices WHERE serial=? AND enabled=?", serial, true)
	if err != nil {
		return false, err
	}
	if device != nil && (device.Department == "" || device.Department == endpoint.Department) &&
		(device.Group == "" || endpoint.InGroup(device.Group)) && device.ExpiresAt > Now() {
		return true, nil
	}
	// Or the security officer has opened this very medium on this very computer for a time.
	return granted(t, serial, endpoint)
}

// NotifyIncident adds the incident to the notification centre of the console.
func NotifyIncident(t *Tx, incident *Incident) error {
	return Insert(t, "notifications", &Notification{ID: UID(), IncidentID: incident.ID, Title: incident.Title, Severity: incident.Severity, CreatedAt: Now()})
}

// ---- directories ----

func getOrCreate(t *Tx, table, name string, insert func(id string) error) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", nil
	}
	id, err := Scalar[string](t, "SELECT id FROM "+table+" WHERE name=?", name)
	if err != nil || id != "" {
		return id, err
	}
	id = UID()
	if err := t.Savepoint(func() error { return insert(id) }); err != nil {
		if !IsUnique(err) {
			return "", err
		}
		return Scalar[string](t, "SELECT id FROM "+table+" WHERE name=?", name) // created concurrently
	}
	return id, nil
}

// EnsureDepartment makes sure the department is in the directory; returns its identifier ("" for an empty name).
func EnsureDepartment(t *Tx, name string) (string, error) {
	return getOrCreate(t, "departments", name, func(id string) error {
		return Insert(t, "departments", &Department{ID: id, Name: strings.TrimSpace(name), CreatedAt: Now()})
	})
}

// EnsureGroup makes sure the device group exists; returns its identifier ("" for an empty name).
func EnsureGroup(t *Tx, name string) (string, error) {
	return getOrCreate(t, "endpoint_groups", name, func(id string) error {
		return Insert(t, "endpoint_groups", &EndpointGroup{ID: id, Name: strings.TrimSpace(name), CreatedAt: Now()})
	})
}

// SetGroups replaces the group memberships of a device. The first name becomes the primary label.
func SetGroups(t *Tx, endpoint *Endpoint, names []string) ([]string, error) {
	clean := []string{}
	seen := map[string]bool{}
	for _, name := range names {
		if name = strings.TrimSpace(name); name != "" && !seen[name] {
			seen[name] = true
			clean = append(clean, name)
		}
	}
	if _, err := t.Exec("DELETE FROM endpoint_group_members WHERE endpoint_id=?", endpoint.ID); err != nil {
		return nil, err
	}
	for _, name := range clean {
		id, err := EnsureGroup(t, name)
		if err != nil {
			return nil, err
		}
		if _, err := t.Exec("INSERT INTO endpoint_group_members (group_id, endpoint_id) VALUES (?, ?)", id, endpoint.ID); err != nil {
			return nil, err
		}
	}
	endpoint.Group = ""
	if len(clean) > 0 {
		endpoint.Group = clean[0]
	}
	if _, err := t.Exec("UPDATE endpoints SET "+quote("group")+"=? WHERE id=?", endpoint.Group, endpoint.ID); err != nil {
		return nil, err
	}
	sorted := append([]string{}, clean...)
	sortStrings(sorted)
	endpoint.Groups = sorted
	return clean, nil
}

func sortStrings(items []string) {
	for i := 1; i < len(items); i++ {
		for j := i; j > 0 && items[j] < items[j-1]; j-- {
			items[j], items[j-1] = items[j-1], items[j]
		}
	}
}

// ---- agent versions ----

// CompareVersions orders dotted numeric versions; a version that is not numeric counts as 0.
func CompareVersions(a, b string) int {
	parse := func(value string) []int {
		var out []int
		for _, part := range strings.Split(value, ".") {
			number, err := strconv.Atoi(part)
			if err != nil {
				return []int{0}
			}
			out = append(out, number)
		}
		return out
	}
	left, right := parse(a), parse(b)
	for i := 0; i < len(left) && i < len(right); i++ {
		if left[i] != right[i] {
			if left[i] < right[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(left) < len(right):
		return -1
	case len(left) > len(right):
		return 1
	}
	return 0
}

// NoteVersion records an agent version the first time it is seen.
func NoteVersion(t *Tx, version string) error {
	version = Truncate(strings.TrimSpace(version), 50)
	if version == "" {
		return nil
	}
	known, err := Scalar[string](t, "SELECT version FROM agent_versions WHERE version=?", version)
	if err != nil || known != "" {
		return err
	}
	err = t.Savepoint(func() error {
		return Insert(t, "agent_versions", &AgentVersion{Version: version, Status: "observed", FirstSeen: Now()})
	})
	if IsUnique(err) {
		return nil
	}
	return err
}

// TargetVersion is the agent version devices are expected to run; older ones count as outdated.
func TargetVersion(t *Tx) (string, error) {
	version, err := Scalar[string](t, "SELECT version FROM agent_versions WHERE status='target'")
	if version == "" {
		version = AgentTargetDefault
	}
	return version, err
}

func lockTargetVersion(t *Tx) error {
	if !t.Postgres() {
		return nil
	}
	// Separate servers and simultaneous requests must see the previous target before replacing it.
	_, err := t.Exec("SELECT pg_advisory_xact_lock(841935020)")
	return err
}

// SetTargetVersion makes version the only target and returns the previous target for the audit log.
func SetTargetVersion(t *Tx, version string) (string, error) {
	if err := lockTargetVersion(t); err != nil {
		return "", err
	}
	before, err := TargetVersion(t)
	if err != nil {
		return "", err
	}
	return before, writeTargetVersion(t, version)
}

func writeTargetVersion(t *Tx, version string) error {
	if _, err := t.Exec("UPDATE agent_versions SET status='observed' WHERE status='target'"); err != nil {
		return err
	}
	changed, err := t.Exec("UPDATE agent_versions SET status='target' WHERE version=?", version)
	if err != nil || changed > 0 {
		return err
	}
	return Insert(t, "agent_versions", &AgentVersion{Version: version, Status: "target", FirstSeen: Now()})
}

// EnsureTargetVersion sets the default target on a fresh installation.
func EnsureTargetVersion(t *Tx) error {
	if err := lockTargetVersion(t); err != nil {
		return err
	}
	version, err := Scalar[string](t, "SELECT version FROM agent_versions WHERE status='target'")
	if err != nil || version != "" {
		return err
	}
	return writeTargetVersion(t, AgentTargetDefault)
}

// RecordDevice keeps the inventory of removable devices seen on a computer. A device with no identifier is not inventoried.
func RecordDevice(t *Tx, endpoint *Endpoint, details M, trusted bool) error {
	field := func(key string, limit int) string {
		value, _ := details[key]
		if value == nil {
			return ""
		}
		return Truncate(strings.TrimSpace(text(value)), limit)
	}
	serial, pnp := field("serial", 200), field("pnp_device_id", 300)
	identity := serial
	if identity == "" {
		identity = pnp
	}
	if identity == "" {
		return nil
	}
	row, err := Get[DeviceInventory](t, "SELECT * FROM device_inventory WHERE endpoint_id=? AND identity=?", endpoint.ID, identity)
	if err != nil {
		return err
	}
	fresh := row == nil
	if fresh {
		row = &DeviceInventory{ID: UID(), EndpointID: endpoint.ID, Identity: identity, Serial: serial, FirstSeen: Now()}
	}
	keep := func(current *string, key string, limit int) {
		if value := field(key, limit); value != "" {
			*current = value
		}
	}
	if pnp != "" {
		row.PnpDeviceID = pnp
	}
	keep(&row.Model, "model", 200)
	keep(&row.Vendor, "vendor", 200)
	keep(&row.DeviceType, "device_type", 60)
	row.LastSeen = Now()
	row.Connections++
	row.Trusted = trusted
	if fresh {
		return Insert(t, "device_inventory", row)
	}
	return Update(t, "device_inventory", row)
}
