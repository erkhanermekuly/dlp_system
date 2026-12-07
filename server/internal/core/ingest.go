package core

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

// EventInput is one observation sent by an agent or a log collector.
type EventInput struct {
	EventID    string `json:"event_id"`
	EventType  string `json:"event_type"`
	OccurredAt string `json:"occurred_at"`
	Username   string `json:"username"`
	Details    M      `json:"details"`
}

// BatchInput is the body of an event delivery: 1 to 100 events.
type BatchInput struct {
	Events []EventInput `json:"events"`
}

var eventTypeShape = regexp.MustCompile(`^(?:(usb|file|email|web|print|agent|app|command|device|screen|bulk)(\.[a-z_]+)+|clipboard\.copy|defender\.(threat|folder_access)|ransomware\.suspected)$`)

// isoMoment formats a moment in UTC without a fraction when there is none, as event times were always stored.
func isoMoment(moment time.Time) string {
	moment = moment.UTC()
	if moment.Nanosecond()/1000 == 0 {
		return moment.Format("2006-01-02T15:04:05+00:00")
	}
	return moment.Format(timeLayout)
}

// Validate checks the batch and normalises identifiers and times.
func (b *BatchInput) Validate() error {
	var v Check
	v.That(len(b.Events) >= 1 && len(b.Events) <= 100, "events", "В пакете должно быть от 1 до 100 событий")
	for i := range b.Events {
		event := &b.Events[i]
		id := strings.ToLower(strings.TrimSpace(event.EventID))
		if len(id) == 32 && !strings.Contains(id, "-") {
			id = id[0:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
		}
		v.That(IsUUID(id), "event_id", "Идентификатор события должен быть UUID")
		event.EventID = id
		v.Len("event_type", event.EventType, 1, 100)
		v.Pattern("event_type", event.EventType, eventTypeShape)
		v.Len("username", event.Username, 0, 200)
		moment, err := ParseTime(event.OccurredAt)
		v.That(err == nil, "occurred_at", "Время события должно быть в формате ISO 8601 с часовым поясом")
		if err == nil {
			event.OccurredAt = isoMoment(moment)
		}
		if event.Details == nil {
			event.Details = M{}
		}
	}
	return v.Err()
}

// localKey names a version of a policy, as an agent refers to the rules it matched on its side.
type localKey struct {
	policy  string
	version int
}

// matchedLocally tells whether the agent's own match of a rule counts for the published version of the policy. The
// agent matched words or an expression against content the server never sees, by the version it held; an event that
// waited in the queue of an offline laptop names an earlier version than the one published since. An earlier version
// counts when it looked for the same content in the same channel (only the severity, the exceptions or the scope
// changed, as an exception added from a false positive does): Evaluate still applies the channel and the exceptions of
// the published version. same keeps the answers of one batch.
func matchedLocally(t *Tx, policy *ActivePolicy, local map[localKey]bool, same map[localKey]bool) (bool, error) {
	if !policy.Config.InspectContent {
		return false, nil
	}
	if local[localKey{policy.ID, policy.Version}] {
		return true, nil
	}
	for key := range local {
		if key.policy != policy.ID || key.version < 1 || key.version >= policy.Version {
			continue
		}
		equal, known := same[key]
		if !known {
			earlier, err := Get[PolicyVersion](t, "SELECT * FROM policy_versions WHERE policy_id=? AND version=?", key.policy, key.version)
			if err != nil {
				return false, err
			}
			if earlier != nil {
				config, current := ParsePolicy(earlier.Config), &policy.Config
				equal = config.Channel == current.Channel && config.Condition == current.Condition && config.Value == current.Value &&
					config.InspectContent == current.InspectContent
			}
			same[key] = equal
		}
		if equal {
			return true, nil
		}
	}
	return false, nil
}

var severityRank = map[string]int{"low": 0, "medium": 1, "high": 2, "critical": 3}

// Ingest stores a batch of events of one device, judges each by the published policies and opens or
// extends incidents. Delivery is idempotent: an identifier seen before is reported as a duplicate, and
// the event, its incident and their links are committed together.
func Ingest(c *Ctx, endpoint *Endpoint, batch *BatchInput) (M, error) {
	t := c.Tx
	// One batch per device at a time, so simultaneous deliveries cannot open two incidents for one cause.
	if _, err := Scalar[string](t, "SELECT id FROM endpoints WHERE id=?"+t.ForUpdate(), endpoint.ID); err != nil {
		return nil, err
	}
	active, err := AssignedPolicies(t, endpoint)
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(batch.Events))
	for i, event := range batch.Events {
		ids[i] = event.EventID
	}
	owners, err := eventStore.Owners(t, ids)
	if err != nil {
		return nil, err
	}

	monitor, err := MonitorConfiguration(t)
	if err != nil {
		return nil, err
	}
	grouping := monitor["incident_group_minutes"]
	// The rule of mass export decides whether what the counting of the agent took or refused is a block.
	bulk, err := GetBulkExport(t)
	if err != nil {
		return nil, err
	}
	bulkAgent := c.Endpoint != nil && c.Endpoint.ID == endpoint.ID && slices.Contains(endpoint.Capabilities.Strings(), BulkCapability)
	clipboardAgent := c.Endpoint != nil && c.Endpoint.ID == endpoint.ID && SupportsClipboard(endpoint)
	downloadAgent := c.Endpoint != nil && c.Endpoint.ID == endpoint.ID && SupportsDownloads(endpoint)
	defenderSource := c.Endpoint != nil && c.Endpoint.ID == endpoint.ID && defenderAgent(endpoint)
	folderProtectionSource := defenderSource && CompareVersions(endpoint.AgentVersion, "0.9.19") >= 0
	ransomwareSource := c.Endpoint != nil && c.Endpoint.ID == endpoint.ID && supportsWindowsEvidence(endpoint, "0.9.19", RansomwareCapability)
	accepted, duplicates, notices := []string{}, []string{}, []M{}
	var warnings []M
	var openedIncidents []OpenedIncident // every incident this batch opened, for the modules (the official act, for one)
	// PV-01: an incident of a privileged account (the list of «Пользователи и роли → Привилегированные», filled by hand
	// and from the groups of the directory) is of high severity at least.
	privileged, err := PrivilegedAccounts(t)
	if err != nil {
		return nil, err
	}
	// Special control: for a watched user every rule counts from the first match, and any match is an
	// incident of at least high severity that is reported at once.
	watched := map[string]*WatchOrder{}
	watchOf := func(username string) (*WatchOrder, error) {
		if order, known := watched[username]; known {
			return order, nil
		}
		order, err := WatchFor(t, endpoint, username)
		if err == nil {
			watched[username] = order
		}
		return order, err
	}
	open := map[string]*Incident{}  // policy -> incident opened or found for this batch
	grown := map[string][]string{}  // incident -> the events this batch added to it after it was found or opened
	var growing []*Incident         // those incidents, in the order they grew
	var latest *EventInput          // the accepted event of this batch that happened last
	sameRule := map[localKey]bool{} // earlier versions of the published policies named by local matches (matchedLocally)
	for n := range batch.Events {
		item := &batch.Events[n]
		if owner, known := owners[item.EventID]; known {
			if owner != endpoint.ID {
				return nil, Fail(http.StatusConflict, "Идентификатор события занят")
			}
			duplicates = append(duplicates, item.EventID)
			continue
		}
		owners[item.EventID] = endpoint.ID // the same identifier repeated inside one batch is a duplicate too
		reported := item.Details
		switch item.EventType {
		case ClipboardCopyEvent:
			reported = clipboardEventDetails(reported)
		case DownloadEvent:
			reported = downloadDetails(reported)
		case DefenderThreatEvent:
			reported = defenderDetails(reported, defenderSource)
		case DefenderFolderEvent:
			reported = defenderFolderDetails(reported, folderProtectionSource)
		case RansomwareEvent:
			reported = ransomwareDetails(reported, ransomwareSource)
		}
		details, _ := MinimizeMetadata(reported, 0).(M)
		rule := M{}
		for key, value := range reported {
			rule[key] = value
		}
		isBulk := bulkEvent(item.EventType, rule)
		if isBulk && !bulkAgent {
			// An external collector can report its observations, but cannot create entries in an agent's quarantine.
			delete(details, "quarantine_id")
		}
		serial := ""
		if value := rule["serial"]; value != nil {
			serial = strings.TrimSpace(text(value))
		}
		removable, _ := rule["removable"].(bool)
		switch {
		case strings.HasPrefix(item.EventType, "usb."):
			connected := item.EventType == "usb.volume_connected" || item.EventType == "usb.device_connected"
			// A medium the agent has just taken away, or one a person asks to have opened.
			refused := item.EventType == "usb.media_blocked" || item.EventType == "usb.access_requested"
			isTrusted := false
			switch {
			case serial != "":
				if isTrusted, err = Trusted(t, serial, endpoint); err != nil {
					return nil, err
				}
				rule["trusted"], details["trusted"] = isTrusted, isTrusted
			case connected || refused:
				// A storage device that cannot be identified is not on the trusted list.
				rule["trusted"], details["trusted"], details["trust_basis"] = false, false, "no_serial"
			default:
				// Never accept the agent's own trust claim for other USB observations.
				delete(rule, "trusted")
				delete(details, "trusted")
			}
			if connected {
				if err := RecordDevice(t, endpoint, rule, isTrusted); err != nil {
					return nil, err
				}
			}
		case strings.HasPrefix(item.EventType, "file.") && removable:
			// A file written to removable media: the trust of the medium comes from the server registry, as for USB events.
			isTrusted := false
			if serial != "" {
				if isTrusted, err = Trusted(t, serial, endpoint); err != nil {
					return nil, err
				}
			} else {
				details["trust_basis"] = "no_serial"
			}
			rule["trusted"], details["trusted"] = isTrusted, isTrusted
		default:
			// Trust is meaningful only for media; never keep an agent-supplied value on other events.
			delete(rule, "trusted")
			delete(details, "trusted")
		}

		local := map[localKey]bool{}
		if found, isList := rule["local_rule_matches"].([]any); isList && rule["inspection_status"] == "inspected" {
			for _, entry := range found {
				if match, ok := entry.(M); ok {
					policy, _ := match["policy_id"].(string)
					version, _ := wholeNumber(match["version"])
					local[localKey{policy, version}] = true
				}
			}
		}
		order, err := watchOf(item.Username)
		if err != nil {
			return nil, err
		}
		if order != nil {
			details["special_control"] = order.Number
		}
		var matching []*ActivePolicy
		timedOut := false
		for i := range active {
			policy := &active[i]
			config := policy.Config
			if order != nil {
				config.MinimumMatches = 1
			}
			// Content matched locally on the agent still passes the channel and exception checks of the rule.
			localMatch, err := matchedLocally(t, policy, local, sameRule)
			if err != nil {
				return nil, err
			}
			result := Evaluate(&config, item.EventType, rule, localMatch)
			if result["matched"] == true {
				matching = append(matching, policy)
			}
			timedOut = timedOut || result["evaluation_status"] == "timeout"
		}
		if timedOut {
			details["rule_errors"] = []string{"timeout"}
			details["inspection_status"] = "not_inspected"
		}
		severity := "low"
		matched := []M{}
		for _, policy := range matching {
			if severityRank[policy.Config.Severity] > severityRank[severity] {
				severity = policy.Config.Severity
			}
			matched = append(matched, M{"id": policy.ID, "name": policy.Name, "version": policy.Version, "mode": policy.Config.Mode})
		}
		privilegedUser := privileged[AccountName(item.Username)]
		if privilegedUser {
			details["privileged_account"] = true
		}
		if (privilegedUser || order != nil) && len(matching) > 0 && severityRank[severity] < severityRank["high"] {
			severity = "high"
		}
		// The agent only asks; "blocked" is recorded as unverified until a block mechanism confirms it. A file moved
		// into quarantine is a block only when a published blocking rule of this very device asked for it.
		outcome := "audit"
		switch requested, _ := reported["enforcement_status"].(string); {
		case item.EventType == DefenderThreatEvent:
			switch reported["defender_state"] {
			case nil:
				outcome = "unverified"
			case "failed":
				outcome = "failed"
			}
		case item.EventType == DefenderFolderEvent:
			if reported["defender_state"] == nil {
				outcome = "unverified"
			}
		case item.EventType == RansomwareEvent:
			if reported["ransomware_state"] != "suspected" {
				outcome = "unverified"
			}
		case item.EventType == DownloadEvent:
			outcome = downloadOutcome(reported, downloadAgent, matching)
			if outcome == "unverified" {
				details["enforcement_status"] = "unverified"
			}
			if outcome != "blocked" && outcome != "failed" {
				delete(details, "quarantine_id")
			}
		case isBulk && (requested == "quarantined" || requested == "blocked" || requested == "failed"):
			outcome = bulkEnforcement(bulk, item, bulkAgent)
		case requested == "quarantined":
			outcome = "unverified"
			for _, policy := range matching {
				if policy.Config.BlocksOnRemovable() || policy.Config.BlocksInCloud() {
					outcome = "blocked"
				}
			}
		case requested == "blocked" && item.Details["enforcement_mechanism"] == InstallMechanism:
			// A medium Windows did not install (US-02) is a block when a published rule of this device keeps such media away.
			outcome = "unverified"
			for _, policy := range matching {
				if policy.Config.DeniesUntrustedMedia() {
					outcome = "blocked"
				}
			}
		case requested == "ejected":
			// A medium taken away is a block when a published rule of this device keeps such media away.
			outcome = "unverified"
			for _, policy := range matching {
				if policy.Config.DeniesUntrustedMedia() {
					outcome = "blocked"
				}
			}
		case requested == "terminated":
			// A program closed at its start is a block when a published rule of this device forbids that program.
			outcome = "unverified"
			for _, policy := range matching {
				if policy.Config.BlocksPrograms() {
					outcome = "blocked"
				}
			}
		case requested == "blocked" && item.EventType == ClipboardCopyEvent:
			outcome = "unverified"
			if clipboardAgent && reported["enforcement_mechanism"] == ClipboardMechanism && reported["inspection_status"] == "inspected" {
				for _, policy := range matching {
					if policy.Config.BlocksClipboard() {
						outcome = "blocked"
					}
				}
			}
		case requested == "blocked" && (item.Details["enforcement_mechanism"] == BrowserMechanism || item.Details["enforcement_mechanism"] == ClipboardMechanism):
			// A file refused in the browser, or a content taken off the clipboard before the desktop application of an
			// AI service could receive it, is a block when a published rule for the browser asked for it.
			outcome = "unverified"
			for _, policy := range matching {
				if policy.Config.BlocksInBrowser() {
					outcome = "blocked"
				}
			}
		case requested == "approval_pending" && (item.Details["enforcement_mechanism"] == BrowserMechanism || item.Details["enforcement_mechanism"] == ClipboardMechanism):
			// A file or a text held in the browser until the officer decides (PL-04) — or kept from the desktop application
			// of a service by the same rule: held when a published rule of this device for the browser asked for approval.
			outcome = "unverified"
			for _, policy := range matching {
				if policy.Config.HoldsInBrowser() {
					outcome = "held"
				}
			}
		case requested == "blocked" && item.Details["enforcement_mechanism"] == ScreenMechanism:
			// A screenshot taken off the clipboard or deleted from the screenshot folder: a block when a published rule
			// of this device for screenshots asked for it.
			outcome = "unverified"
			for _, policy := range matching {
				if policy.Config.BlocksScreenshots() {
					outcome = "blocked"
				}
			}
		case (requested == "blocked" || requested == "held") && item.Details["enforcement_mechanism"] == MailMechanism && c.MailGateway != "":
			// A letter the mail server refused or holds (EM-03): a block when a published rule for mail asked for it.
			// Only a mail gateway, with its own token, speaks for a mail server: an agent naming it is not believed.
			outcome = "unverified"
			for _, policy := range matching {
				switch {
				case requested == "blocked" && policy.Config.BlocksInMail():
					outcome = "blocked"
				case requested == "held" && policy.Config.HoldsInMail() && outcome != "blocked":
					outcome = "held"
				}
			}
		case requested == "blocked":
			outcome = "unverified"
		case requested == "failed" || timedOut:
			outcome = "failed"
		}
		if item.EventType == ClipboardCopyEvent && outcome == "unverified" {
			details["enforcement_status"] = "unverified"
		}
		// Self-protection (SP-04): an attempt to stop, change, cut off or remove the agent is of high severity whatever
		// the policies say, and opens an incident below.
		tamper := strings.HasPrefix(item.EventType, TamperPrefix)
		if tamper && severityRank[severity] < severityRank["high"] {
			severity = "high"
		}
		// A mass export is of the severity the officer set for it, and opens an incident of the person below.
		massExport := item.EventType == BulkExportEvent && bulkAgent
		if massExport && severityRank[severity] < severityRank[bulk.Severity] {
			severity = bulk.Severity
		}
		defenderThreat := item.EventType == DefenderThreatEvent && outcome != "unverified"
		ransomwareSuspicion := item.EventType == RansomwareEvent && outcome != "unverified"
		if defenderThreat {
			severity = "high"
			if details["ransomware"] == true {
				severity = "critical"
			}
		}
		if ransomwareSuspicion {
			severity = "high"
		}
		event := Event{ID: item.EventID, EndpointID: endpoint.ID, EventType: item.EventType, OccurredAt: item.OccurredAt, ReceivedAt: Now(),
			Username: item.Username, Severity: severity, Outcome: outcome, Details: ToJSON(details), Matches: ToJSON(matched)}
		if err := eventStore.Add(t, &event); err != nil {
			if IsUnique(err) {
				return nil, Fail(http.StatusConflict, "Конкурирующая доставка. Повторите весь пакет.")
			}
			return nil, err
		}
		if err := runEventStored(t, endpoint, &event); err != nil {
			return nil, err
		}
		if defenderThreat || ransomwareSuspicion {
			var incident *Incident
			var isNew bool
			var err error
			if defenderThreat {
				incident, isNew, err = defenderIncident(t, endpoint, details, severity, item.EventID)
			} else {
				incident, isNew, err = ransomwareIncident(t, endpoint, text(details["episode_id"]), severity, item.EventID)
			}
			if err != nil {
				return nil, err
			}
			if isNew {
				warnings = append(warnings, M{"id": incident.ID, "number": incident.Number, "title": incident.Title, "severity": incident.Severity,
					"hostname": endpoint.Hostname, "department": endpoint.Department, "created_at": incident.CreatedAt})
				openedIncidents = append(openedIncidents, OpenedIncident{ID: incident.ID, Number: incident.Number, Severity: incident.Severity, Mode: "system"})
			}
		}
		if tamper {
			incident, isNew, err := SystemIncident(t, endpoint, TamperTitle(item.EventType), "high", "Агент сообщил о попытке вмешательства в свою работу", item.EventID)
			if err != nil {
				return nil, err
			}
			if isNew {
				warnings = append(warnings, M{"id": incident.ID, "number": incident.Number, "title": incident.Title, "severity": incident.Severity,
					"hostname": endpoint.Hostname, "department": endpoint.Department, "created_at": incident.CreatedAt})
				openedIncidents = append(openedIncidents, OpenedIncident{ID: incident.ID, Number: incident.Number, Severity: incident.Severity, Mode: "system"})
			}
		}
		if massExport {
			comment := "Агент сообщил о массовой выгрузке; требует проверки"
			if outcome == "blocked" {
				comment = "Агент сообщил о массовой выгрузке. Файлы сохранены в карантине на компьютере"
			}
			incident, isNew, err := BulkIncident(t, endpoint, item.Username, BulkTitle(rule), bulk.Severity, comment, item.EventID)
			if err != nil {
				return nil, err
			}
			if isNew {
				warnings = append(warnings, M{"id": incident.ID, "number": incident.Number, "title": incident.Title, "severity": incident.Severity,
					"hostname": endpoint.Hostname, "department": endpoint.Department, "created_at": incident.CreatedAt})
				openedIncidents = append(openedIncidents, OpenedIncident{ID: incident.ID, Number: incident.Number, Severity: incident.Severity, Mode: "system"})
			}
		}
		if item.EventType == "usb.access_requested" {
			// The person at the computer asks the security officer to open the medium there.
			if _, _, err := RequestMediaAccess(t, endpoint, serial, text(rule["model"]), item.Username); err != nil {
				return nil, err
			}
		}
		for _, policy := range matching {
			if !policy.Config.CreateIncident && order == nil {
				continue
			}
			incidentSeverity, comment := policy.Config.Severity, "Совпадение с правилом; требует проверки"
			if privilegedUser {
				comment = "Совпадение с правилом у привилегированной учётной записи; требует проверки"
				if severityRank[incidentSeverity] < severityRank["high"] {
					incidentSeverity = "high"
				}
			}
			if order != nil {
				comment = "Совпадение с правилом у пользователя под особым контролем (" + order.Number + "); требует проверки"
				if severityRank[incidentSeverity] < severityRank["high"] {
					incidentSeverity = "high"
				}
			}
			// IN-02: the events of one user under one policy within the grouping period make one incident, from any
			// computer; events that name no user are gathered per computer.
			account := AccountName(item.Username)
			groupKey := policy.ID + "|" + account
			if account == "" {
				groupKey += "|" + endpoint.ID
			}
			incident := open[groupKey]
			if incident == nil {
				cutoff := Stamp(time.Now().Add(-time.Duration(grouping) * time.Minute))
				if account != "" {
					incident, err = Get[Incident](t, "SELECT * FROM incidents WHERE policy_id=? AND username=? AND status IN ('new','assigned','investigating','waiting') AND created_at>=? ORDER BY created_at DESC LIMIT 1"+t.ForUpdate(),
						policy.ID, account, cutoff)
				} else {
					incident, err = Get[Incident](t, "SELECT * FROM incidents WHERE endpoint_id=? AND policy_id=? AND username='' AND status IN ('new','assigned','investigating','waiting') AND created_at>=? ORDER BY created_at DESC LIMIT 1"+t.ForUpdate(),
						endpoint.ID, policy.ID, cutoff)
				}
				if err != nil {
					return nil, err
				}
			}
			if incident != nil {
				if grown[incident.ID] == nil {
					growing = append(growing, incident)
				}
				grown[incident.ID] = append(grown[incident.ID], item.EventID)
				incident.UpdatedAt = Now()
				if severityRank[incident.Severity] < severityRank[incidentSeverity] {
					incident.Severity = incidentSeverity
				}
			} else {
				opened := Now()
				incident = &Incident{ID: UID(), Number: "INC-" + strings.ToUpper(UID()[:8]), Title: policy.Name, EndpointID: endpoint.ID, PolicyID: policy.ID,
					Severity: incidentSeverity, Status: "new", CreatedAt: opened, UpdatedAt: opened, EventIDs: ToJSON([]string{item.EventID}),
					History: ToJSON([]M{{"at": opened, "actor": "system", "status": "new", "comment": comment}}), Username: account}
				if err := Insert(t, "incidents", incident); err != nil {
					return nil, err
				}
				if err := Insert(t, "incident_actions", &IncidentAction{ID: UID(), IncidentID: incident.ID, At: opened, Actor: "system", Status: "new", Comment: comment}); err != nil {
					return nil, err
				}
				mode := policy.Config.Mode
				if order != nil && mode == "audit" {
					mode = "alert"
				}
				openedIncidents = append(openedIncidents, OpenedIncident{ID: incident.ID, Number: incident.Number, Severity: incident.Severity, Mode: mode})
				// Audit only registers; a warning for analysts is produced from Alert upward.
				if policy.Config.Mode != "audit" || order != nil {
					if err := NotifyIncident(t, incident); err != nil {
						return nil, err
					}
					warnings = append(warnings, M{"id": incident.ID, "number": incident.Number, "title": incident.Title, "severity": incident.Severity,
						"hostname": endpoint.Hostname, "department": endpoint.Department, "created_at": opened})
				}
			}
			open[groupKey] = incident
			if _, err := t.Exec("INSERT INTO incident_events (incident_id, event_id) VALUES (?, ?)", incident.ID, item.EventID); err != nil {
				return nil, err
			}
			if err := HoldEvent(t, item.EventID); err != nil {
				return nil, err
			}
		}
		for _, policy := range matching {
			// The agent already showed the result in the person's Windows session.
			if item.EventType == DownloadEvent && (outcome == "blocked" || outcome == "failed") {
				break
			}
			if policy.Config.NotifyUser {
				notices = append(notices, M{"event_id": item.EventID, "title": "University DLP",
					"text": "Действие зафиксировано политикой безопасности «" + Truncate(policy.Name, 120) + "». При вопросах обратитесь в службу информационной безопасности."})
				break
			}
		}
		accepted = append(accepted, item.EventID)
		if latest == nil || item.OccurredAt >= latest.OccurredAt {
			latest = item
		}
	}
	// An incident that grew is written once per batch: its list of events is rewritten whole, and an incident of a folder
	// copied to a stick grows by a hundred events a batch, for tens of thousands of events.
	for _, incident := range growing {
		ids := incident.EventIDs.List()
		for _, id := range grown[incident.ID] {
			ids = append(ids, id)
		}
		incident.EventIDs = ToJSON(ids)
		if _, err := t.Exec("UPDATE incidents SET event_ids=?, updated_at=?, severity=? WHERE id=?", incident.EventIDs, incident.UpdatedAt, incident.Severity, incident.ID); err != nil {
			return nil, err
		}
	}
	// The latest event of the agent itself is kept with the device: the registry status «Агент удалён или остановлен»
	// reads it there instead of searching the events of every computer. Urgent events arrive before older ones, so
	// the time of the event decides, not the order of arrival. A collector of logs speaks for the computer, not for
	// its agent: its events do not count.
	if c.Endpoint != nil && latest != nil {
		if _, err := t.Exec("UPDATE endpoints SET last_event_type=?, last_event_at=?, last_event_received=? WHERE id=? AND last_event_at<=?",
			latest.EventType, latest.OccurredAt, Now(), endpoint.ID, latest.OccurredAt); err != nil {
			return nil, err
		}
	}
	// E-mail goes out only after the incident is durably stored; the mail server never delays intake. A module that
	// sends its own letter about an incident (the official act) replaces the plain warning about it.
	c.AfterCommit(func() {
		handled := RunIncidentOpened(c.App, openedIncidents)
		for _, warning := range warnings {
			if id, _ := warning["id"].(string); !handled[id] {
				MailNotify(warning)
			}
		}
	})
	if len(notices) > 5 {
		notices = notices[:5]
	}
	return M{"accepted": accepted, "duplicates": duplicates, "notices": notices}, nil
}
