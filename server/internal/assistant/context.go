package assistant

import (
	"regexp"
	"sort"
	"strings"
	"time"

	"universitydlp/internal/core"
)

// Snapshot contains the facts the assistant can analyze for a caller with the read permission.
type Snapshot struct {
	Project   ProjectContext   `json:"project"`
	Incidents IncidentSummary  `json:"incidents"`
	Incident  *IncidentContext `json:"incident,omitempty"`
}

type ProjectContext struct {
	Version        string           `json:"version"`
	Database       string           `json:"database"`
	MFAMode        string           `json:"mfa_mode"`
	MonitorEnabled bool             `json:"monitor_enabled"`
	Modules        []ModuleContext  `json:"modules"`
	Endpoints      map[string]int64 `json:"endpoints_by_heartbeat_state"`
	Policies       map[string]int64 `json:"policies_by_status"`
}

type ModuleContext struct {
	Name    string `json:"name"`
	Purpose string `json:"purpose"`
}

type IncidentSummary struct {
	PeriodDays     int               `json:"period_days,omitempty"`
	Total          int64             `json:"total"`
	Open           int64             `json:"open"`
	Unassigned     int64             `json:"unassigned_open"`
	BySeverity     map[string]int64  `json:"by_severity"`
	ByStatus       map[string]int64  `json:"by_status"`
	OpenBySeverity map[string]int64  `json:"open_by_severity"`
	Monthly        map[string]int64  `json:"created_monthly_utc"`
	Priority       []IncidentContext `json:"priority_open"`
}

type IncidentContext struct {
	ID         string           `json:"id,omitempty"`
	Number     string           `json:"number,omitempty"`
	Severity   string           `json:"severity"`
	Status     string           `json:"status"`
	CreatedAt  string           `json:"created_at,omitempty"`
	UpdatedAt  string           `json:"updated_at,omitempty"`
	EventCount int64            `json:"event_count"`
	Channels   map[string]int64 `json:"channels,omitempty"`
}

const priorityLimit = 8

const incidentFacts = "i.id, i.number, i.severity, i.status, i.created_at, i.updated_at"

const incidentFrom = " FROM incidents i WHERE 1=1"
const openIncident = "i.status NOT IN ('closed','false_positive')"

// LoadContext aggregates visible incidents over the requested period or the full history. Individual references
// are limited to the highest-priority open cases and the selected case.
func LoadContext(app *core.App, tx *core.Tx, incidentID string, days int) (Snapshot, error) {
	restriction, args, err := core.RestrictedIncidents(tx, "i")
	if err != nil {
		return Snapshot{}, err
	}
	var selected *IncidentContext
	if incidentID != "" {
		selected, err = loadSelectedIncident(tx, incidentID, restriction, args)
		if err != nil {
			return Snapshot{}, err
		}
	}
	now := time.Now().UTC()
	incidents, err := summarizeIncidents(tx, now, days, restriction, args)
	if err != nil {
		return Snapshot{}, err
	}
	project, err := describeProject(app, tx, now)
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{Project: project, Incidents: incidents, Incident: selected}, nil
}

type incidentBucket struct {
	Severity   string `db:"severity"`
	Status     string `db:"status"`
	Month      string `db:"month"`
	Count      int64  `db:"n"`
	Unassigned int64  `db:"unassigned"`
}

func summarizeIncidents(tx *core.Tx, now time.Time, days int, restriction string, args []any) (IncidentSummary, error) {
	summary := IncidentSummary{
		PeriodDays: days,
		BySeverity: map[string]int64{}, ByStatus: map[string]int64{}, OpenBySeverity: map[string]int64{},
		Monthly: map[string]int64{}, Priority: []IncidentContext{},
	}
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	const displayedMonths = 12
	firstMonth := month.AddDate(0, 1-displayedMonths, 0)
	if days > 0 {
		since := now.AddDate(0, 0, -days)
		firstMonth = time.Date(since.Year(), since.Month(), 1, 0, 0, 0, 0, time.UTC)
		period := core.ReportBounds{Since: core.Stamp(since), Until: core.Stamp(now)}
		filter, values := period.SQL("i.created_at")
		restriction += filter
		args = append(append([]any{}, args...), values...)
	}
	labels := make([]string, 0, displayedMonths)
	for current := firstMonth; !current.After(month); current = current.AddDate(0, 1, 0) {
		label := current.Format("2006-01")
		labels = append(labels, label)
		summary.Monthly[label] = 0
	}
	labelPlaceholders, monthArgs := core.In(labels)
	query := `SELECT severity, status, month, COUNT(*) AS n, SUM(unassigned) AS unassigned FROM (
		SELECT
			CASE WHEN i.severity IN ('critical','high','medium','low') THEN i.severity ELSE 'other' END AS severity,
			CASE WHEN i.status IN ('new','assigned','investigating','waiting','confirmed','closed','false_positive')
				THEN i.status ELSE 'other' END AS status,
			CASE WHEN SUBSTR(i.created_at, 1, 7) IN (` + labelPlaceholders + `) THEN SUBSTR(i.created_at, 1, 7)
				WHEN SUBSTR(i.created_at, 5, 1) = '-' AND SUBSTR(i.created_at, 1, 7) < ?
					AND SUBSTR(i.created_at, 6, 2) IN ('01','02','03','04','05','06','07','08','09','10','11','12')
				THEN 'earlier' ELSE 'other' END AS month,
			CASE WHEN i.assignee='' THEN 1 ELSE 0 END AS unassigned` + incidentFrom + restriction + `
	) AS buckets GROUP BY severity, status, month`
	monthArgs = append(append(monthArgs, labels[0]), args...)
	buckets, err := core.Select[incidentBucket](tx, query, monthArgs...)
	if err != nil {
		return IncidentSummary{}, err
	}
	for _, row := range buckets {
		summary.Total += row.Count
		summary.BySeverity[row.Severity] += row.Count
		summary.ByStatus[row.Status] += row.Count
		summary.Monthly[row.Month] += row.Count
		if row.Status != "closed" && row.Status != "false_positive" {
			summary.Open += row.Count
			summary.Unassigned += row.Unassigned
			summary.OpenBySeverity[row.Severity] += row.Count
		}
	}
	priorityQuery := "SELECT " + incidentFacts +
		", (SELECT COUNT(*) FROM incident_events e WHERE e.incident_id = i.id) AS event_count" + incidentFrom + restriction +
		" AND " + openIncident + " AND i.severity IN ('critical','high')" +
		" ORDER BY i.severity, i.created_at, i.id LIMIT ?"
	priority, err := core.Select[incidentFactRow](tx, priorityQuery, append(append([]any{}, args...), priorityLimit)...)
	if err != nil {
		return IncidentSummary{}, err
	}
	for _, row := range priority {
		summary.Priority = append(summary.Priority, row.Context())
	}
	return summary, nil
}

type incidentFactRow struct {
	ID         string `db:"id"`
	Number     string `db:"number"`
	Severity   string `db:"severity"`
	Status     string `db:"status"`
	CreatedAt  string `db:"created_at"`
	UpdatedAt  string `db:"updated_at"`
	EventCount int64  `db:"event_count"`
}

var incidentNumberPattern = regexp.MustCompile(`^(INC-[0-9A-F]{8}|INC-[0-9]{4}-[0-9]{6}|DEMO-([0-9A-F]{8}|OK[0-9]{6}))$`)

func (row incidentFactRow) Context() IncidentContext {
	return IncidentContext{
		ID:         allowedValue(row.ID, core.IsUUID),
		Number:     allowedValue(row.Number, incidentNumberPattern.MatchString),
		Severity:   category(row.Severity, "critical", "high", "medium", "low"),
		Status:     category(row.Status, "new", "assigned", "investigating", "waiting", "confirmed", "closed", "false_positive"),
		CreatedAt:  canonicalTime(row.CreatedAt),
		UpdatedAt:  canonicalTime(row.UpdatedAt),
		EventCount: row.EventCount,
	}
}

func canonicalTime(value string) string {
	at, err := core.ParseTime(value)
	if err != nil {
		return ""
	}
	return at.UTC().Format(time.RFC3339Nano)
}

func allowedValue(value string, accept func(string) bool) string {
	if accept(value) {
		return value
	}
	return ""
}

func category(value string, allowed ...string) string {
	for _, known := range allowed {
		if value == known {
			return value
		}
	}
	return "other"
}

func loadSelectedIncident(tx *core.Tx, id, restriction string, args []any) (*IncidentContext, error) {
	query := "SELECT " + incidentFacts + incidentFrom + " AND i.id=?" + restriction
	row, err := core.Get[incidentFactRow](tx, query, append([]any{id}, args...)...)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, core.NotFound()
	}
	byType, err := core.Events().CountBy(tx, core.EventQuery{Incident: id}, core.ByType)
	if err != nil {
		return nil, err
	}
	detail := row.Context()
	detail.Channels = map[string]int64{}
	for eventType, count := range byType {
		detail.Channels[eventChannel(eventType)] += int64(count)
		detail.EventCount += int64(count)
	}
	return &detail, nil
}

func eventChannel(eventType string) string {
	switch eventType {
	case "file.cloud_write":
		return "cloud"
	case "file.removable_write":
		return "usb"
	}
	channel, _, _ := strings.Cut(eventType, ".")
	return category(channel, "usb", "file", "web", "email", "print", "app", "screen", "agent", "bulk", "device", "command", "watch", "clipboard")
}

type projectBucket struct {
	Category string `db:"category"`
	Count    int64  `db:"n"`
}

func describeProject(app *core.App, tx *core.Tx, now time.Time) (ProjectContext, error) {
	offlineSeconds, err := core.OfflineSeconds(tx)
	if err != nil {
		return ProjectContext{}, err
	}
	endpointQuery := `SELECT category, COUNT(*) AS n FROM (
		SELECT CASE WHEN NOT registered THEN 'unregistered' WHEN NOT enabled THEN 'disabled'
			WHEN last_seen < ? THEN 'silent' ELSE 'reporting' END AS category FROM endpoints WHERE ` + core.Computers + `
	) AS buckets GROUP BY category`
	cutoff := core.Stamp(now.Add(-time.Duration(offlineSeconds) * time.Second))
	endpoints, err := core.Select[projectBucket](tx, endpointQuery, cutoff)
	if err != nil {
		return ProjectContext{}, err
	}
	policyQuery := `SELECT category, COUNT(*) AS n FROM (
		SELECT CASE WHEN status IN ('draft','active','paused','archived') THEN status ELSE 'other' END AS category FROM policies
	) AS buckets GROUP BY category`
	policies, err := core.Select[projectBucket](tx, policyQuery)
	if err != nil {
		return ProjectContext{}, err
	}
	project := ProjectContext{
		Version: core.Version, Database: category(tx.Dialect(), "postgres", "sqlite"),
		MFAMode: category(app.MFAMode(), "required", "optional", "off"), MonitorEnabled: app.Cfg.MonitorEnabled,
		Modules: projectModules(), Endpoints: map[string]int64{}, Policies: map[string]int64{},
	}
	for _, row := range endpoints {
		project.Endpoints[row.Category] = row.Count
	}
	for _, row := range policies {
		project.Policies[row.Category] = row.Count
	}
	return project, nil
}

// Module purposes describe the supported application areas. Configuration and reachability can differ per site.
func projectModules() []ModuleContext {
	modules := []ModuleContext{
		{Name: "agents", Purpose: "Windows agents collect endpoint events, apply published policies and report enforcement health."},
		{Name: "browser-extension", Purpose: "Managed browsers report and check supported web uploads and messages."},
		{Name: "console", Purpose: "Web console, endpoint inventory, policy lifecycle, event intake and incident handling."},
		{Name: "deployment", Purpose: "Windows local installation, network deployment, backups and restore verification."},
	}
	purposes := map[string]string{
		"assistant":   "Read-only project and incident analysis from structured summaries.",
		"breach":      "Incident-related breach documentation for operator review.",
		"bulkexport":  "Detection and review of bulk file transfers.",
		"content":     "Reference datasets used by content inspection rules.",
		"directory":   "Directory integration and account synchronization.",
		"discovery":   "Policy-driven search for protected data at rest.",
		"enterprise":  "Evidence handling, retention and enterprise service settings.",
		"incidentdoc": "Incident acts, incident journal and document delivery.",
		"live":        "Controlled live endpoint observation and associated records.",
		"look":        "Current activity views for endpoint monitoring.",
		"mailgate":    "Mail gateway integration and review of held messages.",
		"operations":  "Operational readiness, service monitoring and backup checks.",
		"outbound":    "Delivery of incident notifications and events to configured integrations.",
		"oversight":   "Audit verification and oversight of privileged administrative activity.",
		"people":      "Account activity and processing restrictions.",
		"quarantine":  "Retention and review of files placed in quarantine.",
		"registry":    "Device registration and agent release rollout.",
		"reports":     "Incident and event reporting over selected time periods.",
		"sso":         "Optional OpenID Connect identity integration.",
		"watch":       "Authorized special monitoring and protected administrative session records.",
		"webapproval": "Review of web transfers requiring approval.",
	}
	for _, module := range core.Modules() {
		if purpose, known := purposes[module.Name]; known && module.Routes != nil {
			modules = append(modules, ModuleContext{Name: module.Name, Purpose: purpose})
		}
	}
	sort.Slice(modules, func(i, j int) bool { return modules[i].Name < modules[j].Name })
	return modules
}
