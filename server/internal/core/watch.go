package core

import (
	"strings"
)

// Special control (specification 7.18): a temporary mode that the administrator (the information security
// officer) switches on by hand for one person or one computer, with a reason and a term of at most 30 days.
// The kernel holds what other modules need to know about it: which orders are in force for a device or a
// user, and the installation-wide rules. The register itself lives in the watch module.

// WatchOrder is a row of the register of orders.
type WatchOrder struct {
	ID              string  `db:"id"`
	Number          string  `db:"number"`
	Username        string  `db:"username"` // Windows account; empty: any user of the device
	EndpointID      *string `db:"endpoint_id"`
	IncidentID      *string `db:"incident_id"`
	ExtendsID       string  `db:"extends_id"`
	Basis           string  `db:"basis"` // open_incident | internal_review | dismissal
	Reason          string  `db:"reason"`
	Days            int     `db:"days"`
	IntervalSeconds int     `db:"interval_seconds"`
	Status          string  `db:"status"` // pending | active | rejected | cancelled | ended | expired
	RequestedBy     string  `db:"requested_by"`
	RequestedAt     string  `db:"requested_at"`
	Approver        string  `db:"approver"`
	DecidedAt       string  `db:"decided_at"`
	DecisionComment string  `db:"decision_comment"`
	StartsAt        string  `db:"starts_at"`
	ExpiresAt       string  `db:"expires_at"`
	EndedAt         string  `db:"ended_at"`
	EndedBy         string  `db:"ended_by"`
	Outcome         string  `db:"outcome"`
	RemindedAt      string  `db:"reminded_at"`
	PurgedAt        string  `db:"purged_at"`
	History         JSON    `db:"history"`
}

// WatchExclusions lists what must not be recorded (WT-06): programs, words in window titles and sites (domains,
// with their subdomains), the last told to the agent by the browser extension about the page in front.
type WatchExclusions struct {
	Processes []string `json:"processes"`
	Titles    []string `json:"titles"`
	Sites     []string `json:"sites"`
}

// WatchRules are the installation-wide settings of screen recording and of the live view: the indicator on the
// user's screen, the default interval, what is never recorded. No document has to be entered before orders are
// placed or screens are watched: the requisites of an approved procedure were required until the project owner
// dropped them (16 Nov 2026); settings saved earlier may still hold them and they are ignored.
type WatchRules struct {
	ShowIndicator   bool            `json:"show_indicator"`
	IntervalSeconds int             `json:"interval_seconds"`
	Exclusions      WatchExclusions `json:"exclusions"`
	RecordedBy      string          `json:"recorded_by"`
	RecordedAt      string          `json:"recorded_at"`
}

// WatchProcedure returns the settings in force; before anything is saved the indicator is on and the interval is 15 seconds.
func WatchProcedure(t *Tx) (WatchRules, error) {
	rules := WatchRules{ShowIndicator: true, IntervalSeconds: 15}
	stored, _, err := GetSetting(t, "watch_procedure")
	if err != nil {
		return rules, err
	}
	_ = stored.Decode(&rules)
	if rules.Exclusions.Processes == nil {
		rules.Exclusions.Processes = []string{}
	}
	if rules.Exclusions.Titles == nil {
		rules.Exclusions.Titles = []string{}
	}
	if rules.Exclusions.Sites == nil {
		rules.Exclusions.Sites = []string{}
	}
	return rules, nil
}

// WatchReaders are the permissions that open the register of orders; holding any of them is enough.
var WatchReaders = []string{"watch", "watch_approve", "recordings", "watch_audit"}

// SeesWatch reports whether the user may know about orders of special control at all. Audit records about
// them are shown only to such users: the register must not be readable around its own permissions.
func SeesWatch(t *Tx, user *User) (bool, error) {
	_, permissions, err := Effective(t, user)
	if err != nil {
		return false, err
	}
	for _, permission := range WatchReaders {
		if permissions[permission] {
			return true, nil
		}
	}
	return false, nil
}

// AccountName reduces "DOMAIN\user" and "user@domain" to the lower-case account name, the form orders are matched in.
func AccountName(value string) string {
	value = strings.TrimSpace(value)
	if slash := strings.LastIndexAny(value, `\/`); slash >= 0 {
		value = value[slash+1:]
	}
	if at := strings.Index(value, "@"); at > 0 {
		value = value[:at]
	}
	return strings.ToLower(value)
}

// Covers reports whether the order applies to this user on this device.
func (o *WatchOrder) Covers(endpointID, username string) bool {
	if o.EndpointID != nil && *o.EndpointID != endpointID {
		return false
	}
	return o.Username == "" || AccountName(o.Username) == AccountName(username)
}

// ActiveWatchOrders returns the orders in force that concern a device: those placed on the device itself and
// those placed on the user who is working on it.
func ActiveWatchOrders(t *Tx, endpoint *Endpoint) ([]WatchOrder, error) {
	orders, err := Select[WatchOrder](t, "SELECT * FROM watch_orders WHERE status='active' AND expires_at>? AND (endpoint_id=? OR endpoint_id IS NULL) ORDER BY starts_at", Now(), endpoint.ID)
	if err != nil {
		return nil, err
	}
	out := []WatchOrder{}
	for _, order := range orders {
		if order.EndpointID != nil || order.Covers(endpoint.ID, endpoint.Username) {
			out = append(out, order)
		}
	}
	return out, nil
}

// WatchFor returns the order in force that covers this user on this device, or nil.
func WatchFor(t *Tx, endpoint *Endpoint, username string) (*WatchOrder, error) {
	orders, err := Select[WatchOrder](t, "SELECT * FROM watch_orders WHERE status='active' AND expires_at>? AND (endpoint_id=? OR endpoint_id IS NULL) ORDER BY starts_at", Now(), endpoint.ID)
	if err != nil {
		return nil, err
	}
	for i := range orders {
		if orders[i].Covers(endpoint.ID, username) {
			return &orders[i], nil
		}
	}
	return nil, nil
}

// ---- recording of administrators' sessions on servers (specification 7.17) ----

// SessionSettings are the settings of recording administrators' sessions on protected servers. The recording
// goes on as soon as it is switched on: the requisites of a document that provides for it are no longer asked
// for (decision of the project owner, 16 Nov 2026); settings saved earlier may still hold them and they are ignored.
type SessionSettings struct {
	Enabled         bool   `json:"enabled"`
	Scope           string `json:"scope"` // all | privileged
	IntervalSeconds int    `json:"interval_seconds"`
	RetentionDays   int    `json:"retention_days"`
	ShowIndicator   bool   `json:"show_indicator"`
	NotifyEmail     bool   `json:"notify_email"`
	RecordedBy      string `json:"recorded_by"`
	RecordedAt      string `json:"recorded_at"`
}

// Active reports whether servers are recorded at all.
func (s *SessionSettings) Active() bool { return s.Enabled }

// SessionRecording returns the rules in force; before anything is saved recording is off.
func SessionRecording(t *Tx) (SessionSettings, error) {
	settings := SessionSettings{Scope: "all", IntervalSeconds: 5, RetentionDays: 90, ShowIndicator: true, NotifyEmail: true}
	stored, _, err := GetSetting(t, "session_recording")
	if err != nil {
		return settings, err
	}
	_ = stored.Decode(&settings)
	return settings, nil
}

// PrivilegedAccounts is the list of privileged account names (PV-01), in the form sessions are matched in.
func PrivilegedAccounts(t *Tx) ([]string, error) {
	return Column[string](t, "SELECT account FROM privileged_accounts ORDER BY account")
}

// SessionCapabilities are what a device reports when it can record sessions: screens of Windows logon sessions,
// terminals of SSH sessions on Linux.
var SessionCapabilities = []string{"session.screen", "session.terminal"}

// SessionsForAgent is the "sessions" block a protected server receives with its policies; nil when the device
// is not a protected server, recording is off or the device cannot record.
func SessionsForAgent(t *Tx, endpoint *Endpoint) (any, error) {
	capable := false
	for _, capability := range endpoint.Capabilities.Strings() {
		for _, known := range SessionCapabilities {
			capable = capable || capability == known
		}
	}
	if !capable {
		return nil, nil
	}
	listed, err := Scalar[string](t, "SELECT endpoint_id FROM session_servers WHERE endpoint_id=?", endpoint.ID)
	if err != nil || listed == "" {
		return nil, err
	}
	settings, err := SessionRecording(t)
	if err != nil || !settings.Active() {
		return nil, err
	}
	accounts := []string{}
	if settings.Scope == "privileged" {
		if accounts, err = PrivilegedAccounts(t); err != nil {
			return nil, err
		}
	}
	rules, err := WatchProcedure(t)
	if err != nil {
		return nil, err
	}
	return M{"scope": settings.Scope, "accounts": accounts, "interval_seconds": settings.IntervalSeconds,
		"show_indicator": settings.ShowIndicator, "exclusions": rules.Exclusions}, nil
}

// WatchForAgent is the list of orders an agent receives with its policies. An agent that cannot record the
// screen receives none.
func WatchForAgent(t *Tx, endpoint *Endpoint) ([]M, error) {
	out := []M{}
	capable := false
	for _, capability := range endpoint.Capabilities.Strings() {
		capable = capable || capability == "watch.screen"
	}
	if !capable {
		return out, nil
	}
	orders, err := ActiveWatchOrders(t, endpoint)
	if err != nil || len(orders) == 0 {
		return out, err
	}
	rules, err := WatchProcedure(t)
	if err != nil {
		return nil, err
	}
	for _, order := range orders {
		out = append(out, M{
			"order_id": order.ID, "username": AccountName(order.Username), "interval_seconds": order.IntervalSeconds,
			"expires_at": order.ExpiresAt, "show_indicator": rules.ShowIndicator, "exclusions": rules.Exclusions,
		})
	}
	return out, nil
}
