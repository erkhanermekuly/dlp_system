// Package recorder holds the testable parts of dlp-session-recorder, the recorder of SSH sessions on the
// university's Linux servers (docs/server-sessions.md): the protocol client, the spool, the cutting of terminal
// output into parts, the daemon's bookkeeping of sessions and the link between the shell wrapper and the daemon.
// Only what the terminal displayed is recorded; keyboard input never reaches this package.
package recorder

import (
	"slices"
	"strings"
	"time"
)

// Version is reported to the server in enrollment and heartbeat.
const Version = "0.1.0"

// Capability is what the recorder reports in its heartbeat.
const Capability = "session.terminal"

// AccountName reduces "DOMAIN\user", "user@domain" and "USER" to one name, as the server's core.AccountName does.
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

// Sessions is the "sessions" field of GET /api/v1/agents/policy. A nil *Sessions means the server records nothing here.
type Sessions struct {
	Scope           string   `json:"scope"`
	Accounts        []string `json:"accounts"`
	IntervalSeconds int      `json:"interval_seconds"`
	ShowIndicator   bool     `json:"show_indicator"`
}

// Covers reports whether a login of this account is to be recorded.
func (s *Sessions) Covers(username string) bool {
	if s == nil {
		return false
	}
	switch s.Scope {
	case "all":
		return true
	case "privileged":
		name := AccountName(username)
		return name != "" && slices.ContainsFunc(s.Accounts, func(a string) bool { return AccountName(a) == name })
	}
	return false // an unknown scope records nothing rather than everything
}

// Equal compares two settings, nil included.
func (s *Sessions) Equal(o *Sessions) bool {
	if s == nil || o == nil {
		return s == nil && o == nil
	}
	return s.Scope == o.Scope && s.ShowIndicator == o.ShowIndicator && s.IntervalSeconds == o.IntervalSeconds && slices.Equal(s.Accounts, o.Accounts)
}

const timeLayout = "2006-01-02T15:04:05.000000+00:00"

// Stamp formats a moment in UTC the way the server stores times.
func Stamp(moment time.Time) string { return moment.UTC().Format(timeLayout) }

// ParseTime reads an ISO 8601 moment with its time zone.
func ParseTime(value string) (time.Time, error) {
	return time.Parse(time.RFC3339Nano, strings.TrimSpace(value))
}
