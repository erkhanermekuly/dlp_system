package core

import (
	"fmt"
	"os"
	"strings"
)

// ---- event store (ТЗ, AR-04) ----

// EventStore keeps the events of agents and event sources. Every module reads and writes events only through it:
// none of them knows the table or the database the events live in, so when the volume outgrows PostgreSQL the
// events can move to a column store (ClickHouse) by registering another implementation, without changing the
// modules. Incidents, evidence, the audit log and the registry stay in the relational database either way.
//
// The transaction is the one of the request. The relational implementation works in it, so an event and the
// incident it opens are committed together; an implementation over another database may use t only to read what
// it needs from the relational one (the registry of computers, the links of incidents) and write on its own.
type EventStore interface {
	// Name identifies the implementation in diagnostics ("sql").
	Name() string
	// Add stores new events. A repeated identifier is an error for which IsUnique is true.
	Add(t *Tx, events ...*Event) error
	// Owners returns the computer of every identifier that is already stored (repeated delivery of a batch).
	Owners(t *Tx, ids []string) (map[string]string, error)
	// Hold keeps an event past the retention of events: it is linked to an incident.
	Hold(t *Tx, id string) error
	// Find returns the events that match q, in q.Order, at most q.Limit of them (all when Limit is 0).
	Find(t *Tx, q EventQuery) ([]Event, error)
	// Count is the number of events that match q (Limit, Offset and Order are ignored).
	Count(t *Tx, q EventQuery) (int64, error)
	// CountBy groups the events that match q by key and counts them. By policy, an event counts once for every
	// policy among its matches.
	CountBy(t *Tx, q EventQuery, key EventKey) (map[string]int, error)
	// People groups the events that match q by the account of their user (AccountName) and tells of every account
	// what PersonActivity holds, ordered by account. Events without a user are left out.
	People(t *Tx, q EventQuery) ([]PersonActivity, error)
	// TransferHours groups file transfer observations without returning document metadata.
	TransferHours(t *Tx, q EventQuery, visit func(TransferHour)) error
	// Newest is the latest receiving time among the events that match q, "" when there are none.
	Newest(t *Tx, q EventQuery) (string, error)
	// Moments gives the moment and the receiving time of the events that match q, latest received first, at most
	// q.Limit of them: how long events take to reach the server (DP-06).
	Moments(t *Tx, q EventQuery) ([]EventMoments, error)
	// Expired counts the events received before the moment that retention may remove: not held, not linked to an incident.
	Expired(t *Tx, before string) (int64, error)
	// Purge removes what Expired counts.
	Purge(t *Tx, before string) (int64, error)
}

// EventQuery selects events. Empty fields do not restrict.
type EventQuery struct {
	// Incident restricts to the events linked to this incident (however many: they are not listed in the query).
	Incident string
	// Endpoints restricts to these computers when ByEndpoint is set (an empty list then matches nothing).
	Endpoints  []string
	ByEndpoint bool
	// Text is a part of the user name or of the event type; the events of TextEndpoints (computers whose name
	// contains the text, found in the registry) match too.
	Text          string
	TextEndpoints []string
	Username      string // the account, with or without the domain, case-insensitive
	Severity      string
	Types         []string // exact event types
	Channel       string   // a policy channel as returned by EventChannel
	Policy        string   // events that matched this policy
	Hash          string   // events about a file with this SHA-256 (hex, or its first 8+ characters)
	FileSHA256    string   // file observations with exactly this top-level details.sha256, never a text approval or a substring
	Matched       bool     // only events that matched at least one rule
	// Hidden accounts (restriction of processing, DT-05, in the form of AccountName) leave the result, except the events
	// of their incidents that are still open: the investigation needs them.
	Hidden []string
	// Moments are stored times in the form of Now(); From is inclusive, Until inclusive, Before exclusive.
	OccurredFrom, OccurredUntil, OccurredBefore string
	ReceivedFrom, ReceivedUntil                 string
	DayUTCOffset                                int // hours east of UTC for CountBy(ByDay)
	// After continues an export in receiving order: events received after the cursor (time, then identifier).
	After *EventCursor
	Order EventOrder
	// Limit 0 means no limit.
	Limit, Offset int
}

// EventChannel identifies the policy channel of an event. Downloads carry file metadata but have their own policies.
func EventChannel(eventType string) string {
	if eventType == DownloadEvent {
		return "download"
	}
	channel, _, _ := strings.Cut(eventType, ".")
	return channel
}

// PersonActivity is what the events of a query tell of one account: «DOMAIN\user», «user@domain» and «user» are one.
type PersonActivity struct {
	Account string
	// Events counts every event of the account, Matched those that matched at least one rule, Blocked those in which
	// the operation was refused.
	Events, Matched, Blocked int
	// BySeverity counts the matched events by their severity.
	BySeverity map[string]int
	// Last is the moment of the latest event.
	Last string
	// Computers counts the events by the computer they came from (endpoint identifier).
	Computers map[string]int
}

// TransferHour holds counts for one account spelling, channel and hour (UTC).
type TransferHour struct {
	Username, Hour, Type             string
	Attempts, Blocked, Held, Matched int
}

// EventMoments is when an event happened on a computer and when the server received it.
type EventMoments struct {
	EndpointID string `db:"endpoint_id"`
	OccurredAt string `db:"occurred_at"`
	ReceivedAt string `db:"received_at"`
}

// EventCursor is a position in receiving order.
type EventCursor struct{ At, ID string }

// EventOrder is the order Find returns events in.
type EventOrder int

const (
	NewestFirst    EventOrder = iota // by the moment of the event, latest first
	OldestFirst                      // by the moment of the event, earliest first
	ReceivedOrder                    // by receiving time and identifier, earliest first (exports to other systems)
	LatestReceived                   // by receiving time, latest first
)

// EventKey is what CountBy groups by.
type EventKey int

const (
	ByDay      EventKey = iota // the date of the event, YYYY-MM-DD in EventQuery.DayUTCOffset
	ByType                     // the event type
	ByComputer                 // the computer (endpoint identifier)
	ByPolicy                   // every matched policy
	BySeverity                 // the severity
	ByUser                     // the account (AccountName: DOMAIN\user, user@domain and user are one); events without a user are left out
)

var eventStore EventStore = SQLEvents{}

// Events is the event store in force.
func Events() EventStore { return eventStore }

// UseEventStore replaces the event store; called once at start-up, before serving.
func UseEventStore(store EventStore) { eventStore = store }

// eventStores are the implementations DLP_EVENT_STORE may name.
var eventStores = map[string]func() (EventStore, error){"sql": func() (EventStore, error) { return SQLEvents{}, nil }}

// RegisterEventStore adds an implementation that DLP_EVENT_STORE may name (from the init of its package).
func RegisterEventStore(name string, open func() (EventStore, error)) { eventStores[name] = open }

// SelectEventStore applies DLP_EVENT_STORE ("sql" by default: the database of the server).
func SelectEventStore() error {
	name := strings.ToLower(strings.TrimSpace(os.Getenv("DLP_EVENT_STORE")))
	if name == "" {
		name = "sql"
	}
	open, known := eventStores[name]
	if !known {
		return fmt.Errorf("DLP_EVENT_STORE=%s: такого хранилища событий нет (есть: %s)", name, strings.Join(Keys(eventStoreNames()), ", "))
	}
	store, err := open()
	if err != nil {
		return err
	}
	UseEventStore(store)
	return nil
}

func eventStoreNames() map[string]bool {
	out := map[string]bool{}
	for name := range eventStores {
		out[name] = true
	}
	return out
}

// HoldEvent marks an event linked to an incident: retention keeps it as long as the investigation record exists.
func HoldEvent(t *Tx, eventID string) error { return eventStore.Hold(t, eventID) }

// ---- the computers of events ----

// Device is what lists of events show about the computer an event came from.
type Device struct {
	Hostname   string `db:"hostname"`
	Department string `db:"department"`
}

// EventDevices reads from the registry the computers of the events.
func EventDevices(t *Tx, events []Event) (map[string]Device, error) {
	seen := map[string]bool{}
	ids := []string{}
	for i := range events {
		if !seen[events[i].EndpointID] {
			seen[events[i].EndpointID] = true
			ids = append(ids, events[i].EndpointID)
		}
	}
	out := map[string]Device{}
	for start := 0; start < len(ids); start += 500 {
		chunk := ids[start:min(start+500, len(ids))]
		list, args := In(chunk)
		type row struct {
			ID string `db:"id"`
			Device
		}
		rows, err := Select[row](t, "SELECT id, hostname, department FROM endpoints WHERE id IN ("+list+")", args...)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			out[r.ID] = r.Device
		}
	}
	return out, nil
}

// EndpointsOfDepartment lists the computers of a department, for EventQuery.Endpoints.
func EndpointsOfDepartment(t *Tx, department string) ([]string, error) {
	return Column[string](t, "SELECT id FROM endpoints WHERE department=?", department)
}

// EndpointsNamed lists the computers whose name contains the text, for EventQuery.TextEndpoints.
func EndpointsNamed(t *Tx, text string) ([]string, error) {
	var args []any
	return Column[string](t, "SELECT id FROM endpoints WHERE "+Like("hostname", text, &args), args...)
}

// IsFileHash accepts a SHA-256 in hex or its beginning of at least 8 characters.
func IsFileHash(value string) bool {
	if len(value) < 8 || len(value) > 64 {
		return false
	}
	for _, r := range value {
		if !strings.ContainsRune("0123456789abcdefABCDEF", r) {
			return false
		}
	}
	return true
}
