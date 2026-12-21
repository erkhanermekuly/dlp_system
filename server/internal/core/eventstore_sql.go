package core

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// refusalNumber is the number of a refusal the person at the computer was shown («DLP-3F9A21C4»); the agent puts it
// into the details of the event as «reference».
var refusalNumber = regexp.MustCompile(`^(?i)DLP-[0-9A-F]{8}$`)

// SQLEvents is the event store in the database of the server (SQLite locally, PostgreSQL in the network
// installation, where the table is partitioned by month: DT-01). This file is the only place that knows the table.
type SQLEvents struct{}

const eventTable = "dlp_events"

// accountTable keeps the account (AccountName) of every user name stored with events: the user filter and the hiding
// of restricted accounts compare accounts there. The server folds the case of the names; the databases fold only Latin
// letters (SQLite, PostgreSQL in the C locale), so a comparison of lower(username) never found «PC01\Айгерим» as
// «айгерим».
const accountTable = "event_accounts"

func (SQLEvents) Name() string { return "sql" }

func (SQLEvents) Add(t *Tx, events ...*Event) error {
	for _, event := range events {
		if err := Insert(t, eventTable, event); err != nil {
			return err
		}
		if err := noteAccount(t, event.Username); err != nil {
			return err
		}
	}
	return nil
}

// noteAccount keeps the account of a user name, once per name in a transaction: a batch of an agent names one or two.
func noteAccount(t *Tx, username string) error {
	if username == "" || !t.Once(accountTable+"\n"+username) {
		return nil
	}
	_, err := t.Exec("INSERT INTO "+accountTable+" (username, account) VALUES (?, ?) ON CONFLICT (username) DO NOTHING", username, AccountName(username))
	return err
}

// fillEventAccounts gives the user names of the events stored before migration 0024 their accounts.
func fillEventAccounts(t *Tx) error {
	names, err := Column[string](t, "SELECT DISTINCT username FROM "+eventTable+" WHERE username<>''")
	if err != nil {
		return err
	}
	for start := 0; start < len(names); start += 500 {
		chunk := names[start:min(start+500, len(names))]
		rows, args := make([]string, len(chunk)), make([]any, 0, 2*len(chunk))
		for i, name := range chunk {
			rows[i] = "(?, ?)"
			args = append(args, name, AccountName(name))
		}
		if _, err := t.Exec("INSERT INTO "+accountTable+" (username, account) VALUES "+strings.Join(rows, ", ")+" ON CONFLICT (username) DO NOTHING", args...); err != nil {
			return err
		}
	}
	return nil
}

func (SQLEvents) Owners(t *Tx, ids []string) (map[string]string, error) {
	owners := map[string]string{}
	if len(ids) == 0 {
		return owners, nil
	}
	list, args := In(ids)
	rows, err := t.Query("SELECT id, endpoint_id FROM "+eventTable+" WHERE id IN ("+list+")", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, owner string
		if err := rows.Scan(&id, &owner); err != nil {
			return nil, err
		}
		owners[id] = owner
	}
	return owners, rows.Err()
}

func (SQLEvents) Hold(t *Tx, id string) error {
	_, err := t.Exec("UPDATE "+eventTable+" SET held=? WHERE id=? AND held=?", true, id, false)
	return err
}

// likeEscape makes text literal inside a LIKE pattern written with ESCAPE '!'.
func likeEscape(text string) string {
	return strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(text)
}

// accountIn is the condition that the stored user name of an event is one of the accounts (in the form of AccountName)
// in any form AccountName reads as that account: the bare name, DOMAIN\name, path/name, name@domain. «ivanov» is not
// «a.ivanov@kaztbu.edu.kz», whose account is «a.ivanov».
func accountIn(accounts []string) (string, []any) {
	list, args := In(accounts)
	return "username IN (SELECT username FROM " + accountTable + " WHERE account IN (" + list + "))", args
}

// startBound writes a moment that a range starts at (>=) or ends before (<) so that it compares right with both forms
// the moments of events are stored in: a whole second without a fraction («…:05+00:00», as the intake and release 0.5.0
// write it) and with one («…:05.000000+00:00», as Now writes it). «+» sorts before «.»: a bound of a whole second with
// the fraction put an event of that very second outside the range. An inclusive end keeps the fraction for the same
// reason.
func startBound(moment string) string { return strings.Replace(moment, ".000000+", "+", 1) }

// PostgreSQL json can contain an escaped NUL even though ->> cannot read such a
// document. Reparse only those rows. Keep in sync with the index in migration 0041.
func safeEventDetails(t *Tx) string {
	if !t.Postgres() {
		return "details"
	}
	return `(CASE WHEN strpos(CAST(details AS TEXT), '\u0000') > 0
		THEN CAST(replace(CAST(details AS TEXT), '\u0000', '\ufffd') AS JSON) ELSE details END)`
}

// where builds the condition of a query. No list of the query is as long as the events it selects: the events of an
// incident and the visible ones of a restricted account are read through the links of incidents, so a statement never
// binds more values than the database takes (32 766 on SQLite).
func (SQLEvents) where(t *Tx, q EventQuery) (string, []any) {
	var conditions []string
	var args []any
	add := func(condition string, values ...any) {
		conditions = append(conditions, condition)
		args = append(args, values...)
	}
	if q.Incident != "" {
		add("id IN (SELECT event_id FROM incident_events WHERE incident_id=?)", q.Incident)
	}
	if q.ByEndpoint {
		list, values := In(q.Endpoints)
		add("endpoint_id IN ("+list+")", values...)
	}
	if number := strings.TrimSpace(q.Text); refusalNumber.MatchString(number) {
		// The person names the number of the window to the security officer: the event it stands in.
		add("upper(CAST(details AS TEXT)) LIKE ? ESCAPE '!'", "%"+likeEscape(strings.ToUpper(number))+"%")
	} else if q.Text != "" {
		var values []any
		parts := []string{Like("username", q.Text, &values), Like("event_type", q.Text, &values)}
		if len(q.TextEndpoints) > 0 {
			list, ids := In(q.TextEndpoints)
			parts = append(parts, "endpoint_id IN ("+list+")")
			values = append(values, ids...)
		}
		add("("+strings.Join(parts, " OR ")+")", values...)
	}
	if name := AccountName(q.Username); name != "" {
		condition, values := accountIn([]string{name})
		add(condition, values...)
	}
	if len(q.Hidden) > 0 {
		// The same forms of an account as the user filter above; the events of the incidents of these accounts that are
		// still open stay.
		hidden, values := accountIn(q.Hidden)
		list, accounts := In(q.Hidden)
		add("(NOT ("+hidden+") OR id IN (SELECT l.event_id FROM incident_events l JOIN incidents i ON i.id = l.incident_id WHERE i.username IN ("+list+
			") AND i.status NOT IN ('closed','false_positive')))", append(values, accounts...)...)
	}
	if q.Severity != "" {
		add("severity=?", q.Severity)
	}
	if len(q.Types) > 0 {
		list, values := In(q.Types)
		add("event_type IN ("+list+")", values...)
	}
	switch q.Channel {
	case "download":
		add("event_type=?", DownloadEvent)
	case "file":
		add("event_type LIKE 'file.%' AND event_type<>?", DownloadEvent)
	case "":
	default:
		add("event_type LIKE ? ESCAPE '!'", likeEscape(q.Channel)+".%")
	}
	if q.Policy != "" {
		// Matches are JSON lists of {"id": policy, ...}; written without spaces by this server, with them by release 0.5.0.
		id := likeEscape(q.Policy)
		add(`(CAST(matches AS TEXT) LIKE ? ESCAPE '!' OR CAST(matches AS TEXT) LIKE ? ESCAPE '!')`, `%"id":"`+id+`"%`, `%"id": "`+id+`"%`)
	}
	if q.Hash != "" {
		add("lower(CAST(details AS TEXT)) LIKE ? ESCAPE '!'", "%"+likeEscape(strings.ToLower(q.Hash))+"%")
	}
	if q.FileSHA256 != "" {
		// Keep the expression and length predicate in sync with the partial index. A message or
		// approval of text can also carry a SHA-256, but does not describe a file.
		details := safeEventDetails(t)
		digest := details + " ->> 'sha256'"
		add("length("+digest+")=64 AND lower("+digest+")=?", strings.ToLower(q.FileSHA256))
		add("(event_type LIKE 'file.%' OR event_type LIKE 'usb.file%' OR event_type IN ('web.upload','app.file_transfer','email.attachment','screen.capture','print.document')" +
			" OR (event_type='web.approval_requested' AND " + details + " ->> 'kind'='file'))")
	}
	if q.Matched {
		add("CAST(matches AS TEXT) <> '[]'")
	}
	for _, bound := range []struct {
		value, condition string
	}{
		{startBound(q.OccurredFrom), "occurred_at>=?"}, {q.OccurredUntil, "occurred_at<=?"}, {startBound(q.OccurredBefore), "occurred_at<?"},
		{startBound(q.ReceivedFrom), "received_at>=?"}, {q.ReceivedUntil, "received_at<=?"},
	} {
		if bound.value != "" {
			add(bound.condition, bound.value)
		}
	}
	if q.After != nil {
		add("(received_at>? OR (received_at=? AND id>?))", q.After.At, q.After.At, q.After.ID)
	}
	if len(conditions) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conditions, " AND "), args
}

func (s SQLEvents) Find(t *Tx, q EventQuery) ([]Event, error) {
	fields, source := "*", eventTable
	var sourceArgs []any
	if t.Postgres() && q.Incident != "" && q.Limit <= 0 {
		// Whole-incident reports start at the link index and keep the ID predicate inside each lookup.
		// The lateral subquery prevents the planner from applying that predicate after joining unfiltered rows.
		// Linked events in old or repaired data can live in either partition, so search the parent table.
		fields = "e.*"
		source = "(SELECT event_id FROM incident_events WHERE incident_id=?) l CROSS JOIN LATERAL " +
			"(SELECT * FROM " + eventTable + " WHERE id=l.event_id OFFSET 0) e"
		sourceArgs = []any{q.Incident}
		q.Incident = ""
	}
	where, args := s.where(t, q)
	order := " ORDER BY occurred_at DESC, id DESC"
	switch q.Order {
	case OldestFirst:
		order = " ORDER BY occurred_at, id"
	case ReceivedOrder:
		order = " ORDER BY received_at, id"
	case LatestReceived:
		order = " ORDER BY received_at DESC, id DESC"
	}
	tail := ""
	if q.Limit > 0 {
		tail = " LIMIT " + strconv.Itoa(q.Limit)
		if q.Offset > 0 {
			tail += " OFFSET " + strconv.Itoa(q.Offset)
		}
	}
	return Select[Event](t, "SELECT "+fields+" FROM "+source+where+order+tail, append(sourceArgs, args...)...)
}

func (s SQLEvents) Count(t *Tx, q EventQuery) (int64, error) {
	where, args := s.where(t, q)
	return Scalar[int64](t, "SELECT count(*) FROM "+eventTable+where, args...)
}

func (s SQLEvents) CountBy(t *Tx, q EventQuery, key EventKey) (map[string]int, error) {
	out := map[string]int{}
	if key == ByPolicy {
		q.Matched = true
		where, args := s.where(t, q)
		lists, err := Column[JSON](t, "SELECT matches FROM "+eventTable+where, args...)
		if err != nil {
			return nil, err
		}
		for _, list := range lists {
			seen := map[string]bool{}
			for _, entry := range list.List() {
				if match, ok := entry.(M); ok {
					if id, _ := match["id"].(string); id != "" && !seen[id] {
						seen[id] = true
						out[id]++
					}
				}
			}
		}
		return out, nil
	}
	column := map[EventKey]string{ByDay: "substr(occurred_at, 1, 10)", ByType: "event_type", ByComputer: "endpoint_id", BySeverity: "severity", ByUser: "username"}[key]
	if key == ByDay && q.DayUTCOffset != 0 {
		// Events store UTC instants. Move the clock before extracting the local date, including across midnight.
		if t.Postgres() {
			column = fmt.Sprintf("to_char(CAST(substr(occurred_at, 1, 19) AS timestamp) + INTERVAL '%d hours', 'YYYY-MM-DD')", q.DayUTCOffset)
		} else {
			column = fmt.Sprintf("COALESCE(date(substr(occurred_at, 1, 19), '%+d hours'), %s)", q.DayUTCOffset, column)
		}
	}
	where, args := s.where(t, q)
	rows, err := t.Query("SELECT "+column+", count(*) FROM "+eventTable+where+" GROUP BY "+column, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var count int
		if err := rows.Scan(&name, &count); err != nil {
			return nil, err
		}
		if key == ByUser {
			if name = AccountName(name); name == "" {
				continue
			}
			out[name] += count
			continue
		}
		out[name] = count
	}
	return out, rows.Err()
}

// Only the original operation counts. A later inspection, bulk summary or quarantine
// report describes the same file. A desktop application reading the clipboard isn't an upload.
func (s SQLEvents) TransferHours(t *Tx, q EventQuery, visit func(TransferHour)) error {
	q.Types = []string{"file.removable_write", "file.cloud_write", "web.upload", "email.attachment"}
	where, args := s.where(t, q)
	details := safeEventDetails(t)
	rows, err := t.Query(`SELECT username, substr(occurred_at,1,13) AS hour_utc, event_type,
		count(*) AS attempts,
		sum(CASE WHEN outcome='blocked' THEN 1 ELSE 0 END) AS blocked,
		sum(CASE WHEN outcome='held' THEN 1 ELSE 0 END) AS pending,
		sum(CASE WHEN CAST(matches AS TEXT)<>'[]' THEN 1 ELSE 0 END) AS matched
		FROM `+eventTable+where+` AND username<>'' AND
		(event_type<>'web.upload' OR (COALESCE(`+details+` ->> 'enforcement_mechanism','')<>?
		AND COALESCE(`+details+` ->> 'application','')=''))
		GROUP BY username, substr(occurred_at,1,13), event_type`, append(args, ClipboardMechanism)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	// The number of hourly buckets can greatly exceed the number of profiles.
	for rows.Next() {
		var row TransferHour
		if err := rows.Scan(&row.Username, &row.Hour, &row.Type, &row.Attempts, &row.Blocked, &row.Held, &row.Matched); err != nil {
			return err
		}
		visit(row)
	}
	return rows.Err()
}

func (s SQLEvents) People(t *Tx, q EventQuery) ([]PersonActivity, error) {
	where, args := s.where(t, q)
	if where == "" {
		where = " WHERE username<>''"
	} else {
		where += " AND username<>''"
	}
	// Keep the ordinary events grouped. A blocked bulk summary retains its details for the same normalization used
	// in the event list. The names are folded into accounts here, as everywhere (see accountTable).
	rows, err := t.Query("SELECT username, endpoint_id, severity, outcome, CASE WHEN CAST(matches AS TEXT) <> '[]' THEN 1 ELSE 0 END, "+
		"CASE WHEN event_type=? AND outcome='blocked' THEN CAST(details AS TEXT) END, count(*), max(occurred_at) FROM "+
		eventTable+where+" GROUP BY 1, 2, 3, 4, 5, 6", append([]any{BulkExportEvent}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	people := map[string]*PersonActivity{}
	for rows.Next() {
		var name, computer, severity, outcome, last string
		var bulkDetails *string
		var matched, count int
		if err := rows.Scan(&name, &computer, &severity, &outcome, &matched, &bulkDetails, &count, &last); err != nil {
			return nil, err
		}
		account := AccountName(name)
		if account == "" {
			continue
		}
		person := people[account]
		if person == nil {
			person = &PersonActivity{Account: account, BySeverity: map[string]int{}, Computers: map[string]int{}}
			people[account] = person
		}
		person.Events += count
		person.Computers[computer] += count
		if matched == 1 {
			person.Matched += count
			person.BySeverity[severity] += count
		}
		if bulkDetails != nil {
			outcome = EventOutcome(&Event{EventType: BulkExportEvent, Outcome: outcome, Details: JSON(*bulkDetails)})
		}
		if outcome == "blocked" {
			person.Blocked += count
		}
		// Moments are stored with and without a fraction of a second (see startBound): compared as moments, not as text.
		if person.Last == "" || laterMoment(last, person.Last) {
			person.Last = last
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]PersonActivity, 0, len(people))
	for _, person := range people {
		out = append(out, *person)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Account < out[j].Account })
	return out, nil
}

// laterMoment tells whether moment a is after moment b; moments that cannot be read compare as text.
func laterMoment(a, b string) bool {
	first, errA := ParseTime(a)
	second, errB := ParseTime(b)
	if errA != nil || errB != nil {
		return a > b
	}
	return first.After(second)
}

func (s SQLEvents) Newest(t *Tx, q EventQuery) (string, error) {
	where, args := s.where(t, q)
	return Scalar[string](t, "SELECT max(received_at) FROM "+eventTable+where, args...)
}

func (s SQLEvents) Moments(t *Tx, q EventQuery) ([]EventMoments, error) {
	where, args := s.where(t, q)
	tail := ""
	if q.Limit > 0 {
		tail = " LIMIT " + strconv.Itoa(q.Limit)
	}
	return Select[EventMoments](t, "SELECT endpoint_id, occurred_at, received_at FROM "+eventTable+where+" ORDER BY received_at DESC"+tail, args...)
}

const expiredEvents = " WHERE received_at < ? AND held = ? AND NOT EXISTS (SELECT 1 FROM incident_events WHERE incident_events.event_id = " + eventTable + ".id)"

func (SQLEvents) Expired(t *Tx, before string) (int64, error) {
	return Scalar[int64](t, "SELECT count(*) FROM "+eventTable+expiredEvents, before, false)
}

func (SQLEvents) Purge(t *Tx, before string) (int64, error) {
	// DT-01: on PostgreSQL whole months past the term are dropped at once; the rows of the month the term falls in
	// are deleted one by one. Events linked to an incident live in a partition that is never dropped.
	if t.Postgres() {
		if _, err := t.Exec("SELECT dlp_event_partitions(?)", before); err != nil {
			return 0, err
		}
	}
	return t.Exec("DELETE FROM "+eventTable+expiredEvents, before, false)
}
