package core

import (
	"strconv"
	"strings"
)

// SQLEvents is the event store in the database of the server (SQLite locally, PostgreSQL in the network
// installation, where the table is partitioned by month: DT-01). This file is the only place that knows the table.
type SQLEvents struct{}

const eventTable = "dlp_events"

func (SQLEvents) Name() string { return "sql" }

func (SQLEvents) Add(t *Tx, events ...*Event) error {
	for _, event := range events {
		if err := Insert(t, eventTable, event); err != nil {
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

// accountCondition is the condition that the stored user name of an event is the account `name` (already in the form
// of AccountName) in any of the forms AccountName reads as that account: the bare name, DOMAIN\name, path/name, and
// name@domain alone or after a domain or a path. The name before the at sign starts the user name or follows a
// separator: «ivanov» is not «a.ivanov@kaztbu.edu.kz», whose account is «a.ivanov».
func accountCondition(name string) (string, []any) {
	escaped := likeEscape(name)
	return `(lower(username)=? OR lower(username) LIKE ? ESCAPE '!' OR lower(username) LIKE ? ESCAPE '!' OR lower(username) LIKE ? ESCAPE '!'` +
			` OR lower(username) LIKE ? ESCAPE '!' OR lower(username) LIKE ? ESCAPE '!')`,
		[]any{name, `%\` + escaped, "%/" + escaped, escaped + "@%", `%\` + escaped + "@%", "%/" + escaped + "@%"}
}

// where builds the condition of a query.
func (SQLEvents) where(q EventQuery) (string, []any) {
	var conditions []string
	var args []any
	add := func(condition string, values ...any) {
		conditions = append(conditions, condition)
		args = append(args, values...)
	}
	if len(q.IDs) > 0 {
		list, values := In(q.IDs)
		add("id IN ("+list+")", values...)
	}
	if q.ByEndpoint {
		list, values := In(q.Endpoints)
		add("endpoint_id IN ("+list+")", values...)
	}
	if q.Text != "" {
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
		condition, values := accountCondition(name)
		add(condition, values...)
	}
	if len(q.Hidden) > 0 {
		// The same forms of an account as the user filter above, for each restricted account.
		var forms []string
		var values []any
		for _, name := range q.Hidden {
			form, more := accountCondition(name)
			forms = append(forms, form)
			values = append(values, more...)
		}
		condition := "NOT (" + strings.Join(forms, " OR ") + ")"
		if len(q.Shown) > 0 {
			list, ids := In(q.Shown)
			condition = "(" + condition + " OR id IN (" + list + "))"
			values = append(values, ids...)
		}
		add(condition, values...)
	}
	if q.Severity != "" {
		add("severity=?", q.Severity)
	}
	if len(q.Types) > 0 {
		list, values := In(q.Types)
		add("event_type IN ("+list+")", values...)
	}
	if q.Channel != "" {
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
	if q.Matched {
		add("CAST(matches AS TEXT) <> '[]'")
	}
	for _, bound := range []struct {
		value, condition string
	}{
		{q.OccurredFrom, "occurred_at>=?"}, {q.OccurredUntil, "occurred_at<=?"}, {q.OccurredBefore, "occurred_at<?"},
		{q.ReceivedFrom, "received_at>=?"}, {q.ReceivedUntil, "received_at<=?"},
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
	where, args := s.where(q)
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
	return Select[Event](t, "SELECT * FROM "+eventTable+where+order+tail, args...)
}

func (s SQLEvents) Count(t *Tx, q EventQuery) (int64, error) {
	where, args := s.where(q)
	return Scalar[int64](t, "SELECT count(*) FROM "+eventTable+where, args...)
}

func (s SQLEvents) CountBy(t *Tx, q EventQuery, key EventKey) (map[string]int, error) {
	out := map[string]int{}
	if key == ByPolicy {
		q.Matched = true
		where, args := s.where(q)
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
	where, args := s.where(q)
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

func (s SQLEvents) Newest(t *Tx, q EventQuery) (string, error) {
	where, args := s.where(q)
	return Scalar[string](t, "SELECT max(received_at) FROM "+eventTable+where, args...)
}

func (s SQLEvents) Moments(t *Tx, q EventQuery) ([]EventMoments, error) {
	where, args := s.where(q)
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
