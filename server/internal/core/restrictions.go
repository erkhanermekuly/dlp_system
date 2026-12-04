package core

import "strings"

// Restriction of processing at the request of the person (ТЗ 2.1, DT-05): the person is marked and their data leave
// the search, the lists and the exports of the console — events, and incidents already closed. The events of their open
// incidents stay where the investigation needs them. Nothing is deleted: lifting the restriction brings everything back.

// RestrictedAccounts are the accounts under a restriction in force, in the form events are matched in.
func RestrictedAccounts(t *Tx) ([]string, error) {
	names, err := Column[string](t, "SELECT account FROM processing_restrictions WHERE lifted_at='' ORDER BY account")
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, name := range names {
		if name = AccountName(name); name != "" {
			out = append(out, name)
		}
	}
	return out, nil
}

// HideRestricted makes an event query leave out the events of restricted accounts, except those of their open incidents.
// The event store finds those through the links of the incidents: an open incident may hold more events than one
// statement may list.
func HideRestricted(t *Tx, q *EventQuery) error {
	accounts, err := RestrictedAccounts(t)
	if err != nil || len(accounts) == 0 {
		return err
	}
	q.Hidden = accounts
	return nil
}

// RestrictedIncidents is the condition that leaves out the closed incidents of restricted accounts; alias names the
// incidents table in the query («i»). Empty when nobody is restricted.
func RestrictedIncidents(t *Tx, alias string) (string, []any, error) {
	accounts, err := RestrictedAccounts(t)
	if err != nil || len(accounts) == 0 {
		return "", nil, err
	}
	list, args := In(accounts)
	column := strings.TrimSuffix(alias, ".") + "."
	return " AND NOT (COALESCE(" + column + "username,'') IN (" + list + ") AND " + column + "status IN ('closed','false_positive'))", args, nil
}

// AccessibleIncident loads an incident subject to the same restriction as the incident list.
func AccessibleIncident(t *Tx, id string, lock bool) (*Incident, error) {
	filter, args, err := RestrictedIncidents(t, "i")
	if err != nil {
		return nil, err
	}
	query := "SELECT i.* FROM incidents i WHERE i.id=?" + filter
	if lock {
		query += t.ForUpdate()
	}
	incident, err := Get[Incident](t, query, append([]any{id}, args...)...)
	if err == nil && incident == nil {
		return nil, NotFound()
	}
	return incident, err
}
