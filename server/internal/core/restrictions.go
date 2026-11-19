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
func HideRestricted(t *Tx, q *EventQuery) error {
	accounts, err := RestrictedAccounts(t)
	if err != nil || len(accounts) == 0 {
		return err
	}
	list, args := In(accounts)
	shown := []string{}
	raw, err := Column[string](t, "SELECT event_ids FROM incidents WHERE username IN ("+list+") AND status NOT IN ('closed','false_positive')", args...)
	if err != nil {
		return err
	}
	for _, ids := range raw {
		shown = append(shown, JSON(ids).Strings()...)
	}
	q.Hidden, q.Shown = accounts, shown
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
	return " AND NOT (" + column + "username IN (" + list + ") AND " + column + "status IN ('closed','false_positive'))", args, nil
}
