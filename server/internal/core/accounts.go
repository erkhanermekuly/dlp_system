package core

import (
	"strings"
)

// AccountName reduces "DOMAIN\user" and "user@domain" to the lower-case account name, the form events and
// incidents are matched in.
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

// PrivilegedAccounts is the set of privileged account names (PV-01) in the form events are matched in: entered by
// hand or taken from the privileged groups of the directory.
func PrivilegedAccounts(t *Tx) (map[string]bool, error) {
	names, err := Column[string](t, "SELECT account FROM privileged_accounts")
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(names))
	for _, name := range names {
		if name = AccountName(name); name != "" {
			out[name] = true
		}
	}
	return out, nil
}
