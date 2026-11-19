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
