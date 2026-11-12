package sso

import (
	"encoding/json"
	"testing"
)

func TestHolds(t *testing.T) {
	var claims map[string]any
	raw := `{"groups": ["/dlp-admins", "/staff"], "realm_access": {"roles": ["dlp-admin", "offline_access"]},
		"resource_access": {"university-dlp": {"roles": ["console"]}}, "department": "ИБ"}`
	if err := json.Unmarshal([]byte(raw), &claims); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path, value string
		want        bool
	}{
		{"groups", "dlp-admins", true},
		{"groups", "/dlp-admins", true},
		{"groups", "dlp", false},
		{"realm_access.roles", "dlp-admin", true},
		{"realm_access.roles", "dlp-admins", false},
		{"resource_access.university-dlp.roles", "console", true},
		{"department", "ИБ", true},
		{"department.name", "ИБ", false},
		{"missing", "x", false},
		{"groups", "", false},
	} {
		if got := holds(claims, c.path, c.value); got != c.want {
			t.Errorf("holds(%q, %q) = %v, want %v", c.path, c.value, got, c.want)
		}
	}
}
