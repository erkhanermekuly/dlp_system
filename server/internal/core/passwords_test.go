package core

import "testing"

func TestWeakPassword(t *testing.T) {
	weak := map[string]string{
		"password1234":         "",
		"Password2026!":        "",
		"2026dragon!!!!":       "",
		"aaaaaaaaaaaaaa":       "",
		"abababababababab":     "",
		"123456789012":         "",
		"qwertyuiopas":         "",
		"ЙЦУКЕНГШЩЗХЪ":         "",
		"x-ivanov.a-2026":      "ivanov.a",
		"Ivanov.A-Secret-2026": "ivanov.a",
	}
	for password, login := range weak {
		if WeakPassword(password, login) == "" {
			t.Errorf("%q (login %q) should be refused", password, login)
		}
	}
	strong := []string{"Browser-Fixture-Password-123!", "Officer-Password-123!", "конь-батарея-скоба-7", "Kazakh Steppe Wind 42"}
	for _, password := range strong {
		if reason := WeakPassword(password, "admin"); reason != "" {
			t.Errorf("%q should pass, got %q", password, reason)
		}
	}
}
