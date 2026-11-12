package directory

import (
	"testing"
	"time"

	"universitydlp/internal/core"
)

func TestLoginForms(t *testing.T) {
	for typed, want := range map[string]string{
		"a.ivanov":                  "a.ivanov",
		" KAZTBU\\A.Ivanov ":        "a.ivanov",
		"a.ivanov@kaztbu.edu.kz":    "a.ivanov",
		"TEST\\ib.marat@test.local": "ib.marat",
	} {
		if got := core.DirectoryLogin(typed); got != want {
			t.Errorf("DirectoryLogin(%q) = %q, want %q", typed, got, want)
		}
	}
}

func TestShortHostname(t *testing.T) {
	for host, want := range map[string]string{"PC-ACC-01.test.kaztbu.local": "pc-acc-01", "pc-lab-07": "pc-lab-07", " SRV-DB01. ": "srv-db01"} {
		if got := short(host); got != want {
			t.Errorf("short(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestFileTime(t *testing.T) {
	if !fileTime("0").IsZero() || !fileTime("").IsZero() || !fileTime("never").IsZero() {
		t.Fatal("no logon must give the zero time")
	}
	// 2024-01-01T00:00:00Z in Windows FILETIME.
	if got := fileTime("133485408000000000"); !got.Equal(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("fileTime = %v", got)
	}
}
