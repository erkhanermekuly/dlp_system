package core

import (
	"testing"
	"time"
)

func TestWorkingElapsed(t *testing.T) {
	config := map[string]int{"work_hours_enabled": 1, "work_day_start_minute": 9 * 60, "work_day_end_minute": 18 * 60, "work_days_mask": 31, "work_utc_offset_minutes": 300}
	at := func(text string) time.Time {
		moment, err := time.Parse("2006-01-02 15:04 -0700", text)
		if err != nil {
			t.Fatal(err)
		}
		return moment
	}
	cases := []struct {
		from, to string
		want     time.Duration
	}{
		// Friday 18:30 to Monday 08:59 local time: nothing of it is working time.
		{"2026-11-20 18:30 +0500", "2026-11-23 08:59 +0500", 0},
		// ... and to Monday 09:05: five minutes.
		{"2026-11-20 18:30 +0500", "2026-11-23 09:05 +0500", 5 * time.Minute},
		// Within one working day; the moments given in UTC.
		{"2026-11-18 05:00 +0000", "2026-11-18 06:00 +0000", time.Hour},
		// Tuesday 17:00 to Wednesday 10:00: one hour on Tuesday, one on Wednesday.
		{"2026-11-17 17:00 +0500", "2026-11-18 10:00 +0500", 2 * time.Hour},
		// A whole week: five days of nine hours.
		{"2026-11-16 00:00 +0500", "2026-11-23 00:00 +0500", 45 * time.Hour},
	}
	for _, c := range cases {
		if got := WorkingElapsed(config, at(c.from), at(c.to)); got != c.want {
			t.Errorf("%s → %s: %v, want %v", c.from, c.to, got, c.want)
		}
	}
	config["work_hours_enabled"] = 0
	if got := WorkingElapsed(config, at(cases[0].from), at(cases[0].to)); got != at(cases[0].to).Sub(at(cases[0].from)) {
		t.Errorf("without working hours the whole silence counts: %v", got)
	}
}
