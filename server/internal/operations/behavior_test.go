package operations

import (
	"slices"
	"testing"
	"time"

	"universitydlp/internal/core"
)

func TestBehaviorNightAndLocalDates(t *testing.T) {
	zone := time.FixedZone("UTC+5", 5*3600)
	var period behaviorPeriod
	// Local 21:00, 22:00, 00:00, 05:00 and 06:00.
	for _, hour := range []int{16, 17, 19, 24, 25} {
		period.add(core.TransferHour{Type: "web.upload", Attempts: 1}, time.Date(2026, 12, 9, hour, 0, 0, 0, time.UTC).In(zone))
	}
	if period.Night != 3 || period.Days["2026-12-09"] != 2 || period.Days["2026-12-10"] != 3 {
		t.Fatalf("local date or night boundary: %+v", period)
	}
}

func TestBehaviorPersonalThresholds(t *testing.T) {
	history := behaviorPeriod{
		Attempts: 34, Days: map[string]int{"a": 2, "b": 2, "c": 2, "d": 2, "e": 26},
		Channels: map[string]int{"web": 34},
	}
	for _, tc := range []struct {
		name                           string
		peak, mail, night              int
		want, newChannel, unusualNight bool
	}{
		{"routine weekly batch", 26, 0, 0, false, false, false},
		{"beyond historical maximum", 27, 0, 0, true, false, false},
		{"below thresholds", 8, 3, 3, false, false, false},
		{"new channel", 8, 4, 0, true, true, false},
		{"unusual hours", 8, 0, 4, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := behaviorProfile{History: history, Recent: behaviorPeriod{
				Attempts: tc.peak, Days: map[string]int{"f": tc.peak},
				Channels: map[string]int{"web": tc.peak - tc.mail}, Night: tc.night,
			}}
			if tc.mail > 0 {
				p.Recent.Channels["email"] = tc.mail
			}
			p.assess()
			if !p.Ready || p.PeakLimit != 27 || p.Anomaly != tc.want || p.UnusualNight != tc.unusualNight ||
				slices.Contains(p.NewChannels, "email") != tc.newChannel || p.Gradual {
				t.Fatalf("personal profile: %+v", p)
			}
		})
	}
}

func TestGradualExportDoesNotNeedHistory(t *testing.T) {
	for _, tc := range []struct {
		name      string
		byDay     map[string]int
		byChannel map[string]int
		want      bool
	}{
		{"one burst", map[string]int{"a": 70, "b": 1, "c": 1}, map[string]int{"usb": 60, "web": 12}, false},
		{"single channel", map[string]int{"a": 4, "b": 4, "c": 4}, map[string]int{"usb": 12}, false},
		{"below threshold", map[string]int{"a": 4, "b": 4, "c": 3}, map[string]int{"usb": 6, "web": 5}, false},
		{"multiple channels", map[string]int{"a": 4, "b": 4, "c": 4}, map[string]int{"usb": 6, "web": 6}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := behaviorProfile{Recent: behaviorPeriod{Days: tc.byDay, Channels: tc.byChannel}}
			p.assess()
			if p.Ready || p.Anomaly || p.Gradual != tc.want {
				t.Fatalf("unexpected profile: %+v", p)
			}
		})
	}
}
