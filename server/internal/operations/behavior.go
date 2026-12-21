package operations

import (
	"sort"
	"strings"
	"time"

	"universitydlp/internal/core"
)

const (
	recentDays       = 7
	baselineDays     = 28
	minHistoryDays   = 5
	minHistoryEvents = 10
	unusualAttempts  = 4
	dailyCap         = 5
	gradualThreshold = 12
)

// An account may have been restricted since the last monitor pass. Hide even
// resolved alerts immediately, including direct requests to acknowledge one.
const visibleBehaviorAlert = `(kind NOT IN ('behavior_anomaly','gradual_export','volume_anomaly') OR NOT EXISTS (
	SELECT 1 FROM processing_restrictions r WHERE r.lifted_at='' AND r.account=(operational_alerts.details ->> 'username')))`

type behaviorPeriod struct {
	Attempts int            `json:"attempts"`
	Blocked  int            `json:"blocked"`
	Held     int            `json:"held"`
	Matched  int            `json:"matched"`
	Night    int            `json:"night"`
	Channels map[string]int `json:"channels"`
	Days     map[string]int `json:"days"`
}

type behaviorProfile struct {
	Account      string                    `json:"account"`
	History      behaviorPeriod            `json:"history"`
	Recent       behaviorPeriod            `json:"recent"`
	ByDate       map[string]map[string]int `json:"by_date"`
	Ready        bool                      `json:"ready"`
	Peak         int                       `json:"peak"`
	PeakLimit    int                       `json:"peak_limit"`
	NewChannels  []string                  `json:"new_channels"`
	UnusualNight bool                      `json:"unusual_night"`
	Anomaly      bool                      `json:"anomaly"`
	Gradual      bool                      `json:"gradual"`
	Capped       int                       `json:"capped"`
}

var transferChannel = map[string]string{
	"web.upload": "web", "email.attachment": "email", "file.removable_write": "usb", "file.cloud_write": "cloud",
}

func (p *behaviorPeriod) add(row core.TransferHour, local time.Time) {
	if p.Days == nil {
		p.Days, p.Channels = map[string]int{}, map[string]int{}
	}
	p.Attempts += row.Attempts
	p.Blocked += row.Blocked
	p.Held += row.Held
	p.Matched += row.Matched
	p.Days[local.Format(time.DateOnly)] += row.Attempts
	p.Channels[transferChannel[row.Type]] += row.Attempts
	if local.Hour() >= 22 || local.Hour() < 6 {
		p.Night += row.Attempts
	}
}

func (p *behaviorProfile) assess() {
	for _, attempts := range p.Recent.Days {
		p.Peak = max(p.Peak, attempts)
		// One large burst must not, by itself, turn into a multi-day signal.
		p.Capped += min(attempts, dailyCap)
	}
	p.Gradual = len(p.Recent.Days) >= 3 && len(p.Recent.Channels) >= 2 && p.Capped >= gradualThreshold
	p.NewChannels = []string{}
	n := len(p.History.Days)
	p.Ready = n >= minHistoryDays && p.History.Attempts >= minHistoryEvents
	if !p.Ready {
		return
	}
	// Compare active days with active days. A regular weekly batch should not
	// become an anomaly merely because the account is quiet on other days.
	p.PeakLimit = max(8, (3*p.History.Attempts+n-1)/n)
	for _, count := range p.History.Days {
		p.PeakLimit = max(p.PeakLimit, count+1)
	}
	for channel, count := range p.Recent.Channels {
		if count >= unusualAttempts && p.History.Channels[channel] == 0 {
			p.NewChannels = append(p.NewChannels, channel)
		}
	}
	sort.Strings(p.NewChannels)
	p.UnusualNight = p.Recent.Night >= unusualAttempts && p.History.Night == 0
	p.Anomaly = p.Peak >= p.PeakLimit || p.UnusualNight || len(p.NewChannels) != 0
}

type behaviorReport struct {
	Calendar                         [recentDays]string
	Profiles                         []*behaviorProfile
	HistorySince, Since, Until, Zone string
}

func analyzeBehavior(t *core.Tx, clock time.Time) (behaviorReport, error) {
	var report behaviorReport
	r, err := core.ReadRequisites(t)
	if err != nil {
		return report, err
	}
	zone := r.Zone()
	window := core.CalendarReportBounds(clock, recentDays, zone)
	start, _ := core.ParseTime(window.Since)
	for i := range report.Calendar {
		report.Calendar[i] = start.In(zone).AddDate(0, 0, i).Format(time.DateOnly)
	}
	report.HistorySince = core.Stamp(start.AddDate(0, 0, -baselineDays))
	report.Since, report.Until, report.Zone = window.Since, window.Until, r.ZoneName()
	q := core.EventQuery{OccurredFrom: report.HistorySince, OccurredUntil: window.Until}
	if err := core.HideRestricted(t, &q); err != nil {
		return report, err
	}
	// DT-05: even open-incident evidence cannot be used to build a profile.
	hidden := map[string]bool{}
	for _, name := range q.Hidden {
		hidden[name] = true
	}
	profiles := map[string]*behaviorProfile{}
	err = core.Events().TransferHours(t, q, func(row core.TransferHour) {
		account := core.AccountName(row.Username)
		if account == "" || hidden[account] {
			return
		}
		hour, err := time.Parse("2006-01-02T15", row.Hour)
		if err != nil {
			return
		}
		p := profiles[account]
		if p == nil {
			p = &behaviorProfile{Account: account}
			profiles[account] = p
		}
		if hour.Before(start) {
			p.History.add(row, hour.In(zone))
		} else {
			local := hour.In(zone)
			p.Recent.add(row, local)
			date := local.Format(time.DateOnly)
			if p.ByDate == nil {
				p.ByDate = map[string]map[string]int{}
			}
			if p.ByDate[date] == nil {
				p.ByDate[date] = map[string]int{}
			}
			p.ByDate[date][transferChannel[row.Type]] += row.Attempts
		}
	})
	if err != nil {
		return report, err
	}
	for _, p := range profiles {
		if p.Recent.Attempts == 0 {
			continue
		}
		p.assess()
		report.Profiles = append(report.Profiles, p)
	}
	return report, nil
}

func behaviorFindings(t *core.Tx, clock time.Time, found *findings) error {
	report, err := analyzeBehavior(t, clock)
	if err != nil {
		return err
	}
	for _, p := range report.Profiles {
		add := func(kind, title, severity string) {
			found.add(finding{key: kind + ":" + core.Digest(p.Account), kind: kind, title: title + " · " + core.Truncate(p.Account, 150), severity: severity,
				details: core.M{"username": p.Account, "since": report.Since, "until": report.Until, "attempts": p.Recent.Attempts,
					"blocked": p.Recent.Blocked, "held": p.Recent.Held, "days": len(p.Recent.Days), "channels": p.Recent.Channels,
					"peak": p.Peak, "peak_limit": p.PeakLimit, "unusual_night": p.UnusualNight, "new_channels": p.NewChannels}})
		}
		if p.Anomaly {
			add("behavior_anomaly", "Отклонение от привычной активности", "medium")
		}
		if p.Gradual {
			add("gradual_export", "Возможная постепенная выгрузка", "high")
		}
	}
	return nil
}

func behaviorView(c *core.Ctx) (any, error) {
	view := c.Query("view")
	var check core.Check
	check.OneOf("view", view, "", "all", "anomaly", "gradual", "learning")
	if err := check.Err(); err != nil {
		return nil, err
	}
	offset, err := c.QueryInt("offset", 0)
	if err != nil {
		return nil, err
	}
	limit, err := c.QueryInt("limit", 50)
	if err != nil {
		return nil, err
	}
	report, err := analyzeBehavior(c.Tx, time.Now())
	if err != nil {
		return nil, err
	}
	search := core.AccountName(c.Query("q"))
	counts := map[string]int{"all": 0, "anomaly": 0, "gradual": 0, "learning": 0}
	items := []*behaviorProfile{}
	for _, p := range report.Profiles {
		if !strings.Contains(p.Account, search) {
			continue
		}
		counts["all"]++
		if p.Anomaly {
			counts["anomaly"]++
		}
		if p.Gradual {
			counts["gradual"]++
		}
		if !p.Ready {
			counts["learning"]++
		}
		if view == "anomaly" && !p.Anomaly || view == "gradual" && !p.Gradual || view == "learning" && p.Ready {
			continue
		}
		items = append(items, p)
	}
	sort.Slice(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if a.Account == search || b.Account == search {
			return a.Account == search && b.Account != search
		}
		if a.Gradual != b.Gradual {
			return a.Gradual
		}
		if a.Anomaly != b.Anomaly {
			return a.Anomaly
		}
		if a.Recent.Attempts != b.Recent.Attempts {
			return a.Recent.Attempts > b.Recent.Attempts
		}
		return a.Account < b.Account
	})
	offset = min(max(offset, 0), len(items))
	return core.M{"items": items[offset:min(offset+min(max(1, limit), 100), len(items))], "total": len(items), "counts": counts, "calendar": report.Calendar,
		"since": report.Since, "until": report.Until, "history_since": report.HistorySince, "zone": report.Zone,
		"rules": core.M{"daily_cap": dailyCap, "gradual_threshold": gradualThreshold, "history_days": minHistoryDays, "history_events": minHistoryEvents,
			"unusual_attempts": unusualAttempts}}, nil
}
