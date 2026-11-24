package enterprise

import (
	"context"
	"time"

	"universitydlp/internal/core"
)

// expired selects the rows of one kind of data that are past their retention period.
// The condition is plain SQL, so any volume is counted and deleted without lists of identifiers.
type expired struct {
	name, table, where string
	args               []any
}

// retentionDefaults are the periods of the pilot by ТЗ 2.1, section 8.2: events 12 months in the working database,
// shadow copies and evidence 90 days (evidence of confirmed incidents stays with the incident). The university
// approves its own periods and sets them on «Хранение данных». The screen recordings of live control and of special
// control have their own periods, kept and applied by their modules.
func retentionDefaults() core.M {
	return core.M{"events_days": 365, "evidence_days": 90, "notifications_days": 90,
		core.LiveRecordingsDays: core.RetentionDefault(core.LiveRecordingsDays), core.WatchRecordingsDays: core.RetentionDefault(core.WatchRecordingsDays)}
}

// retentionRules returns the periods in force (setting "retention" over the defaults) and the conditions built from them.
func retentionRules(t *core.Tx) (core.M, []expired, error) {
	config := retentionDefaults()
	stored, _, err := core.GetSetting(t, "retention")
	if err != nil {
		return nil, nil, err
	}
	// Only the known periods: a setting saved by an earlier version may hold others.
	for key, value := range stored.Map() {
		if _, known := config[key]; known {
			config[key] = value
		}
	}
	now := time.Now()
	cutoff := func(key string) string {
		days := 0.0
		switch value := config[key].(type) {
		case int:
			days = float64(value)
		case float64:
			days = value
		}
		return core.Stamp(now.Add(-time.Duration(days * float64(24*time.Hour))))
	}
	return config, []expired{
		// Events are counted and removed by the event store (AR-04): those linked to an incident stay as long as the
		// investigation record exists.
		{"events", "", "", []any{cutoff("events_days")}},
		// Evidence goes only after its incident is closed, never under legal hold and never while it is the protocol of an enforcement test.
		{"evidence", "evidence", "created_at < ? AND legal_hold = ? AND incident_id IN (SELECT id FROM incidents WHERE status IN ('closed', 'false_positive'))" +
			" AND id NOT IN (SELECT evidence_id FROM enforcement_tests)", []any{cutoff("evidence_days"), false}},
		{"notifications", "notifications", "created_at < ?", []any{cutoff("notifications_days")}},
	}, nil
}

func countExpired(t *core.Tx, rules []expired) (core.M, error) {
	counts := core.M{}
	for _, rule := range rules {
		var count int64
		var err error
		if rule.table == "" {
			count, err = core.Events().Expired(t, rule.args[0].(string))
		} else {
			count, err = core.Scalar[int64](t, "SELECT count(*) FROM "+rule.table+" WHERE "+rule.where, rule.args...)
		}
		if err != nil {
			return nil, err
		}
		counts[rule.name] = count
	}
	return counts, nil
}

// retentionPlan returns the periods and how many rows of each kind a purge would remove now.
func retentionPlan(t *core.Tx) (core.M, core.M, error) {
	config, rules, err := retentionRules(t)
	if err != nil {
		return nil, nil, err
	}
	counts, err := countExpired(t, rules)
	return config, counts, err
}

// purgeExpired deletes expired rows, ended sessions and unused enrollment tokens; returns how many rows of each kind were removed.
func purgeExpired(t *core.Tx) (core.M, error) {
	_, rules, err := retentionRules(t)
	if err != nil {
		return nil, err
	}
	counts, err := countExpired(t, rules)
	if err != nil {
		return nil, err
	}
	events, evidence, notifications := rules[0], rules[1], rules[2]
	if _, err := t.Exec("DELETE FROM notification_reads WHERE notification_id IN (SELECT id FROM notifications WHERE "+notifications.where+")", notifications.args...); err != nil {
		return nil, err
	}
	for _, rule := range []expired{notifications, evidence} {
		if _, err := t.Exec("DELETE FROM "+rule.table+" WHERE "+rule.where, rule.args...); err != nil {
			return nil, err
		}
	}
	if _, err := core.Events().Purge(t, events.args[0].(string)); err != nil {
		return nil, err
	}
	epoch := time.Now().Unix()
	if _, err := t.Exec("DELETE FROM sessions WHERE last_seen < ? OR created < ?", epoch-1800, epoch-28800); err != nil {
		return nil, err
	}
	if _, err := t.Exec("DELETE FROM enrollment_tokens WHERE expires < ?", epoch); err != nil {
		return nil, err
	}
	return counts, nil
}

func retention(c *core.Ctx) (any, error) {
	config, plan, err := retentionPlan(c.Tx)
	if err != nil {
		return nil, err
	}
	config["eligible"] = plan
	config["protected"] = "Связанные с инцидентами события и доказательства на legal hold не удаляются. Аудит не удаляется."
	// Screen recordings are kept and deleted by their modules; here they are shown with their periods.
	recordings, err := core.RecordingSummaries(c.Tx, time.Now())
	if err != nil {
		return nil, err
	}
	config["recordings"] = recordings
	return config, nil
}

func setRetention(c *core.Ctx) (any, error) {
	current, _, err := retentionRules(c.Tx)
	if err != nil {
		return nil, err
	}
	days := func(key string) int {
		switch value := current[key].(type) {
		case float64:
			return int(value)
		case int:
			return value
		}
		return 0
	}
	// A field left out keeps its period.
	body := struct {
		EventsDays          int `json:"events_days"`
		EvidenceDays        int `json:"evidence_days"`
		NotificationsDays   int `json:"notifications_days"`
		LiveRecordingsDays  int `json:"live_recordings_days"`
		WatchRecordingsDays int `json:"watch_recordings_days"`
	}{days("events_days"), days("evidence_days"), days("notifications_days"), days(core.LiveRecordingsDays), days(core.WatchRecordingsDays)}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Range("events_days", body.EventsDays, 1, 3650)
	v.Range("evidence_days", body.EvidenceDays, 1, 3650)
	v.Range("notifications_days", body.NotificationsDays, 1, 3650)
	v.Range(core.LiveRecordingsDays, body.LiveRecordingsDays, 1, 3650)
	v.Range(core.WatchRecordingsDays, body.WatchRecordingsDays, 1, 3650)
	if err := v.Err(); err != nil {
		return nil, err
	}
	value := core.M{"events_days": body.EventsDays, "evidence_days": body.EvidenceDays, "notifications_days": body.NotificationsDays,
		core.LiveRecordingsDays: body.LiveRecordingsDays, core.WatchRecordingsDays: body.WatchRecordingsDays}
	if err := core.PutSetting(c.Tx, "retention", value); err != nil {
		return nil, err
	}
	// The new periods apply to the recordings already kept too.
	if err := core.RetentionChanged(c.Tx); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "retention.updated", "", value); err != nil {
		return nil, err
	}
	return core.M{"ok": true}, nil
}

func purgeRetention(c *core.Ctx) (any, error) {
	if err := core.RequireConfirmation(c); err != nil {
		return nil, err
	}
	var body struct {
		Confirmation string `json:"confirmation"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.OneOf("confirmation", body.Confirmation, "DELETE_EXPIRED_DATA")
	if err := v.Err(); err != nil {
		return nil, err
	}
	counts, err := purgeExpired(c.Tx)
	if err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "retention.purged", "", counts); err != nil {
		return nil, err
	}
	return counts, nil
}

// keepEventMonths makes the coming months of the partitioned table of events ahead of time (DT-01), once at the
// start and then daily, so that events never fall into the default partition. Only PostgreSQL has partitions.
func keepEventMonths(ctx context.Context, app *core.App) {
	if app.DB.Dialect != "postgres" {
		return
	}
	app.Go(func() {
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for {
			_ = app.DB.InTx(func(t *core.Tx) error {
				_, err := t.Exec("SELECT dlp_event_partitions(NULL)")
				return err
			})
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	})
}
