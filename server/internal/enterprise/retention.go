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

// retentionRules returns the periods in force (setting "retention" over the defaults) and the conditions built from them.
func retentionRules(t *core.Tx) (core.M, []expired, error) {
	config := core.M{"events_days": 90, "evidence_days": 30, "notifications_days": 90}
	stored, _, err := core.GetSetting(t, "retention")
	if err != nil {
		return nil, nil, err
	}
	for key, value := range stored.Map() {
		config[key] = value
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
		// Events linked to an incident stay as long as the investigation record exists.
		{"events", "dlp_events", "received_at < ? AND held = ? AND NOT EXISTS (SELECT 1 FROM incident_events WHERE incident_events.event_id = dlp_events.id)",
			[]any{cutoff("events_days"), false}},
		// Evidence goes only after its incident is closed, never under legal hold and never while it is the protocol of an enforcement test.
		{"evidence", "evidence", "created_at < ? AND legal_hold = ? AND incident_id IN (SELECT id FROM incidents WHERE status IN ('closed', 'false_positive'))" +
			" AND id NOT IN (SELECT evidence_id FROM enforcement_tests)", []any{cutoff("evidence_days"), false}},
		{"notifications", "notifications", "created_at < ?", []any{cutoff("notifications_days")}},
	}, nil
}

func countExpired(t *core.Tx, rules []expired) (core.M, error) {
	counts := core.M{}
	for _, rule := range rules {
		count, err := core.Scalar[int64](t, "SELECT count(*) FROM "+rule.table+" WHERE "+rule.where, rule.args...)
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
	// DT-01: on PostgreSQL whole months of events past their term are dropped at once; the rows of the month the
	// term falls in are deleted one by one below. Events linked to an incident live in a partition never dropped.
	if t.Postgres() {
		if _, err := t.Exec("SELECT dlp_event_partitions(?)", events.args[0]); err != nil {
			return nil, err
		}
	}
	if _, err := t.Exec("DELETE FROM notification_reads WHERE notification_id IN (SELECT id FROM notifications WHERE "+notifications.where+")", notifications.args...); err != nil {
		return nil, err
	}
	for _, rule := range []expired{notifications, evidence, events} {
		if _, err := t.Exec("DELETE FROM "+rule.table+" WHERE "+rule.where, rule.args...); err != nil {
			return nil, err
		}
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
	return config, nil
}

func setRetention(c *core.Ctx) (any, error) {
	body := struct {
		EventsDays        int `json:"events_days"`
		EvidenceDays      int `json:"evidence_days"`
		NotificationsDays int `json:"notifications_days"`
	}{90, 30, 90}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Range("events_days", body.EventsDays, 1, 3650)
	v.Range("evidence_days", body.EvidenceDays, 1, 3650)
	v.Range("notifications_days", body.NotificationsDays, 1, 3650)
	if err := v.Err(); err != nil {
		return nil, err
	}
	value := core.M{"events_days": body.EventsDays, "evidence_days": body.EvidenceDays, "notifications_days": body.NotificationsDays}
	if err := core.PutSetting(c.Tx, "retention", value); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "retention.updated", "", value); err != nil {
		return nil, err
	}
	return core.M{"ok": true}, nil
}

func purgeRetention(c *core.Ctx) (any, error) {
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
	go func() {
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
	}()
}
