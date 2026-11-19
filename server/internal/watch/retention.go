package watch

import (
	"time"

	"universitydlp/internal/core"
)

// What the page «Хранение данных» shows of the screen recordings of this module: those of special control (kept
// the period «Записи особого контроля» after the end of an order) and those of sessions on servers (kept the period
// set in the settings of session recording). Both are deleted by the periodic work of the module (run).

func init() {
	core.RegisterRecordingKind(core.RecordingKind{Kind: "watch", Order: 2, Summary: ordersSummary})
	core.RegisterRecordingKind(core.RecordingKind{Kind: "sessions", Order: 3, Summary: sessionsSummary})
}

type recordingTotals struct {
	Count int64 `db:"count"`
	Bytes int64 `db:"bytes"`
}

// notConfirmed leaves out what a confirmed incident keeps for as long as it is confirmed.
const notConfirmed = " AND (incident_id IS NULL OR incident_id NOT IN (SELECT id FROM incidents WHERE status='confirmed'))"

// nextDue is when the first of the ended recordings goes: its end plus the period; "" when none waits.
func nextDue(t *core.Tx, query string, days int, args ...any) (string, error) {
	ended, err := core.Scalar[string](t, query, args...)
	if err != nil || ended == "" {
		return "", err
	}
	moment, err := core.ParseTime(ended)
	if err != nil {
		return "", nil
	}
	return core.Stamp(moment.Add(time.Duration(days) * 24 * time.Hour)), nil
}

func ordersSummary(t *core.Tx, now time.Time) (core.M, error) {
	days, err := core.RetentionDays(t, core.WatchRecordingsDays)
	if err != nil {
		return nil, err
	}
	all, err := core.Get[recordingTotals](t, "SELECT count(DISTINCT order_id) AS count, coalesce(sum(size), 0) AS bytes FROM recording_frames")
	if err != nil {
		return nil, err
	}
	going, err := core.Scalar[int64](t, "SELECT count(*) FROM watch_orders WHERE status='active'")
	if err != nil {
		return nil, err
	}
	recorded := "status IN ('ended','expired') AND purged_at='' AND id IN (SELECT order_id FROM recording_frames)"
	limit := core.Stamp(now.Add(-time.Duration(days) * 24 * time.Hour))
	due, err := core.Scalar[int64](t, "SELECT count(*) FROM watch_orders WHERE "+recorded+" AND ended_at<=?"+notConfirmed, limit)
	if err != nil {
		return nil, err
	}
	held, err := core.Scalar[int64](t, "SELECT count(*) FROM watch_orders WHERE "+recorded+" AND incident_id IN (SELECT id FROM incidents WHERE status='confirmed')")
	if err != nil {
		return nil, err
	}
	next, err := nextDue(t, "SELECT coalesce(min(ended_at), '') FROM watch_orders WHERE "+recorded+notConfirmed, days)
	if err != nil {
		return nil, err
	}
	return core.M{"count": all.Count, "bytes": all.Bytes, "going": going, "due": due, "held": held, "next_due": next, "days": days,
		"counted_from": "end", "setting": core.WatchRecordingsDays}, nil
}

func sessionsSummary(t *core.Tx, now time.Time) (core.M, error) {
	settings, err := core.SessionRecording(t)
	if err != nil {
		return nil, err
	}
	days := settings.RetentionDays
	kept := "purged_at='' AND (frames>0 OR bytes>0)"
	all, err := core.Get[recordingTotals](t, "SELECT count(*) AS count, coalesce(sum(bytes), 0) AS bytes FROM admin_sessions WHERE "+kept)
	if err != nil {
		return nil, err
	}
	going, err := core.Scalar[int64](t, "SELECT count(*) FROM admin_sessions WHERE status='open' AND "+kept)
	if err != nil {
		return nil, err
	}
	ended := "status IN ('closed','lost') AND " + kept
	limit := core.Stamp(now.Add(-time.Duration(days) * 24 * time.Hour))
	due, err := core.Scalar[int64](t, "SELECT count(*) FROM admin_sessions WHERE "+ended+" AND ended_at<=?"+notConfirmed, limit)
	if err != nil {
		return nil, err
	}
	held, err := core.Scalar[int64](t, "SELECT count(*) FROM admin_sessions WHERE "+ended+" AND incident_id IN (SELECT id FROM incidents WHERE status='confirmed')")
	if err != nil {
		return nil, err
	}
	next, err := nextDue(t, "SELECT coalesce(min(ended_at), '') FROM admin_sessions WHERE "+ended+notConfirmed, days)
	if err != nil {
		return nil, err
	}
	// The period is set with the other rules of session recording, on the page «Сеансы на серверах».
	return core.M{"count": all.Count, "bytes": all.Bytes, "going": going, "due": due, "held": held, "next_due": next, "days": days,
		"counted_from": "end", "setting": ""}, nil
}
