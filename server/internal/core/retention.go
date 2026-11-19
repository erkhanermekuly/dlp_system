package core

import (
	"sort"
	"time"
)

// Screen recordings are kept by the modules that make them: live control («Контроль» → «Записать видео»), special
// control and the sessions on servers. The page «Хранение данных» shows them all in one place, with how long each
// kind is kept and what goes at the next round of deletion; the modules delete their recordings themselves.

// Retention periods of screen recordings kept in the setting "retention" next to those of events, evidence and
// notifications, with their defaults.
const (
	LiveRecordingsDays  = "live_recordings_days"  // from the start of a recording of live control
	WatchRecordingsDays = "watch_recordings_days" // from the end of an order of special control
)

var retentionDefaults = map[string]int{LiveRecordingsDays: 180, WatchRecordingsDays: 30}

// RetentionDefault is the period of a key of the setting "retention" before anybody changed it.
func RetentionDefault(key string) int { return retentionDefaults[key] }

// RetentionDays reads one period from the setting "retention"; the default when it was never set.
func RetentionDays(t *Tx, key string) (int, error) {
	stored, _, err := GetSetting(t, "retention")
	if err != nil {
		return 0, err
	}
	switch value := stored.Map()[key].(type) {
	case float64:
		if value >= 1 {
			return int(value), nil
		}
	case int:
		if value >= 1 {
			return value, nil
		}
	}
	return retentionDefaults[key], nil
}

// RecordingKind is one kind of screen recordings as a module describes it for the page «Хранение данных».
type RecordingKind struct {
	// Kind: "live", "watch", "sessions"; Order places it on the page.
	Kind  string
	Order int
	// Summary tells what is kept now: count, bytes, going (still being recorded), due (deleted at the next round),
	// days and counted_from ("start" or "end"), setting (the key of "retention" that holds the period, "" when the
	// period is set on the module's own page), next_due (when the next recording goes).
	Summary func(t *Tx, now time.Time) (M, error)
	// Retained runs in the transaction that stores new periods: the module brings what it keeps in line.
	Retained func(t *Tx) error
}

var recordingKinds []RecordingKind

// RegisterRecordingKind is called from the init of a module that keeps screen recordings.
func RegisterRecordingKind(kind RecordingKind) {
	recordingKinds = append(recordingKinds, kind)
	sort.SliceStable(recordingKinds, func(i, j int) bool { return recordingKinds[i].Order < recordingKinds[j].Order })
}

// RecordingSummaries describes every kind of screen recordings, in the order of the page.
func RecordingSummaries(t *Tx, now time.Time) ([]M, error) {
	list := make([]M, 0, len(recordingKinds))
	for _, kind := range recordingKinds {
		summary, err := kind.Summary(t, now)
		if err != nil {
			return nil, err
		}
		summary["kind"] = kind.Kind
		list = append(list, summary)
	}
	return list, nil
}

// RetentionChanged lets every module apply new periods within the transaction that stores them.
func RetentionChanged(t *Tx) error {
	for _, kind := range recordingKinds {
		if kind.Retained != nil {
			if err := kind.Retained(t); err != nil {
				return err
			}
		}
	}
	return nil
}
