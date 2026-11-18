package core

import (
	"sort"
	"time"
)

// What the monitoring of the installation measures (ТЗ 2.1, DP-06) besides the silent agents: how long events take
// to reach the server, and the outbound recipients that stopped taking data. The operational monitor turns them into
// alerts, the metrics endpoint gives them to Prometheus or Zabbix.

// EventDelayWindow is the span of received events the delay is measured over.
const EventDelayWindow = 15 * time.Minute

// EventDelay is how long the events received in the last EventDelayWindow took from the computer to the server.
// Median is the median over the computers of each computer's median, so that one laptop that comes back with
// a week of queued events does not count as a slow server; P95 is over all the events.
type EventDelay struct {
	Events, Computers int
	Median, P95       time.Duration
	// Delayed is the number of computers whose median is over the limit given to MeasureEventDelay.
	Delayed int
}

// MeasureEventDelay looks at the latest 5000 events received in the window.
func MeasureEventDelay(t *Tx, now time.Time, limit time.Duration) (EventDelay, error) {
	moments, err := Events().Moments(t, EventQuery{ReceivedFrom: Stamp(now.Add(-EventDelayWindow)), ReceivedUntil: Stamp(now), Limit: 5000})
	if err != nil {
		return EventDelay{}, err
	}
	all := []time.Duration{}
	byComputer := map[string][]time.Duration{}
	for _, moment := range moments {
		occurred, err := ParseTime(moment.OccurredAt)
		if err != nil {
			continue
		}
		received, err := ParseTime(moment.ReceivedAt)
		if err != nil {
			continue
		}
		delay := max(received.Sub(occurred), 0) // a computer clock ahead of the server is not a delay
		all = append(all, delay)
		byComputer[moment.EndpointID] = append(byComputer[moment.EndpointID], delay)
	}
	out := EventDelay{Events: len(all), Computers: len(byComputer)}
	if len(all) == 0 {
		return out, nil
	}
	medians := []time.Duration{}
	for _, delays := range byComputer {
		median := quantile(delays, 0.5)
		medians = append(medians, median)
		if median > limit {
			out.Delayed++
		}
	}
	out.Median, out.P95 = quantile(medians, 0.5), quantile(all, 0.95)
	return out, nil
}

func quantile(values []time.Duration, q float64) time.Duration {
	sorted := append([]time.Duration(nil), values...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	return sorted[int(q*float64(len(sorted)-1)+0.5)]
}

// StalledRecipient is an outbound recipient (SIEM, webhook, Telegram) whose latest delivery failed and that has taken
// nothing for longer than the grace.
type StalledRecipient struct {
	ID          string `db:"id"`
	Name        string `db:"name"`
	Kind        string `db:"kind"`
	CreatedAt   string `db:"created_at"`
	LastOKAt    string `db:"last_ok_at"`
	LastError   string `db:"last_error"`
	LastErrorAt string `db:"last_error_at"`
}

// StalledRecipients lists the enabled recipients that fail since longer than grace.
func StalledRecipients(t *Tx, now time.Time, grace time.Duration) ([]StalledRecipient, error) {
	targets, err := Select[StalledRecipient](t, "SELECT id, name, kind, created_at, last_ok_at, last_error, last_error_at FROM outbound_targets WHERE enabled=? AND last_error_at<>'' ORDER BY name", true)
	if err != nil {
		return nil, err
	}
	out := []StalledRecipient{}
	for _, target := range targets {
		since := max(target.LastOKAt, target.CreatedAt) // stored moments compare as text
		if target.LastErrorAt <= target.LastOKAt {
			continue // the latest delivery went through
		}
		if moment, err := ParseTime(since); err == nil && now.Sub(moment) > grace {
			out = append(out, target)
		}
	}
	return out, nil
}
