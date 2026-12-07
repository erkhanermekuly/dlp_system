package operations

import (
	"time"

	"universitydlp/internal/core"
)

const endpointProtectionDegraded = "endpoint_protection_degraded"

var protectionChecks = map[string]struct{ title, severity string }{
	core.ProtectionDefenderRealtime: {"Нет подтверждения защиты Defender в реальном времени", "high"},
	core.ProtectionDefenderJournal:  {"Нет подтверждения чтения журнала Defender", "medium"},
	core.ProtectionRansomwareWatch:  {"Нет подтверждения наблюдения за изменениями документов", "medium"},
}

func protectionFindings(t *core.Tx, found *findings, endpoints map[string]*core.Endpoint, clock time.Time, offlineSeconds int, grace time.Duration) error {
	missing, err := core.Select[core.EndpointProtectionHealth](t, `SELECT * FROM endpoint_protection_health
		WHERE missing_since IS NOT NULL AND absence_samples >= 2 ORDER BY endpoint_id, kind`)
	if err != nil {
		return err
	}
	for _, health := range missing {
		endpoint := endpoints[health.EndpointID]
		check, known := protectionChecks[health.Kind]
		if endpoint == nil || !known {
			continue
		}
		key := "protection:" + health.EndpointID + ":" + health.Kind
		since, err := timestamp("protection confirmation lost", *health.MissingSince)
		if err != nil {
			return err
		}
		if !core.EndpointReachable(endpoint, offlineSeconds, clock) || clock.Before(since.Add(max(grace, time.Second))) {
			// Waiting for fresh evidence does not open an alert or resolve a previously observed regression.
			if found.awaitingEvidence == nil {
				found.awaitingEvidence = map[string]bool{}
			}
			found.awaitingEvidence[key] = true
			continue
		}
		found.add(finding{key: key, kind: endpointProtectionDegraded, title: check.title + " · " + endpoint.Hostname,
			severity: check.severity, endpointID: &endpoint.ID,
			details: core.M{"protection_check": health.Kind, "hostname": endpoint.Hostname,
				"missing_since": *health.MissingSince, "last_confirmed_at": health.LastConfirmedAt}})
	}
	return nil
}
