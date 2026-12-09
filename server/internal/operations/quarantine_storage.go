package operations

import (
	"time"

	"universitydlp/internal/core"
)

const (
	quarantineStorageLow   = "quarantine_storage_low"
	quarantineStorageTitle = "Мало места для карантина"
)

func quarantineStorageFindings(t *core.Tx, found *findings, endpoints map[string]*core.Endpoint, clock time.Time, offlineSeconds int) error {
	samples, err := core.Select[core.EndpointQuarantineStorage](t, "SELECT * FROM endpoint_quarantine_storage ORDER BY endpoint_id")
	if err != nil {
		return err
	}
	for _, sample := range samples {
		endpoint := endpoints[sample.EndpointID]
		if endpoint == nil {
			continue // A retired endpoint no longer needs storage monitoring.
		}
		key := "quarantine_storage:" + sample.EndpointID
		state, details, err := core.AssessQuarantineStorage(endpoint, &sample, offlineSeconds, clock)
		if err != nil {
			return err
		}
		severity := "medium"
		switch state {
		case core.QuarantineStorageStale:
			found.awaitEvidence(key)
			continue
		case core.QuarantineStorageLow:
		case core.QuarantineStorageHigh:
			severity = "high"
		default:
			continue
		}
		details["hostname"] = endpoint.Hostname
		found.add(finding{key: key, kind: quarantineStorageLow, title: quarantineStorageTitle + " · " + endpoint.Hostname,
			severity: severity, endpointID: &endpoint.ID, details: details})
	}
	return nil
}
