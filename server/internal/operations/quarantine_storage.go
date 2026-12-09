package operations

import (
	"time"

	"universitydlp/internal/core"
)

const (
	quarantineStorageLow       = "quarantine_storage_low"
	quarantineStorageTitle     = "Мало места для карантина"
	quarantineStorageFreshness = 10 * time.Minute
	quarantineStorageWarning   = 1 << 30
	quarantineStorageUrgent    = 512 << 20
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
		reportedAt, err := timestamp("quarantine storage report", sample.ReportedAt)
		if err != nil {
			return err
		}
		if !core.EndpointReachable(endpoint, offlineSeconds, clock) || clock.Sub(reportedAt) > quarantineStorageFreshness {
			found.awaitEvidence(key)
			continue
		}
		quotaAvailable := max(sample.QuotaBytes-sample.UsedBytes, 0)
		diskAvailable := max(sample.DiskFreeBytes-sample.DiskReserveBytes, 0)
		available, limitingResource := quotaAvailable, "quota"
		if diskAvailable < available {
			available, limitingResource = diskAvailable, "disk"
		}
		if available > quarantineStorageWarning {
			continue
		}
		severity := "medium"
		if available <= quarantineStorageUrgent {
			severity = "high"
		}
		found.add(finding{key: key, kind: quarantineStorageLow, title: quarantineStorageTitle + " · " + endpoint.Hostname,
			severity: severity, endpointID: &endpoint.ID, details: core.M{
				"hostname": endpoint.Hostname, "used_bytes": sample.UsedBytes, "quota_bytes": sample.QuotaBytes,
				"disk_free_bytes": sample.DiskFreeBytes, "disk_reserve_bytes": sample.DiskReserveBytes,
				"available_bytes": available, "limiting_resource": limitingResource, "reported_at": sample.ReportedAt,
			}})
	}
	return nil
}
