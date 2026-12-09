package core

import (
	"encoding/json"
	"fmt"
	"time"
)

// EndpointQuarantineStorage is the most recent accepted sample from a Windows agent.
type EndpointQuarantineStorage struct {
	EndpointID       string `db:"endpoint_id"`
	UsedBytes        int64  `db:"used_bytes"`
	QuotaBytes       int64  `db:"quota_bytes"`
	DiskFreeBytes    int64  `db:"disk_free_bytes"`
	DiskReserveBytes int64  `db:"disk_reserve_bytes"`
	ReportedAt       string `db:"reported_at"`
}

// StoreQuarantineStorageHeartbeat leaves the previous sample intact when optional telemetry is invalid or missing.
func StoreQuarantineStorageHeartbeat(t *Tx, endpointID, operatingSystem, stamp string, raw json.RawMessage) error {
	if len(raw) == 0 || !IsWindowsOS(operatingSystem) {
		return nil
	}
	var sample struct {
		UsedBytes        *int64 `json:"used_bytes"`
		QuotaBytes       *int64 `json:"quota_bytes"`
		DiskFreeBytes    *int64 `json:"disk_free_bytes"`
		DiskReserveBytes *int64 `json:"disk_reserve_bytes"`
	}
	if err := json.Unmarshal(raw, &sample); err != nil {
		return nil
	}
	for _, value := range []*int64{sample.UsedBytes, sample.QuotaBytes, sample.DiskFreeBytes, sample.DiskReserveBytes} {
		if value == nil || *value < 0 {
			return nil
		}
	}
	_, err := t.Exec(`INSERT INTO endpoint_quarantine_storage
		(endpoint_id, used_bytes, quota_bytes, disk_free_bytes, disk_reserve_bytes, reported_at) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (endpoint_id) DO UPDATE SET used_bytes=excluded.used_bytes, quota_bytes=excluded.quota_bytes,
			disk_free_bytes=excluded.disk_free_bytes, disk_reserve_bytes=excluded.disk_reserve_bytes, reported_at=excluded.reported_at
		WHERE endpoint_quarantine_storage.reported_at<=excluded.reported_at`,
		endpointID, *sample.UsedBytes, *sample.QuotaBytes, *sample.DiskFreeBytes, *sample.DiskReserveBytes, stamp)
	return err
}

// QuarantineStorageState describes both the freshness of the evidence and the usable space it reports.
type QuarantineStorageState string

const (
	QuarantineStorageOK      QuarantineStorageState = "ok"
	QuarantineStorageLow     QuarantineStorageState = "low"
	QuarantineStorageHigh    QuarantineStorageState = "high"
	QuarantineStorageStale   QuarantineStorageState = "stale"
	QuarantineStorageUnknown QuarantineStorageState = "unknown"

	quarantineStorageFreshness = 10 * time.Minute
	quarantineStorageWarning   = 1 << 30
	quarantineStorageUrgent    = 512 << 20
)

// AssessQuarantineStorage uses the same limits and report age for operational alerts and the console.
// A stale sample still describes the space the agent last saw. Without a sample there are no numbers to show.
func AssessQuarantineStorage(endpoint *Endpoint, sample *EndpointQuarantineStorage, offlineSeconds int, clock time.Time) (QuarantineStorageState, M, error) {
	if sample == nil {
		return QuarantineStorageUnknown, nil, nil
	}
	reportedAt, err := ParseTime(sample.ReportedAt)
	if err != nil {
		return "", nil, fmt.Errorf("quarantine storage report %q is not a moment: %w", sample.ReportedAt, err)
	}
	quotaAvailable := max(sample.QuotaBytes-sample.UsedBytes, 0)
	diskAvailable := max(sample.DiskFreeBytes-sample.DiskReserveBytes, 0)
	available, limitingResource := quotaAvailable, "quota"
	if diskAvailable < available {
		available, limitingResource = diskAvailable, "disk"
	}
	storage := M{"used_bytes": sample.UsedBytes, "quota_bytes": sample.QuotaBytes,
		"disk_free_bytes": sample.DiskFreeBytes, "disk_reserve_bytes": sample.DiskReserveBytes,
		"available_bytes": available, "limiting_resource": limitingResource, "reported_at": sample.ReportedAt}
	switch {
	case !EndpointReachable(endpoint, offlineSeconds, clock) || clock.Sub(reportedAt) > quarantineStorageFreshness:
		return QuarantineStorageStale, storage, nil
	case available <= quarantineStorageUrgent:
		return QuarantineStorageHigh, storage, nil
	case available <= quarantineStorageWarning:
		return QuarantineStorageLow, storage, nil
	default:
		return QuarantineStorageOK, storage, nil
	}
}
