package core

import "encoding/json"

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
	if len(raw) == 0 || !isWindowsOS(operatingSystem) {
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
