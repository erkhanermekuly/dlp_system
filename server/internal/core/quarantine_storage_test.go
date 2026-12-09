package core

import (
	"encoding/json"
	"testing"
	"time"
)

func TestQuarantineStorageHeartbeatKeepsLatestCompleteWindowsSample(t *testing.T) {
	db := scratchDB(t)
	endpoint := Endpoint{ID: UID(), Hostname: "QUARANTINE-STORAGE-TEST"}
	start := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	stamp := func(minute int) string { return Stamp(start.Add(time.Duration(minute) * time.Minute)) }
	windows := "Microsoft Windows NT 10.0.26300.0"
	initial := `{"used_bytes":20,"quota_bytes":4294967296,"disk_free_bytes":8796093022208,"disk_reserve_bytes":67108864}`
	healthy := `{"used_bytes":0,"quota_bytes":4294967296,"disk_free_bytes":8796093022208,"disk_reserve_bytes":67108864}`
	if err := db.InTx(func(tx *Tx) error {
		if err := Insert(tx, "endpoints", &endpoint); err != nil {
			return err
		}
		store := func(os string, minute int, sample string) *EndpointQuarantineStorage {
			t.Helper()
			if err := StoreQuarantineStorageHeartbeat(tx, endpoint.ID, os, stamp(minute), json.RawMessage(sample)); err != nil {
				t.Fatal(err)
			}
			row, err := Get[EndpointQuarantineStorage](tx, "SELECT * FROM endpoint_quarantine_storage WHERE endpoint_id=?", endpoint.ID)
			if err != nil {
				t.Fatal(err)
			}
			return row
		}
		if row := store("Linux", 0, initial); row != nil {
			t.Fatalf("non-Windows heartbeat populated storage: %+v", row)
		}
		want := EndpointQuarantineStorage{EndpointID: endpoint.ID, UsedBytes: 20, QuotaBytes: 1 << 32,
			DiskFreeBytes: 1 << 43, DiskReserveBytes: 1 << 26, ReportedAt: stamp(2)}
		if row := store(windows, 2, initial); row == nil || *row != want {
			t.Fatalf("first sample = %+v, want %+v", row, want)
		}
		for _, invalid := range []string{
			"",
			"null",
			`[]`,
			`{"used_bytes":0,"quota_bytes":4294967296,"disk_free_bytes":8796093022208}`,
			`{"used_bytes":null,"quota_bytes":4294967296,"disk_free_bytes":8796093022208,"disk_reserve_bytes":67108864}`,
			`{"used_bytes":0.5,"quota_bytes":4294967296,"disk_free_bytes":8796093022208,"disk_reserve_bytes":67108864}`,
			`{"used_bytes":"0","quota_bytes":4294967296,"disk_free_bytes":8796093022208,"disk_reserve_bytes":67108864}`,
			`{"used_bytes":-1,"quota_bytes":4294967296,"disk_free_bytes":8796093022208,"disk_reserve_bytes":67108864}`,
			`{"used_bytes":9223372036854775808,"quota_bytes":4294967296,"disk_free_bytes":8796093022208,"disk_reserve_bytes":67108864}`,
		} {
			if row := store(windows, 3, invalid); row == nil || *row != want {
				t.Fatalf("invalid sample %q replaced previous storage: %+v", invalid, row)
			}
		}
		if row := store(windows, 1, healthy); row == nil || *row != want {
			t.Fatalf("out-of-order sample replaced latest one: %+v", row)
		}
		want.UsedBytes, want.ReportedAt = 0, stamp(4)
		if row := store(windows, 4, healthy); row == nil || *row != want {
			t.Fatalf("latest sample = %+v, want %+v", row, want)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestAssessQuarantineStorageUsesReachableFreshEvidenceAndBothLimits(t *testing.T) {
	const mib, gib = 1 << 20, 1 << 30
	clock := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	endpoint := Endpoint{Enabled: true, Registered: true, LastSeen: Stamp(clock)}
	state, storage, err := AssessQuarantineStorage(&endpoint, nil, 180, clock)
	if err != nil || state != QuarantineStorageUnknown || storage != nil {
		t.Fatalf("missing sample = %q, %v, %v", state, storage, err)
	}
	for _, test := range []struct {
		name           string
		age, silence   time.Duration
		used, diskFree int64
		want           QuarantineStorageState
		available      int64
		limiting       string
	}{
		{name: "healthy", diskFree: 5 * gib, want: QuarantineStorageOK, available: 4 * gib, limiting: "quota"},
		{name: "disk at warning threshold", diskFree: gib + 64*mib, want: QuarantineStorageLow, available: gib, limiting: "disk"},
		{name: "quota at urgent threshold", used: 4*gib - 512*mib, diskFree: 5 * gib, want: QuarantineStorageHigh, available: 512 * mib, limiting: "quota"},
		{name: "both limits are exhausted", used: 5 * gib, want: QuarantineStorageHigh, available: 0, limiting: "quota"},
		{name: "report at freshness limit", diskFree: 5 * gib, age: 10 * time.Minute, want: QuarantineStorageOK, available: 4 * gib, limiting: "quota"},
		{name: "report is stale", diskFree: 5 * gib, age: 10*time.Minute + time.Microsecond, want: QuarantineStorageStale, available: 4 * gib, limiting: "quota"},
		{name: "agent is unreachable", diskFree: 5 * gib, silence: 4 * time.Minute, want: QuarantineStorageStale, available: 4 * gib, limiting: "quota"},
	} {
		t.Run(test.name, func(t *testing.T) {
			endpoint.LastSeen = Stamp(clock.Add(-test.silence))
			sample := EndpointQuarantineStorage{UsedBytes: test.used, QuotaBytes: 4 * gib, DiskFreeBytes: test.diskFree,
				DiskReserveBytes: 64 * mib, ReportedAt: Stamp(clock.Add(-test.age))}
			state, storage, err := AssessQuarantineStorage(&endpoint, &sample, 180, clock)
			if err != nil || state != test.want || storage["available_bytes"] != test.available || storage["limiting_resource"] != test.limiting {
				t.Fatalf("assessment = %q, %v, %v, want %q, %d available by %s", state, storage, err, test.want, test.available, test.limiting)
			}
		})
	}
}
