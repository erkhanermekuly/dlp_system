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
