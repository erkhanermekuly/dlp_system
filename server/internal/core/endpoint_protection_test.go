package core

import (
	"testing"
	"time"
)

func TestProtectionHeartbeatRequiresConfirmationAndCountsExplicitLosses(t *testing.T) {
	db := scratchDB(t)
	endpoint := Endpoint{ID: UID(), Hostname: "PROTECTION-TEST"}
	if err := db.InTx(func(tx *Tx) error { return Insert(tx, "endpoints", &endpoint) }); err != nil {
		t.Fatal(err)
	}
	windows := "Microsoft Windows NT 10.0.26300.0"
	flags := []string{DefenderRealTime, DefenderLiveCapability, "ransomware.behavior_live"}
	started := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	stamp := func(minutes int) string { return Stamp(started.Add(time.Duration(minutes) * time.Minute)) }
	heartbeat := func(os, version string, minutes int, capabilities []string) map[string]EndpointProtectionHealth {
		t.Helper()
		rows := map[string]EndpointProtectionHealth{}
		if err := db.InTx(func(tx *Tx) error {
			if err := StoreProtectionHeartbeat(tx, endpoint.ID, os, version, stamp(minutes), capabilities); err != nil {
				return err
			}
			checks, err := Select[EndpointProtectionHealth](tx, "SELECT * FROM endpoint_protection_health WHERE endpoint_id=?", endpoint.ID)
			for _, check := range checks {
				rows[check.Kind] = check
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	if rows := heartbeat("linux", "0.9.19", 0, flags); len(rows) != 0 {
		t.Fatalf("non-Windows snapshot created protection state: %+v", rows)
	}
	if rows := heartbeat(windows, "0.9.17", 1, flags); len(rows) != 0 {
		t.Fatalf("older agent snapshot created protection state: %+v", rows)
	}
	if rows := heartbeat(windows, "0.9.18", 2, flags); len(rows) != 2 || rows[ProtectionDefenderJournal].LastConfirmedAt != stamp(2) || rows[ProtectionDefenderRealtime].LastConfirmedAt != stamp(2) {
		t.Fatalf("expected only the two eligible Defender checks: %+v", rows)
	}
	if rows := heartbeat(windows, "0.9.19", 3, flags); len(rows) != 3 || rows[ProtectionRansomwareWatch].LastConfirmedAt != stamp(3) {
		t.Fatalf("newer agent should confirm all three checks: %+v", rows)
	}
	loss := ProtectionRansomwareWatch
	if check := heartbeat(windows, "0.9.19", 4, nil)[loss]; check.MissingSince != nil || check.AbsenceSamples != 0 {
		t.Fatalf("omitted capabilities counted as loss: %+v", check)
	}
	if check := heartbeat(windows, "0.9.18", 5, flags[:2])[loss]; check.MissingSince == nil || *check.MissingSince != stamp(5) || check.AbsenceSamples != 1 {
		t.Fatalf("explicit snapshot should start a loss after downgrade: %+v", check)
	}
	heartbeat(windows, "0.9.18", 6, []string{})
	if check := heartbeat(windows, "0.9.18", 7, []string{})[loss]; check.MissingSince == nil || *check.MissingSince != stamp(5) || check.AbsenceSamples != 2 {
		t.Fatalf("expected original loss time and capped sample count: %+v", check)
	}
	if check := heartbeat(windows, "0.9.19", 8, flags)[loss]; check.LastConfirmedAt != stamp(8) || check.MissingSince != nil || check.AbsenceSamples != 0 {
		t.Fatalf("restored capability did not clear loss: %+v", check)
	}
}
