package core

import "slices"

const (
	ProtectionDefenderRealtime = "defender_realtime"
	ProtectionDefenderJournal  = "defender_journal"
	ProtectionRansomwareWatch  = "ransomware_watch"
)

// EndpointProtectionHealth exists only after the endpoint has confirmed that this check works.
type EndpointProtectionHealth struct {
	EndpointID      string  `db:"endpoint_id"`
	Kind            string  `db:"kind"`
	LastConfirmedAt string  `db:"last_confirmed_at"`
	MissingSince    *string `db:"missing_since"`
	AbsenceSamples  int     `db:"absence_samples"`
}

var endpointProtectionChecks = [...]struct {
	kind, capability, minimumVersion string
}{
	{ProtectionDefenderRealtime, DefenderRealTime, "0.9.18"},
	{ProtectionDefenderJournal, DefenderLiveCapability, "0.9.18"},
	{ProtectionRansomwareWatch, "ransomware.behavior_live", "0.9.19"},
}

// StoreProtectionHeartbeat records an accepted, explicit capabilities snapshot in the heartbeat transaction.
// Missing checks have no baseline until confirmed. Their absence still counts if a later agent has downgraded.
func StoreProtectionHeartbeat(t *Tx, endpointID, operatingSystem, version, stamp string, capabilities []string) error {
	if capabilities == nil {
		return nil
	}
	windows := isWindowsOS(operatingSystem)
	for _, check := range endpointProtectionChecks {
		if windows && CompareVersions(version, check.minimumVersion) >= 0 && slices.Contains(capabilities, check.capability) {
			if _, err := t.Exec(`INSERT INTO endpoint_protection_health (endpoint_id, kind, last_confirmed_at) VALUES (?, ?, ?)
				ON CONFLICT (endpoint_id, kind) DO UPDATE SET last_confirmed_at=excluded.last_confirmed_at, missing_since=NULL, absence_samples=0`,
				endpointID, check.kind, stamp); err != nil {
				return err
			}
			continue
		}
		if _, err := t.Exec(`UPDATE endpoint_protection_health SET missing_since=COALESCE(missing_since, ?), absence_samples=absence_samples+1
			WHERE endpoint_id=? AND kind=? AND absence_samples<2`, stamp, endpointID, check.kind); err != nil {
			return err
		}
	}
	return nil
}
