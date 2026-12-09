package quarantine

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"golang.org/x/text/cases"

	"universitydlp/internal/core"
)

type storageRow struct {
	core.Endpoint
	core.EndpointQuarantineStorage
}

type storageListItem struct {
	ID           string                      `json:"id"`
	Hostname     string                      `json:"hostname"`
	Department   string                      `json:"department"`
	AgentVersion string                      `json:"agent_version"`
	State        core.QuarantineStorageState `json:"state"`
	Storage      core.M                      `json:"storage"`
	foldedName   string
}

var storageOrder = map[core.QuarantineStorageState]int{
	core.QuarantineStorageHigh: 0, core.QuarantineStorageLow: 1, core.QuarantineStorageStale: 2,
	core.QuarantineStorageUnknown: 3, core.QuarantineStorageOK: 4,
}

func listStorage(c *core.Ctx) (any, error) {
	offset, err := c.QueryInt("offset", 0)
	if err != nil {
		return nil, err
	}
	limit, err := c.QueryInt("limit", 50)
	if err != nil {
		return nil, err
	}
	view := c.Query("view")
	switch view {
	case "":
		view = "all"
	case "all", "attention", "unknown":
	default:
		return nil, core.Invalid("view", "Вид списка: all, attention или unknown")
	}
	offline, err := core.OfflineSeconds(c.Tx)
	if err != nil {
		return nil, err
	}
	rows, err := core.Select[storageRow](c.Tx, `SELECT e.id, e.hostname, e.department, e.agent_version, e.os, e.enabled, e.registered,
		e.last_seen, e.last_event_type, e.last_event_at, e.last_event_received,
		COALESCE(s.used_bytes, 0) AS used_bytes, COALESCE(s.quota_bytes, 0) AS quota_bytes,
		COALESCE(s.disk_free_bytes, 0) AS disk_free_bytes, COALESCE(s.disk_reserve_bytes, 0) AS disk_reserve_bytes,
		COALESCE(s.reported_at, '') AS reported_at
		FROM endpoints e LEFT JOIN endpoint_quarantine_storage s ON s.endpoint_id=e.id
		WHERE e.enabled=? AND e.registered=?`, true, true)
	if err != nil {
		return nil, err
	}
	clock := time.Now()
	fold := cases.Fold()
	search := fold.String(core.Truncate(strings.TrimSpace(c.Query("q")), 200))
	counts := map[string]int{"all": 0, "attention": 0, "unknown": 0}
	items := []storageListItem{}
	for i := range rows {
		row := &rows[i]
		if !core.IsWindowsOS(row.OS) {
			continue
		}
		name := fold.String(row.Hostname)
		if search != "" && !strings.Contains(name, search) && !strings.Contains(fold.String(row.Department), search) {
			continue
		}
		var sample *core.EndpointQuarantineStorage
		if row.ReportedAt != "" {
			sample = &row.EndpointQuarantineStorage
		}
		state, storage, err := core.AssessQuarantineStorage(&row.Endpoint, sample, offline, clock)
		if err != nil {
			return nil, err
		}
		group := "all"
		switch state {
		case core.QuarantineStorageHigh, core.QuarantineStorageLow:
			group = "attention"
		case core.QuarantineStorageStale, core.QuarantineStorageUnknown:
			group = "unknown"
		}
		counts["all"]++
		if group != "all" {
			counts[group]++
		}
		if view == "all" || view == group {
			items = append(items, storageListItem{ID: row.ID, Hostname: row.Hostname, Department: row.Department,
				AgentVersion: row.AgentVersion, State: state, Storage: storage, foldedName: name})
		}
	}
	slices.SortFunc(items, func(a, b storageListItem) int {
		if order := cmp.Compare(storageOrder[a.State], storageOrder[b.State]); order != 0 {
			return order
		}
		if order := cmp.Compare(a.foldedName, b.foldedName); order != 0 {
			return order
		}
		return cmp.Compare(a.ID, b.ID)
	})
	total := len(items)
	offset = min(max(offset, 0), total)
	end := offset + min(max(limit, 1), 100, total-offset)
	return core.M{"items": items[offset:end], "counts": counts, "total": total}, nil
}
