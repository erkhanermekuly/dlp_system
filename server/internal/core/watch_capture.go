package core

import (
	"encoding/json"
	"strings"
	"time"
)

const (
	watchCaptureFreshness  = 150 * time.Second // The agent normally checks in once a minute.
	maxWatchCaptureReports = 64
)

// StoreWatchCaptureReports keeps reports from the capture helper separate from the agent's general health.
// Only current orders covering the authenticated device and the reported session are accepted.
func StoreWatchCaptureReports(t *Tx, endpointID, now string, raw []json.RawMessage) error {
	type report struct {
		OrderID  string `json:"order_id"`
		Username string `json:"username"`
		Status   string `json:"status"`
	}
	reports := []report{}
	ids := []string{}
	for _, item := range raw[:min(len(raw), maxWatchCaptureReports)] {
		var r report
		if json.Unmarshal(item, &r) != nil || !IsUUID(r.OrderID) || r.Username != Truncate(r.Username, 200) || capturePriority(r.Status) < capturePriority("locked") {
			continue
		}
		r.OrderID = strings.ToLower(r.OrderID)
		ids = append(ids, r.OrderID)
		reports = append(reports, r)
	}
	if len(ids) == 0 {
		return nil
	}
	list, args := In(ids)
	orders, err := Select[WatchOrder](t, "SELECT * FROM watch_orders WHERE status='active' AND expires_at>? AND id IN ("+list+")", append([]any{now}, args...)...)
	if err != nil {
		return err
	}
	byID := map[string]*WatchOrder{}
	for i := range orders {
		byID[orders[i].ID] = &orders[i]
	}
	states := map[string]string{}
	for _, r := range reports {
		if order := byID[r.OrderID]; order != nil && order.Covers(endpointID, r.Username) && capturePriority(r.Status) > capturePriority(states[r.OrderID]) {
			states[r.OrderID] = r.Status
		}
	}
	for id, status := range states {
		if _, err := t.Exec(`INSERT INTO watch_capture_reports (endpoint_id, order_id, status, reported_at) VALUES (?, ?, ?, ?)
			ON CONFLICT (endpoint_id, order_id) DO UPDATE SET status=excluded.status, reported_at=excluded.reported_at`, endpointID, id, status, now); err != nil {
			return err
		}
	}
	return nil
}

func capturePriority(status string) int {
	switch status {
	case "recording":
		return 7
	case "failed":
		return 6
	case "paused":
		return 5
	case "locked":
		return 4
	case "unconfirmed":
		return 3
	case "waiting":
		return 2
	case "offline":
		return 1
	default:
		return 0
	}
}

type watchCaptureKey struct{ endpointID, orderID string }

type watchCaptureState struct {
	EndpointID  string `db:"endpoint_id"`
	OrderID     string `db:"order_id"`
	Status      string `db:"status"`
	ReportedAt  string `db:"reported_at"`
	LastFrameAt string `db:"last_frame_at"`
}

// EndpointWatchCapture batches the registry read and shows the most active order when several apply to a device.
// Status can be current only when it came with the last heartbeat. Uploads from the backlog never refresh it.
func EndpointWatchCapture(t *Tx, endpoints []Endpoint, offlineSeconds int, now time.Time) (map[string]M, error) {
	out := map[string]M{}
	if len(endpoints) == 0 {
		return out, nil
	}
	ids := make([]string, len(endpoints))
	for i := range endpoints {
		ids[i] = endpoints[i].ID
	}
	list, args := In(ids)
	clock, freshSince := Stamp(now), Stamp(now.Add(-watchCaptureFreshness))
	args = append([]any{clock}, args...)
	orders, err := Select[WatchOrder](t, `SELECT * FROM watch_orders WHERE status='active' AND expires_at>?
		AND (endpoint_id IS NULL OR endpoint_id IN (`+list+`)) ORDER BY starts_at DESC, id`, args...)
	if err != nil || len(orders) == 0 {
		return out, err
	}
	reports, err := Select[watchCaptureState](t, `SELECT s.endpoint_id, s.order_id, s.status, s.reported_at FROM watch_capture_reports s
		JOIN watch_orders o ON s.order_id = o.id WHERE o.status='active' AND o.expires_at>? AND s.endpoint_id IN (`+list+`)`, args...)
	if err != nil {
		return nil, err
	}
	frames, err := Select[watchCaptureState](t, `SELECT r.endpoint_id, r.order_id, max(r.ended_at) AS last_frame_at FROM session_recordings r
		JOIN watch_orders o ON r.order_id = o.id WHERE o.status='active' AND o.expires_at>? AND r.endpoint_id IN (`+list+`)
		GROUP BY r.endpoint_id, r.order_id`, args...)
	if err != nil {
		return nil, err
	}
	byOrder := map[string]*WatchOrder{}
	byDevice, byAccount := map[string][]*WatchOrder{}, map[string][]*WatchOrder{}
	for i := range orders {
		order := &orders[i]
		byOrder[order.ID] = order
		if order.EndpointID != nil {
			byDevice[*order.EndpointID] = append(byDevice[*order.EndpointID], order)
		} else {
			user := AccountName(order.Username)
			byAccount[user] = append(byAccount[user], order)
		}
	}
	states := map[watchCaptureKey]watchCaptureState{}
	lastFrames := map[watchCaptureKey]string{}
	reported := map[string][]*WatchOrder{}
	for _, report := range reports {
		states[watchCaptureKey{report.EndpointID, report.OrderID}] = report
		// A different interactive session can be recording even if the agent's primary user changed.
		if order := byOrder[report.OrderID]; order != nil && order.EndpointID == nil && report.ReportedAt >= freshSince {
			reported[report.EndpointID] = append(reported[report.EndpointID], order)
		}
	}
	for _, frame := range frames {
		lastFrames[watchCaptureKey{frame.EndpointID, frame.OrderID}] = frame.LastFrameAt
	}
	for i := range endpoints {
		endpoint := &endpoints[i]
		seen := endpoint.LastSeen
		reachable := EndpointReachable(endpoint, offlineSeconds, now) && seen >= freshSince
		var best *WatchOrder
		var bestState string
		for _, group := range [][]*WatchOrder{byDevice[endpoint.ID], byAccount[AccountName(endpoint.Username)], reported[endpoint.ID]} {
			for _, order := range group {
				state := states[watchCaptureKey{endpoint.ID, order.ID}]
				confirmed := state.ReportedAt != "" && state.ReportedAt >= seen
				if order.EndpointID == nil && !order.Covers(endpoint.ID, endpoint.Username) && !confirmed {
					continue
				}
				status := "unconfirmed"
				switch {
				case !reachable:
					status = "offline"
				case confirmed:
					status = state.Status
				case state.ReportedAt == "" && order.StartsAt >= freshSince:
					status = "waiting"
				}
				if best == nil || capturePriority(status) > capturePriority(bestState) || status == bestState && order.StartsAt > best.StartsAt {
					best, bestState = order, status
				}
			}
		}
		if best != nil {
			key := watchCaptureKey{endpoint.ID, best.ID}
			out[endpoint.ID] = M{"order_id": best.ID, "status": bestState, "last_reported_at": states[key].ReportedAt,
				"starts_at": best.StartsAt, "expires_at": best.ExpiresAt, "hourly_snapshots": best.HourlySnapshots, "last_frame_at": lastFrames[key]}
		}
	}
	return out, nil
}
