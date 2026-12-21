package operations

import (
	"net/http"

	"universitydlp/internal/core"
)

func listAlerts(c *core.Ctx) (any, error) {
	offset, err := c.QueryInt("offset", 0)
	if err != nil {
		return nil, err
	}
	limit, err := c.QueryInt("limit", 100)
	if err != nil {
		return nil, err
	}
	where, args := "WHERE "+visibleBehaviorAlert, []any{}
	if status := c.Query("status"); status == "active" {
		where += " AND status<>'resolved'"
	} else if status != "" {
		where += " AND status=?"
		args = append(args, status)
	}
	if kind := c.Query("kind"); kind != "" {
		where += " AND kind=?"
		args = append(args, kind)
	}
	if severity := c.Query("severity"); severity != "" {
		where += " AND severity=?"
		args = append(args, severity)
	}
	total, err := core.Scalar[int](c.Tx, "SELECT count(*) FROM operational_alerts "+where, args...)
	if err != nil {
		return nil, err
	}
	alerts, err := core.Select[core.OperationalAlert](c.Tx, "SELECT * FROM operational_alerts "+where+
		" ORDER BY CASE WHEN severity='critical' THEN 0 WHEN severity='high' THEN 1 WHEN severity='medium' THEN 2 ELSE 3 END, last_seen DESC, id LIMIT ? OFFSET ?",
		append(args, min(max(limit, 1), 500), max(0, offset))...)
	if err != nil {
		return nil, err
	}
	items := []core.M{}
	for i := range alerts {
		alert := &alerts[i]
		history := alert.History.List()
		items = append(items, core.M{
			"id": alert.ID, "kind": alert.Kind, "severity": alert.Severity, "title": alert.Title, "endpoint_id": alert.EndpointID,
			"incident_id": alert.IncidentID, "status": alert.Status, "first_seen": alert.FirstSeen, "last_seen": alert.LastSeen,
			"resolved_at": alert.ResolvedAt, "episodes": alert.Episodes, "details": alert.Details.Map(),
			"history": history[max(0, len(history)-100):], "history_total": len(history),
		})
	}
	lastRun, _, err := core.GetSetting(c.Tx, "monitor_last_run")
	if err != nil {
		return nil, err
	}
	return core.M{"items": items, "total": total, "last_check": lastRun.Map()["checked_at"]}, nil
}

// check runs a pass of the monitor at once instead of waiting for the next interval.
func check(c *core.Ctx) (any, error) {
	return evaluate(c.Tx, rightNow(), core.Stamp)
}

func acknowledge(c *core.Ctx) (any, error) {
	var body struct {
		Comment string `json:"comment"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Len("comment", body.Comment, 5, 2000)
	if err := v.Err(); err != nil {
		return nil, err
	}
	if c.Tx.Postgres() {
		// The monitor takes the same lock: an alert is not acknowledged halfway through a pass.
		if _, err := c.Tx.Exec("SELECT pg_advisory_xact_lock(841935019)"); err != nil {
			return nil, err
		}
	}
	alert, err := core.Get[core.OperationalAlert](c.Tx, "SELECT * FROM operational_alerts WHERE id=? AND "+visibleBehaviorAlert+c.Tx.ForUpdate(), c.Param("alert_id"))
	if err != nil {
		return nil, err
	}
	if alert == nil {
		return nil, core.NotFound()
	}
	if alert.Status != "open" {
		return nil, core.Fail(http.StatusConflict, "Тревога уже принята или условие исчезло")
	}
	history := append(alert.History.List(), core.M{"at": core.Now(), "action": "acknowledged", "actor": c.User.Username, "comment": body.Comment})
	if _, err := c.Tx.Exec("UPDATE operational_alerts SET status='acknowledged', history=? WHERE id=?", core.ToJSON(history), alert.ID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "operations.alert_acknowledged", alert.ID, core.M{"comment": body.Comment}); err != nil {
		return nil, err
	}
	return core.M{"ok": true, "note": "Принятие тревоги не устраняет исходную причину."}, nil
}

func monitorConfig(c *core.Ctx) (any, error) {
	return core.MonitorConfiguration(c.Tx)
}

// setMonitorConfig saves the thresholds of the monitor and the investigation deadlines per severity.
func setMonitorConfig(c *core.Ctx) (any, error) {
	d := core.MonitorDefaults
	body := struct {
		OfflineSeconds       int `json:"offline_seconds"`
		DeliveryGraceSeconds int `json:"delivery_grace_seconds"`
		BackupMaxHours       int `json:"backup_max_hours"`
		RestoreMaxDays       int `json:"restore_max_days"`
		CriticalMinutes      int `json:"critical_minutes"`
		HighMinutes          int `json:"high_minutes"`
		MediumMinutes        int `json:"medium_minutes"`
		LowMinutes           int `json:"low_minutes"`
		IncidentGroupMinutes int `json:"incident_group_minutes"`
		DiskFreePercent      int `json:"disk_free_percent"`
		EventDelaySeconds    int `json:"event_delay_seconds"`
		WorkHoursEnabled     int `json:"work_hours_enabled"`
		WorkDayStartMinute   int `json:"work_day_start_minute"`
		WorkDayEndMinute     int `json:"work_day_end_minute"`
		WorkDaysMask         int `json:"work_days_mask"`
		WorkUTCOffsetMinutes int `json:"work_utc_offset_minutes"`
		VolumeAnomalyFactor  int `json:"volume_anomaly_factor"`
		VolumeAnomalyMin     int `json:"volume_anomaly_min_files"`
	}{d["offline_seconds"], d["delivery_grace_seconds"], d["backup_max_hours"], d["restore_max_days"], d["critical_minutes"], d["high_minutes"], d["medium_minutes"], d["low_minutes"],
		d["incident_group_minutes"], d["disk_free_percent"], d["event_delay_seconds"], d["work_hours_enabled"], d["work_day_start_minute"], d["work_day_end_minute"], d["work_days_mask"], d["work_utc_offset_minutes"],
		d["volume_anomaly_factor"], d["volume_anomaly_min_files"]}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Range("offline_seconds", body.OfflineSeconds, 60, 86400)
	v.Range("delivery_grace_seconds", body.DeliveryGraceSeconds, 60, 86400)
	v.Range("backup_max_hours", body.BackupMaxHours, 1, 720)
	v.Range("restore_max_days", body.RestoreMaxDays, 1, 365)
	v.Range("critical_minutes", body.CriticalMinutes, 15, 10080)
	v.Range("high_minutes", body.HighMinutes, 15, 43200)
	v.Range("medium_minutes", body.MediumMinutes, 15, 86400)
	v.Range("low_minutes", body.LowMinutes, 15, 129600)
	v.Range("incident_group_minutes", body.IncidentGroupMinutes, 5, 10080)
	v.Range("disk_free_percent", body.DiskFreePercent, 1, 50)
	v.Range("event_delay_seconds", body.EventDelaySeconds, 60, 86400)
	v.Range("work_hours_enabled", body.WorkHoursEnabled, 0, 1)
	v.Range("work_day_start_minute", body.WorkDayStartMinute, 0, 1439)
	v.Range("work_day_end_minute", body.WorkDayEndMinute, 1, 1440)
	v.Range("work_days_mask", body.WorkDaysMask, 1, 127)
	v.Range("work_utc_offset_minutes", body.WorkUTCOffsetMinutes, -720, 840)
	v.Range("volume_anomaly_factor", body.VolumeAnomalyFactor, 2, 50)
	v.Range("volume_anomaly_min_files", body.VolumeAnomalyMin, 0, 100000)
	v.That(body.WorkDayStartMinute < body.WorkDayEndMinute, "work_day_end_minute", "Рабочий день должен заканчиваться позже, чем начинается")
	v.That(body.CriticalMinutes <= body.HighMinutes && body.HighMinutes <= body.MediumMinutes && body.MediumMinutes <= body.LowMinutes,
		"", "Сроки расследования должны возрастать от critical к low")
	if err := v.Err(); err != nil {
		return nil, err
	}
	if err := core.PutSetting(c.Tx, "operational_monitor", body); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "operations.targets_changed", "", body); err != nil {
		return nil, err
	}
	return core.M{"ok": true}, nil
}
