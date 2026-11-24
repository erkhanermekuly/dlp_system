package enterprise

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"universitydlp/internal/core"
	"universitydlp/internal/inspect"
)

func auditIntegrity(c *core.Ctx) (any, error) { return core.AuditIntegrity(c.Tx) }

// verifyCheckpoint checks a checkpoint that was saved outside the server: it must carry the signature
// of this installation, and the audit chain must still pass through the record it names.
func verifyCheckpoint(c *core.Ctx) (any, error) {
	var body map[string]json.RawMessage
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	// Both the answer of /audit-integrity and its "checkpoint" part alone are accepted.
	source := json.RawMessage(c.Body)
	if inner, nested := body["checkpoint"]; nested {
		source = inner
	}
	broken := core.Fail(http.StatusUnprocessableEntity, "Контрольная точка повреждена или подписана другим ключом")
	decoder := json.NewDecoder(bytes.NewReader(source))
	decoder.UseNumber() // the signature covers numbers exactly as they are written
	var payload core.M
	if err := decoder.Decode(&payload); err != nil || payload == nil {
		return nil, broken
	}
	signature, _ := payload["checkpoint_hmac"].(string)
	delete(payload, "checkpoint_hmac")
	expected, err := core.AuditHMAC(payload)
	if err != nil {
		return nil, err
	}
	if !core.SameText(expected, signature) {
		return nil, broken
	}
	sealed := ""
	if number, isNumber := payload["sequence"].(json.Number); isNumber {
		if sequence, err := number.Int64(); err == nil {
			if sealed, err = core.Scalar[string](c.Tx, "SELECT signature FROM audit_seals WHERE sequence=?", sequence); err != nil {
				return nil, err
			}
		}
	}
	intact, err := core.AuditIntegrity(c.Tx)
	if err != nil {
		return nil, err
	}
	return core.M{
		"valid":               intact["valid"] == true && sealed != "" && sealed == payload["signature"],
		"current_integrity":   intact,
		"checkpoint_sequence": payload["sequence"],
	}, nil
}

func operationsStatus(c *core.Ctx) (any, error) {
	integrity, err := core.AuditIntegrity(c.Tx)
	if err != nil {
		return nil, err
	}
	target, err := core.TargetVersion(c.Tx)
	if err != nil {
		return nil, err
	}
	counts := core.M{}
	for name, table := range map[string]string{"endpoints": "endpoints", "incidents": "incidents", "evidence": "evidence"} {
		if counts[name], err = core.Scalar[int64](c.Tx, "SELECT count(*) FROM "+table); err != nil {
			return nil, err
		}
	}
	if counts["events"], err = core.Events().Count(c.Tx, core.EventQuery{}); err != nil {
		return nil, err
	}
	database := c.Tx.Dialect()
	if c.Tx.Postgres() {
		database = "postgresql"
	}
	return core.M{
		"version":                core.Version,
		"database":               database,
		"event_store":            core.Events().Name(),
		"crypto":                 core.CryptoDescription(),
		"mfa_required":           c.App.MFARequired(),
		"mfa_mode":               c.App.MFAMode(),
		"secure_cookies":         c.App.Cfg.CookieSecure,
		"audit":                  integrity,
		"unverified_enforcement": true,
		"agent_target_version":   target,
		"mail":                   core.MailStatus(),
		"counts":                 counts,
	}, nil
}

// unixSeconds renders a stored moment as Unix time with its fraction ("1731312000.0"), as the metrics always carried it.
func unixSeconds(stored string) (string, error) {
	moment, err := core.ParseTime(stored)
	if err != nil {
		return "", err
	}
	text := strconv.FormatFloat(float64(moment.UnixMicro())/1e6, 'f', -1, 64)
	if !strings.Contains(text, ".") {
		text += ".0"
	}
	return text, nil
}

// serviceMetrics is the scrape target of the monitoring system. It is protected by a service token
// (DLP_METRICS_TOKEN or DLP_METRICS_TOKEN_FILE) and closed while none is configured.
func serviceMetrics(c *core.Ctx) (any, error) {
	expected := os.Getenv("DLP_METRICS_TOKEN")
	if file := os.Getenv("DLP_METRICS_TOKEN_FILE"); expected == "" && file != "" {
		content, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		expected = strings.TrimSpace(string(content))
	}
	if expected == "" {
		expected = core.SecretValue("metrics_token")
	}
	actual := strings.TrimPrefix(c.R.Header.Get("Authorization"), "Bearer ")
	if expected == "" || !core.SameText(expected, actual) {
		return nil, core.Fail(http.StatusUnauthorized, "")
	}
	t := c.Tx
	var lines []string
	for _, total := range [][2]string{{"endpoints_total", "endpoints"}, {"events_total", ""}, {"incidents_total", "incidents"}} {
		var count int64
		var err error
		if total[1] == "" {
			count, err = core.Events().Count(t, core.EventQuery{})
		} else {
			count, err = core.Scalar[int64](t, "SELECT count(*) FROM "+total[1])
		}
		if err != nil {
			return nil, err
		}
		lines = append(lines, fmt.Sprintf("dlp_%s %d", total[0], count))
	}
	silence, err := core.OfflineSeconds(t)
	if err != nil {
		return nil, err
	}
	// Agents, as the monitor counts them: a record whose registration was revoked keeps enabled and its last contact for
	// the history, but it is no agent that went silent, and counting it would keep DlpAgentsOffline firing for ever.
	offline, err := core.Scalar[int64](t, "SELECT count(*) FROM endpoints WHERE enabled=? AND registered=? AND last_seen<?",
		true, true, core.Stamp(time.Now().Add(-time.Duration(silence)*time.Second)))
	if err != nil {
		return nil, err
	}
	lines = append(lines, fmt.Sprintf("dlp_endpoints_offline %d", offline))
	// DP-06: room on the disks of the installation, how long events take to arrive, recipients and parsers.
	for _, space := range core.DiskUsage() {
		path := strings.ReplaceAll(strings.ReplaceAll(space.Paths[0], `\`, `\\`), `"`, `\"`)
		lines = append(lines, fmt.Sprintf(`dlp_disk_free_bytes{path="%s"} %d`, path, space.Free), fmt.Sprintf(`dlp_disk_size_bytes{path="%s"} %d`, path, space.Total))
	}
	config, err := core.MonitorConfiguration(t)
	if err != nil {
		return nil, err
	}
	delay, err := core.MeasureEventDelay(t, time.Now(), time.Duration(config["event_delay_seconds"])*time.Second)
	if err != nil {
		return nil, err
	}
	lines = append(lines, fmt.Sprintf("dlp_events_received_recent %d", delay.Events),
		fmt.Sprintf(`dlp_event_delay_seconds{quantile="0.5"} %d`, int64(delay.Median.Seconds())),
		fmt.Sprintf(`dlp_event_delay_seconds{quantile="0.95"} %d`, int64(delay.P95.Seconds())))
	stalled, err := core.StalledRecipients(t, time.Now(), time.Duration(config["delivery_grace_seconds"])*time.Second)
	if err != nil {
		return nil, err
	}
	lines = append(lines, fmt.Sprintf("dlp_recipients_failing %d", len(stalled)))
	if os.Getenv("DLP_INSPECT_SOCKET") != "" {
		up := 1
		if inspect.ParsersFailure() != "" {
			up = 0
		}
		lines = append(lines, fmt.Sprintf("dlp_parsers_up %d", up))
	}
	alerts, err := t.Query("SELECT severity, status, count(*) FROM operational_alerts GROUP BY severity, status ORDER BY severity, status")
	if err != nil {
		return nil, err
	}
	defer alerts.Close()
	for alerts.Next() {
		var severity, status string
		var count int64
		if err := alerts.Scan(&severity, &status, &count); err != nil {
			return nil, err
		}
		lines = append(lines, fmt.Sprintf(`dlp_operational_alerts{severity="%s",status="%s"} %d`, severity, status, count))
	}
	if err := alerts.Err(); err != nil {
		return nil, err
	}
	alerts.Close()
	checked := "0"
	if run, found, err := core.GetSetting(t, "monitor_last_run"); err != nil {
		return nil, err
	} else if found {
		at, _ := run.Map()["checked_at"].(string)
		if checked, err = unixSeconds(at); err != nil {
			return nil, err
		}
	}
	lines = append(lines, "dlp_monitor_last_success_timestamp_seconds "+checked)
	for _, kind := range []string{"backup", "restore"} {
		succeeded := "0"
		last, err := core.Scalar[string](t, "SELECT occurred_at FROM backup_runs WHERE kind=? AND status='succeeded' ORDER BY occurred_at DESC LIMIT 1", kind)
		if err != nil {
			return nil, err
		}
		if last != "" {
			if succeeded, err = unixSeconds(last); err != nil {
				return nil, err
			}
		}
		lines = append(lines, "dlp_"+kind+"_last_success_timestamp_seconds "+succeeded)
	}
	return &core.Response{Raw: []byte(strings.Join(lines, "\n") + "\n"), ContentType: "text/plain; charset=utf-8"}, nil
}
