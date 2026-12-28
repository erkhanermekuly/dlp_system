package operations

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/cases"

	"universitydlp/internal/core"
	"universitydlp/internal/inspect"
)

// The operational monitor evaluates observable conditions (a silent agent, a policy nobody confirmed,
// an overdue investigation, a stale backup report). It never infers a leak or a successful prohibition.

// finding is one condition that holds at the moment of a pass.
type finding struct {
	key, kind, title, severity string
	endpointID, incidentID     *string
	details                    core.M
}

// findings keeps the conditions in the order they were first met; a repeated key replaces the earlier entry in place.
type findings struct {
	items            []finding
	index            map[string]int
	awaitingEvidence map[string]bool
}

func (f *findings) add(item finding) {
	if item.details == nil {
		item.details = core.M{}
	}
	if at, known := f.index[item.key]; known {
		f.items[at] = item
		return
	}
	f.index[item.key] = len(f.items)
	f.items = append(f.items, item)
}

// awaitEvidence holds an existing alert without opening a new one or refreshing the last confirmed finding.
func (f *findings) awaitEvidence(key string) {
	if f.awaitingEvidence == nil {
		f.awaitingEvidence = map[string]bool{}
	}
	f.awaitingEvidence[key] = true
}

// pythonISO renders a moment the way release 0.5.0 did: with its own UTC offset and no fraction when there is none.
func pythonISO(moment time.Time) string {
	if moment.Nanosecond()/1000 == 0 {
		return moment.Format("2006-01-02T15:04:05-07:00")
	}
	return moment.Format("2006-01-02T15:04:05.000000-07:00")
}

// rightNow is the clock of a regular pass. Stored moments have microseconds, so the clock has no more.
func rightNow() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }

func timestamp(what, value string) (time.Time, error) {
	moment, err := core.ParseTime(value)
	if err != nil {
		return moment, fmt.Errorf("operational monitor: %s %q is not a moment: %w", what, value, err)
	}
	return moment, nil
}

var foldCase = cases.Fold()

// observer is the capability with which an agent says it watches a channel itself.
// The other channels are fed by collectors of logs, and their name is "".
func observer(channel string) string {
	switch channel {
	case "usb", "file":
		return channel + ".audit"
	case "app":
		return "app.control"
	case "screen":
		return "screen.capture"
	case "clipboard":
		return core.ClipboardCapability
	case "download":
		return core.DownloadCapability
	}
	return ""
}

// conditions returns everything that needs attention at the moment clock. format writes the moments
// that are compared with stored text.
func conditions(t *core.Tx, clock time.Time, format func(time.Time) string) (*findings, error) {
	config, err := core.MonitorConfiguration(t)
	if err != nil {
		return nil, err
	}
	found := &findings{index: map[string]int{}}
	endpoints, err := core.LoadEndpoints(t, "WHERE enabled=? AND registered=?", true, true)
	if err != nil {
		return nil, err
	}
	// An agent removed at the order of the officer is silent as it should be.
	endpoints = slices.DeleteFunc(endpoints, func(endpoint core.Endpoint) bool { return core.AgentRemoved(&endpoint, clock) })
	known := map[string]*core.Endpoint{}
	for i := range endpoints {
		known[endpoints[i].ID] = &endpoints[i]
	}
	// Published policies still waiting for their start date are not expected on agents yet.
	published, err := core.ActivePolicies(t, true)
	if err != nil {
		return nil, err
	}
	publications := []core.ActivePolicy{}
	blocking := false
	for _, policy := range published {
		if core.InEffect(&policy.Config, clock) {
			publications = append(publications, policy)
			blocking = blocking || core.NativeUSBPolicy(&policy.Config)
		}
	}
	inForceSince := func(policy *core.ActivePolicy) (time.Time, error) {
		since, err := timestamp("publication time", policy.UpdatedAt)
		if err != nil || policy.Config.EffectiveFrom == "" {
			return since, err
		}
		start, err := timestamp("policy start date", policy.Config.EffectiveFrom)
		if start.After(since) {
			since = start
		}
		return since, err
	}

	covered := map[string]map[string]bool{"email": {}, "web": {}, "print": {}}
	sources, err := core.Select[core.Integration](t, "SELECT * FROM integrations WHERE enabled=?", true)
	if err != nil {
		return nil, err
	}
	for _, source := range sources {
		if ids, watched := covered[source.Channel]; watched {
			for _, id := range source.EndpointIDs.Strings() {
				ids[id] = true
			}
		}
	}
	// A mail server that asks the DLP server about every letter covers the mail of every computer (EM-01): a rule for
	// mail is carried out there, not on the computers it names.
	mailGateways, err := core.Scalar[int](t, "SELECT count(*) FROM mail_gateways WHERE enabled=?", true)
	if err != nil {
		return nil, err
	}
	type tested struct{ endpoint, mechanism string }
	latestTests := map[tested]*core.EnforcementTest{}
	if blocking {
		tests, err := core.Select[core.EnforcementTest](t, "SELECT * FROM enforcement_tests WHERE expires_at>? ORDER BY tested_at", format(clock))
		if err != nil {
			return nil, err
		}
		for i := range tests {
			latestTests[tested{tests[i].EndpointID, tests[i].Mechanism}] = &tests[i]
		}
	}

	offline := float64(config["offline_seconds"])
	grace := time.Duration(config["delivery_grace_seconds"]) * time.Second
	if err := protectionFindings(t, found, known, clock, config["offline_seconds"], grace); err != nil {
		return nil, err
	}
	if err := quarantineStorageFindings(t, found, known, clock, config["offline_seconds"]); err != nil {
		return nil, err
	}
	var hostnames []string
	byHostname := map[string][]*core.Endpoint{}
	for i := range endpoints {
		e := &endpoints[i]
		name := foldCase.String(e.Hostname)
		if _, seen := byHostname[name]; !seen {
			hostnames = append(hostnames, name)
		}
		byHostname[name] = append(byHostname[name], e)

		lastSeen, err := timestamp("last contact", e.LastSeen)
		if err != nil {
			return nil, err
		}
		enrolled, err := timestamp("enrollment time", e.EnrolledAt)
		if err != nil {
			return nil, err
		}
		capabilities := map[string]bool{}
		for _, capability := range e.Capabilities.Strings() {
			capabilities[capability] = true
		}
		age := clock.Sub(lastSeen).Seconds()
		reachable := core.EndpointReachable(e, config["offline_seconds"], clock)
		// DR-03: with working hours set, a computer switched off for the night or the weekend is not an alarm; the
		// silence that counts is the part of it that fell in working hours.
		if working := core.WorkingElapsed(config, lastSeen, clock).Seconds(); working > offline {
			found.add(finding{key: "offline:" + e.ID, kind: "agent_offline", title: "Нет связи: " + e.Hostname, severity: "high", endpointID: &e.ID,
				details: core.M{"last_seen": e.LastSeen, "seconds_since_heartbeat": int64(age), "working_seconds_silent": int64(working),
					"working_hours": config["work_hours_enabled"] == 1}})
		}
		scoped := []*core.ActivePolicy{}
		for j := range publications {
			if core.Assigned(&publications[j].Config, e) {
				scoped = append(scoped, &publications[j])
			}
		}
		if len(scoped) == 0 && !clock.Before(enrolled.Add(grace)) {
			found.add(finding{key: "coverage:" + e.ID, kind: "policy_missing", title: "Нет назначенных политик: " + e.Hostname, severity: "high", endpointID: &e.ID})
		}
		state := e.PolicyState.Map()
		for _, p := range scoped {
			if core.NativeUSBPolicy(&p.Config) {
				test := latestTests[tested{e.ID, core.EnforcementMechanism(&p.Config)}]
				reason, title := "", ""
				switch {
				case !reachable:
					reason, title = "agent_unavailable", "Состояние запрета USB не подтверждено: "
				case !capabilities["usb.policy"]:
					reason, title = "usb_capability_unreported", "Агент не сообщил о локально включённом запрете USB: "
				case test == nil || test.OS != e.OS || test.AgentVersion != e.AgentVersion:
					reason, title = "protocol_missing", "Требуется повторное испытание USB: "
				}
				if reason != "" {
					found.add(finding{key: "enforcement:" + e.ID + ":" + p.ID, kind: "enforcement_review", title: title + e.Hostname, severity: "critical", endpointID: &e.ID,
						details: core.M{"policy_id": p.ID, "version": p.Version, "reason": reason, "effect": "Тревога не отменяет и не подтверждает действующий системный запрет"}})
				}
			}
			expected, err := inForceSince(p)
			if err != nil {
				return nil, err
			}
			if enrolled.After(expected) {
				expected = enrolled
			}
			due := !clock.Before(expected.Add(grace))
			channel := p.Config.Channel
			if reachable && due {
				reported, present := state[p.ID]
				if !present {
					reported = core.M{}
				}
				receipt, _ := reported.(core.M)
				delivery := core.PolicyDeliveryState(p, receipt, e, reachable)
				if delivery != core.ExpectedPolicyReceipt(&p.Config) {
					found.add(finding{key: "policy:" + e.ID + ":" + p.ID, kind: "policy_delivery", title: "Нет подтверждения актуальной политики: " + e.Hostname, severity: "high", endpointID: &e.ID,
						details: core.M{"policy_id": p.ID, "expected_version": p.Version, "reported": reported, "delivery_state": delivery}})
				}
				if watcher := observer(channel); watcher != "" && !capabilities[watcher] {
					found.add(finding{key: "observer:" + e.ID + ":" + channel, kind: "observation_missing", title: "Агент не подтвердил наблюдение " + channel + ": " + e.Hostname, severity: "high", endpointID: &e.ID,
						details: core.M{"channel": channel, "note": "Получение политики не означает, что соответствующий наблюдатель работает"}})
				}
			}
			if ids, watched := covered[channel]; watched && !ids[e.ID] && due && !(channel == "email" && mailGateways > 0) {
				found.add(finding{key: "integration:" + e.ID + ":" + channel, kind: "integration_missing", title: "Нет источника " + channel + " для " + e.Hostname, severity: "high", endpointID: &e.ID,
					details: core.M{"channel": channel, "policy_id": p.ID}})
			}
		}
	}
	// The same computer enrolled twice leaves two active records; an administrator must retire the stale one.
	for _, name := range hostnames {
		same := byHostname[name]
		if len(same) < 2 {
			continue
		}
		newest := same[0]
		ids := make([]string, len(same))
		for i, e := range same {
			ids[i] = e.ID
			if e.EnrolledAt > newest.EnrolledAt {
				newest = e
			}
		}
		sort.Strings(ids)
		found.add(finding{key: "duplicate:" + core.Truncate(name, 150), kind: "duplicate_hostname", title: "Повторная регистрация компьютера: " + newest.Hostname, severity: "medium", endpointID: &newest.ID,
			details: core.M{"endpoint_ids": ids, "latest_enrollment": newest.EnrolledAt, "action": "Отзовите регистрацию устаревшей записи в реестре устройств"}})
	}
	for _, severity := range []string{"critical", "high", "medium", "low"} {
		minutes := config[severity+"_minutes"]
		deadline := format(clock.Add(-time.Duration(minutes) * time.Minute))
		overdue, err := core.Select[core.Incident](t, "SELECT * FROM incidents WHERE status NOT IN ('closed', 'false_positive') AND severity=? AND created_at<?", severity, deadline)
		if err != nil {
			return nil, err
		}
		for i := range overdue {
			incident := &overdue[i]
			found.add(finding{key: "sla:" + incident.ID, kind: "incident_overdue", title: "Просрочено расследование " + incident.Number, severity: severity, endpointID: &incident.EndpointID, incidentID: &incident.ID,
				details: core.M{"created_at": incident.CreatedAt, "target_minutes": minutes, "assignee": incident.Assignee}})
		}
	}
	failures, err := core.Events().Find(t, core.EventQuery{Types: []string{"agent.queue_overflow", "agent.inspection_overflow", "agent.enforcement_failed",
		"agent.policy_error", "agent.watcher_error"}, ReceivedFrom: format(clock.Add(-time.Hour)), Order: core.LatestReceived, Limit: 5000})
	if err != nil {
		return nil, err
	}
	for i := range failures {
		event := &failures[i]
		e := known[event.EndpointID]
		key := "telemetry:" + event.EndpointID + ":" + event.EventType
		if _, reported := found.index[key]; e == nil || reported {
			continue // only the latest failure of a kind per computer
		}
		found.add(finding{key: key, kind: "agent_error", title: "Ошибка агента: " + e.Hostname, severity: "high", endpointID: &e.ID,
			details: core.M{"event_type": event.EventType, "event_id": event.ID, "received_at": event.ReceivedAt}})
	}
	// IN-09: a person who sent far more files in the last day than usually: removable media, sites, mail, desktop
	// messengers, print. The usual is the daily average over the 30 days before.
	if minimum := config["volume_anomaly_min_files"]; minimum > 0 {
		outgoing := []string{"file.removable_write", "web.upload", "email.delivery_observed", "app.file_transfer", "print.document"}
		day := clock.Add(-24 * time.Hour)
		recent, err := core.Events().CountBy(t, core.EventQuery{Types: outgoing, OccurredFrom: format(day)}, core.ByUser)
		if err != nil {
			return nil, err
		}
		before, err := core.Events().CountBy(t, core.EventQuery{Types: outgoing, OccurredFrom: format(day.Add(-30 * 24 * time.Hour)), OccurredBefore: format(day)}, core.ByUser)
		if err != nil {
			return nil, err
		}
		for account, count := range recent {
			usual := float64(before[account]) / 30
			if count < minimum || float64(count) <= usual*float64(config["volume_anomaly_factor"]) {
				continue
			}
			found.add(finding{key: "volume:" + account, kind: "volume_anomaly", title: fmt.Sprintf("Необычный объём: %s — %d файлов за сутки, обычно около %.0f в день", account, count, usual),
				severity: "medium", details: core.M{"username": account, "files": count, "usual_per_day": usual, "factor": config["volume_anomaly_factor"],
					"action": "Проверьте события пользователя за сутки («События», поиск по имени): куда ушли файлы и было ли это нужно по работе"}})
		}
	}
	if err := behaviorFindings(t, clock, found); err != nil {
		return nil, err
	}
	// LC-05: the licence is about to end, has ended, or covers no more computers.
	if license, err := core.InstalledLicense(t); err != nil {
		return nil, err
	} else if license != nil {
		agents, err := core.RegisteredAgents(t)
		if err != nil {
			return nil, err
		}
		last, _ := time.Parse("2006-01-02", license.ExpiresAt)
		switch {
		case license.Expired(clock):
			found.add(finding{key: "license:expired", kind: "license", title: "Срок лицензии истёк " + license.ExpiresAt + ": новые компьютеры не регистрируются", severity: "high",
				details: core.M{"license": license.ID, "expires_at": license.ExpiresAt, "action": "Получите новую лицензию у поставщика и установите её: «Устройства → Лицензия»"}})
		case last.Sub(clock) <= 30*24*time.Hour:
			found.add(finding{key: "license:expiring", kind: "license", title: "Лицензия заканчивается " + license.ExpiresAt, severity: "medium",
				details: core.M{"license": license.ID, "expires_at": license.ExpiresAt, "action": "Продлите лицензию до окончания срока: «Устройства → Лицензия»"}})
		}
		if agents >= license.MaxAgents {
			found.add(finding{key: "license:full", kind: "license", title: fmt.Sprintf("Лицензия рассчитана на %d агентов, зарегистрировано %d: новые компьютеры не регистрируются", license.MaxAgents, agents),
				severity: "high", details: core.M{"license": license.ID, "max_agents": license.MaxAgents, "agents": agents, "action": "Расширьте лицензию или отключите неиспользуемые компьютеры"}})
		}
	}
	// Special control: the agent reports when screen recording is ordered but does not run (the capture helper
	// could not start or ended) or when unsent pictures were dropped. Other capability reports are not alerts.
	capability, err := core.Events().Find(t, core.EventQuery{Types: []string{"agent.capability_error"}, ReceivedFrom: format(clock.Add(-time.Hour)),
		Order: core.LatestReceived, Limit: 2000})
	if err != nil {
		return nil, err
	}
	for i := range capability {
		event := &capability[i]
		e, report := known[event.EndpointID], event.Details.Map()
		key := "telemetry:" + event.EndpointID + ":watch"
		if _, reported := found.index[key]; e == nil || reported || report["channel"] != "watch" {
			continue
		}
		found.add(finding{key: key, kind: "agent_error", title: "Запись экрана не ведётся: " + e.Hostname, severity: "high", endpointID: &e.ID,
			details: core.M{"event_type": event.EventType, "reason": report["reason"], "event_id": event.ID, "received_at": event.ReceivedAt}})
	}
	// A rollout of an agent release the server stopped by itself (AG-07): too many computers reported a failed or
	// rolled back update. It stays an alert until the officer starts the rollout again or ends it.
	paused, err := core.Select[core.AgentRelease](t, "SELECT id, version, failure_threshold, paused_at FROM agent_releases WHERE paused_at<>'' ORDER BY paused_at")
	if err != nil {
		return nil, err
	}
	for i := range paused {
		release := &paused[i]
		found.add(finding{key: "release:" + release.ID, kind: "release_paused", title: "Раскатка обновления агента остановлена: версия " + release.Version, severity: "high",
			details: core.M{"release_id": release.ID, "version": release.Version, "paused_at": release.PausedAt, "threshold": release.FailureThreshold,
				"action": "Проверьте отчёты компьютеров в разделе «Устройства → Обновления агента», затем возобновите выдачу или оставьте её остановленной"}})
	}
	// Backups are an assertion of the backup service or the operator. No report means "unknown", never a successful backup.
	if len(endpoints) > 0 {
		for _, kind := range []string{"backup", "restore"} {
			limit, subject := clock.Add(-time.Duration(config["backup_max_hours"])*time.Hour), "резервной копии"
			if kind == "restore" {
				limit, subject = clock.Add(-time.Duration(config["restore_max_days"])*24*time.Hour), "восстановления"
			}
			latest, err := core.Get[core.BackupRun](t, "SELECT * FROM backup_runs WHERE kind=? AND status='succeeded' ORDER BY occurred_at DESC LIMIT 1", kind)
			if err != nil {
				return nil, err
			}
			var lastSuccess any
			stale := latest == nil
			if latest != nil {
				occurred, err := timestamp("backup time", latest.OccurredAt)
				if err != nil {
					return nil, err
				}
				lastSuccess, stale = latest.OccurredAt, occurred.Before(limit)
			}
			if stale {
				found.add(finding{key: "backup:" + kind, kind: "backup_stale", title: "Нет актуального подтверждения " + subject, severity: "high",
					details: core.M{"kind": kind, "last_success": lastSuccess, "source": "Сообщения службы резервирования; содержимое архива сервером не проверялось"}})
			}
		}
	}
	for _, kind := range []string{"backup", "restore"} {
		last, err := core.Get[core.BackupRun](t, "SELECT * FROM backup_runs WHERE kind=? ORDER BY occurred_at DESC, received_at DESC LIMIT 1", kind)
		if err != nil {
			return nil, err
		}
		if last != nil && last.Status == "failed" {
			subject := "резервирования"
			if kind == "restore" {
				subject = "восстановления"
			}
			found.add(finding{key: "backup-failed:" + kind, kind: "backup_failed", title: "Служба сообщила об ошибке " + subject, severity: "high",
				details: core.M{"run_id": last.ID, "occurred_at": last.OccurredAt, "kind": kind}})
		}
	}
	if err := serviceConditions(t, clock, config, found); err != nil {
		return nil, err
	}
	return found, nil
}

// serviceConditions are the conditions of the installation itself (ТЗ 2.1, DP-06): room on its disks, how long
// events take to reach it, outbound recipients that stopped taking data, the isolated parsers of documents.
func serviceConditions(t *core.Tx, clock time.Time, config map[string]int, found *findings) error {
	for _, space := range core.DiskUsage() {
		if space.FreePercent() >= float64(config["disk_free_percent"]) {
			continue
		}
		found.add(finding{key: "disk:" + space.Paths[0], kind: "disk_low", title: "Мало места на диске: " + strings.Join(space.Paths, ", "), severity: "high",
			details: core.M{"paths": space.Paths, "free_bytes": space.Free, "total_bytes": space.Total, "free_percent": float64(int(space.FreePercent()*10)) / 10,
				"threshold_percent": config["disk_free_percent"],
				"action":            "Освободите место или расширьте диск: когда он заполнится, перестанут сохраняться события, записи экрана, доказательства и резервные копии"}})
	}
	limit := time.Duration(config["event_delay_seconds"]) * time.Second
	delay, err := core.MeasureEventDelay(t, clock, limit)
	if err != nil {
		return err
	}
	if delay.Events >= 20 && delay.Median > limit {
		found.add(finding{key: "event-delay", kind: "event_delay", title: "События приходят на сервер с задержкой", severity: "medium",
			details: core.M{"median_seconds": int(delay.Median.Seconds()), "p95_seconds": int(delay.P95.Seconds()), "threshold_seconds": config["event_delay_seconds"],
				"events": delay.Events, "computers": delay.Computers, "delayed_computers": delay.Delayed, "window_minutes": int(core.EventDelayWindow.Minutes()),
				"action": "Проверьте сеть между компьютерами и сервером, нагрузку на сервер и базу данных"}})
	}
	stalled, err := core.StalledRecipients(t, clock, time.Duration(config["delivery_grace_seconds"])*time.Second)
	if err != nil {
		return err
	}
	for _, target := range stalled {
		found.add(finding{key: "recipient:" + target.ID, kind: "recipient_failing", title: "Получатель не принимает данные: " + target.Name, severity: "high",
			details: core.M{"recipient_id": target.ID, "kind": target.Kind, "last_ok_at": target.LastOKAt, "last_error": target.LastError, "last_error_at": target.LastErrorAt,
				"action": "Данные копятся и будут отправлены, когда получатель снова их примет: проверьте его адрес и доступность («Пользователи и роли → Внешние системы»)"}})
	}
	if failure := inspect.ParsersFailure(); failure != "" {
		found.add(finding{key: "parsers", kind: "parsers_unavailable", title: "Разбор документов на сервере недоступен", severity: "high",
			details: core.M{"reason": failure, "socket": os.Getenv("DLP_INSPECT_SOCKET"),
				"action": "Документы на сервере не проверяются: проверьте службу university-dlp-inspect.socket (systemctl status) или контейнер inspect"}})
	}
	return nil
}

// evaluate is one pass of the monitor: it opens an alert for every new condition, reopens a resolved
// one whose condition came back and resolves those whose condition is gone.
func evaluate(t *core.Tx, clock time.Time, format func(time.Time) string) (core.M, error) {
	if t.Postgres() {
		// One pass at a time; on SQLite the transaction already holds the write lock.
		if _, err := t.Exec("SELECT pg_advisory_xact_lock(841935019)"); err != nil {
			return nil, err
		}
	}
	detected, err := conditions(t, clock, format)
	if err != nil {
		return nil, err
	}
	stamp := format(clock)
	note := func(action string) core.M { return core.M{"at": stamp, "action": action, "actor": "monitor"} }
	alerts, err := core.Select[core.OperationalAlert](t, "SELECT * FROM operational_alerts")
	if err != nil {
		return nil, err
	}
	existing := map[string]*core.OperationalAlert{}
	for i := range alerts {
		existing[alerts[i].Key] = &alerts[i]
	}
	opened, resolved := 0, 0
	for _, item := range detected.items {
		alert := existing[item.key]
		if alert == nil {
			opened++
			err = core.Insert(t, "operational_alerts", &core.OperationalAlert{ID: core.UID(), Key: item.key, Kind: item.kind, Severity: item.severity, Title: item.title,
				EndpointID: item.endpointID, IncidentID: item.incidentID, Status: "open", FirstSeen: stamp, LastSeen: stamp, Episodes: 1,
				Details: core.ToJSON(item.details), History: core.ToJSON([]core.M{note("opened")})})
		} else {
			alert.Kind, alert.Title, alert.Severity, alert.EndpointID, alert.IncidentID = item.kind, item.title, item.severity, item.endpointID, item.incidentID
			alert.Details, alert.LastSeen = core.ToJSON(item.details), stamp
			if alert.Status == "resolved" {
				alert.Status, alert.ResolvedAt = "open", nil
				alert.Episodes++
				opened++
				alert.History = core.ToJSON(append(alert.History.List(), note("reopened")))
			}
			err = core.Update(t, "operational_alerts", alert)
		}
		if err != nil {
			return nil, err
		}
	}
	for i := range alerts {
		alert := &alerts[i]
		if _, holds := detected.index[alert.Key]; holds || detected.awaitingEvidence[alert.Key] || alert.Status == "resolved" {
			continue
		}
		alert.Status, alert.ResolvedAt = "resolved", &stamp
		resolved++
		alert.History = core.ToJSON(append(alert.History.List(), note("condition_cleared")))
		if err := core.Update(t, "operational_alerts", alert); err != nil {
			return nil, err
		}
	}
	if opened > 0 || resolved > 0 {
		if err := core.SignedAudit(t, "monitor", "operations.alerts_changed", "", core.M{"opened": opened, "resolved": resolved}); err != nil {
			return nil, err
		}
	}
	if err := core.PutSetting(t, "monitor_last_run", core.M{"checked_at": stamp}); err != nil {
		return nil, err
	}
	return core.M{"checked_at": stamp, "detected": len(detected.items), "opened": opened, "resolved": resolved}, nil
}

// monitorInterval is the pause between passes (DLP_MONITOR_INTERVAL_SECONDS, at least 15, 60 by default).
func monitorInterval() time.Duration {
	seconds, err := strconv.Atoi(strings.TrimSpace(os.Getenv("DLP_MONITOR_INTERVAL_SECONDS")))
	if err != nil {
		seconds = 60
	}
	return time.Duration(max(15, seconds)) * time.Second
}

// monitorLoop runs a pass after every interval until ctx is done. A failed pass is logged and the next interval retries.
func monitorLoop(ctx context.Context, app *core.App, interval time.Duration) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
		inspect.CheckParsers() // may wait for the parsers: outside the transaction
		err := app.DB.InTx(func(t *core.Tx) error {
			// The loop may have been stopped while this pass waited for the database.
			if err := ctx.Err(); err != nil {
				return err
			}
			_, err := evaluate(t, rightNow(), core.Stamp)
			return err
		})
		if err != nil && !errors.Is(err, context.Canceled) {
			app.Log.Error("operational monitor failed; next interval will retry", "error", err.Error())
		}
	}
}

// background runs the monitor for the life of the process.
func background(ctx context.Context, app *core.App) {
	// With the test hooks the scenarios start and stop the monitor themselves (see hooks.go).
	if app.Cfg.TestHooks || !app.Cfg.MonitorEnabled {
		return
	}
	interval := monitorInterval()
	app.Go(func() { monitorLoop(ctx, app, interval) })
}
