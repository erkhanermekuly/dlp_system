// Package demo fills a database with synthetic DEMO data for presentations and the browser scenarios of
// the console: "dlp-server seed-demo". It is opt-in and must never be run against a production database.
package demo

import (
	"fmt"
	"strings"
	"time"

	"universitydlp/internal/core"
)

func init() {
	core.RegisterModule(core.Module{Name: "demo", Command: command})
}

func command(name string, _ []string, app *core.App) (bool, error) {
	if name != "seed-demo" {
		return false, nil
	}
	created := false
	err := app.DB.InTx(func(t *core.Tx) (err error) {
		if created, err = seed(t); err != nil {
			return err
		}
		// Modules add their own demo data, also to a demo database made by an earlier release; each of them
		// writes it once.
		for _, more := range core.DemoSeeders() {
			if err := more(t, app); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return true, err
	}
	if created {
		fmt.Println("Synthetic demo: 24 endpoints, 5 policies, events and incidents")
	} else {
		fmt.Println("Demo data already exists")
	}
	return true, nil
}

const (
	author       = "demo-fixture"
	demoGroup    = "Демонстрационные"
	demoScenario = "Синтетический сценарий для демонстрации интерфейса"
	// stoppedDevice is the one of the three silent devices whose agent was removed: «Агент удалён или остановлен».
	stoppedDevice = 23
)

type rule struct {
	id, name, channel, condition, value, severity string
}

// seed writes the fixture unless a DEMO device is already there; it reports whether it wrote anything.
func seed(t *core.Tx) (bool, error) {
	existing, err := core.Scalar[string](t, "SELECT id FROM endpoints WHERE hostname LIKE 'DEMO-%' LIMIT 1")
	if err != nil || existing != "" {
		return false, err
	}
	random := newGenerator(42)
	departments := []string{"Бухгалтерия", "Приёмная комиссия", "Ректорат", "Научная лаборатория", "Кафедра информатики"}
	rules := []rule{
		{name: "Контроль внешних накопителей", channel: "usb", condition: "any", severity: "high"},
		{name: "Персональные данные студентов", channel: "file", condition: "keyword", value: "ИИН,студент", severity: "critical"},
		{name: "Передача финансовых документов", channel: "file", condition: "extension", value: "xlsx,csv", severity: "high"},
		{name: "Внешние веб-ресурсы", channel: "web", condition: "any", severity: "medium"},
		{name: "Контроль почтовых вложений", channel: "email", condition: "any", severity: "medium"},
	}
	for i := range rules {
		item := &rules[i]
		item.id = core.UID()
		config := core.ToJSON(core.M{
			"name": item.name, "description": "Демонстрационное правило. Только синтетические события.", "channel": item.channel,
			"category": "confidential", "condition": item.condition, "value": item.value, "department": "", "group": "",
			"endpoint_ids": []string{}, "exceptions": []string{}, "severity": item.severity, "mode": "alert", "create_incident": true,
		})
		// The rules are stored as active; the server publishes them when it starts (core.InitializePublications).
		if err := core.Insert(t, "policies", &core.Policy{ID: item.id, Name: item.name, Status: "active", Version: 1, Config: config, UpdatedAt: core.Now()}); err != nil {
			return false, err
		}
		if err := core.Insert(t, "policy_versions", &core.PolicyVersion{ID: core.UID(), PolicyID: item.id, Version: 1, Config: config, Author: author, CreatedAt: core.Now()}); err != nil {
			return false, err
		}
	}
	endpoints := make([]core.Endpoint, 24)
	for j := range endpoints {
		version, silence := core.AgentTargetDefault, 30*time.Second
		if j == 18 {
			version = "0.0.9" // one device with an outdated agent
		}
		if j >= 21 {
			silence = 2 * time.Hour // three devices that lost connection
		}
		endpoint := &endpoints[j]
		*endpoint = core.Endpoint{ID: core.UID(), Hostname: fmt.Sprintf("DEMO-PC-%03d", j+1), Username: fmt.Sprintf("demo.user%d", j+1),
			IP: fmt.Sprintf("192.0.2.%d", j+10), OS: "Windows 11 Enterprise (DEMO)", AgentVersion: version, Department: departments[j%5],
			Group: demoGroup, EnrolledAt: core.Now(), LastSeen: core.Stamp(time.Now().Add(-silence)), Enabled: true,
			TokenHash: core.Digest(core.Token(32)), PolicyState: core.ToJSON(core.M{}), Capabilities: core.ToJSON([]string{"usb.audit", "file.audit"}), Registered: true}
		if j == stoppedDevice {
			// The last the server heard of this one is that its agent was removed with the password of the DLP administrator.
			endpoint.LastEventType, endpoint.LastEventAt, endpoint.LastEventReceived = "agent.stop_authorized", endpoint.LastSeen, endpoint.LastSeen
		}
		if err := core.Insert(t, "endpoints", endpoint); err != nil {
			return false, err
		}
		groups := []string{demoGroup}
		if j%4 == 0 {
			groups = append(groups, "Пилотная группа")
		}
		if _, err := core.SetGroups(t, endpoint, groups); err != nil {
			return false, err
		}
		if _, err := core.EnsureDepartment(t, endpoint.Department); err != nil {
			return false, err
		}
	}
	states := []string{"new", "investigating", "assigned", "closed"}
	for day := 0; day < 7; day++ {
		for j, count := 0, random.between(30, 85); j < count; j++ {
			endpoint := &endpoints[random.below(len(endpoints))]
			item := &rules[random.below(len(rules))]
			at := core.Stamp(time.Now().Add(-time.Duration(day)*24*time.Hour - time.Duration(random.between(0, 120))*time.Minute))
			event := core.Event{ID: core.UID(), EndpointID: endpoint.ID, EventType: item.channel + ".demo_observation", OccurredAt: at, ReceivedAt: core.Now(),
				Username: endpoint.Username, Severity: item.severity, Outcome: "audit",
				Details: core.ToJSON(core.M{"synthetic": true, "filename": "Демонстрационный документ.xlsx", "inspection_status": "not_inspected"}),
				Matches: core.ToJSON([]core.M{{"id": item.id, "name": item.name, "version": 1, "mode": "alert"}})}
			if err := core.Events().Add(t, &event); err != nil {
				return false, err
			}
			if j >= 2 || day >= 4 {
				continue
			}
			// The first two events of each of the four most recent days open an incident.
			status := states[random.below(len(states))]
			assignee, resolution := "", ""
			if status != "new" {
				assignee = "Демо-аналитик"
			}
			if status == "closed" {
				resolution = "Демонстрация"
			}
			incident := core.Incident{ID: core.UID(), Number: "DEMO-" + strings.ToUpper(core.UID()[:8]), Title: item.name, EndpointID: endpoint.ID, PolicyID: item.id,
				Severity: item.severity, Status: status, Assignee: assignee, CreatedAt: at, UpdatedAt: core.Now(), Resolution: resolution,
				Username: core.AccountName(event.Username), EventIDs: core.ToJSON([]string{event.ID}), History: core.ToJSON([]core.M{{"at": at, "actor": author, "status": status, "comment": demoScenario}})}
			if err := core.Insert(t, "incidents", &incident); err != nil {
				return false, err
			}
			if err := core.HoldEvent(t, event.ID); err != nil {
				return false, err
			}
			if _, err := t.Exec("INSERT INTO incident_events (incident_id, event_id) VALUES (?, ?)", incident.ID, event.ID); err != nil {
				return false, err
			}
			if err := core.Insert(t, "incident_actions", &core.IncidentAction{ID: core.UID(), IncidentID: incident.ID, At: at, Actor: author, Status: status,
				Comment: demoScenario, Resolution: resolution, Assignee: assignee}); err != nil {
				return false, err
			}
		}
	}
	stopped := &endpoints[stoppedDevice]
	removal := core.Event{ID: core.UID(), EndpointID: stopped.ID, EventType: "agent.stop_authorized", OccurredAt: stopped.LastSeen, ReceivedAt: stopped.LastSeen,
		Username: stopped.Username, Severity: "low", Outcome: "audit", Details: core.ToJSON(core.M{"synthetic": true, "purpose": "uninstall", "by": "password"}),
		Matches: core.ToJSON([]core.M{})}
	if err := core.Events().Add(t, &removal); err != nil {
		return false, err
	}
	return true, core.SignedAudit(t, author, "demo.seeded", "", core.M{"synthetic": true, "endpoints": 24})
}
