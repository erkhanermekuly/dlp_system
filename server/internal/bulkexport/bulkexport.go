// Package bulkexport is the mass export as the console sets it and shows it (owner, 30.11.2026: «ещё должна быть
// массовая выгрузка. И кто сделал его. Данные не должны уйти»): the rule — how many files within how many minutes,
// on which channels, whether the agent stops the export or only tells — travels to the agents with the policies;
// what the agents found is listed with the person who did it, the computer, where the files went and the incident.
// What an event of mass export means and the incident it opens are in core (bulk.go, ingest.go).
package bulkexport

import (
	"universitydlp/internal/core"
)

func init() {
	core.RegisterModule(core.Module{Name: "bulkexport", Routes: register})
	core.RegisterAgentPolicyPart(agentPart)
}

func register(app *core.App) {
	app.Route("GET /api/v1/settings/bulk-export", core.Permission("read"), func(c *core.Ctx) (any, error) { return core.GetBulkExport(c.Tx) })
	app.Route("PUT /api/v1/settings/bulk-export", core.Permission("settings"), put)
	app.Route("GET /api/v1/bulk-exports", core.Permission("read"), list)
}

func put(c *core.Ctx) (any, error) {
	rule := core.DefaultBulkExport()
	if err := c.Bind(&rule); err != nil {
		return nil, err
	}
	if err := rule.Validate(); err != nil {
		return nil, err
	}
	if err := core.PutBulkExport(c.Tx, rule); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "settings.bulk_export_changed", "", core.M{"enabled": rule.Enabled, "files": rule.Files, "minutes": rule.Minutes,
		"action": rule.Action, "channels": rule.Channels, "severity": rule.Severity}); err != nil {
		return nil, err
	}
	return rule, nil
}

// list gives the mass exports the agents told of, latest first: who, from which computer, where to, how many files,
// what was done and the incident they belong to.
func list(c *core.Ctx) (any, error) {
	q := core.EventQuery{Types: []string{core.BulkExportEvent}, Order: core.NewestFirst, Limit: 200}
	if err := core.HideRestricted(c.Tx, &q); err != nil {
		return nil, err
	}
	events, err := core.Events().Find(c.Tx, q)
	if err != nil {
		return nil, err
	}
	items := make([]core.M, 0, len(events))
	hosts := map[string]string{}
	for i := range events {
		event := &events[i]
		hostname, known := hosts[event.EndpointID]
		if !known {
			if hostname, err = core.Scalar[string](c.Tx, "SELECT hostname FROM endpoints WHERE id=?", event.EndpointID); err != nil {
				return nil, err
			}
			hosts[event.EndpointID] = hostname
		}
		incident, err := core.Get[core.Incident](c.Tx, "SELECT i.* FROM incidents i JOIN incident_events e ON e.incident_id=i.id WHERE e.event_id=? LIMIT 1", event.ID)
		if err != nil {
			return nil, err
		}
		item := core.M{"id": event.ID, "occurred_at": event.OccurredAt, "username": event.Username, "endpoint_id": event.EndpointID, "hostname": hostname,
			"severity": event.Severity, "outcome": core.EventOutcome(event), "details": event.Details.Map(), "title": core.BulkTitle(event.Details.Map())}
		if incident != nil {
			item["incident"] = core.M{"id": incident.ID, "number": incident.Number, "status": incident.Status}
		}
		items = append(items, item)
	}
	return items, nil
}

// agentPart tells every agent the rule in force.
func agentPart(t *core.Tx, _ *core.Endpoint, answer core.M) error {
	rule, err := core.GetBulkExport(t)
	if err != nil {
		return err
	}
	answer["bulk_export"] = core.BulkForAgent(rule)
	return nil
}
