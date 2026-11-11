package enterprise

import (
	"net/http"
	"slices"
	"strings"

	"universitydlp/internal/core"
)

// An integration is an external collector (a mail or web gateway, a print server) that delivers events
// of one channel for the listed devices with its own bearer token.

func integrations(c *core.Ctx) (any, error) {
	rows, err := core.Select[core.Integration](c.Tx, "SELECT * FROM integrations")
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for _, row := range rows {
		out = append(out, core.M{"id": row.ID, "name": row.Name, "channel": row.Channel, "endpoint_ids": row.EndpointIDs.List(), "enabled": row.Enabled, "created_at": row.CreatedAt})
	}
	return out, nil
}

func createIntegration(c *core.Ctx) (any, error) {
	var body struct {
		Name        string   `json:"name"`
		Channel     string   `json:"channel"`
		EndpointIDs []string `json:"endpoint_ids"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Len("name", body.Name, 3, 200)
	v.OneOf("channel", body.Channel, "email", "web", "print")
	v.That(len(body.EndpointIDs) >= 1, "endpoint_ids", "Укажите хотя бы одно устройство")
	v.Max("endpoint_ids", len(body.EndpointIDs), 500)
	if err := v.Err(); err != nil {
		return nil, err
	}
	list, args := core.In(body.EndpointIDs)
	known, err := core.Column[string](c.Tx, "SELECT id FROM endpoints WHERE id IN ("+list+")", args...)
	if err != nil {
		return nil, err
	}
	for _, id := range body.EndpointIDs {
		if !slices.Contains(known, id) {
			return nil, core.Fail(http.StatusUnprocessableEntity, "Неизвестное устройство в области интеграции")
		}
	}
	token := core.Token(48)
	row := core.Integration{ID: core.UID(), Name: body.Name, Channel: body.Channel, TokenHash: core.Digest(token),
		EndpointIDs: core.ToJSON(body.EndpointIDs), Enabled: true, CreatedAt: core.Now()}
	if err := core.Insert(c.Tx, "integrations", &row); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "integration.created", row.ID, nil); err != nil {
		return nil, err
	}
	return core.Created(core.M{"id": row.ID, "token": token, "note": "Скопируйте сейчас: сервер хранит только хеш."}), nil
}

func toggleIntegration(c *core.Ctx) (any, error) {
	enabled, err := bindEnabled(c)
	if err != nil {
		return nil, err
	}
	changed, err := c.Tx.Exec("UPDATE integrations SET enabled=? WHERE id=?", enabled, c.Param("integration_id"))
	if err != nil {
		return nil, err
	}
	if changed == 0 {
		return nil, core.NotFound()
	}
	if err := c.Audit(c.User.Username, "integration.changed", c.Param("integration_id"), core.M{"enabled": enabled}); err != nil {
		return nil, err
	}
	return core.M{"ok": true}, nil
}

// integrationEvents takes a batch from a collector. The token admits only the devices and the channel
// the integration was created for; the events then go through the same intake as those of an agent.
func integrationEvents(c *core.Ctx) (any, error) {
	integration, err := core.Get[core.Integration](c.Tx, "SELECT * FROM integrations WHERE id=?", c.Param("integration_id"))
	if err != nil {
		return nil, err
	}
	token := strings.TrimPrefix(c.R.Header.Get("Authorization"), "Bearer ")
	if integration == nil || !integration.Enabled || !core.SameText(integration.TokenHash, core.Digest(token)) {
		return nil, core.Fail(http.StatusUnauthorized, "")
	}
	if !slices.Contains(integration.EndpointIDs.Strings(), c.Param("endpoint_id")) {
		return nil, core.Fail(http.StatusForbidden, "")
	}
	endpoint, err := core.EndpointByID(c.Tx, c.Param("endpoint_id"))
	if err != nil {
		return nil, err
	}
	if endpoint == nil || !endpoint.Enabled {
		return nil, core.Fail(http.StatusForbidden, "")
	}
	var batch core.BatchInput
	if c.Bind(&batch) != nil || batch.Validate() != nil {
		return nil, core.Fail(http.StatusUnprocessableEntity, "Некорректный пакет событий")
	}
	for _, event := range batch.Events {
		if strings.SplitN(event.EventType, ".", 2)[0] != integration.Channel {
			return nil, core.Fail(http.StatusForbidden, "Канал не разрешён этой интеграции")
		}
	}
	for _, event := range batch.Events {
		event.Details["source_integration"] = integration.ID
	}
	return core.Ingest(c, endpoint, &batch)
}
