package console

import (
	"net/http"
	"strings"
	"time"

	"universitydlp/internal/core"
)

// IG-03: the tokens of external systems, made and revoked in «Пользователи и роли → Внешние системы».

func apiTokenJSON(token *core.APIToken) core.M {
	return core.M{"id": token.ID, "name": token.Name, "permissions": token.Permissions.Strings(), "created_by": token.CreatedBy,
		"created_at": token.CreatedAt, "expires_at": token.ExpiresAt, "last_used_at": token.LastUsedAt, "enabled": token.Enabled}
}

func listAPITokens(c *core.Ctx) (any, error) {
	tokens, err := core.Select[core.APIToken](c.Tx, "SELECT * FROM api_tokens ORDER BY created_at DESC")
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for i := range tokens {
		out = append(out, apiTokenJSON(&tokens[i]))
	}
	return core.M{"items": out, "permissions": core.APITokenPermissions}, nil
}

func createAPIToken(c *core.Ctx) (any, error) {
	if err := core.RequireConfirmation(c); err != nil {
		return nil, err
	}
	var body struct {
		Name        string   `json:"name"`
		Permissions []string `json:"permissions"`
		ValidDays   int      `json:"valid_days"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Len("name", strings.TrimSpace(body.Name), 3, 200)
	v.Range("valid_days", body.ValidDays, 0, 3650)
	v.That(len(body.Permissions) > 0, "permissions", "Выберите хотя бы одно право")
	if err := v.Err(); err != nil {
		return nil, err
	}
	granted := map[string]bool{}
	for _, permission := range body.Permissions {
		known := false
		for _, allowed := range core.APITokenPermissions {
			known = known || allowed == permission
		}
		if !known {
			return nil, core.Invalid("permissions", "Токену API нельзя дать право «"+permission+"»: только чтение и работу с инцидентами")
		}
		granted[permission] = true
	}
	secret := core.APITokenPrefix + core.Token(32)
	token := core.APIToken{ID: core.UID(), Name: strings.TrimSpace(body.Name), TokenHash: core.Digest(secret), Permissions: core.ToJSON(core.Keys(granted)),
		CreatedBy: c.User.Username, CreatedAt: core.Now(), Enabled: true}
	if body.ValidDays > 0 {
		token.ExpiresAt = core.Stamp(time.Now().AddDate(0, 0, body.ValidDays))
	}
	if err := core.Insert(c.Tx, "api_tokens", &token); err != nil {
		if core.IsUnique(err) {
			return nil, core.Fail(http.StatusConflict, "Повторите создание токена")
		}
		return nil, err
	}
	if err := c.Audit(c.User.Username, "api_token.created", token.ID, core.M{"name": token.Name, "permissions": core.Keys(granted), "expires_at": token.ExpiresAt}); err != nil {
		return nil, err
	}
	out := apiTokenJSON(&token)
	out["token"] = secret // shown once
	return core.Created(out), nil
}

func revokeAPIToken(c *core.Ctx) (any, error) {
	token, err := core.Get[core.APIToken](c.Tx, "SELECT * FROM api_tokens WHERE id=?", c.Param("token_id"))
	if err != nil {
		return nil, err
	}
	if token == nil {
		return nil, core.NotFound()
	}
	if _, err := c.Tx.Exec("UPDATE api_tokens SET enabled=? WHERE id=?", false, token.ID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "api_token.revoked", token.ID, core.M{"name": token.Name}); err != nil {
		return nil, err
	}
	token.Enabled = false
	return apiTokenJSON(token), nil
}
