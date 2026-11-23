package core

import (
	"net/http"
	"strings"
	"time"
)

// API tokens for external systems (ТЗ, IG-03): a service desk, a SIEM that pulls, a reporting system reach the same
// REST API as the console with a token of their own instead of a person's session. A token holds only the rights it
// was given; what it does is written to the audit log on behalf of «api:<name>»; it can be revoked at once and may
// have an end. The token itself is shown once and kept only as its digest.

// APITokenPrefix starts every API token, so that it is told from the token of an agent.
const APITokenPrefix = "dlpapi_"

// APITokenPermissions are the rights a token may be given: reading and the work of an investigator, not the
// administration of the system (users, settings, policies, publication, integrations).
var APITokenPermissions = []string{"read", "reports", "export", "audit", "investigate", "devices"}

// APIToken is a token of an external system.
type APIToken struct {
	ID          string `db:"id"`
	Name        string `db:"name"`
	TokenHash   string `db:"token_hash"`
	Permissions JSON   `db:"permissions"`
	CreatedBy   string `db:"created_by"`
	CreatedAt   string `db:"created_at"`
	ExpiresAt   string `db:"expires_at"`
	LastUsedAt  string `db:"last_used_at"`
	Enabled     bool   `db:"enabled"`
}

// apiTokenOf reads the bearer API token of a request; nil when the request carries none.
func apiTokenOf(c *Ctx) (*APIToken, error) {
	header := c.R.Header.Get("Authorization")
	secret, found := strings.CutPrefix(header, "Bearer ")
	if !found || !strings.HasPrefix(secret, APITokenPrefix) {
		return nil, nil
	}
	token, err := Get[APIToken](c.Tx, "SELECT * FROM api_tokens WHERE token_hash=?", Digest(strings.TrimSpace(secret)))
	if err != nil {
		return nil, err
	}
	if token == nil || !token.Enabled {
		return nil, Fail(http.StatusUnauthorized, "Токен API недействителен или отозван")
	}
	if token.ExpiresAt != "" && token.ExpiresAt < Now() {
		return nil, Fail(http.StatusUnauthorized, "Срок действия токена API истёк")
	}
	// The time of use is kept to the minute: a busy system does not write a row for every request.
	if token.LastUsedAt == "" || token.LastUsedAt < Stamp(time.Now().Add(-time.Minute)) {
		if _, err := c.Tx.Exec("UPDATE api_tokens SET last_used_at=? WHERE id=?", Now(), token.ID); err != nil {
			return nil, err
		}
	}
	return token, nil
}

// apiUser stands for the token in the handlers: the audit records name «api:<name>». The handlers keep that name where
// they keep a login (who asked for a medium, who trusted it, who issued an enrollment token), in columns as wide as a
// login (users.username, 100 characters), so it is cut to that width: the name of a token may be 200 long. The ID is
// no account: a handler that keeps something per account (Source "api") must not store it.
func apiUser(token *APIToken) *User {
	return &User{ID: "api:" + token.ID, Username: "api:" + Truncate(token.Name, loginWidth-len("api:")), Name: token.Name, Role: "api",
		Enabled: true, Source: "api", APIPermissions: token.Permissions.Strings()}
}

// loginWidth is the width of the columns that keep a login (users.username VARCHAR(100)).
const loginWidth = 100

// authorizeToken checks that the token holds the permission of the route.
func authorizeToken(token *APIToken, permission string) error {
	for _, granted := range token.Permissions.Strings() {
		if granted == permission {
			return nil
		}
	}
	return Fail(http.StatusForbidden, "У токена API нет права «"+permission+"»")
}
