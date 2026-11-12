// Package sso signs administrators in to the console through the university's identity provider: Keycloak or
// another OpenID Connect provider (ТЗ 2.1, AC-01). The console sends the browser to the provider (authorization code
// flow with PKCE), the provider asks for the password and the second factor, and the console admits the person when
// the ID token carries the configured value in the configured claim, for example the group "dlp-admins".
package sso

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"universitydlp/internal/core"
)

func init() {
	core.RegisterModule(core.Module{Name: "sso", Routes: register})
	core.SSOLogoutURL = logoutURL
}

const (
	settingsKey = "sso"
	logoutKey   = "sso_end_session" // the end_session_endpoint of the provider, learnt at the last sign-in
	stateCookie = "dlp_sso"
	statePath   = "/api/v1/auth/sso/"
	stateTTL    = 10 * time.Minute
	ssoPassword = "!sso" // what an SSO account keeps in the password column: no password hash ever matches it
)

// Settings of single sign-on. The client secret is kept encrypted.
type Settings struct {
	Enabled      bool   `json:"enabled"`
	Issuer       string `json:"issuer"` // https://sso.kaztbu.edu.kz/realms/kaztbu
	ClientID     string `json:"client_id"`
	Claim        string `json:"claim"` // groups, realm_access.roles, resource_access.<client>.roles
	Value        string `json:"value"` // the value the claim must hold: dlp-admins
	Label        string `json:"label"` // the text of the button on the sign-in page
	CAPEM        string `json:"ca_pem"`
	SealedSecret string `json:"sealed_secret,omitempty"`
}

func load(t *core.Tx) (*Settings, error) {
	raw, found, err := core.GetSetting(t, settingsKey)
	if err != nil || !found {
		return &Settings{Claim: "groups", Label: "Войти через Keycloak"}, err
	}
	var s Settings
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func (s *Settings) public() core.M {
	return core.M{"enabled": s.Enabled, "issuer": s.Issuer, "client_id": s.ClientID, "claim": s.Claim, "value": s.Value, "label": s.Label,
		"ca_pem": s.CAPEM, "has_secret": s.SealedSecret != ""}
}

func (s *Settings) secret() (string, error) {
	if s.SealedSecret == "" {
		return "", nil // a public client: PKCE alone
	}
	key, err := core.EvidenceKey()
	if err != nil {
		return "", err
	}
	plain, err := core.Decrypt(key, []byte(s.SealedSecret))
	if err != nil {
		return "", errors.New("the stored client secret cannot be decrypted (was the evidence key replaced?)")
	}
	return string(plain), nil
}

func register(app *core.App) {
	app.Route("GET /api/v1/auth/sso", core.Public, offer)
	app.Route("GET /api/v1/auth/sso/start", core.Public, start)
	app.Route("GET /api/v1/auth/sso/callback", core.Public, callback)
	app.Route("GET /api/v1/sso/settings", core.Permission("settings"), getSettings)
	app.Route("PUT /api/v1/sso/settings", core.Permission("settings"), putSettings)
	app.Route("POST /api/v1/sso/test", core.Permission("settings"), testProvider)
}

// offer tells the sign-in page whether to show the button.
func offer(c *core.Ctx) (any, error) {
	s, err := load(c.Tx)
	if err != nil {
		return nil, err
	}
	return core.M{"enabled": s.Enabled, "label": s.Label}, nil
}

func getSettings(c *core.Ctx) (any, error) {
	s, err := load(c.Tx)
	if err != nil {
		return nil, err
	}
	out := s.public()
	out["redirect_uri"] = base(c) + statePath + "callback"
	out["post_logout_redirect_uri"] = base(c) + "/"
	return out, nil
}

func putSettings(c *core.Ctx) (any, error) {
	var body struct {
		Settings
		Secret *string `json:"secret"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	current, err := load(c.Tx)
	if err != nil {
		return nil, err
	}
	s := body.Settings
	s.SealedSecret = current.SealedSecret
	s.Issuer, s.ClientID = strings.TrimRight(strings.TrimSpace(s.Issuer), "/"), strings.TrimSpace(s.ClientID)
	s.Claim, s.Value, s.Label = strings.TrimSpace(s.Claim), strings.TrimSpace(s.Value), strings.TrimSpace(s.Label)
	if s.Claim == "" {
		s.Claim = "groups"
	}
	if s.Label == "" {
		s.Label = "Войти через Keycloak"
	}
	var v core.Check
	u, perr := url.Parse(s.Issuer)
	local := perr == nil && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost")
	v.That(perr == nil && u.Host != "" && (u.Scheme == "https" || u.Scheme == "http" && local), "issuer",
		"Издатель — адрес https:// области Keycloak, например https://sso.kaztbu.edu.kz/realms/kaztbu")
	v.Len("issuer", s.Issuer, 0, 500)
	v.Len("client_id", s.ClientID, 1, 200)
	v.Len("claim", s.Claim, 1, 200)
	v.Len("value", s.Value, 1, 200)
	v.Len("label", s.Label, 1, 60)
	v.Len("ca_pem", s.CAPEM, 0, 20000)
	if body.Secret != nil {
		v.Len("secret", *body.Secret, 0, 500)
	}
	if err := v.Err(); err != nil {
		return nil, err
	}
	if body.Secret != nil && *body.Secret != "" {
		key, err := core.EvidenceKey()
		if err != nil {
			return nil, err
		}
		sealed, err := core.Encrypt(key, []byte(*body.Secret))
		if err != nil {
			return nil, err
		}
		s.SealedSecret = string(sealed)
	}
	if err := core.PutSetting(c.Tx, settingsKey, s); err != nil {
		return nil, err
	}
	audit := s.public()
	delete(audit, "ca_pem")
	audit["secret_changed"] = body.Secret != nil && *body.Secret != ""
	if err := c.Audit(c.User.Username, "sso.settings_updated", "", audit); err != nil {
		return nil, err
	}
	forget(s.Issuer)
	return s.public(), nil
}

// outsideTx runs work with the request's transaction committed: the database never waits for the provider.
func outsideTx(c *core.Ctx, work func()) error {
	if err := c.Tx.Commit(); err != nil {
		return err
	}
	work()
	tx, err := c.App.DB.Begin()
	if err != nil {
		return err
	}
	c.Tx = tx
	return nil
}

func testProvider(c *core.Ctx) (any, error) {
	s, err := load(c.Tx)
	if err != nil {
		return nil, err
	}
	if s.Issuer == "" {
		return nil, core.Fail(http.StatusConflict, "Сначала сохраните настройки единого входа")
	}
	out := core.M{"ok": false}
	err = outsideTx(c, func() {
		ctx, cancel := context.WithTimeout(c.R.Context(), 20*time.Second)
		defer cancel()
		forget(s.Issuer)
		p, err := provider(ctx, s)
		if err != nil {
			out["error"] = "Нет связи с поставщиком: " + core.Truncate(err.Error(), 300)
			return
		}
		var meta struct {
			Authorization string `json:"authorization_endpoint"`
			EndSession    string `json:"end_session_endpoint"`
		}
		_ = p.Claims(&meta)
		out["ok"], out["authorization_endpoint"], out["end_session_endpoint"] = true, meta.Authorization, meta.EndSession
	})
	if err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "sso.tested", "", core.M{"ok": out["ok"]}); err != nil {
		return nil, err
	}
	return out, nil
}

// ---- the provider ----

type cached struct {
	provider *oidc.Provider
	client   *http.Client
	at       time.Time
}

var (
	providersMu sync.Mutex
	providers   = map[string]cached{}
)

func forget(issuer string) {
	providersMu.Lock()
	delete(providers, issuer)
	providersMu.Unlock()
}

func httpClient(s *Settings) (*http.Client, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if strings.TrimSpace(s.CAPEM) != "" && !pool.AppendCertsFromPEM([]byte(s.CAPEM)) {
		return nil, errors.New("the CA certificate is not PEM")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	return &http.Client{Transport: transport, Timeout: 15 * time.Second}, nil
}

// provider reads the discovery document of the issuer, kept for an hour; the keys that sign the tokens are fetched
// and refreshed by the provider itself.
func provider(ctx context.Context, s *Settings) (*oidc.Provider, error) {
	providersMu.Lock()
	known, ok := providers[s.Issuer]
	providersMu.Unlock()
	if ok && time.Since(known.at) < time.Hour {
		return known.provider, nil
	}
	client, err := httpClient(s)
	if err != nil {
		return nil, err
	}
	// The provider keeps this client for its key set, which outlives the request.
	p, err := oidc.NewProvider(oidc.ClientContext(ctx, client), s.Issuer)
	if err != nil {
		return nil, err
	}
	providersMu.Lock()
	providers[s.Issuer] = cached{provider: p, client: client, at: time.Now()}
	providersMu.Unlock()
	return p, nil
}

func clientOf(issuer string) *http.Client {
	providersMu.Lock()
	defer providersMu.Unlock()
	return providers[issuer].client
}

// base is the address of the console as the browser sees it.
func base(c *core.Ctx) string {
	if public := strings.TrimRight(strings.TrimSpace(os.Getenv("DLP_PUBLIC_URL")), "/"); public != "" {
		return public
	}
	scheme := "http"
	if c.R.TLS != nil || c.App.Cfg.TrustProxy && strings.EqualFold(c.R.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + c.R.Host
}

func oauthConfig(c *core.Ctx, s *Settings, p *oidc.Provider, secret string) *oauth2.Config {
	return &oauth2.Config{ClientID: s.ClientID, ClientSecret: secret, Endpoint: p.Endpoint(), RedirectURL: base(c) + statePath + "callback",
		Scopes: []string{oidc.ScopeOpenID, "profile", "email"}}
}

// ---- the flow ----

// flow is what the browser carries, encrypted, between the start and the callback.
type flow struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Expires  int64  `json:"e"`
}

func redirect(to string) *core.Response {
	return &core.Response{Status: http.StatusFound, ContentType: "text/plain; charset=utf-8", Raw: []byte{}, Headers: map[string]string{"Location": to, "Cache-Control": "no-store"}}
}

func clearFlow(c *core.Ctx) {
	http.SetCookie(c.W, &http.Cookie{Name: stateCookie, Value: "", Path: statePath, HttpOnly: true, Secure: c.App.Cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode, MaxAge: -1})
}

// failed sends the browser back to the sign-in page with a reason the page explains.
func failed(c *core.Ctx, reason string) *core.Response {
	clearFlow(c)
	return redirect("/?sso_error=" + url.QueryEscape(reason))
}

func start(c *core.Ctx) (any, error) {
	s, err := load(c.Tx)
	if err != nil {
		return nil, err
	}
	if !s.Enabled {
		return failed(c, "off"), nil
	}
	var p *oidc.Provider
	var askErr error
	if err := outsideTx(c, func() {
		ctx, cancel := context.WithTimeout(c.R.Context(), 20*time.Second)
		defer cancel()
		p, askErr = provider(ctx, s)
	}); err != nil {
		return nil, err
	}
	if askErr != nil {
		c.App.Log.Warn("identity provider unavailable", "error", askErr.Error())
		if err := c.Audit("system", "auth.sso_unavailable", "", core.M{"error": core.Truncate(askErr.Error(), 300)}); err != nil {
			return nil, err
		}
		return failed(c, "unavailable"), nil
	}
	f := flow{State: core.Token(24), Nonce: core.Token(24), Verifier: oauth2.GenerateVerifier(), Expires: time.Now().Add(stateTTL).Unix()}
	key, err := core.EvidenceKey()
	if err != nil {
		return nil, err
	}
	sealed, err := core.Encrypt(key, []byte(core.ToJSON(f)))
	if err != nil {
		return nil, err
	}
	// Lax, not Strict: the browser comes back to the callback from the provider's site.
	http.SetCookie(c.W, &http.Cookie{Name: stateCookie, Value: string(sealed), Path: statePath, HttpOnly: true, Secure: c.App.Cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode, MaxAge: int(stateTTL.Seconds())})
	config := oauthConfig(c, s, p, "")
	return redirect(config.AuthCodeURL(f.State, oidc.Nonce(f.Nonce), oauth2.S256ChallengeOption(f.Verifier))), nil
}

// identity is what the ID token says about the person.
type identity struct {
	Subject  string
	Username string
	Name     string
	Admitted bool
}

func callback(c *core.Ctx) (any, error) {
	query := c.R.URL.Query()
	if problem := query.Get("error"); problem != "" {
		// The person cancelled, or the provider refused the client: nothing to record but the reason.
		if err := c.Audit("system", "auth.sso_refused", "", core.M{"error": core.Truncate(problem, 100), "description": core.Truncate(query.Get("error_description"), 300)}); err != nil {
			return nil, err
		}
		return failed(c, "refused"), nil
	}
	cookie, err := c.R.Cookie(stateCookie)
	if err != nil {
		return failed(c, "expired"), nil
	}
	key, err := core.EvidenceKey()
	if err != nil {
		return nil, err
	}
	var f flow
	plain, err := core.Decrypt(key, []byte(cookie.Value))
	if err != nil || json.Unmarshal(plain, &f) != nil || time.Now().Unix() > f.Expires || f.State == "" ||
		subtle.ConstantTimeCompare([]byte(f.State), []byte(query.Get("state"))) != 1 {
		return failed(c, "expired"), nil
	}
	s, err := load(c.Tx)
	if err != nil {
		return nil, err
	}
	if !s.Enabled {
		return failed(c, "off"), nil
	}
	secret, err := s.secret()
	if err != nil {
		return nil, err
	}
	var who *identity
	var askErr error
	var endSession, idToken string
	if err := outsideTx(c, func() {
		ctx, cancel := context.WithTimeout(c.R.Context(), 30*time.Second)
		defer cancel()
		who, endSession, idToken, askErr = exchange(ctx, c, s, secret, f, query.Get("code"))
	}); err != nil {
		return nil, err
	}
	clearFlow(c)
	if askErr != nil {
		c.App.Log.Warn("single sign-on failed", "error", askErr.Error())
		if err := c.Audit("system", "auth.sso_failed", "", core.M{"error": core.Truncate(askErr.Error(), 300)}); err != nil {
			return nil, err
		}
		return failed(c, "failed"), nil
	}
	if endSession != "" {
		if err := core.PutSetting(c.Tx, logoutKey, endSession); err != nil {
			return nil, err
		}
	}
	if !who.Admitted {
		if err := c.Audit(who.Username, "auth.failed", "", core.M{"method": "sso", "reason": "not in the group of administrators"}); err != nil {
			return nil, err
		}
		return failed(c, "not_admin"), nil
	}
	external := s.Issuer + "#" + who.Subject
	user, err := core.Get[core.User](c.Tx, "SELECT * FROM users WHERE source='sso' AND external_dn=?"+c.Tx.ForUpdate(), external)
	if err != nil {
		return nil, err
	}
	if user == nil {
		taken, err := core.Get[core.User](c.Tx, "SELECT * FROM users WHERE username=?", who.Username)
		if err != nil {
			return nil, err
		}
		if taken != nil {
			// A local or directory account of that login: single sign-on never takes it over.
			if err := c.Audit(who.Username, "auth.sso_conflict", taken.ID, core.M{"source": taken.SourceName()}); err != nil {
				return nil, err
			}
			return failed(c, "conflict"), nil
		}
		user = &core.User{ID: core.UID(), Username: who.Username, Name: who.Name, Password: ssoPassword, Role: core.AdminRole, Enabled: true,
			Source: "sso", ExternalDN: external}
		if err := core.Insert(c.Tx, "users", user); err != nil {
			return nil, err
		}
		if _, err := core.SetRoles(c.Tx, user, nil); err != nil {
			return nil, err
		}
		if err := c.Audit("system", "auth.sso_user_created", user.ID, core.M{"username": user.Username, "subject": who.Subject, "issuer": s.Issuer}); err != nil {
			return nil, err
		}
	} else if who.Name != "" && who.Name != user.Name {
		user.Name = who.Name
		if _, err := c.Tx.Exec("UPDATE users SET name=? WHERE id=?", user.Name, user.ID); err != nil {
			return nil, err
		}
	}
	if !user.Enabled {
		if err := c.Audit(user.Username, "auth.failed", "", core.M{"method": "sso", "reason": "the account is switched off"}); err != nil {
			return nil, err
		}
		return failed(c, "disabled"), nil
	}
	if err := core.StartSession(c, user, "sso", idToken); err != nil {
		return nil, err
	}
	return redirect("/"), nil
}

// exchange trades the code for tokens and checks the ID token: signature, issuer, audience, expiry and nonce.
func exchange(ctx context.Context, c *core.Ctx, s *Settings, secret string, f flow, code string) (*identity, string, string, error) {
	if code == "" {
		return nil, "", "", errors.New("the provider returned no code")
	}
	p, err := provider(ctx, s)
	if err != nil {
		return nil, "", "", err
	}
	if client := clientOf(s.Issuer); client != nil {
		ctx = oidc.ClientContext(ctx, client)
	}
	token, err := oauthConfig(c, s, p, secret).Exchange(ctx, code, oauth2.VerifierOption(f.Verifier))
	if err != nil {
		return nil, "", "", err
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok || raw == "" {
		return nil, "", "", errors.New("the provider returned no ID token")
	}
	idToken, err := p.Verifier(&oidc.Config{ClientID: s.ClientID}).Verify(ctx, raw)
	if err != nil {
		return nil, "", "", err
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(f.Nonce)) != 1 {
		return nil, "", "", errors.New("the nonce of the ID token does not match")
	}
	var claims map[string]any
	if err := idToken.Claims(&claims); err != nil {
		return nil, "", "", err
	}
	who := &identity{Subject: idToken.Subject, Admitted: holds(claims, s.Claim, s.Value)}
	who.Username = strings.ToLower(strings.TrimSpace(text(claims["preferred_username"])))
	if who.Username == "" {
		who.Username = strings.ToLower(strings.TrimSpace(text(claims["email"])))
	}
	if who.Username == "" || len(who.Username) > 100 || who.Subject == "" {
		return nil, "", "", errors.New("the ID token names no user (preferred_username)")
	}
	who.Name = strings.TrimSpace(text(claims["name"]))
	if who.Name == "" {
		who.Name = who.Username
	}
	var meta struct {
		EndSession string `json:"end_session_endpoint"`
	}
	_ = p.Claims(&meta)
	return who, meta.EndSession, raw, nil
}

func text(v any) string {
	s, _ := v.(string)
	return s
}

// holds tells whether the claim at a dotted path ("groups", "realm_access.roles") is the value or a list holding it.
// A group is matched with or without the leading slash Keycloak puts before full group paths.
func holds(claims map[string]any, path, want string) bool {
	var node any = claims
	for _, part := range strings.Split(path, ".") {
		m, ok := node.(map[string]any)
		if !ok {
			return false
		}
		node = m[part]
	}
	match := func(v any) bool {
		got, ok := v.(string)
		return ok && got != "" && (got == want || strings.TrimPrefix(got, "/") == strings.TrimPrefix(want, "/"))
	}
	switch value := node.(type) {
	case []any:
		for _, item := range value {
			if match(item) {
				return true
			}
		}
	case string:
		return match(value)
	}
	return false
}

// logoutURL is where the browser goes after leaving the console, so that the provider's session ends too. With the ID
// token as a hint the provider ends it without asking the person again.
func logoutURL(c *core.Ctx, idToken string) string {
	s, err := load(c.Tx)
	if err != nil || !s.Enabled {
		return ""
	}
	raw, found, err := core.GetSetting(c.Tx, logoutKey)
	if err != nil || !found {
		return ""
	}
	var endpoint string
	if json.Unmarshal(raw, &endpoint) != nil || endpoint == "" {
		return ""
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return ""
	}
	q := u.Query()
	q.Set("client_id", s.ClientID)
	q.Set("post_logout_redirect_uri", base(c)+"/")
	if idToken != "" {
		q.Set("id_token_hint", idToken)
	}
	u.RawQuery = q.Encode()
	return u.String()
}
