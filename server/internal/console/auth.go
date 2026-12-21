// Package console serves the everyday work of the web console and the agent protocol:
// sign-in, accounts, the device registry, policies, event intake, incidents and the overview.
package console

import (
	"net/http"
	"regexp"
	"strings"
	"time"

	"universitydlp/internal/core"
)

// Register adds the routes of this module.
func Register(app *core.App) {
	app.Route("POST /api/v1/auth/login", core.Public, login)
	app.Route("GET /api/v1/auth/confirm", core.Session, confirmation)
	app.Route("POST /api/v1/auth/confirm", core.Session, confirm)
	app.Route("GET /api/v1/auth/me", core.Session, me)
	app.Route("POST /api/v1/auth/logout", core.Session, logout)
	app.Route("POST /api/v1/auth/mfa/setup", core.Session, mfaSetup)
	app.Route("POST /api/v1/auth/mfa/confirm", core.Session, mfaConfirm)
	app.Route("GET /api/v1/users", core.Permission("users"), listUsers)
	app.Route("POST /api/v1/users", core.Permission("users"), addUser)
	app.Route("PATCH /api/v1/users/{user_id}", core.Permission("users"), enableUser)

	app.Route("POST /api/v1/enrollment-tokens", core.Permission("devices"), enrollmentToken)
	app.Route("GET /api/v1/enrollment-tokens", core.Permission("devices"), enrollmentTokens)
	app.Route("POST /api/v1/enrollment-tokens/{token_id}/revoke", core.Permission("devices"), revokeEnrollmentToken)
	app.Route("POST /api/v1/agents/enroll", core.Public, enroll)
	app.Route("GET /api/v1/endpoints", core.Permission("read"), listEndpoints)
	app.Route("GET /api/v1/endpoints/{endpoint_id}", core.Permission("read"), endpointDetail)
	app.Route("PATCH /api/v1/endpoints/{endpoint_id}", core.Permission("devices"), enableEndpoint)
	app.Route("POST /api/v1/agents/heartbeat", core.Agent, heartbeat)
	app.Route("GET /api/v1/agents/policy", core.Agent, agentPolicy)
	app.Route("POST /api/v1/agents/events:batch", core.Agent, ingest)
	app.Route("POST /api/v1/agents/update-status", core.Agent, updateStatus)
	registerCertificates(app)
	registerProtection(app)

	app.Route("GET /api/v1/policies", core.Permission("read"), listPolicies)
	app.Route("POST /api/v1/policies", core.Permission("policies"), createPolicy)
	app.Route("PUT /api/v1/policies/{policy_id}", core.Permission("policies"), editPolicy)
	app.Route("POST /api/v1/policies/{policy_id}/status", core.Permission("publish"), policyStatus)
	app.Route("GET /api/v1/policies/{policy_id}/versions", core.Permission("read"), policyVersions)
	app.Route("POST /api/v1/policies/{policy_id}/rollback/{version}", core.Permission("policies"), rollbackPolicy)
	app.Route("POST /api/v1/policies/test", core.Permission("policies"), testPolicy)
	app.Route("POST /api/v1/policies/check", core.Permission("policies"), checkPolicy)
	app.Route("GET /api/v1/api-tokens", core.Permission("integrations"), listAPITokens)
	app.Route("POST /api/v1/api-tokens", core.Permission("integrations"), createAPIToken)
	app.Route("DELETE /api/v1/api-tokens/{token_id}", core.Permission("integrations"), revokeAPIToken)
	app.Route("GET /api/v1/openapi.json", core.Public, func(c *core.Ctx) (any, error) { return c.App.OpenAPI(), nil })
	app.Route("GET /api/v1/site-categories", core.Permission("read"), func(c *core.Ctx) (any, error) { return core.SiteCategories, nil })
	app.Route("GET /api/v1/browser-extension/update.xml", core.Public, extensionManifest)
	app.Route("GET /api/v1/browser-extension/university-dlp.crx", core.Public, extensionPackage)
	app.Route("GET /api/v1/browser-extension", core.Permission("read"), extensionStatus)
	app.Route("POST /api/v1/policies/corpus-test", core.Permission("policies"), corpusTest)
	app.Route("GET /api/v1/policy-templates", core.Permission("read"), policyTemplates)
	app.Route("POST /api/v1/policy-templates/apply", core.Permission("publish"), applyPolicyTemplates)

	app.Route("GET /api/v1/events", core.Permission("read"), listEvents)
	app.Route("GET /api/v1/file-history", core.Permission("read"), fileHistory)
	app.Route("GET /api/v1/incidents", core.Permission("read"), listIncidents)
	app.Route("GET /api/v1/incidents/{incident_id}", core.Permission("read"), incidentDetail)
	app.Route("POST /api/v1/incidents/{incident_id}/actions", core.Permission("investigate"), incidentAction)
	app.Route("POST /api/v1/incidents/{incident_id}/exception", core.Permission("policies"), incidentException)
	app.Route("GET /api/v1/audit-log", core.Permission("audit"), auditLog)
	app.Route("GET /api/v1/reports/audit.pdf", core.Permission("audit"), auditJournal)
	app.Route("GET /api/v1/reports/summary", core.Permission("reports"), summary)
	app.Route("GET /api/v1/reports/events.csv", core.Permission("export"), exportEvents("csv"))
	app.Route("GET /api/v1/reports/events.pdf", core.Permission("export"), exportEvents("pdf"))
	app.Route("GET /api/v1/health", core.Public, health)
	app.Route("POST /api/v1/inspection", core.Permission("policies"), inspectDocument)
	app.Route("GET /api/v1/metrics", core.Permission("audit"), metrics)

	if app.Cfg.TestHooks {
		registerHooks(app)
	}
}

// A hash nobody knows the password of: checking it for an unknown login takes as long as for a known one.
var dummyHash = core.HashPassword(core.Token(24))

func mfaSecret(user *core.User) (string, error) {
	key, err := core.MFAKey()
	if err != nil {
		return "", err
	}
	secret, err := core.Decrypt(key, []byte(user.MFASecret))
	return string(secret), err
}

// confirmation tells the console whether a sensitive action needs the password first (OWASP ASVS 3.7.1).
func confirmation(c *core.Ctx) (any, error) {
	ok, until, err := core.Confirmed(c)
	if err != nil {
		return nil, err
	}
	return core.M{"confirmed": ok, "until": until, "window_seconds": core.ConfirmWindow}, nil
}

// confirm takes the password again in a running session. Wrong passwords count with those of sign-ins: the fifth in a
// row locks the account for 15 minutes and ends this session.
func confirm(c *core.Ctx) (any, error) {
	var body struct {
		Password string `json:"password"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Len("password", body.Password, 1, 200)
	if err := v.Err(); err != nil {
		return nil, err
	}
	user := c.User
	if user.FromDirectory() || user.FromSSO() {
		return core.M{"confirmed": true}, nil
	}
	cookie, err := c.R.Cookie(core.SessionCookie)
	if err != nil {
		return nil, core.Fail(http.StatusUnauthorized, "Сессия завершена. Войдите снова.")
	}
	epoch := time.Now().Unix()
	if !core.VerifyPassword(body.Password, user.Password) {
		return nil, core.WrongPassword(c, "", core.Fail(http.StatusBadRequest, "Неверный пароль"))
	}
	if _, err := c.Tx.Exec("UPDATE users SET failures=0 WHERE id=?", user.ID); err != nil {
		return nil, err
	}
	if _, err := c.Tx.Exec("UPDATE sessions SET confirmed=? WHERE token_hash=?", epoch, core.Digest(cookie.Value)); err != nil {
		return nil, err
	}
	if err := c.Audit(user.Username, "auth.confirmed", "", nil); err != nil {
		return nil, err
	}
	return core.M{"confirmed": true, "until": epoch + core.ConfirmWindow}, nil
}

func login(c *core.Ctx) (any, error) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		OTP      string `json:"otp"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Len("username", body.Username, 0, 100)
	v.Len("password", body.Password, 0, 200)
	v.Len("otp", body.OTP, 0, 64)
	if err := v.Err(); err != nil {
		return nil, err
	}
	user, err := core.Get[core.User](c.Tx, "SELECT * FROM users WHERE username=?"+c.Tx.ForUpdate(), body.Username)
	if err != nil {
		return nil, err
	}
	if user == nil && core.DirectoryLogin(body.Username) != body.Username {
		// "KAZUTB\a.ivanov" or "a.ivanov@…": the account of the directory, once it has signed in before.
		if user, err = core.Get[core.User](c.Tx, "SELECT * FROM users WHERE username=? AND source='directory'"+c.Tx.ForUpdate(),
			core.DirectoryLogin(body.Username)); err != nil {
			return nil, err
		}
	}
	epoch := time.Now().Unix()
	if user != nil && user.LockedUntil > epoch {
		return nil, core.Fail(http.StatusTooManyRequests, "Вход временно заблокирован на 15 минут")
	}
	var passwordOK bool
	if user, passwordOK, err = directorySignIn(c, user, body.Username, body.Password); err != nil {
		return nil, err
	}
	if user == nil || !user.FromDirectory() {
		stored := dummyHash
		if user != nil {
			stored = user.Password
		}
		passwordOK = core.VerifyPassword(body.Password, stored)
	}
	if user != nil && user.Enabled && passwordOK && user.MFAEnabled && strings.TrimSpace(body.OTP) == "" {
		// First step of a two-step sign-in: the password is right, now the console asks for the code.
		// Not a failed attempt; the form shows the code field only for accounts that need it.
		return nil, &core.Error{Status: http.StatusUnauthorized, Detail: "Введите код двухфакторной аутентификации", Extra: core.M{"mfa_required": true}}
	}
	codeOK, step := true, int64(0) // step: the 30-second step of the one-time code accepted
	if user != nil && user.MFAEnabled {
		secret, err := mfaSecret(user)
		if err != nil {
			return nil, err
		}
		// A code works once: its step must come after that of the last code accepted.
		if matched := core.VerifyTOTP(secret, body.OTP); matched > user.LastTOTP {
			step = matched
		}
		codeOK = step > 0
		if !codeOK {
			security, err := core.Get[core.UserSecurity](c.Tx, "SELECT * FROM user_security WHERE user_id=?", user.ID)
			if err != nil {
				return nil, err
			}
			hash := core.Digest(strings.TrimSpace(strings.ReplaceAll(body.OTP, "-", "")))
			if security != nil {
				remaining := []string{}
				for _, known := range security.RecoveryHashes.Strings() {
					if known == hash {
						codeOK = true
					} else {
						remaining = append(remaining, known)
					}
				}
				if codeOK {
					// A recovery code works once.
					if _, err := c.Tx.Exec("UPDATE user_security SET recovery_hashes=? WHERE user_id=?", core.ToJSON(remaining), user.ID); err != nil {
						return nil, err
					}
					if err := c.Audit(user.Username, "auth.recovery_used", "", nil); err != nil {
						return nil, err
					}
				}
			}
		}
	}
	if user == nil || !user.Enabled || !passwordOK || !codeOK {
		if user != nil {
			user.Failures++
			if user.Failures >= 5 {
				user.LockedUntil, user.Failures = epoch+900, 0
			}
			if _, err := c.Tx.Exec("UPDATE users SET failures=?, locked_until=? WHERE id=?", user.Failures, user.LockedUntil, user.ID); err != nil {
				return nil, err
			}
		}
		if err := c.Audit(body.Username, "auth.failed", "", nil); err != nil {
			return nil, err
		}
		if err := c.Commit(); err != nil {
			return nil, err
		}
		return nil, core.Fail(http.StatusUnauthorized, "Неверные данные входа или код MFA")
	}
	user.Failures = 0
	if step > 0 {
		user.LastTOTP = step
	}
	if _, err := c.Tx.Exec("UPDATE users SET failures=0, last_totp=? WHERE id=?", user.LastTOTP, user.ID); err != nil {
		return nil, err
	}
	how := "password"
	if user.FromDirectory() {
		how = "directory"
	}
	if err := core.StartSession(c, user, how, ""); err != nil {
		return nil, err
	}
	return core.UserJSON(c, user)
}

func me(c *core.Ctx) (any, error) { return core.UserJSON(c, c.User) }

func logout(c *core.Ctx) (any, error) {
	if err := core.RunSignOut(c); err != nil {
		return nil, err
	}
	idToken := ""
	if cookie, err := c.R.Cookie(core.SessionCookie); err == nil {
		if session, err := core.Get[core.LoginSession](c.Tx, "SELECT * FROM sessions WHERE token_hash=?", core.Digest(cookie.Value)); err != nil {
			return nil, err
		} else if session != nil {
			idToken = session.IDToken
		}
		if _, err := c.Tx.Exec("DELETE FROM sessions WHERE token_hash=?", core.Digest(cookie.Value)); err != nil {
			return nil, err
		}
	}
	if err := c.Audit(c.User.Username, "auth.logout", "", nil); err != nil {
		return nil, err
	}
	c.ClearSessionCookie()
	out := core.M{"ok": true}
	if c.User.FromSSO() && core.SSOLogoutURL != nil {
		// The session at the identity provider ends too, or the next "Sign in with Keycloak" would not ask anyone.
		if to := core.SSOLogoutURL(c, idToken); to != "" {
			out["sso_logout_url"] = to
		}
	}
	return out, nil
}

// mfaSetup starts binding an authenticator to the account. It needs the password entered within the last minutes:
// a sign-in counts, so the setup an account must do right after its first sign-in is not asked again.
func mfaSetup(c *core.Ctx) (any, error) {
	if err := core.RequireConfirmation(c); err != nil {
		return nil, err
	}
	if !c.App.MFAAvailable() {
		return nil, core.Fail(http.StatusConflict, "Двухфакторная аутентификация выключена на этом сервере")
	}
	if c.User.MFAEnabled {
		return nil, core.Fail(http.StatusConflict, "MFA уже настроена")
	}
	key, err := core.MFAKey()
	if err != nil {
		return nil, err
	}
	secret := core.NewTOTPSecret()
	encrypted, err := core.Encrypt(key, []byte(secret))
	if err != nil {
		return nil, err
	}
	if _, err := c.Tx.Exec("UPDATE users SET mfa_secret=? WHERE id=?", string(encrypted), c.User.ID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "auth.mfa_setup", "", nil); err != nil {
		return nil, err
	}
	return core.M{"secret": secret, "uri": core.TOTPURI(secret, c.User.Username, "University DLP")}, nil
}

func mfaConfirm(c *core.Ctx) (any, error) {
	var body struct {
		OTP string `json:"otp"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Len("otp", body.OTP, 0, 10)
	if err := v.Err(); err != nil {
		return nil, err
	}
	if !c.App.MFAAvailable() {
		return nil, core.Fail(http.StatusConflict, "Двухфакторная аутентификация выключена на этом сервере")
	}
	// The step of the code is kept as the last one used: the same code does not open the next sign-in.
	step := int64(0)
	if !c.User.MFAEnabled && c.User.MFASecret != "" {
		secret, err := mfaSecret(c.User)
		if err != nil {
			return nil, err
		}
		if matched := core.VerifyTOTP(secret, body.OTP); matched > c.User.LastTOTP {
			step = matched
		}
	}
	if step == 0 {
		return nil, core.Fail(http.StatusBadRequest, "Код не принят")
	}
	if _, err := c.Tx.Exec("UPDATE users SET mfa_enabled=?, last_totp=? WHERE id=?", true, step, c.User.ID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "auth.mfa_enabled", "", nil); err != nil {
		return nil, err
	}
	return core.M{"ok": true}, nil
}

func listUsers(c *core.Ctx) (any, error) {
	users, err := core.Select[core.User](c.Tx, "SELECT * FROM users")
	if err != nil {
		return nil, err
	}
	out := make([]core.M, 0, len(users))
	for i := range users {
		item, err := core.UserJSON(c, &users[i])
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, nil
}

var loginShape = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

func addUser(c *core.Ctx) (any, error) {
	if err := core.RequireConfirmation(c); err != nil {
		return nil, err
	}
	var body struct {
		Username   string   `json:"username"`
		Name       string   `json:"name"`
		Password   string   `json:"password"`
		Role       string   `json:"role"`
		Department string   `json:"department"`
		ExtraRoles []string `json:"extra_roles"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Len("username", body.Username, 3, 100)
	v.Pattern("username", body.Username, loginShape)
	v.Len("name", body.Name, 2, 200)
	v.Len("password", body.Password, 12, 200)
	v.Password("password", body.Password, body.Username)
	v.That(core.IsRole(body.Role), "role", "Неизвестная роль")
	v.Len("department", body.Department, 0, 200)
	v.Max("extra_roles", len(body.ExtraRoles), 5)
	for _, role := range body.ExtraRoles {
		v.That(core.IsRole(role), "extra_roles", "Неизвестная роль")
	}
	if err := v.Err(); err != nil {
		return nil, err
	}
	for _, reserved := range core.ServiceActors {
		if strings.ToLower(body.Username) == reserved {
			return nil, core.Fail(http.StatusUnprocessableEntity, "Это имя занято служебными записями журнала аудита")
		}
	}
	taken, err := core.Scalar[string](c.Tx, "SELECT id FROM users WHERE username=?", body.Username)
	if err != nil {
		return nil, err
	}
	if taken != "" {
		return nil, core.Fail(http.StatusConflict, "Имя уже занято")
	}
	user := core.User{ID: core.UID(), Username: body.Username, Name: body.Name, Password: core.HashPassword(body.Password), Role: body.Role, Department: body.Department, Enabled: true, Source: "local"}
	if err := core.Insert(c.Tx, "users", &user); err != nil {
		return nil, err
	}
	roles, err := core.SetRoles(c.Tx, &user, body.ExtraRoles)
	if err != nil {
		return nil, err
	}
	if _, err := core.EnsureDepartment(c.Tx, body.Department); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "user.created", body.Username, core.M{"role": body.Role, "roles": roles}); err != nil {
		return nil, err
	}
	created, err := core.UserJSON(c, &user)
	return core.Created(created), err
}

func enableUser(c *core.Ctx) (any, error) {
	if err := core.RequireConfirmation(c); err != nil {
		return nil, err
	}
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	if body.Enabled == nil {
		return nil, core.Invalid("enabled", "Поле обязательно")
	}
	// The administrators are locked first: two of them switching each other off at the same moment must not both succeed.
	administrators, err := core.Column[string](c.Tx, "SELECT id FROM users WHERE enabled=? AND role=? ORDER BY id"+c.Tx.ForUpdate(), true, core.AdminRole)
	if err != nil {
		return nil, err
	}
	actor, err := core.Get[core.User](c.Tx, "SELECT * FROM users WHERE id=?"+c.Tx.ForUpdate(), c.User.ID)
	if err != nil {
		return nil, err
	}
	allowed := false
	if actor != nil && actor.Enabled {
		if allowed, err = core.Can(c.Tx, actor, "users"); err != nil {
			return nil, err
		}
	}
	if !allowed {
		return nil, core.Fail(http.StatusForbidden, "Полномочия администратора уже отозваны")
	}
	user, err := core.Get[core.User](c.Tx, "SELECT * FROM users WHERE id=?"+c.Tx.ForUpdate(), c.Param("user_id"))
	if err != nil {
		return nil, err
	}
	switch {
	case user == nil:
		return nil, core.NotFound()
	case core.AgentUninstallOfficer(user) && !core.AgentUninstallOfficer(actor):
		return nil, core.Fail(http.StatusForbidden, "Управлять доступом назначенного специалиста ИБ может только специалист ИБ")
	case user.ID == c.User.ID:
		return nil, core.Fail(http.StatusConflict, "Нельзя отключить собственную учётную запись")
	case !*body.Enabled && user.Enabled && user.Role == core.AdminRole && len(administrators) <= 1:
		return nil, core.Fail(http.StatusConflict, "Нельзя отключить последнего действующего администратора")
	}
	user.Enabled = *body.Enabled
	if _, err := c.Tx.Exec("UPDATE users SET enabled=? WHERE id=?", user.Enabled, user.ID); err != nil {
		return nil, err
	}
	if err := core.BumpAccessRevision(c.Tx, user.ID); err != nil {
		return nil, err
	}
	action := "user.enabled"
	if !user.Enabled {
		action = "user.disabled"
		if _, err := c.Tx.Exec("DELETE FROM sessions WHERE user_id=?", user.ID); err != nil {
			return nil, err
		}
	}
	if err := c.Audit(c.User.Username, action, user.Username, nil); err != nil {
		return nil, err
	}
	return core.UserJSON(c, user)
}
