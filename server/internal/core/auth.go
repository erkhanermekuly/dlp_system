package core

import (
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"universitydlp/internal/cryptomod"
)

// Roles is the built-in model for new assignments. Existing role assignments and their grants are kept on upgrade.
var Roles = map[string][]string{
	AdminRole: {"read", "devices", "users", "audit", "export", "reports", "policies", "publish", "investigate", "evidence", "settings",
		"integrations", "updates", "watch", "watch_approve", "recordings", "watch_audit"},
}

// AdminRole is the one role.
const AdminRole = "admin"

const AgentUninstallPermission = "agent_uninstall"

// agentUninstallOfficers are the local accounts the operator of the deployment limited the removal of agents to
// (DLP_AGENT_UNINSTALL_OFFICER_IDS); none when the installation keeps no such list.
func agentUninstallOfficers() []string {
	return strings.FieldsFunc(os.Getenv("DLP_AGENT_UNINSTALL_OFFICER_IDS"), func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
}

// AgentUninstallOfficer checks the deployment operator's assignment to an immutable local account ID.
func AgentUninstallOfficer(user *User) bool {
	if user == nil || user.ID == "" || user.SourceName() != "local" {
		return false
	}
	return slices.Contains(agentUninstallOfficers(), user.ID)
}

// mayUninstallAgents tells who orders the removal of an agent: whoever manages the devices, or only the listed officers
// where the operator of the deployment keeps a list.
func mayUninstallAgents(user *User, permissions map[string]bool) bool {
	if len(agentUninstallOfficers()) > 0 {
		return AgentUninstallOfficer(user)
	}
	return permissions["devices"]
}

// RoleOrder lists the role identifiers in the order they are offered.
var RoleOrder = []string{AdminRole}

var RoleNames = map[string]string{
	AdminRole: "Администратор",
}

var PermissionNames = map[string]string{
	"read":         "Просмотр устройств, событий, инцидентов и политик",
	"devices":      "Управление устройствами, группами и носителями",
	"users":        "Управление пользователями и ролями",
	"audit":        "Чтение журнала аудита",
	"export":       "Экспорт данных",
	"reports":      "Просмотр отчётов",
	"policies":     "Изменение политик",
	"publish":      "Утверждение и публикация политик",
	"investigate":  "Расследование инцидентов",
	"evidence":     "Доступ к доказательствам",
	"settings":     "Параметры платформы",
	"integrations": "Управление интеграциями",
	"updates":      "Управление версиями агента",
	// Special control (specification 7.18) and the recording of sessions on servers (7.17).
	"watch":         "Особый контроль: постановка и снятие",
	"watch_approve": "Особый контроль: утверждение постановок и правила",
	"recordings":    "Особый контроль: просмотр записей экрана",
	"watch_audit":   "Особый контроль: чтение реестра и журнала просмотров",
}

// Privileged roles must protect the account with MFA when the installation requires it. This includes accounts
// carrying a legacy role that can access console data or perform administration.
var Privileged = map[string]bool{AdminRole: true, "system_admin": true, "dlp_admin": true, "analyst": true, "auditor": true, "manager": true}

// ServiceActors are names the platform itself writes to the audit log; people cannot register them as logins.
var ServiceActors = []string{"system", "monitor", "agent", "backup-service", "maintenance", "demo-fixture", "database"}

const (
	SessionCookie   = "dlp_session"
	sessionIdle     = 1800  // seconds without a request of the person
	sessionLifetime = 28800 // seconds since sign-in
	// BackgroundHeader marks a request the console makes by itself, not the person: a list refreshed on a timer,
	// the counters of the top bar. The session limits apply to it as to any request, but it is not activity, or a
	// console left open on an unattended computer would never reach the idle limit.
	BackgroundHeader = "X-DLP-Background"
)

// IsRole reports whether name is a built-in role.
func IsRole(name string) bool {
	_, ok := Roles[name]
	return ok
}

// SyncRBAC synchronizes built-in roles and links each user to their stored primary role. Legacy roles keep their
// existing grants so that upgrading does not change their holders' access.
func SyncRBAC(t *Tx) error {
	known, err := Column[string](t, "SELECT id FROM permissions")
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, id := range known {
		have[id] = true
	}
	for id, name := range PermissionNames {
		if !have[id] {
			if _, err := t.Exec("INSERT INTO permissions (id, name) VALUES (?, ?)", id, name); err != nil {
				return err
			}
		}
	}
	if known, err = Column[string](t, "SELECT id FROM roles"); err != nil {
		return err
	}
	have = map[string]bool{}
	for _, id := range known {
		have[id] = true
	}
	for _, role := range RoleOrder {
		if !have[role] {
			if _, err := t.Exec("INSERT INTO roles (id, name) VALUES (?, ?)", role, RoleNames[role]); err != nil {
				return err
			}
		}
		current, err := Column[string](t, "SELECT permission_id FROM role_permissions WHERE role_id=?", role)
		if err != nil {
			return err
		}
		wanted := map[string]bool{}
		for _, permission := range Roles[role] {
			wanted[permission] = true
		}
		for _, permission := range current {
			if !wanted[permission] {
				if _, err := t.Exec("DELETE FROM role_permissions WHERE role_id=? AND permission_id=?", role, permission); err != nil {
					return err
				}
			}
			delete(wanted, permission)
		}
		for permission := range wanted {
			if _, err := t.Exec("INSERT INTO role_permissions (role_id, permission_id) VALUES (?, ?)", role, permission); err != nil {
				return err
			}
		}
	}
	_, err = t.Exec(`INSERT INTO user_roles (user_id, role_id) SELECT u.id, u.role FROM users u
		WHERE u.role IN (SELECT id FROM roles) AND NOT EXISTS (SELECT 1 FROM user_roles r WHERE r.user_id=u.id AND r.role_id=u.role)`)
	return err
}

// Effective returns the roles and the permissions of a user: the primary role plus the additional ones.
func Effective(t *Tx, user *User) (roles map[string]bool, permissions map[string]bool, err error) {
	if user.Source == "api" {
		// The token of an external system holds exactly the rights it was given (IG-03).
		permissions = map[string]bool{}
		for _, permission := range user.APIPermissions {
			permissions[permission] = true
		}
		return map[string]bool{"api": true}, permissions, nil
	}
	roles = map[string]bool{user.Role: true}
	extra, err := Column[string](t, "SELECT role_id FROM user_roles WHERE user_id=?", user.ID)
	if err != nil {
		return nil, nil, err
	}
	for _, role := range extra {
		roles[role] = true
	}
	list, args := In(Keys(roles))
	granted, err := Column[string](t, "SELECT permission_id FROM role_permissions WHERE role_id IN ("+list+")", args...)
	if err != nil {
		return nil, nil, err
	}
	permissions = map[string]bool{}
	for _, permission := range granted {
		permissions[permission] = true
	}
	if mayUninstallAgents(user, permissions) {
		permissions[AgentUninstallPermission] = true
	} else {
		delete(permissions, AgentUninstallPermission)
	}
	return roles, permissions, nil
}

// Can reports whether the user holds a permission.
func Can(t *Tx, user *User, permission string) (bool, error) {
	_, permissions, err := Effective(t, user)
	return permissions[permission], err
}

// Keys returns the keys of a set, sorted.
func Keys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for key, present := range set {
		if present {
			out = append(out, key)
		}
	}
	sort.Strings(out)
	return out
}

// SetRoles makes the user hold exactly the primary role plus extra; returns the resulting list.
func SetRoles(t *Tx, user *User, extra []string) ([]string, error) {
	wanted := map[string]bool{user.Role: true}
	for _, role := range extra {
		wanted[role] = true
	}
	current, err := Column[string](t, "SELECT role_id FROM user_roles WHERE user_id=?", user.ID)
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, role := range current {
		have[role] = true
		if !wanted[role] {
			if _, err := t.Exec("DELETE FROM user_roles WHERE user_id=? AND role_id=?", user.ID, role); err != nil {
				return nil, err
			}
		}
	}
	for role := range wanted {
		if !have[role] {
			if _, err := t.Exec("INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)", user.ID, role); err != nil {
				return nil, err
			}
		}
	}
	return Keys(wanted), nil
}

// CurrentUser resolves the session cookie. The session ends after 30 minutes without a request of the person or
// 8 hours after sign-in; a request marked with BackgroundHeader is checked but does not count as activity.
func CurrentUser(c *Ctx) (*User, error) {
	token := ""
	if cookie, err := c.R.Cookie(SessionCookie); err == nil {
		token = cookie.Value
	}
	session, err := Get[LoginSession](c.Tx, "SELECT * FROM sessions WHERE token_hash=?", Digest(token))
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	if session == nil || now-session.LastSeen > sessionIdle || now-session.Created > sessionLifetime {
		return nil, Fail(http.StatusUnauthorized, "Сессия завершена. Войдите снова.")
	}
	user, err := Get[User](c.Tx, "SELECT * FROM users WHERE id=?", session.UserID)
	if err != nil {
		return nil, err
	}
	if user == nil || !user.Enabled {
		return nil, Fail(http.StatusUnauthorized, "Учётная запись отключена")
	}
	if c.R.Header.Get(BackgroundHeader) != "1" {
		if _, err := c.Tx.Exec("UPDATE sessions SET last_seen=? WHERE token_hash=?", now, session.TokenHash); err != nil {
			return nil, err
		}
	}
	return user, nil
}

// Authorize checks that the account is safe to use and holds the permission.
func Authorize(c *Ctx, user *User, permission string) error {
	if user.Source == "api" {
		// The token of an external system holds exactly the rights it was given (IG-03); it has no MFA and no
		// password of its own. A handler that asks for a second right refuses with the name of that right.
		for _, granted := range user.APIPermissions {
			if granted == permission {
				return nil
			}
		}
		return Fail(http.StatusForbidden, "У токена API нет права «"+permission+"»")
	}
	roles, permissions, err := Effective(c.Tx, user)
	if err != nil {
		return err
	}
	// The identity provider asks for the second factor of an SSO account: the console does not ask again.
	if c.App.MFARequired() && !user.MFAEnabled && !user.FromSSO() {
		for role := range roles {
			if Privileged[role] {
				return Fail(http.StatusForbidden, "Сначала настройте MFA в разделе «Профиль и безопасность»")
			}
		}
	}
	must, err := Scalar[bool](c.Tx, "SELECT must_change_password FROM user_security WHERE user_id=?", user.ID)
	if err != nil {
		return err
	}
	if must {
		return Fail(http.StatusForbidden, "Смените временный пароль в настройках")
	}
	if !permissions[permission] {
		return Fail(http.StatusForbidden, "Недостаточно полномочий")
	}
	return nil
}

// Require checks one more permission inside a handler.
func (c *Ctx) Require(permission string) error { return Authorize(c, c.User, permission) }

// CurrentAgent resolves the bearer token of an agent whose registration is in force.
func CurrentAgent(c *Ctx) (*Endpoint, error) {
	header := c.R.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		return nil, Fail(http.StatusUnauthorized, "Требуется токен агента")
	}
	tokenHash := Digest(header[7:])
	endpoint, err := FindEndpoint(c.Tx, "token_hash=?", tokenHash)
	if err != nil {
		return nil, err
	}
	contact := agentContactRequest(c.R.URL.Path)
	if endpoint != nil && endpoint.Registered {
		if err := checkAgentCertificate(c, endpoint); err != nil {
			return nil, err
		}
		if endpoint.Enabled {
			return endpoint, nil
		}
		if admitted := removalAccess(c, endpoint); admitted != nil {
			return admitted, nil
		}
		if contact {
			rememberRejectedAgentContact(c, endpoint)
		}
		return nil, &Error{Status: http.StatusUnauthorized, Detail: "Агент отключён администратором", Extra: M{"agent": "disabled"}}
	}
	// An order to remove the agent reaches it also after its registration was revoked: the program is still there.
	revoked, err := revokedAgent(c, tokenHash)
	if err != nil {
		var refusal *Error
		if !errors.As(err, &refusal) {
			return nil, err
		}
		revoked = nil // another certificate than the pinned one: an agent the server does not know
	}
	if admitted := removalAccess(c, revoked); admitted != nil {
		return admitted, nil
	}
	if revoked != nil && revoked.RemovalPending(time.Now()) {
		// «disabled» is waited out; at «unknown» the agent would register anew with a token left on the computer.
		return nil, &Error{Status: http.StatusUnauthorized, Detail: "Регистрация агента отозвана", Extra: M{"agent": "disabled"}}
	}
	if contact {
		revoked, err := revokedAgentContact(c, tokenHash)
		if err == nil && revoked != nil {
			rememberRejectedAgentContact(c, revoked)
		}
	}
	return nil, &Error{Status: http.StatusUnauthorized, Detail: "Регистрация агента отозвана", Extra: M{"agent": "unknown"}}
}

// DepartmentScope is the department a user is limited to: roles without the general "read" permission
// (a department head) see only their own. Empty when there is no limit; limited tells the two apart.
// The token of an external system belongs to no department: the rights it was given are its whole limit (IG-03),
// so a reporting system with «reports» or «export» but without «read» gets the data of every department.
func DepartmentScope(t *Tx, user *User) (department string, limited bool, err error) {
	if user.Source == "api" {
		return "", false, nil
	}
	can, err := Can(t, user, "read")
	if err != nil || can {
		return "", false, err
	}
	return user.Department, true, nil
}

// AccessVersion changes whenever the identity, the roles or the access of a user change; a console
// that sees a new value knows its picture of the rights is stale.
func AccessVersion(t *Tx, user *User) (string, error) {
	revision, err := Scalar[int](t, "SELECT revision FROM user_access_state WHERE user_id=?", user.ID)
	if err != nil {
		return "", err
	}
	roles, permissions, err := Effective(t, user)
	if err != nil {
		return "", err
	}
	sum := cryptomod.Sum(Canonical(M{"id": user.ID, "name": user.Name, "role": user.Role, "department": user.Department,
		"enabled": user.Enabled, "revision": revision, "roles": Keys(roles), "agent_uninstall": permissions[AgentUninstallPermission]}))
	return hex.EncodeToString(sum[:]), nil
}

// BumpAccessRevision marks the access of a user as changed.
func BumpAccessRevision(t *Tx, userID string) error {
	changed, err := t.Exec("UPDATE user_access_state SET revision=revision+1 WHERE user_id=?", userID)
	if err != nil || changed > 0 {
		return err
	}
	_, err = t.Exec("INSERT INTO user_access_state (user_id, revision) VALUES (?, 1)", userID)
	return err
}

// UserJSON is the public form of an account.
func UserJSON(c *Ctx, user *User) (M, error) {
	must, err := Scalar[bool](c.Tx, "SELECT must_change_password FROM user_security WHERE user_id=?", user.ID)
	if err != nil {
		return nil, err
	}
	version, err := AccessVersion(c.Tx, user)
	if err != nil {
		return nil, err
	}
	roles, permissions, err := Effective(c.Tx, user)
	if err != nil {
		return nil, err
	}
	privileged := false
	for role := range roles {
		privileged = privileged || Privileged[role]
	}
	return M{
		"id":                   user.ID,
		"username":             user.Username,
		"name":                 user.Name,
		"role":                 user.Role,
		"roles":                Keys(roles),
		"department":           user.Department,
		"enabled":              user.Enabled,
		"mfa_enabled":          user.MFAEnabled,
		"emergency":            user.Emergency,
		"source":               user.SourceName(),
		"external_dn":          user.ExternalDN,
		"mfa_required":         c.App.MFARequired() && privileged && !user.FromSSO(),
		"mfa_available":        c.App.MFAAvailable(),
		"must_change_password": must,
		"permissions":          Keys(permissions),
		"access_version":       version,
	}, nil
}

// StartSession signs a console user in: a new session, its cookie and the audit record. how is "password",
// "directory" or "sso"; idToken is the ID token of an SSO sign-in.
func StartSession(c *Ctx, user *User, how, idToken string) error {
	epoch := time.Now().Unix()
	token := Token(48)
	if err := Insert(c.Tx, "sessions", &LoginSession{TokenHash: Digest(token), UserID: user.ID, Created: epoch, LastSeen: epoch, IDToken: idToken, Confirmed: epoch}); err != nil {
		return err
	}
	var details M
	if how != "password" {
		details = M{"method": how}
	}
	if err := c.Audit(user.Username, "auth.login", "", details); err != nil {
		return err
	}
	c.SetSessionCookie(token)
	return nil
}

// SecureCookie tells whether cookies of this answer are marked Secure: always when the installation says so
// (COOKIE_SECURE behind a gateway), and whenever the request itself came over TLS.
func (c *Ctx) SecureCookie() bool { return c.App.Cfg.CookieSecure || c.R.TLS != nil }

// SetSessionCookie starts the browser session; ClearSessionCookie ends it.
func (c *Ctx) SetSessionCookie(token string) {
	http.SetCookie(c.W, &http.Cookie{Name: SessionCookie, Value: token, Path: "/", HttpOnly: true, Secure: c.SecureCookie(), SameSite: http.SameSiteStrictMode, MaxAge: sessionLifetime})
}

func (c *Ctx) ClearSessionCookie() {
	http.SetCookie(c.W, &http.Cookie{Name: SessionCookie, Value: "", Path: "/", HttpOnly: true, Secure: c.SecureCookie(), SameSite: http.SameSiteStrictMode, MaxAge: -1})
}
