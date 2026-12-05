package enterprise

import (
	"encoding/hex"
	"net/http"
	"time"

	"universitydlp/internal/core"
	"universitydlp/internal/cryptomod"
)

// securityRow returns the security record of an account, creating it on first use.
func securityRow(t *core.Tx, userID string) (*core.UserSecurity, error) {
	row, err := core.Get[core.UserSecurity](t, "SELECT * FROM user_security WHERE user_id=?", userID)
	if err != nil || row != nil {
		return row, err
	}
	row = &core.UserSecurity{UserID: userID, RecoveryHashes: core.ToJSON([]string{})}
	return row, core.Insert(t, "user_security", row)
}

func security(c *core.Ctx) (any, error) {
	row, err := core.Get[core.UserSecurity](c.Tx, "SELECT * FROM user_security WHERE user_id=?", c.User.ID)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return core.M{"must_change_password": false, "recovery_codes_remaining": 0}, nil
	}
	return core.M{"must_change_password": row.MustChangePassword, "recovery_codes_remaining": len(row.RecoveryHashes.List())}, nil
}

// changePassword replaces the own password and ends every session of the account, this one included.
func changePassword(c *core.Ctx) (any, error) {
	var body struct {
		CurrentPassword *string `json:"current_password"`
		NewPassword     string  `json:"new_password"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	current := required(&v, "current_password", body.CurrentPassword, 200)
	v.Len("new_password", body.NewPassword, 14, 200)
	v.Password("new_password", body.NewPassword, c.User.Username)
	if err := v.Err(); err != nil {
		return nil, err
	}
	if c.User.FromDirectory() {
		return nil, core.Fail(http.StatusConflict, "Пароль этой учётной записи хранит каталог университета: смените его средствами домена")
	}
	if c.User.FromSSO() {
		return nil, core.Fail(http.StatusConflict, "Эта учётная запись входит через единый вход: пароль меняется в системе единого входа университета")
	}
	if !core.VerifyPassword(current, c.User.Password) {
		return nil, core.WrongPassword(c, "auth.password_changed", core.Fail(http.StatusBadRequest, "Текущий пароль неверен"))
	}
	if current == body.NewPassword {
		return nil, core.Fail(http.StatusUnprocessableEntity, "Новый пароль должен отличаться")
	}
	// The right password ends a run of wrong ones (core.WrongPassword), as a sign-in does.
	if _, err := c.Tx.Exec("UPDATE users SET password=?, failures=0 WHERE id=?", core.HashPassword(body.NewPassword), c.User.ID); err != nil {
		return nil, err
	}
	if _, err := c.Tx.Exec("UPDATE user_security SET must_change_password=? WHERE user_id=?", false, c.User.ID); err != nil {
		return nil, err
	}
	if _, err := c.Tx.Exec("DELETE FROM sessions WHERE user_id=?", c.User.ID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "auth.password_changed", "", nil); err != nil {
		return nil, err
	}
	return core.M{"ok": true, "reauthenticate": true}, nil
}

// resetPassword gives another account a temporary password that must be changed at the next sign-in.
func resetPassword(c *core.Ctx) (any, error) {
	if err := core.RequireConfirmation(c); err != nil {
		return nil, err
	}
	var body struct {
		NewPassword string `json:"new_password"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Len("new_password", body.NewPassword, 14, 200)
	if err := v.Err(); err != nil {
		return nil, err
	}
	user, err := core.Get[core.User](c.Tx, "SELECT * FROM users WHERE id=?", c.Param("user_id"))
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, core.NotFound()
	}
	if core.AgentUninstallOfficer(user) && !core.AgentUninstallOfficer(c.User) {
		return nil, core.Fail(http.StatusForbidden, "Пароль назначенного специалиста ИБ может сбросить только специалист ИБ")
	}
	if user.ID == c.User.ID {
		return nil, core.Fail(http.StatusConflict, "Используйте смену собственного пароля")
	}
	if reason := core.WeakPassword(body.NewPassword, user.Username); reason != "" {
		return nil, core.Invalid("new_password", reason)
	}
	if user.FromDirectory() {
		return nil, core.Fail(http.StatusConflict, "Пароль этой учётной записи хранит каталог университета: сбросьте его средствами домена")
	}
	if user.FromSSO() {
		return nil, core.Fail(http.StatusConflict, "Эта учётная запись входит через единый вход: пароль сбрасывается в системе единого входа университета")
	}
	if _, err := c.Tx.Exec("UPDATE users SET password=?, failures=0, locked_until=0 WHERE id=?", core.HashPassword(body.NewPassword), user.ID); err != nil {
		return nil, err
	}
	row, err := securityRow(c.Tx, user.ID)
	if err != nil {
		return nil, err
	}
	row.MustChangePassword = true
	if err := core.Update(c.Tx, "user_security", row, "user_id"); err != nil {
		return nil, err
	}
	if _, err := c.Tx.Exec("DELETE FROM sessions WHERE user_id=?", user.ID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "user.password_reset", user.ID, nil); err != nil {
		return nil, err
	}
	return core.M{"ok": true, "must_change_password": true}, nil
}

// recoveryCodes replaces the one-time codes that stand in for the authenticator app. Only their hashes are stored.
func recoveryCodes(c *core.Ctx) (any, error) {
	var body struct {
		CurrentPassword *string `json:"current_password"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	current := required(&v, "current_password", body.CurrentPassword, 200)
	if err := v.Err(); err != nil {
		return nil, err
	}
	if !c.App.MFAAvailable() && !c.User.MFAEnabled {
		return nil, core.Fail(http.StatusConflict, "Двухфакторная аутентификация выключена на этом сервере")
	}
	refused := core.Fail(http.StatusForbidden, "Требуется действующий пароль и настроенная MFA")
	if !c.User.MFAEnabled {
		return nil, refused
	}
	if !core.VerifyPassword(current, c.User.Password) {
		return nil, core.WrongPassword(c, "auth.recovery_codes_regenerated", refused)
	}
	if _, err := c.Tx.Exec("UPDATE users SET failures=0 WHERE id=?", c.User.ID); err != nil {
		return nil, err
	}
	codes, hashes := make([]string, 8), make([]string, 8)
	for i := range codes {
		raw := cryptomod.RandomBytes(8)
		codes[i] = hex.EncodeToString(raw)
		hashes[i] = core.Digest(codes[i])
	}
	row, err := securityRow(c.Tx, c.User.ID)
	if err != nil {
		return nil, err
	}
	row.RecoveryHashes = core.ToJSON(hashes)
	if err := core.Update(c.Tx, "user_security", row, "user_id"); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "auth.recovery_codes_regenerated", "", nil); err != nil {
		return nil, err
	}
	return core.M{"codes": codes, "note": "Показываются один раз. Каждый код заменяет TOTP при одном входе."}, nil
}

func sessions(c *core.Ctx) (any, error) {
	token := ""
	if cookie, err := c.R.Cookie(core.SessionCookie); err == nil {
		token = cookie.Value
	}
	active := core.Digest(token)
	rows, err := core.Select[core.LoginSession](c.Tx, "SELECT * FROM sessions WHERE user_id=? AND last_seen>?", c.User.ID, time.Now().Unix()-1800)
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for _, row := range rows {
		out = append(out, core.M{"id": row.TokenHash, "created": row.Created, "last_seen": row.LastSeen, "current": row.TokenHash == active})
	}
	return out, nil
}

func revokeSession(c *core.Ctx) (any, error) {
	session, err := core.Get[core.LoginSession](c.Tx, "SELECT * FROM sessions WHERE token_hash=?", c.Param("session_id"))
	if err != nil {
		return nil, err
	}
	if session == nil || session.UserID != c.User.ID {
		return nil, core.NotFound()
	}
	if _, err := c.Tx.Exec("DELETE FROM sessions WHERE token_hash=?", session.TokenHash); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "auth.session_revoked", "", nil); err != nil {
		return nil, err
	}
	return core.M{"ok": true}, nil
}
