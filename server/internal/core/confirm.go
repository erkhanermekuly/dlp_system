package core

import (
	"net/http"
	"time"
)

// ConfirmWindow is how long an entered password covers the most sensitive actions (OWASP ASVS 3.7.1): downloading
// evidence, purging data, accounts (made, switched on or off) and their passwords and rights, the authenticator of
// the own account, tokens of external systems, the recipients outside the platform, the uninstall password of the
// agent and a permission to remove it. A sign-in counts as an entered password.
const ConfirmWindow = 5 * 60

// ConfirmationNeeded is the answer to a sensitive action without a recent password: the console asks for it and repeats.
func ConfirmationNeeded() error {
	return &Error{Status: http.StatusForbidden, Detail: "Подтвердите действие паролем", Extra: M{"reauth_required": true}}
}

// Confirmed tells whether the password was entered in this browser session within ConfirmWindow. A request with the token
// of an external system has no session: its rights are those given to the token. An account of the directory or of
// single sign-on has no password here: its sign-in is the confirmation for the whole session.
func Confirmed(c *Ctx) (bool, int64, error) {
	cookie, err := c.R.Cookie(SessionCookie)
	if err != nil || c.User == nil {
		return true, 0, nil
	}
	if c.User.FromDirectory() || c.User.FromSSO() {
		return true, 0, nil
	}
	confirmed, err := Scalar[int64](c.Tx, "SELECT confirmed FROM sessions WHERE token_hash=?", Digest(cookie.Value))
	if err != nil {
		return false, 0, err
	}
	return time.Now().Unix()-confirmed <= ConfirmWindow, confirmed + ConfirmWindow, nil
}

// RequireConfirmation stops a sensitive action until the password is entered again (ConfirmationNeeded).
func RequireConfirmation(c *Ctx) error {
	ok, _, err := Confirmed(c)
	if err != nil {
		return err
	}
	if !ok {
		return ConfirmationNeeded()
	}
	return nil
}

// WrongPassword answers a wrong password entered in a running session: to confirm an action, to change the password,
// to issue recovery codes. Such a password counts with the failed sign-ins, or a stolen session could guess it
// through these requests: the fifth wrong one in a row locks the account for 15 minutes and ends its sessions. The
// count and the audit record are kept although the request is refused. action names what the password was for ("" for
// the confirmation itself); wrong is the answer while the account is not locked yet.
func WrongPassword(c *Ctx, action string, wrong error) error {
	// The row is read again under its lock: two wrong passwords at once must both count.
	user, err := Get[User](c.Tx, "SELECT * FROM users WHERE id=?"+c.Tx.ForUpdate(), c.User.ID)
	if err != nil {
		return err
	}
	if user == nil {
		return wrong
	}
	user.Failures++
	locked := user.Failures >= 5
	if locked {
		user.LockedUntil, user.Failures = time.Now().Unix()+900, 0
	}
	if _, err := c.Tx.Exec("UPDATE users SET failures=?, locked_until=? WHERE id=?", user.Failures, user.LockedUntil, user.ID); err != nil {
		return err
	}
	if locked {
		if _, err := c.Tx.Exec("DELETE FROM sessions WHERE user_id=?", user.ID); err != nil {
			return err
		}
	}
	details := M{"locked": locked}
	if action != "" {
		details["action"] = action
	}
	if err := c.Audit(user.Username, "auth.confirm_failed", "", details); err != nil {
		return err
	}
	if err := c.Commit(); err != nil {
		return err
	}
	if locked {
		return Fail(http.StatusUnauthorized, "Слишком много неверных паролей: вход заблокирован на 15 минут")
	}
	return wrong
}
