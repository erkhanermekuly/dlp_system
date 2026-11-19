package core

import (
	"net/http"
	"time"
)

// ConfirmWindow is how long an entered password covers the most sensitive actions (OWASP ASVS 3.7.1): downloading
// evidence, purging data, accounts and their passwords and rights, tokens of external systems, the uninstall password
// of the agent and a permission to remove it. A sign-in counts as an entered password.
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
