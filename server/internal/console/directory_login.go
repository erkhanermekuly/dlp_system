package console

import (
	"universitydlp/internal/core"
)

// directoryPassword is what a directory account keeps in the password column: no password hash ever matches it.
const directoryPassword = "!directory"

// directorySignIn asks the university directory for an account that is not a local one (ТЗ 2.1, AC-01). It returns
// the account (created or brought up to date from the directory) and whether the directory accepted the password.
// A local account is never checked against the directory: an account in the directory with the same login does not
// take it over.
func directorySignIn(c *core.Ctx, user *core.User, typed, password string) (*core.User, bool, error) {
	if core.DirectorySignIn == nil || password == "" || (user != nil && !user.FromDirectory()) {
		return user, false, nil
	}
	// The directory is asked outside the transaction: the database never waits for the network.
	if err := c.Tx.Commit(); err != nil {
		return nil, false, err
	}
	identity, configured, askErr := core.DirectorySignIn(c.R.Context(), c.App, typed, password)
	tx, err := c.App.DB.Begin()
	if err != nil {
		return nil, false, err
	}
	c.Tx = tx
	if user != nil {
		if user, err = core.Get[core.User](c.Tx, "SELECT * FROM users WHERE id=?"+c.Tx.ForUpdate(), user.ID); err != nil {
			return nil, false, err
		}
	}
	if !configured {
		return user, false, nil
	}
	if askErr != nil {
		c.App.Log.Warn("directory sign-in failed", "error", askErr.Error())
		if err := c.Audit(core.DirectoryLogin(typed), "auth.directory_unavailable", "", core.M{"error": core.Truncate(askErr.Error(), 300)}); err != nil {
			return nil, false, err
		}
		return user, false, nil
	}
	if identity == nil {
		return user, false, nil
	}
	existing, err := core.Get[core.User](c.Tx, "SELECT * FROM users WHERE username=?"+c.Tx.ForUpdate(), identity.Username)
	if err != nil {
		return nil, false, err
	}
	switch {
	case existing != nil && !existing.FromDirectory():
		return existing, false, nil // a local account of that name: its own password decides
	case existing == nil:
		existing = &core.User{ID: core.UID(), Username: identity.Username, Name: identity.Name, Password: directoryPassword, Role: core.AdminRole,
			Department: identity.Department, Enabled: true, Source: "directory", ExternalDN: identity.DN}
		if existing.Name == "" {
			existing.Name = identity.Username
		}
		if err := core.Insert(c.Tx, "users", existing); err != nil {
			return nil, false, err
		}
		if _, err := core.SetRoles(c.Tx, existing, nil); err != nil {
			return nil, false, err
		}
		if err := c.Audit("system", "auth.directory_user_created", existing.ID, core.M{"username": existing.Username, "dn": identity.DN}); err != nil {
			return nil, false, err
		}
	default:
		// The directory is the source of the name, the department and the place of the account; whether it may
		// sign in at all stays with the console (an administrator may switch a directory account off here).
		if identity.Name != "" {
			existing.Name = identity.Name
		}
		existing.Department, existing.ExternalDN = identity.Department, identity.DN
		if _, err := c.Tx.Exec("UPDATE users SET name=?, department=?, external_dn=? WHERE id=?", existing.Name, existing.Department, existing.ExternalDN, existing.ID); err != nil {
			return nil, false, err
		}
	}
	return existing, true, nil
}
