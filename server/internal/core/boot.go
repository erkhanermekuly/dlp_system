package core

import "errors"

// Bootstrap prepares a database for serving: the first administrator, the role catalogue,
// the target agent version and publications for policies that predate them.
func Bootstrap(app *App) error {
	return app.DB.InTx(func(t *Tx) error {
		users, err := Scalar[int](t, "SELECT count(*) FROM users")
		if err != nil {
			return err
		}
		if users == 0 {
			password := app.Cfg.AdminPassword
			if len([]rune(password)) < 12 {
				return errors.New("Задайте DLP_ADMIN_PASSWORD длиной не менее 12 символов")
			}
			admin := User{ID: UID(), Username: "admin", Name: "Администратор", Password: HashPassword(password), Role: AdminRole, Enabled: true, Source: "local"}
			if err := Insert(t, "users", &admin); err != nil {
				return err
			}
			if err := SignedAudit(t, "system", "system.initialized", "", nil); err != nil {
				return err
			}
		}
		if err := SyncRBAC(t); err != nil {
			return err
		}
		if err := EnsureTargetVersion(t); err != nil {
			return err
		}
		return InitializePublications(t)
	})
}
