package core

import (
	"errors"
	"os"
)

// Bootstrap prepares a database for serving: the first administrator, the role catalogue,
// the target agent version, publications for policies that predate them, and the ready-made policies.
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
			if err := initializeAgentMTLS(t); err != nil {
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
		if err := InitializePublications(t); err != nil {
			return err
		}
		return defaultPolicies(t)
	})
}

// defaultPolicies publishes the ready-made policies, so that an installation protects without anyone composing
// rules first. DLP_DEFAULT_POLICIES: "recommended" applies whatever of the set was never applied here; "off" never
// applies anything; unset, the set is applied to an installation that has no policy yet. An upgrade of an
// installation with its own policies therefore changes nothing by itself: there the set is one click in the console.
func defaultPolicies(t *Tx) error {
	switch os.Getenv("DLP_DEFAULT_POLICIES") {
	case "off":
		return nil
	case "recommended":
	default:
		existing, err := Scalar[int](t, "SELECT count(*) FROM policies")
		if err != nil || existing > 0 {
			return err
		}
		if _, found, err := GetSetting(t, templatesKey); err != nil || found {
			return err
		}
	}
	_, err := ApplyPolicyTemplates(t, "system", nil)
	return err
}
