// Package oversight watches over those who administer the system itself (ТЗ, раздел 7.17):
//
//   - PV-01: the list of privileged accounts, entered by hand or from the groups of the directory (privileged.go);
//   - PV-03: direct access to the database past the server is recorded (dbaccess.go);
//   - PV-05: the quarterly report on privileged roles for the auditor (report.go);
//   - PV-06: the emergency account, whose every action is told to the head of information security (emergency.go,
//     with the marking of audit records in core).
package oversight

import (
	"context"
	"sort"
	"time"

	"universitydlp/internal/core"
)

func init() {
	core.RegisterModule(core.Module{Name: "oversight", Routes: register, Background: background})
	core.RegisterAgentPolicyPart(commandAccounts)
}

// commandAccounts tells agents whose commands of PowerShell and of the command line they register (PV-07): the list of
// privileged accounts. An empty list sends nothing, and the agents leave the journals alone.
func commandAccounts(t *core.Tx, endpoint *core.Endpoint, answer core.M) error {
	accounts, err := core.PrivilegedAccounts(t)
	if err != nil || len(accounts) == 0 {
		return err
	}
	list := make([]string, 0, len(accounts))
	for account := range accounts {
		list = append(list, account)
	}
	sort.Strings(list)
	answer["commands"] = core.M{"accounts": list}
	return nil
}

func register(app *core.App) {
	app.Route("GET /api/v1/oversight/db-access", core.Permission("audit"), dbAccessList)
	app.Route("GET /api/v1/oversight/security-head", core.Permission("settings"), securityHead)
	app.Route("PUT /api/v1/oversight/security-head", core.Permission("settings"), saveSecurityHead)
	app.Route("PUT /api/v1/users/{user_id}/emergency", core.Permission("users"), setEmergency)
	app.Route("GET /api/v1/reports/privileged-roles", core.Permission("audit"), privilegedReport)
	app.Route("GET /api/v1/privileged-accounts", core.Permission("users"), listPrivileged)
	app.Route("POST /api/v1/privileged-accounts", core.Permission("users"), addPrivileged)
	app.Route("POST /api/v1/privileged-accounts/{account_id}/remove", core.Permission("users"), removePrivileged)
	if app.Cfg.TestHooks {
		app.Route("POST /api/v1/_test/oversight-pass", core.Public, func(c *core.Ctx) (any, error) {
			if err := c.Commit(); err != nil {
				return nil, err
			}
			found, err := WatchDatabase(c.Tx)
			if err != nil {
				return nil, err
			}
			stored, err := SnapshotQuarter(c.Tx, time.Now())
			return core.M{"recorded": found, "snapshot": stored}, err
		})
	}
}

// background watches the database every few seconds and keeps the report of the quarter that ended.
func background(ctx context.Context, app *core.App) {
	if app.Cfg.TestHooks {
		return // the tests drive the passes through the hook
	}
	app.Go(func() {
		ticker := time.NewTicker(DatabaseWatchInterval)
		defer ticker.Stop()
		lastSnapshot := time.Time{}
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := app.DB.InTx(func(t *core.Tx) error { _, err := WatchDatabase(t); return err }); err != nil {
					app.Log.Error("oversight: the database was not watched", "error", err.Error())
				}
				if time.Since(lastSnapshot) > time.Hour {
					lastSnapshot = time.Now()
					if err := app.DB.InTx(func(t *core.Tx) error { _, err := SnapshotQuarter(t, time.Now()); return err }); err != nil {
						app.Log.Error("oversight: the quarterly report was not kept", "error", err.Error())
					}
				}
			}
		}
	})
}
