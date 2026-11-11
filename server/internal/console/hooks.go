package console

import (
	"os"
	"time"

	"universitydlp/internal/core"
)

// Test hooks: switches the automated contract tests use to put the server into a known state.
// They exist only when the server is started with DLP_TEST_HOOKS=true, which no installation script does.
func registerHooks(app *core.App) {
	hook := func(name string, handler core.Handler) {
		app.Route("POST /api/v1/_test/"+name, core.Public, handler)
	}
	hook("reset-rate-limits", func(c *core.Ctx) (any, error) {
		c.App.ResetRateLimits()
		return core.M{"ok": true}, nil
	})
	hook("mfa-mode", func(c *core.Ctx) (any, error) {
		var body struct {
			Mode string `json:"mode"`
		}
		if err := c.Bind(&body); err != nil {
			return nil, err
		}
		c.App.SetMFAMode(body.Mode)
		return core.M{"ok": true}, nil
	})
	hook("env", func(c *core.Ctx) (any, error) {
		var body struct {
			Name  string  `json:"name"`
			Value *string `json:"value"`
		}
		if err := c.Bind(&body); err != nil {
			return nil, err
		}
		if body.Value == nil {
			return core.M{"ok": true}, os.Unsetenv(body.Name)
		}
		return core.M{"ok": true}, os.Setenv(body.Name, *body.Value)
	})
	hook("call", func(c *core.Ctx) (any, error) {
		var body struct {
			Fn    string `json:"fn"`
			Value string `json:"value"`
		}
		if err := c.Bind(&body); err != nil {
			return nil, err
		}
		switch body.Fn {
		case "valid_iin":
			return core.M{"result": core.ValidIIN(body.Value)}, nil
		case "valid_iban":
			return core.M{"result": core.ValidIBAN(body.Value)}, nil
		case "classify":
			return core.M{"result": core.Classify(body.Value)}, nil
		case "agent_target_default":
			return core.M{"result": core.AgentTargetDefault}, nil
		}
		return nil, core.NotFound()
	})
	hook("mail-idle", func(c *core.Ctx) (any, error) {
		var body struct {
			Timeout float64 `json:"timeout"`
		}
		_ = c.Bind(&body)
		if body.Timeout <= 0 {
			body.Timeout = 5
		}
		return core.M{"idle": core.MailIdle(time.Duration(body.Timeout * float64(time.Second)))}, nil
	})
	hook("mail-status", func(c *core.Ctx) (any, error) { return core.MailStatus(), nil })
}
