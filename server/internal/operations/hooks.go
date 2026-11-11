package operations

import (
	"context"
	"os"
	"strings"
	"sync"

	"universitydlp/internal/core"
)

// Test hooks of the monitor; they exist only when the server is started with DLP_TEST_HOOKS=true.
//
// The contract scenarios were written for a server whose start and stop a test could stage: every
// start ("lifespan") read DLP_MONITOR_ENABLED and DLP_MONITOR_INTERVAL_SECONDS at that moment and ran a
// monitor loop of its own until its stop. lifespan-start and lifespan-stop stage exactly that, and the
// process-wide loop stays off (see background), so a scenario meets only the passes it asked for.

// lifespan is one staged start of the application; stop is nil when the monitor was switched off then.
type lifespan struct {
	stop    context.CancelFunc
	stopped chan struct{}
}

var lifespans struct {
	sync.Mutex
	open []lifespan
}

func registerHooks(app *core.App) {
	hook := func(name string, handler core.Handler) {
		app.Route("POST /api/v1/_test/"+name, core.Public, handler)
	}
	// One pass of the monitor, at the given moment when there is one. The pass is part of this request's
	// transaction, which is committed before the answer is sent.
	hook("monitor-evaluate", func(c *core.Ctx) (any, error) {
		var body struct {
			Clock *string `json:"clock"`
		}
		if err := c.Bind(&body); err != nil {
			return nil, err
		}
		if body.Clock == nil {
			return evaluate(c.Tx, rightNow(), core.Stamp)
		}
		clock, err := core.ParseTime(*body.Clock)
		if err != nil {
			return nil, core.Invalid("clock", "Момент должен быть в формате ISO 8601 с часовым поясом")
		}
		return evaluate(c.Tx, clock, pythonISO)
	})
	hook("lifespan-start", func(c *core.Ctx) (any, error) {
		var entry lifespan
		if enabled, set := os.LookupEnv("DLP_MONITOR_ENABLED"); !set || strings.ToLower(enabled) == "true" {
			ctx, cancel := context.WithCancel(context.Background())
			entry = lifespan{stop: cancel, stopped: make(chan struct{})}
			interval := monitorInterval()
			go func() {
				defer close(entry.stopped)
				monitorLoop(ctx, c.App, interval)
			}()
		}
		lifespans.Lock()
		defer lifespans.Unlock()
		lifespans.open = append(lifespans.open, entry)
		return core.M{"open": len(lifespans.open)}, nil
	})
	hook("lifespan-stop", func(c *core.Ctx) (any, error) {
		lifespans.Lock()
		defer lifespans.Unlock()
		last := len(lifespans.open) - 1
		if last < 0 {
			return core.M{"open": 0}, nil
		}
		entry := lifespans.open[last]
		lifespans.open = lifespans.open[:last]
		if entry.stop != nil {
			entry.stop()
			// A pass that waits for the database gives up once this request has released it;
			// the answer is sent only when the loop is gone.
			c.AfterCommit(func() { <-entry.stopped })
		}
		return core.M{"open": last}, nil
	})
}
