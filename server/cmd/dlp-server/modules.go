package main

import (
	"context"
	"os"

	"universitydlp/internal/core"
)

// Feature modules register themselves (core.RegisterModule) when their package is imported;
// the imports are in the mod_*.go files next to this one, one file per module.

func registerModules(app *core.App) {
	for _, module := range core.Modules() {
		if module.Routes != nil {
			module.Routes(app)
		}
	}
}

// startBackground starts the periodic work of the modules; it stops when ctx is done.
func startBackground(ctx context.Context, app *core.App) {
	for _, module := range core.Modules() {
		if module.Background != nil {
			module.Background(ctx, app)
		}
	}
}

// runCommand serves the extra commands of the modules (for example "seed-demo").
func runCommand(command string, app *core.App) (bool, error) {
	var args []string
	if len(os.Args) > 2 { // started without a command, the program serves and has no arguments at all
		args = os.Args[2:]
	}
	for _, module := range core.Modules() {
		if module.Command != nil {
			if handled, err := module.Command(command, args, app); handled {
				return true, err
			}
		}
	}
	return false, nil
}
