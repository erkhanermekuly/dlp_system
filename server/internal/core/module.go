package core

import "context"

// Module is a feature of the server that lives in its own package (modular monolith): it adds routes,
// may run periodic work and may serve extra commands of the dlp-server program.
type Module struct {
	Name string
	// Routes registers the HTTP routes.
	Routes func(app *App)
	// Background starts periodic work; it must return quickly and stop its goroutines when ctx is done.
	Background func(ctx context.Context, app *App)
	// Command serves "dlp-server <name> ..."; handled is false when the name is not this module's.
	Command func(name string, args []string, app *App) (handled bool, err error)
}

var modules []Module

// RegisterModule is called from the init function of a module package.
func RegisterModule(module Module) { modules = append(modules, module) }

// Modules returns the registered modules.
func Modules() []Module { return modules }

var demoSeeders []func(t *Tx, app *App) error

// RegisterDemo lets a module add its own synthetic data to the demo fixture ("dlp-server seed-demo").
// The seeder runs in the transaction of the command, after the demo devices, events and incidents exist,
// on every run: it has to recognise its own data and write it only once.
func RegisterDemo(seeder func(t *Tx, app *App) error) { demoSeeders = append(demoSeeders, seeder) }

// DemoSeeders returns the registered seeders.
func DemoSeeders() []func(t *Tx, app *App) error { return demoSeeders }
