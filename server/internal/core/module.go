package core

import "context"

// Module is a feature of the server that lives in its own package (modular monolith): it adds routes,
// may run periodic work and may serve extra commands of the dlp-server program.
type Module struct {
	Name string
	// Routes registers the HTTP routes.
	Routes func(app *App)
	// Background starts periodic work; it must return quickly, run the work with app.Go (the server waits for it
	// when it stops) and end it when ctx is done.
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

// AgentPolicyPart adds what a module tells an agent to the answer of GET /api/v1/agents/policy (tasks of the search
// for data at rest, for example). It must not fail on a computer the module has nothing for.
type AgentPolicyPart func(t *Tx, endpoint *Endpoint, answer M) error

var agentPolicyParts []AgentPolicyPart

// RegisterAgentPolicyPart is called from the init of a module.
func RegisterAgentPolicyPart(part AgentPolicyPart) { agentPolicyParts = append(agentPolicyParts, part) }

// AddAgentPolicyParts lets every module add its part to the answer for an agent.
func AddAgentPolicyParts(t *Tx, endpoint *Endpoint, answer M) error {
	for _, part := range agentPolicyParts {
		if err := part(t, endpoint, answer); err != nil {
			return err
		}
	}
	return nil
}
