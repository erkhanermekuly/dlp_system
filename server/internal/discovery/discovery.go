// Package discovery is the search for protected data at rest (ТЗ 2.1, DS-01 … DS-03): tasks that tell agents where
// and when to look, the runs the agents report and what they found — the file, its owner, who may read it and what
// detectors found in it, never its content.
//
// The agent takes its tasks with its policies, scans at low priority, pauses while the person works at the computer
// and inspects each file the way it inspects a file written to a removable medium.
package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"universitydlp/internal/core"
)

func init() {
	core.RegisterModule(core.Module{Name: "discovery", Routes: register, Background: background})
	core.RegisterAgentPolicyPart(agentTasks)
}

// Task is a task of the search.
type Task struct {
	ID          string `db:"id"`
	Name        string `db:"name"`
	Description string `db:"description"`
	Scope       string `db:"scope"`
	Paths       string `db:"paths"`
	Schedule    string `db:"schedule"`
	Weekday     int    `db:"weekday"`
	Hour        int    `db:"hour"`
	IdleMinutes int    `db:"idle_minutes"`
	Status      string `db:"status"`
	RunNowAt    string `db:"run_now_at"`
	CreatedBy   string `db:"created_by"`
	CreatedAt   string `db:"created_at"`
	UpdatedAt   string `db:"updated_at"`
}

// Scope names the computers of a task, as the scope of a policy.
type Scope struct {
	Department  string   `json:"department"`
	Group       string   `json:"group"`
	EndpointIDs []string `json:"endpoint_ids"`
}

// Run is one scan of one computer.
type Run struct {
	ID            string `db:"id" json:"id"`
	TaskID        string `db:"task_id" json:"task_id"`
	EndpointID    string `db:"endpoint_id" json:"endpoint_id"`
	Hostname      string `db:"hostname" json:"hostname"`
	State         string `db:"state" json:"state"`
	StartedAt     string `db:"started_at" json:"started_at"`
	FinishedAt    string `db:"finished_at" json:"finished_at"`
	FilesScanned  int64  `db:"files_scanned" json:"files_scanned"`
	FilesFound    int64  `db:"files_found" json:"files_found"`
	BytesScanned  int64  `db:"bytes_scanned" json:"bytes_scanned"`
	PausedSeconds int64  `db:"paused_seconds" json:"paused_seconds"`
	Note          string `db:"note" json:"note"`
}

// Finding is a file in which something was found.
type Finding struct {
	ID              string `db:"id"`
	RunID           string `db:"run_id"`
	TaskID          string `db:"task_id"`
	EndpointID      string `db:"endpoint_id"`
	Hostname        string `db:"hostname"`
	Path            string `db:"path"`
	Size            int64  `db:"size"`
	ModifiedAt      string `db:"modified_at"`
	Owner           string `db:"owner"`
	Readers         string `db:"readers"`
	OpenToAll       bool   `db:"open_to_all"`
	Format          string `db:"format"`
	Classifications string `db:"classifications"`
	Policies        string `db:"policies"`
	FoundAt         string `db:"found_at"`
	Search          string `db:"search"`
}

// AllFixedDrives in the paths of a task means every local disk of the computer.
const AllFixedDrives = "fixed_drives"

func register(app *core.App) {
	app.Route("GET /api/v1/discovery/tasks", core.Permission("read"), listTasks)
	app.Route("POST /api/v1/discovery/tasks", core.Permission("policies"), createTask)
	app.Route("PATCH /api/v1/discovery/tasks/{task_id}", core.Permission("policies"), changeTask)
	app.Route("POST /api/v1/discovery/tasks/{task_id}/run-now", core.Permission("policies"), runNow)
	app.Route("GET /api/v1/discovery/runs", core.Permission("read"), listRuns)
	app.Route("GET /api/v1/discovery/findings", core.Permission("read"), listFindings)
	app.Route("GET /api/v1/discovery/findings.csv", core.Permission("export"), exportFindings)
	app.Route("POST /api/v1/agents/discovery/runs", core.Agent, startRun)
	app.Route("POST /api/v1/agents/discovery/runs/{run_id}/findings", core.Agent, addFindings)
	app.Route("POST /api/v1/agents/discovery/runs/{run_id}/finish", core.Agent, finishRun)
}

func decode[T any](raw string) T {
	var out T
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

func encode(value any) string {
	data, _ := json.Marshal(value)
	return string(data)
}

func taskJSON(task *Task) core.M {
	scope := decode[Scope](task.Scope)
	if scope.EndpointIDs == nil {
		scope.EndpointIDs = []string{}
	}
	return core.M{"id": task.ID, "name": task.Name, "description": task.Description, "scope": scope, "paths": decode[[]string](task.Paths),
		"schedule": task.Schedule, "weekday": task.Weekday, "hour": task.Hour, "idle_minutes": task.IdleMinutes, "status": task.Status,
		"run_now_at": task.RunNowAt, "created_by": task.CreatedBy, "created_at": task.CreatedAt, "updated_at": task.UpdatedAt}
}

// scopeConfig lets the scope of a task be decided as the scope of a policy.
func scopeConfig(scope Scope) core.PolicyConfig {
	config := core.DefaultPolicy()
	config.Department, config.Group, config.EndpointIDs = scope.Department, scope.Group, scope.EndpointIDs
	if config.EndpointIDs == nil {
		config.EndpointIDs = []string{}
	}
	return config
}

type taskInput struct {
	Name        *string   `json:"name"`
	Description *string   `json:"description"`
	Scope       *Scope    `json:"scope"`
	Paths       *[]string `json:"paths"`
	Schedule    *string   `json:"schedule"`
	Weekday     *int      `json:"weekday"`
	Hour        *int      `json:"hour"`
	IdleMinutes *int      `json:"idle_minutes"`
	Status      *string   `json:"status"`
}

// apply checks the fields given and writes them into the task.
func (in *taskInput) apply(task *Task) error {
	var v core.Check
	if in.Name != nil {
		task.Name = strings.TrimSpace(*in.Name)
	}
	if in.Description != nil {
		task.Description = strings.TrimSpace(*in.Description)
	}
	if in.Scope != nil {
		scope := *in.Scope
		scope.Department, scope.Group = strings.TrimSpace(scope.Department), strings.TrimSpace(scope.Group)
		if scope.EndpointIDs == nil {
			scope.EndpointIDs = []string{}
		}
		v.Max("scope", len(scope.EndpointIDs), 1000)
		task.Scope = encode(scope)
	}
	if in.Paths != nil {
		paths := []string{}
		for _, path := range *in.Paths {
			if path = strings.TrimSpace(path); path != "" {
				paths = append(paths, path)
				v.That(path == AllFixedDrives || len(path) <= 500 && (strings.HasPrefix(path, `\\`) || len(path) >= 3 && path[1] == ':' && (path[2] == '\\' || path[2] == '/')),
					"paths", "Путь вида C:\\Users, \\\\сервер\\папка или «все локальные диски»: "+path)
			}
		}
		v.That(len(paths) >= 1 && len(paths) <= 50, "paths", "Укажите от 1 до 50 мест")
		task.Paths = encode(paths)
	}
	if in.Schedule != nil {
		task.Schedule = *in.Schedule
	}
	if in.Weekday != nil {
		task.Weekday = *in.Weekday
	}
	if in.Hour != nil {
		task.Hour = *in.Hour
	}
	if in.IdleMinutes != nil {
		task.IdleMinutes = *in.IdleMinutes
	}
	if in.Status != nil {
		task.Status = *in.Status
	}
	v.Len("name", task.Name, 3, 200)
	v.Len("description", task.Description, 0, 2000)
	v.OneOf("schedule", task.Schedule, "once", "daily", "weekly")
	v.Range("weekday", task.Weekday, 0, 6)
	v.Range("hour", task.Hour, 0, 23)
	v.Range("idle_minutes", task.IdleMinutes, 0, 120)
	v.OneOf("status", task.Status, "active", "paused", "archived")
	return v.Err()
}

func listTasks(c *core.Ctx) (any, error) {
	tasks, err := core.Select[Task](c.Tx, "SELECT * FROM discovery_tasks WHERE status<>'archived' ORDER BY created_at DESC")
	if err != nil {
		return nil, err
	}
	endpoints, err := core.LoadEndpoints(c.Tx, "WHERE "+core.Computers)
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for i := range tasks {
		item := taskJSON(&tasks[i])
		config := scopeConfig(decode[Scope](tasks[i].Scope))
		computers := 0
		for j := range endpoints {
			if endpoints[j].Registered && endpoints[j].Enabled && core.Assigned(&config, &endpoints[j]) {
				computers++
			}
		}
		item["computers"] = computers
		// The latest run of each computer: how many are running, done, failed, and what they found.
		runs, err := core.Select[Run](c.Tx, "SELECT * FROM discovery_runs WHERE task_id=? ORDER BY started_at DESC", tasks[i].ID)
		if err != nil {
			return nil, err
		}
		latest := map[string]bool{}
		states := map[string]int{}
		var found int64
		last := ""
		for _, run := range runs {
			if latest[run.EndpointID] {
				continue
			}
			latest[run.EndpointID] = true
			states[run.State]++
			found += run.FilesFound
			if run.StartedAt > last {
				last = run.StartedAt
			}
		}
		item["runs"], item["files_found"], item["last_run_at"] = states, found, last
		out = append(out, item)
	}
	return out, nil
}

func createTask(c *core.Ctx) (any, error) {
	var input taskInput
	if err := c.Bind(&input); err != nil {
		return nil, err
	}
	now := core.Now()
	task := Task{ID: core.UID(), Scope: encode(Scope{EndpointIDs: []string{}}), Paths: encode([]string{AllFixedDrives}), Schedule: "weekly", Weekday: 6,
		Hour: 13, IdleMinutes: 5, Status: "active", CreatedBy: c.User.Username, CreatedAt: now, UpdatedAt: now}
	if err := input.apply(&task); err != nil {
		return nil, err
	}
	if err := core.Insert(c.Tx, "discovery_tasks", &task); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "discovery.task_created", task.ID, taskJSON(&task)); err != nil {
		return nil, err
	}
	return core.Created(taskJSON(&task)), nil
}

func lockTask(c *core.Ctx) (*Task, error) {
	task, err := core.Get[Task](c.Tx, "SELECT * FROM discovery_tasks WHERE id=?"+c.Tx.ForUpdate(), c.Param("task_id"))
	if err != nil {
		return nil, err
	}
	if task == nil {
		return nil, core.NotFound()
	}
	return task, nil
}

func saveTask(c *core.Ctx, task *Task) error {
	task.UpdatedAt = core.Now()
	_, err := c.Tx.Exec("UPDATE discovery_tasks SET name=?, description=?, scope=?, paths=?, schedule=?, weekday=?, hour=?, idle_minutes=?, status=?, run_now_at=?, updated_at=? WHERE id=?",
		task.Name, task.Description, task.Scope, task.Paths, task.Schedule, task.Weekday, task.Hour, task.IdleMinutes, task.Status, task.RunNowAt, task.UpdatedAt, task.ID)
	return err
}

func changeTask(c *core.Ctx) (any, error) {
	task, err := lockTask(c)
	if err != nil {
		return nil, err
	}
	var input taskInput
	if err := c.Bind(&input); err != nil {
		return nil, err
	}
	if err := input.apply(task); err != nil {
		return nil, err
	}
	if err := saveTask(c, task); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "discovery.task_changed", task.ID, taskJSON(task)); err != nil {
		return nil, err
	}
	return taskJSON(task), nil
}

// runNow asks the computers of the task to scan at the next contact, whatever the schedule says.
func runNow(c *core.Ctx) (any, error) {
	task, err := lockTask(c)
	if err != nil {
		return nil, err
	}
	if task.Status != "active" {
		return nil, core.Fail(409, "Задание приостановлено")
	}
	task.RunNowAt = core.Now()
	if err := saveTask(c, task); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "discovery.run_requested", task.ID, core.M{"name": task.Name}); err != nil {
		return nil, err
	}
	return taskJSON(task), nil
}

func listRuns(c *core.Ctx) (any, error) {
	runs, err := core.Select[Run](c.Tx, "SELECT * FROM discovery_runs WHERE task_id=? ORDER BY started_at DESC LIMIT 500", c.Query("task_id"))
	if err != nil {
		return nil, err
	}
	if runs == nil {
		runs = []Run{}
	}
	return runs, nil
}

func findingJSON(f *Finding) core.M {
	return core.M{"id": f.ID, "run_id": f.RunID, "task_id": f.TaskID, "endpoint_id": f.EndpointID, "hostname": f.Hostname, "path": f.Path, "size": f.Size,
		"modified_at": f.ModifiedAt, "owner": f.Owner, "readers": decode[[]string](f.Readers), "open_to_all": f.OpenToAll, "format": f.Format,
		"classifications": decode[[]core.M](f.Classifications), "policies": decode[[]core.M](f.Policies), "found_at": f.FoundAt}
}

// findingsQuery builds the filter of the report: task, computer, detector, files open to everybody, a part of the path.
func findingsQuery(c *core.Ctx) (string, []any) {
	where := []string{"1=1"}
	args := []any{}
	if task := c.Query("task_id"); task != "" {
		where, args = append(where, "task_id=?"), append(args, task)
	}
	if endpoint := c.Query("endpoint_id"); endpoint != "" {
		where, args = append(where, "endpoint_id=?"), append(args, endpoint)
	}
	if classifier := c.Query("classifier"); classifier != "" {
		where, args = append(where, "classifications LIKE ?"), append(args, `%"`+strings.ReplaceAll(classifier, "%", "")+`"%`)
	}
	if c.Query("open") == "1" {
		where = append(where, "open_to_all=?")
		args = append(args, true)
	}
	if q := strings.TrimSpace(c.Query("q")); q != "" {
		where, args = append(where, "search LIKE ?"), append(args, "%"+strings.ReplaceAll(strings.ToLower(q), "%", "")+"%")
	}
	return " WHERE " + strings.Join(where, " AND "), args
}

func listFindings(c *core.Ctx) (any, error) {
	where, args := findingsQuery(c)
	limit, err := c.QueryInt("limit", 100)
	if err != nil {
		return nil, err
	}
	offset, err := c.QueryInt("offset", 0)
	if err != nil {
		return nil, err
	}
	limit, offset = max(1, min(limit, 500)), max(0, offset)
	total, err := core.Scalar[int64](c.Tx, "SELECT COUNT(*) FROM discovery_findings"+where, args...)
	if err != nil {
		return nil, err
	}
	rows, err := core.Select[Finding](c.Tx, "SELECT * FROM discovery_findings"+where+fmt.Sprintf(" ORDER BY found_at DESC, path LIMIT %d OFFSET %d", limit, offset), args...)
	if err != nil {
		return nil, err
	}
	items := []core.M{}
	for i := range rows {
		items = append(items, findingJSON(&rows[i]))
	}
	return core.M{"items": items, "total": total}, nil
}

func exportFindings(c *core.Ctx) (any, error) {
	where, args := findingsQuery(c)
	rows, err := core.Select[Finding](c.Tx, "SELECT * FROM discovery_findings"+where+" ORDER BY hostname, path LIMIT 100000", args...)
	if err != nil {
		return nil, err
	}
	header := []string{"Компьютер", "Путь", "Размер", "Изменён", "Владелец", "Кто может читать", "Открыт всем", "Тип", "Найдено", "Политики", "Найден"}
	table := [][]string{}
	for _, f := range rows {
		found := []string{}
		for _, item := range decode[[]core.M](f.Classifications) {
			found = append(found, fmt.Sprintf("%v: %v", item["id"], item["count"]))
		}
		policies := []string{}
		for _, item := range decode[[]core.M](f.Policies) {
			policies = append(policies, fmt.Sprint(item["name"]))
		}
		open := "нет"
		if f.OpenToAll {
			open = "да"
		}
		table = append(table, []string{f.Hostname, f.Path, fmt.Sprint(f.Size), f.ModifiedAt, f.Owner, strings.Join(decode[[]string](f.Readers), "; "), open, f.Format,
			strings.Join(found, "; "), strings.Join(policies, "; "), f.FoundAt})
	}
	if err := c.Audit(c.User.Username, "discovery.findings_exported", c.Query("task_id"), core.M{"rows": len(rows)}); err != nil {
		return nil, err
	}
	return core.CSV("discovery-findings.csv", header, table), nil
}

// ---- the agent ----

// agentTasks adds the active tasks of this computer to the answer with its policies.
func agentTasks(t *core.Tx, endpoint *core.Endpoint, answer core.M) error {
	tasks, err := core.Select[Task](t, "SELECT * FROM discovery_tasks WHERE status='active'")
	if err != nil {
		return err
	}
	out := []core.M{}
	for i := range tasks {
		config := scopeConfig(decode[Scope](tasks[i].Scope))
		if !core.Assigned(&config, endpoint) {
			continue
		}
		out = append(out, core.M{"id": tasks[i].ID, "name": tasks[i].Name, "paths": decode[[]string](tasks[i].Paths), "schedule": tasks[i].Schedule,
			"weekday": tasks[i].Weekday, "hour": tasks[i].Hour, "idle_minutes": tasks[i].IdleMinutes, "run_now_at": tasks[i].RunNowAt, "updated_at": tasks[i].UpdatedAt})
	}
	answer["discovery"] = out
	return nil
}

func startRun(c *core.Ctx) (any, error) {
	var body struct {
		TaskID string `json:"task_id"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	task, err := core.Get[Task](c.Tx, "SELECT * FROM discovery_tasks WHERE id=?", body.TaskID)
	if err != nil {
		return nil, err
	}
	config := core.PolicyConfig{}
	if task != nil {
		config = scopeConfig(decode[Scope](task.Scope))
	}
	if task == nil || task.Status != "active" || !core.Assigned(&config, c.Endpoint) {
		return nil, core.Fail(409, "Задание не действует для этого компьютера")
	}
	// A run left unfinished (the computer was switched off) is closed by the new one.
	if _, err := c.Tx.Exec("UPDATE discovery_runs SET state='interrupted', finished_at=? WHERE task_id=? AND endpoint_id=? AND state='running'", core.Now(), task.ID, c.Endpoint.ID); err != nil {
		return nil, err
	}
	run := Run{ID: core.UID(), TaskID: task.ID, EndpointID: c.Endpoint.ID, Hostname: c.Endpoint.Hostname, State: "running", StartedAt: core.Now()}
	if err := core.Insert(c.Tx, "discovery_runs", &run); err != nil {
		return nil, err
	}
	return core.Created(core.M{"run_id": run.ID}), nil
}

func agentRun(c *core.Ctx) (*Run, error) {
	run, err := core.Get[Run](c.Tx, "SELECT * FROM discovery_runs WHERE id=?"+c.Tx.ForUpdate(), c.Param("run_id"))
	if err != nil {
		return nil, err
	}
	if run == nil || run.EndpointID != c.Endpoint.ID {
		return nil, core.NotFound()
	}
	if run.State != "running" {
		return nil, core.Fail(409, "Проход уже завершён")
	}
	return run, nil
}

type findingInput struct {
	Path            string   `json:"path"`
	Size            int64    `json:"size"`
	ModifiedAt      string   `json:"modified_at"`
	Owner           string   `json:"owner"`
	Readers         []string `json:"readers"`
	OpenToAll       bool     `json:"open_to_all"`
	Format          string   `json:"format"`
	Classifications []core.M `json:"classifications"`
	KeyContainers   []string `json:"key_containers"`
}

func addFindings(c *core.Ctx) (any, error) {
	run, err := agentRun(c)
	if err != nil {
		return nil, err
	}
	var body struct {
		Findings []findingInput `json:"findings"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	if len(body.Findings) > 500 {
		return nil, core.Invalid("findings", "Не больше 500 находок за раз")
	}
	assigned, err := core.AssignedPolicies(c.Tx, c.Endpoint)
	if err != nil {
		return nil, err
	}
	now := core.Now()
	for _, in := range body.Findings {
		if strings.TrimSpace(in.Path) == "" || len(in.Classifications) == 0 && len(in.KeyContainers) == 0 {
			continue
		}
		readers := in.Readers
		if len(readers) > 50 {
			readers = readers[:50]
		}
		for i := range readers {
			readers[i] = core.Truncate(readers[i], 200)
		}
		classifications := []any{}
		counts := []core.M{}
		for _, item := range in.Classifications {
			if len(counts) >= 50 {
				break
			}
			counts = append(counts, core.M{"id": core.Truncate(fmt.Sprint(item["id"]), 100), "count": item["count"]})
			classifications = append(classifications, counts[len(counts)-1])
		}
		keys := []any{}
		for _, kind := range in.KeyContainers {
			keys = append(keys, kind)
		}
		// Which policies of this computer the file meets, decided as for a file the agent inspected.
		details := core.M{"path": in.Path, "classifications": classifications, "key_containers": keys, "inspection_status": "inspected"}
		policies := []core.M{}
		for i := range assigned {
			if assigned[i].Config.Channel != "file" {
				continue
			}
			config := assigned[i].Config
			config.Location = "any"
			if core.Evaluate(&config, "file.discovered", details, false)["matched"] == true {
				policies = append(policies, core.M{"id": assigned[i].ID, "name": assigned[i].Name, "severity": assigned[i].Config.Severity})
			}
		}
		if len(keys) > 0 {
			counts = append(counts, core.M{"id": core.EDSKeyClassifier, "count": float64(len(keys))})
		}
		finding := Finding{ID: core.UID(), RunID: run.ID, TaskID: run.TaskID, EndpointID: run.EndpointID, Hostname: run.Hostname,
			Path: core.Truncate(in.Path, 2000), Size: in.Size, ModifiedAt: core.Truncate(in.ModifiedAt, 40), Owner: core.Truncate(in.Owner, 300),
			Readers: encode(readers), OpenToAll: in.OpenToAll, Format: core.Truncate(in.Format, 40), Classifications: encode(counts),
			Policies: encode(policies), FoundAt: now}
		finding.Search = core.Truncate(strings.ToLower(finding.Hostname+" "+finding.Path+" "+finding.Owner), 2600)
		if err := core.Insert(c.Tx, "discovery_findings", &finding); err != nil {
			return nil, err
		}
		run.FilesFound++
	}
	if _, err := c.Tx.Exec("UPDATE discovery_runs SET files_found=? WHERE id=?", run.FilesFound, run.ID); err != nil {
		return nil, err
	}
	return core.M{"files_found": run.FilesFound}, nil
}

func finishRun(c *core.Ctx) (any, error) {
	run, err := agentRun(c)
	if err != nil {
		return nil, err
	}
	var body struct {
		State         string `json:"state"`
		FilesScanned  int64  `json:"files_scanned"`
		BytesScanned  int64  `json:"bytes_scanned"`
		PausedSeconds int64  `json:"paused_seconds"`
		Note          string `json:"note"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.OneOf("state", body.State, "done", "failed", "stopped")
	if err := v.Err(); err != nil {
		return nil, err
	}
	if _, err := c.Tx.Exec("UPDATE discovery_runs SET state=?, finished_at=?, files_scanned=?, bytes_scanned=?, paused_seconds=?, note=? WHERE id=?",
		body.State, core.Now(), max(0, body.FilesScanned), max(0, body.BytesScanned), max(0, body.PausedSeconds), core.Truncate(body.Note, 500), run.ID); err != nil {
		return nil, err
	}
	// A complete scan replaces what earlier scans of this task found on this computer.
	if body.State == "done" {
		if _, err := c.Tx.Exec("DELETE FROM discovery_findings WHERE task_id=? AND endpoint_id=? AND run_id<>?", run.TaskID, run.EndpointID, run.ID); err != nil {
			return nil, err
		}
	}
	return core.M{"state": body.State}, nil
}

// background closes runs nobody finished for two days and forgets runs older than 180 days (their findings are
// replaced by newer runs; those of an old run nobody replaced go with it).
func background(ctx context.Context, app *core.App) {
	app.Go(func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			_ = app.DB.InTx(func(t *core.Tx) error {
				stale := core.Stamp(time.Now().UTC().Add(-48 * time.Hour))
				if _, err := t.Exec("UPDATE discovery_runs SET state='interrupted', finished_at=? WHERE state='running' AND started_at<?", core.Now(), stale); err != nil {
					return err
				}
				old := core.Stamp(time.Now().UTC().Add(-180 * 24 * time.Hour))
				if _, err := t.Exec("DELETE FROM discovery_findings WHERE run_id IN (SELECT id FROM discovery_runs WHERE started_at<?)", old); err != nil {
					return err
				}
				_, err := t.Exec("DELETE FROM discovery_runs WHERE started_at<?", old)
				return err
			})
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	})
}
