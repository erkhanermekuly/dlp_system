# Porting the server from Python to Go: working rules

The server of release 0.5.0 was the Python program in `backend/app/` (removed from the tree; see commit `9c214dd`
and earlier in Git history). It has been replaced by the Go program in `server/`. The API must not change: same routes, same JSON, same status codes, same Russian
messages, same audit actions, same database rows. The web console (`frontend/`) and the Windows agent
keep working without modification, and an existing database keeps its data.

The proof of an equal port is the contract suite in `server/contract/`: the API tests of release 0.5.0,
run against a real `dlp-server` process. A module is done when its tests pass.

## Layout

    server/
      cmd/dlp-server/         entry point; mod_<name>.go imports one feature module each
      internal/core/          kernel: storage, HTTP, sign-in, audit, policy rules, event intake (done)
      internal/console/       routes of the former backend/app/main.py (done) - read it as the example of the style
      internal/inspect/       document text extraction, runs in a child process (done)
      internal/<module>/      one package per feature module
      contract/               pytest suite + harness (Python is test tooling only, never part of the server)

A feature module is a package with an `init` function:

```go
func init() {
	core.RegisterModule(core.Module{Name: "enterprise", Routes: register})
}
func register(app *core.App) {
	app.Route("GET /api/v1/classifiers", core.Permission("read"), classifiers)
}
```

and one file `cmd/dlp-server/mod_<name>.go`:

```go
//go:build !no_<name>

package main

import _ "universitydlp/internal/<name>"
```

The build tag lets another developer build the server without your module while it does not compile yet.

## The kernel (`internal/core`) - read the source, it is short

- `db.go` - `core.Tx` with `Exec`, `Query`, `Row`, `Savepoint`, `ForUpdate()`; generic helpers
  `core.Select[T]`, `core.Get[T]` (nil when no row), `core.Scalar[T]`, `core.Column[T]`, `core.Insert`,
  `core.Update(t, table, &row, keyColumns...)`, `core.In(slice)`, `core.Like(column, text, &args)`,
  `core.IsUnique(err)`; `core.JSON` (raw JSON column: `.Map()`, `.List()`, `.Strings()`, `.Decode(&v)`),
  `core.ToJSON(v)`, `core.M` (= `map[string]any`).
- `models.go` - one struct per table with `db` tags. `Select` maps columns to fields by name, so
  `SELECT e.*, x.hostname AS hostname` fills a struct that embeds `core.Event` and adds `Hostname`.
- `http.go` - `app.Route(pattern, auth, handler)`; `core.Ctx` (`c.Tx`, `c.User`, `c.Endpoint`, `c.Body`,
  `c.Param`, `c.Query`, `c.QueryInt`, `c.Bind`, `c.Audit`, `c.Commit`, `c.AfterCommit`, `c.ClientIP`);
  errors `core.Fail(status, "text")`, `core.NotFound()`, `core.Invalid(field, "text")` (422);
  answers: return a value (200 JSON), `core.Created(v)` (201), `core.File(name, type, bytes)`,
  `&core.Response{...}`; validation with `core.Check`.
- `auth.go` - `core.Public`, `core.Session`, `core.Permission("x")`, `core.Agent`; `core.Effective`,
  `core.Can`, `core.SetRoles`, `core.UserJSON`, `core.AccessVersion`, `core.BumpAccessRevision`,
  `core.DepartmentScope`, `core.Roles`, `core.RoleNames`, `core.PermissionNames`, `core.Privileged`.
- `crypto.go` - `core.Now()`, `core.Stamp(t)`, `core.ParseTime`, `core.UID()`, `core.Digest`, `core.Token(n)`,
  `core.Canonical(v)` (= Python `canonical`), `core.Encrypt/Decrypt` (Fernet), `core.EvidenceKey()`,
  `core.MFAKey()`, `core.HashPassword/VerifyPassword`, `core.TOTP`, `core.SecretKey(env, file, fernet)`.
- `audit.go` - `core.SignedAudit`, `core.AuditIntegrity`, `core.AuditHMAC(v)` (HMAC of canonical v with the audit key).
- `rules.go` - `core.PolicyConfig`, `core.ParsePolicy`, `core.Assigned`, `core.Evaluate`, `core.Classify`, `core.Catalog`.
- `platform.go` - `core.LoadEndpoints`, `core.EndpointByID`, `core.EndpointStatus`, `core.EndpointJSON`,
  `core.EventJSON`, `core.IncidentJSON`, `core.PolicyJSON`, `core.GetSetting/PutSetting`,
  `core.MonitorConfiguration`, `core.MonitorDefaults`, `core.ActivePolicies`, `core.AssignedPolicies`,
  `core.EnforcementMechanism`, `core.Trusted`, `core.EnsureDepartment`, `core.EnsureGroup`, `core.SetGroups`,
  `core.CompareVersions`, `core.NoteVersion`, `core.TargetVersion`, `core.SetTargetVersion`, `core.RecordDevice`.
- `ingest.go` - `core.Ingest(c, endpoint, &batch)`, `core.BatchInput` with `Validate()`.
- `notify.go` - `core.MailNotify`, `core.MailStatus`. `csv.go` - `core.CSV(name, header, rows)`.
- `module.go` - `core.RegisterModule`.

Python name -> Go: `m.audit(db, actor, action, target, details)` -> `c.Audit(actor, action, target, details)`;
`m.permitted("x")` -> `core.Permission("x")`; `m.current` -> `core.Session`; `m.agent` -> `core.Agent`;
`m.digest` -> `core.Digest`; `m.PASSWORD.hash/verify` -> `core.HashPassword/VerifyPassword`;
`m.MFA_REQUIRED` -> `c.App.MFARequired()`; `m.MFA_MODE` -> `c.App.MFAMode()`; `m.mfa_available()` ->
`c.App.MFAAvailable()`; `m.COOKIE_SECURE` -> `c.App.Cfg.CookieSecure`; `m.ingest` -> `core.Ingest`;
`now()` -> `core.Now()`; `uid()` -> `core.UID()`; `HTTPException(404)` -> `core.NotFound()`.

## Rules that are easy to break

1. **One transaction per request**: use `c.Tx` for everything. Never touch `c.App.DB` inside a handler:
   SQLite has a single connection and the request would wait for itself forever. Background work uses
   `app.DB.InTx(func(t *core.Tx) error {...})`.
2. **SQL for two dialects** (SQLite and PostgreSQL): placeholders are `?`; pass booleans as parameters
   (`enabled=?` with `true`), never as literals; quote the reserved column names `"group"` and `"key"`;
   use `c.Tx.ForUpdate()` instead of writing `FOR UPDATE`; no `ILIKE` (use `core.Like`); JSON columns are
   text for the code - read them with `core.JSON`, change them in Go, write them back whole.
   Timestamps are text in UTC (`core.Now()`), compared as strings exactly as the Python code does.
3. **Same answers**: status codes, `detail` texts (copy the Russian strings exactly), field names and
   value types of the JSON, `201` where Python has `status_code=201`. Lists that are empty are `[]`, not `null`
   (`out := []core.M{}`), objects that are empty are `{}`.
4. **Validation**: what pydantic rejected with 422 must be rejected with 422 (`core.Check`, `core.Invalid`).
   A handler-level `HTTPException(422, "text")` is `core.Fail(422, "text")` (detail is a string there).
5. **Environment variables are read when used**, not at start-up (`os.Getenv` inside the function):
   tests change them while the server runs.
6. **Audit**: every `m.audit(...)` call of the Python code has its `c.Audit(...)` with the same action,
   target and details.
7. An error answer rolls the transaction back. If Python committed before raising, call `c.Commit()` first.
8. Do not edit files of other modules or existing files of `internal/core`. A helper you miss goes
   into your own package. If the kernel really lacks something general, add it in a new file
   `internal/core/x_<module>.go` and say so in your report. A bug in the kernel: fix it minimally,
   make sure `go build ./internal/core/` passes at once, and report the exact change.
9. Code style: `gofmt`, comments in English that say why, no dead code, no TODOs. Keep it simple.

## Building and testing

    cd server
    .\go.ps1 build ./...                      # Go toolchain from data\go; on other shells set GOROOT/GOFLAGS=-mod=mod
    .\go.ps1 vet ./internal/<module>/
    cd contract
    $env:DLP_BUILD_TAGS = 'no_reports no_registry'   # leave out modules of others that do not compile yet
    ..\..\.venv\Scripts\python.exe -m pytest test_enterprise.py -x -q

The harness (`contract/harness.py`) builds the server into a temporary folder, starts it on a free port
with a throwaway SQLite database and stops it at the end; several runs may go in parallel. The log of
the server is attached to a failing test. Tests reach server internals only through hooks
`POST /api/v1/_test/<name>` (see `internal/console/hooks.go`; they exist only with `DLP_TEST_HOOKS=true`).
`contract/app/` holds what the tests import besides HTTP: the SQLAlchemy models for direct database
checks and small shims over the hooks. A test may be changed only where it reaches into Python
internals that no longer exist; never weaken an assertion about the API.

Regular expressions of policies now use Go's RE2 syntax (linear time, so there is no per-rule timeout).
