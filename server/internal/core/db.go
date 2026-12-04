// Package core is the kernel of the server: storage, sign-in, audit, policy rules and event intake.
// Feature modules (console, enterprise, operations, registry, reports) register their routes on core.App.
package core

import (
	"bytes"
	"database/sql"
	"database/sql/driver"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

// DB is the storage of the system. PostgreSQL is the production database; a single SQLite file serves a
// local installation and the test fixtures. SQL is written once with "?" placeholders and reserved
// column names in double quotes; Rebind adapts it to the dialect.
type DB struct {
	SQL     *sql.DB
	Dialect string // "postgres" or "sqlite"
	Path    string // file of a SQLite database, empty otherwise
}

// ApplicationName is how the sessions of the server introduce themselves to PostgreSQL.
const ApplicationName = "dlp-server"

// Open understands the addresses the installation scripts already use:
// sqlite:///./data/local.db, postgresql+psycopg://user:password@host/name, postgres://...
func Open(address string) (*DB, error) {
	return openDB(address, false)
}

func openDB(address string, readOnly bool) (*DB, error) {
	switch {
	case strings.HasPrefix(address, "sqlite:"):
		path := strings.TrimPrefix(strings.TrimPrefix(address, "sqlite:///"), "sqlite://")
		if path == "" || path == ":memory:" {
			return nil, errors.New("DATABASE_URL: укажите файл базы SQLite")
		}
		absolute, err := filepath.Abs(path)
		if err != nil {
			return nil, err
		}
		if !readOnly {
			if err := os.MkdirAll(filepath.Dir(absolute), 0o700); err != nil {
				return nil, err
			}
		}
		slashed := filepath.ToSlash(absolute)
		if !strings.HasPrefix(slashed, "/") {
			slashed = "/" + slashed
		}
		// _txlock=immediate: a transaction takes the write lock when it begins, so two writers queue
		// (busy_timeout) instead of failing halfway through.
		query := "_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)&_txlock=immediate"
		if readOnly {
			query = "mode=ro&_pragma=busy_timeout(10000)"
		}
		dsn := (&url.URL{Scheme: "file", Path: slashed, RawQuery: query}).String()
		handle, err := sql.Open("sqlite", dsn)
		if err != nil {
			return nil, err
		}
		// One connection: requests are served one after another, which is what a single-file database can do safely.
		handle.SetMaxOpenConns(1)
		return &DB{SQL: handle, Dialect: "sqlite", Path: absolute}, handle.Ping()
	case strings.HasPrefix(address, "postgres"):
		_, target, found := strings.Cut(address, "://")
		if !found {
			return nil, errors.New("DATABASE_URL: укажите адрес PostgreSQL")
		}
		rest := "://" + target
		// The sessions of the server name themselves: the database tells them from direct access by people (PV-03).
		if !strings.Contains(rest, "application_name=") {
			separator := "?"
			if strings.Contains(rest, "?") {
				separator = "&"
			}
			rest += separator + "application_name=" + ApplicationName
		}
		handle, err := sql.Open("pgx", "postgres"+rest)
		if err != nil {
			return nil, err
		}
		handle.SetMaxOpenConns(20)
		handle.SetConnMaxIdleTime(5 * time.Minute)
		return &DB{SQL: handle, Dialect: "postgres"}, handle.Ping()
	}
	return nil, errors.New("DATABASE_URL должен начинаться с sqlite:/// или postgresql://")
}

// Rebind turns "?" placeholders into $1, $2... for PostgreSQL.
func (d *DB) Rebind(query string) string {
	if d.Dialect != "postgres" || !strings.Contains(query, "?") {
		return query
	}
	var out strings.Builder
	n := 0
	quoted := false
	for _, r := range query {
		if r == '\'' {
			quoted = !quoted
		}
		if r == '?' && !quoted {
			n++
			out.WriteString("$" + strconv.Itoa(n))
			continue
		}
		out.WriteRune(r)
	}
	return out.String()
}

// Begin starts a transaction.
func (d *DB) Begin() (*Tx, error) {
	tx, err := d.SQL.Begin()
	if err != nil {
		return nil, err
	}
	return &Tx{tx: tx, db: d}, nil
}

// InTx runs work in a transaction of its own: committed when work returns nil, rolled back otherwise.
// Never call it while a request transaction is open on SQLite: there is one connection.
func (d *DB) InTx(work func(t *Tx) error) error {
	t, err := d.Begin()
	if err != nil {
		return err
	}
	if err := work(t); err != nil {
		_ = t.Rollback()
		return err
	}
	return t.Commit()
}

// Tx is a database transaction with the dialect differences hidden.
type Tx struct {
	tx     *sql.Tx
	db     *DB
	points int
	// committed runs once the transaction is durable (OnCommit).
	committed []func()
	// done is the work the transaction does only once (Once).
	done map[string]bool
}

func (t *Tx) Dialect() string { return t.db.Dialect }
func (t *Tx) Postgres() bool  { return t.db.Dialect == "postgres" }

// Commit makes the transaction durable, then runs what OnCommit registered.
func (t *Tx) Commit() error {
	if err := t.tx.Commit(); err != nil {
		return err
	}
	for _, work := range t.committed {
		work()
	}
	t.committed = nil
	return nil
}

func (t *Tx) Rollback() error {
	t.committed = nil
	return t.tx.Rollback()
}

// OnCommit runs work after the transaction commits, never when it is rolled back (sending a notice about a record
// that would otherwise not exist).
func (t *Tx) OnCommit(work func()) { t.committed = append(t.committed, work) }

// Once tells whether the work named by key is still to be done in this transaction and counts it as done from now on:
// what a batch repeats for every row (the account of a user name of the events) is written once. Work undone by a
// savepoint is forgotten, so it is done again.
func (t *Tx) Once(key string) bool {
	if t.done[key] {
		return false
	}
	if t.done == nil {
		t.done = map[string]bool{}
	}
	t.done[key] = true
	return true
}

// ForUpdate is appended to a SELECT that must lock its rows. SQLite already holds the write lock.
func (t *Tx) ForUpdate() string {
	if t.Postgres() {
		return " FOR UPDATE"
	}
	return ""
}

// Exec runs a statement and returns the number of affected rows.
func (t *Tx) Exec(query string, args ...any) (int64, error) {
	result, err := t.tx.Exec(t.db.Rebind(query), args...)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (t *Tx) Query(query string, args ...any) (*sql.Rows, error) {
	return t.tx.Query(t.db.Rebind(query), args...)
}

func (t *Tx) Row(query string, args ...any) *sql.Row {
	return t.tx.QueryRow(t.db.Rebind(query), args...)
}

// Savepoint runs work that may fail (a duplicate insert, for example) without spoiling the transaction.
func (t *Tx) Savepoint(work func() error) error {
	t.points++
	name := "sp" + strconv.Itoa(t.points)
	if _, err := t.tx.Exec("SAVEPOINT " + name); err != nil {
		return err
	}
	if err := work(); err != nil {
		_, _ = t.tx.Exec("ROLLBACK TO SAVEPOINT " + name)
		_, _ = t.tx.Exec("RELEASE SAVEPOINT " + name)
		t.done = nil
		return err
	}
	_, err := t.tx.Exec("RELEASE SAVEPOINT " + name)
	return err
}

// IsUnique reports whether err is a violated UNIQUE or PRIMARY KEY constraint.
func IsUnique(err error) bool {
	if err == nil {
		return false
	}
	text := err.Error()
	return strings.Contains(text, "UNIQUE constraint failed") || strings.Contains(text, "PRIMARY KEY") && strings.Contains(text, "constraint failed") ||
		strings.Contains(text, "SQLSTATE 23505") || strings.Contains(text, "duplicate key value")
}

// ---- JSON columns ----

// M is a JSON object.
type M = map[string]any

// JSON is the raw text of a JSON column. NULL and the JSON null are both an empty value.
type JSON []byte

func (j *JSON) Scan(value any) error {
	switch v := value.(type) {
	case nil:
		*j = nil
	case string:
		*j = JSON(v)
	case []byte:
		*j = append(JSON(nil), v...)
	default:
		return fmt.Errorf("JSON column: unexpected %T", value)
	}
	if bytes.Equal(bytes.TrimSpace(*j), []byte("null")) {
		*j = nil
	}
	return nil
}

func (j JSON) Value() (driver.Value, error) {
	if len(j) == 0 {
		return "null", nil
	}
	return string(j), nil
}

func (j JSON) MarshalJSON() ([]byte, error) {
	if len(j) == 0 {
		return []byte("null"), nil
	}
	return j, nil
}

func (j *JSON) UnmarshalJSON(data []byte) error {
	*j = append(JSON(nil), data...)
	return nil
}

// Decode reads the value into target; an empty value leaves target untouched.
func (j JSON) Decode(target any) error {
	if len(j) == 0 {
		return nil
	}
	return json.Unmarshal(j, target)
}

// Map returns the value as an object (empty when it is not one).
func (j JSON) Map() M {
	out := M{}
	_ = j.Decode(&out)
	if out == nil {
		out = M{}
	}
	return out
}

// List returns the value as an array (empty when it is not one).
func (j JSON) List() []any {
	out := []any{}
	_ = j.Decode(&out)
	if out == nil {
		out = []any{}
	}
	return out
}

// Strings returns the string items of an array value.
func (j JSON) Strings() []string {
	out := []string{}
	for _, item := range j.List() {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// Any returns the decoded value (nil for an empty one).
func (j JSON) Any() any {
	var out any
	_ = j.Decode(&out)
	return out
}

// ToJSON encodes a Go value for a JSON column. Non-ASCII text is kept readable.
func ToJSON(value any) JSON {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		panic("core.ToJSON: " + err.Error())
	}
	return JSON(bytes.TrimRight(buffer.Bytes(), "\n"))
}

// ---- rows <-> structs ----

type fieldPath []int

var (
	mappings   sync.Map // reflect.Type -> map[column]fieldPath
	columnsOf  sync.Map // reflect.Type -> []string in declaration order
	errNotRows = errors.New("core: destination must be a struct with db tags")
)

func describe(t reflect.Type) (map[string]fieldPath, []string) {
	if found, ok := mappings.Load(t); ok {
		names, _ := columnsOf.Load(t)
		return found.(map[string]fieldPath), names.([]string)
	}
	paths := map[string]fieldPath{}
	var names []string
	var walk func(t reflect.Type, prefix []int)
	walk = func(t reflect.Type, prefix []int) {
		for i := 0; i < t.NumField(); i++ {
			field := t.Field(i)
			path := append(append([]int{}, prefix...), i)
			if field.Anonymous && field.Type.Kind() == reflect.Struct {
				walk(field.Type, path)
				continue
			}
			tag := field.Tag.Get("db")
			if tag == "" || tag == "-" {
				continue
			}
			paths[tag] = path
			names = append(names, tag)
		}
	}
	walk(t, nil)
	mappings.Store(t, paths)
	columnsOf.Store(t, names)
	return paths, names
}

// Select runs a query and maps each row to T by column name (struct tag `db`). Columns without a field are skipped.
func Select[T any](t *Tx, query string, args ...any) ([]T, error) {
	var zero T
	kind := reflect.TypeOf(zero)
	if kind.Kind() != reflect.Struct {
		return nil, errNotRows
	}
	paths, _ := describe(kind)
	rows, err := t.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	out := []T{}
	for rows.Next() {
		var item T
		value := reflect.ValueOf(&item).Elem()
		targets := make([]any, len(columns))
		for i, column := range columns {
			if path, ok := paths[column]; ok {
				targets[i] = value.FieldByIndex(path).Addr().Interface()
			} else {
				targets[i] = new(any)
			}
		}
		if err := rows.Scan(targets...); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// Get returns the first row of a query, or nil when there is none.
func Get[T any](t *Tx, query string, args ...any) (*T, error) {
	rows, err := Select[T](t, query, args...)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return &rows[0], nil
}

// Scalar returns the first column of the first row; the zero value when there is no row or it is NULL.
func Scalar[T any](t *Tx, query string, args ...any) (T, error) {
	var value sql.Null[T]
	err := t.Row(query, args...).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return value.V, err
}

// Column returns the first column of every row.
func Column[T any](t *Tx, query string, args ...any) ([]T, error) {
	rows, err := t.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		var value T
		if err := rows.Scan(&value); err != nil {
			return nil, err
		}
		out = append(out, value)
	}
	return out, rows.Err()
}

func quote(name string) string { return `"` + name + `"` }

// Insert writes every tagged field of row (a pointer to a struct) into table.
func Insert(t *Tx, table string, row any) error {
	value := reflect.Indirect(reflect.ValueOf(row))
	paths, names := describe(value.Type())
	columns := make([]string, len(names))
	marks := make([]string, len(names))
	args := make([]any, len(names))
	for i, name := range names {
		columns[i], marks[i] = quote(name), "?"
		args[i] = value.FieldByIndex(paths[name]).Interface()
	}
	_, err := t.Exec("INSERT INTO "+table+" ("+strings.Join(columns, ",")+") VALUES ("+strings.Join(marks, ",")+")", args...)
	return err
}

// Update writes every tagged field of row except the key columns, for the row with those key values.
func Update(t *Tx, table string, row any, keys ...string) error {
	if len(keys) == 0 {
		keys = []string{"id"}
	}
	value := reflect.Indirect(reflect.ValueOf(row))
	paths, names := describe(value.Type())
	var sets, where []string
	var args, keyArgs []any
	for _, name := range names {
		isKey := false
		for _, key := range keys {
			isKey = isKey || key == name
		}
		if isKey {
			where = append(where, quote(name)+"=?")
			keyArgs = append(keyArgs, value.FieldByIndex(paths[name]).Interface())
		} else {
			sets = append(sets, quote(name)+"=?")
			args = append(args, value.FieldByIndex(paths[name]).Interface())
		}
	}
	if len(where) != len(keys) {
		return fmt.Errorf("core.Update %s: unknown key column", table)
	}
	_, err := t.Exec("UPDATE "+table+" SET "+strings.Join(sets, ",")+" WHERE "+strings.Join(where, " AND "), append(args, keyArgs...)...)
	return err
}

// In builds the body of an IN (...) list. An empty list matches nothing.
func In[T any](items []T) (string, []any) {
	if len(items) == 0 {
		return "NULL", nil
	}
	args := make([]any, len(items))
	for i, item := range items {
		args[i] = item
	}
	return strings.TrimSuffix(strings.Repeat("?,", len(items)), ","), args
}

// Like is a case-insensitive "contains" condition for a column expression; args receives the pattern.
// Both sides are folded by the database: SQLite folds only Latin letters, so folding the pattern here
// would stop a Cyrillic query from matching the very text it was copied from.
func Like(column string, text string, args *[]any) string {
	*args = append(*args, "%"+text+"%")
	return "lower(" + column + ") LIKE lower(?)"
}

// ---- schema ----

//go:embed migrations/*.sql
var migrationFiles embed.FS

// migrationSteps are the parts of migrations that SQL cannot do, by version. A step runs in the transaction of its
// migration, after the statements of the file.
var migrationSteps = map[int]func(t *Tx) error{
	24: fillEventAccounts, // the accounts of the user names of events stored before (eventstore_sql.go)
}

type migration struct {
	version int
	name    string
	script  string
}

func (d *DB) migrations() ([]migration, error) {
	entries, err := migrationFiles.ReadDir("migrations")
	if err != nil {
		return nil, err
	}
	var out []migration
	for _, entry := range entries {
		parts := strings.Split(strings.TrimSuffix(entry.Name(), ".sql"), ".")
		if len(parts) == 2 && parts[1] != d.Dialect {
			continue // written for the other dialect
		}
		number, err := strconv.Atoi(strings.SplitN(parts[0], "_", 2)[0])
		if err != nil {
			return nil, fmt.Errorf("migration %s: the name must start with a number", entry.Name())
		}
		script, err := migrationFiles.ReadFile("migrations/" + entry.Name())
		if err != nil {
			return nil, err
		}
		out = append(out, migration{number, parts[0], string(script)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	return out, nil
}

// splitStatements cuts a migration into statements at a semicolon that ends a line. A semicolon inside a
// dollar-quoted body ($$ … $$ or $name$ … $name$, the bodies of PostgreSQL functions) does not end a statement.
func splitStatements(script string) []string {
	var out []string
	start, quote := 0, ""
	for i := 0; i < len(script); i++ {
		switch {
		case script[i] == '$':
			end := strings.IndexByte(script[i+1:], '$')
			if end < 0 {
				continue
			}
			tag := script[i : i+end+2]
			if strings.ContainsAny(tag[1:len(tag)-1], " \t\n;'\"()") {
				continue // a positional parameter or text, not a quote tag
			}
			if quote == "" {
				quote = tag
			} else if quote == tag {
				quote = ""
			}
			i += len(tag) - 1
		case quote == "" && script[i] == ';' && i+1 < len(script) && script[i+1] == '\n':
			out = append(out, script[start:i])
			start = i + 2
		}
	}
	return append(out, script[start:])
}

func (d *DB) tableExists(t *Tx, name string) (bool, error) {
	if d.Dialect == "postgres" {
		found, err := Scalar[string](t, "SELECT to_regclass(?)::text", name)
		return found != "", err
	}
	found, err := Scalar[string](t, "SELECT name FROM sqlite_master WHERE type='table' AND name=?", name)
	return found != "", err
}

// Migrate brings the schema to the version of this build and returns what it applied.
// A database created by release 0.5.0 (the last Python server) is adopted as the baseline.
func (d *DB) Migrate() ([]string, error) {
	all, err := d.migrations()
	if err != nil {
		return nil, err
	}
	var applied []string
	var backup string
	err = d.InTx(func(t *Tx) error {
		// The table is looked up first: the runtime account of a network installation may not create tables,
		// and PostgreSQL refuses even "CREATE TABLE IF NOT EXISTS" to such an account.
		versioned, err := d.tableExists(t, "schema_version")
		if err != nil {
			return err
		}
		if !versioned {
			if _, err := t.Exec("CREATE TABLE schema_version (version INTEGER PRIMARY KEY, name VARCHAR(100) NOT NULL, applied_at VARCHAR(40) NOT NULL)"); err != nil {
				return err
			}
		}
		current, err := Scalar[int](t, "SELECT max(version) FROM schema_version")
		if err != nil {
			return err
		}
		if current == 0 {
			legacy, err := d.tableExists(t, "users")
			if err != nil {
				return err
			}
			if legacy {
				stamped, err := d.tableExists(t, "alembic_version")
				if err != nil {
					return err
				}
				revision := ""
				if stamped {
					if revision, err = Scalar[string](t, "SELECT version_num FROM alembic_version"); err != nil {
						return err
					}
				}
				if revision != "0008" {
					return fmt.Errorf("база данных относится к выпуску старше 0.5.0 (ревизия %q): сначала обновите её выпуском 0.5.0, затем запускайте этот сервер", revision)
				}
				if _, err := t.Exec("INSERT INTO schema_version (version, name, applied_at) VALUES (1, 'adopted from release 0.5.0', ?)", Now()); err != nil {
					return err
				}
				current = 1
			}
		}
		pending := 0
		for _, step := range all {
			if step.version > current {
				pending++
			}
		}
		if pending > 0 && current > 0 && d.Path != "" {
			// A copy of the single-file database before its structure changes.
			folder := filepath.Join(filepath.Dir(d.Path), "backups")
			if err := os.MkdirAll(folder, 0o700); err != nil {
				return err
			}
			base := strings.TrimSuffix(filepath.Base(d.Path), filepath.Ext(d.Path))
			backup = filepath.Join(folder, fmt.Sprintf("%s-schema-%04d-%s.db", base, current, time.Now().Format("20060102-150405")))
			if err := copyFile(d.Path, backup); err != nil {
				return err
			}
		}
		for _, step := range all {
			if step.version <= current {
				continue
			}
			for _, statement := range splitStatements(step.script) {
				if statement = strings.TrimSpace(statement); statement == "" || strings.HasPrefix(statement, "--") && !strings.Contains(statement, "\n") {
					continue
				}
				if _, err := t.tx.Exec(statement); err != nil {
					return fmt.Errorf("migration %s: %w", step.name, err)
				}
			}
			if work := migrationSteps[step.version]; work != nil {
				if err := work(t); err != nil {
					return fmt.Errorf("migration %s: %w", step.name, err)
				}
			}
			if _, err := t.Exec("INSERT INTO schema_version (version, name, applied_at) VALUES (?, ?, ?)", step.version, step.name, Now()); err != nil {
				return err
			}
			applied = append(applied, step.name)
		}
		return nil
	})
	if err == nil && backup != "" {
		applied = append(applied, "копия прежней базы: "+backup)
	}
	return applied, err
}

// copyFile copies a file in pieces: a database of a year of events and evidence is many gigabytes, more than a server
// may have free memory, and it must still be copied before its structure changes. The copy is on the disk before it
// counts; one that failed half-way is removed rather than left looking complete.
func copyFile(source, target string) (err error) {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if closed := out.Close(); err == nil {
			err = closed
		}
		if err != nil {
			_ = os.Remove(target)
		}
	}()
	if _, err = io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}
