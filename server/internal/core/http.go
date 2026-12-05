package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Version of the server; the console compares it with its own and warns when they differ.
const Version = "0.9.0"

// Config is read once from the environment (see LoadConfig); only the MFA mode may change at run time, in tests.
type Config struct {
	DatabaseURL    string
	AdminPassword  string
	CookieSecure   bool
	MonitorEnabled bool
	StaticDir      string
	TestHooks      bool
	// TrustProxy: the server stands behind the gateway of the installation, which reports the address
	// and the scheme of the real client in X-Forwarded-For and X-Forwarded-Proto.
	TrustProxy bool
}

// LoadConfig reads the environment variables the installation scripts set.
func LoadConfig() (*Config, string, error) {
	flag := func(name string, fallback bool) bool {
		value := strings.ToLower(strings.TrimSpace(os.Getenv(name)))
		if value == "" {
			return fallback
		}
		return value == "true" || value == "1"
	}
	mode := strings.ToLower(os.Getenv("DLP_MFA"))
	if mode == "" {
		mode = "optional"
		if flag("REQUIRE_MFA", true) {
			mode = "required"
		}
	}
	if mode != "required" && mode != "optional" && mode != "off" {
		return nil, "", errors.New("DLP_MFA must be required, optional or off")
	}
	address := os.Getenv("DATABASE_URL")
	if address == "" {
		address = SecretValue("database_url") // SC-05: the address with its password may be in the vault
	}
	if address == "" {
		address = "sqlite:///./dlp.db"
	}
	// The built console; by default the one next to the working directory, when it is there.
	static := os.Getenv("DLP_STATIC_DIR")
	if static == "" {
		if _, err := os.Stat(filepath.Join("frontend", "dist", "index.html")); err == nil {
			static = filepath.Join("frontend", "dist")
		}
	}
	return &Config{
		DatabaseURL:    address,
		AdminPassword:  firstOf(os.Getenv("DLP_ADMIN_PASSWORD"), SecretValue("admin_password")),
		CookieSecure:   flag("COOKIE_SECURE", false),
		MonitorEnabled: flag("DLP_MONITOR_ENABLED", true),
		StaticDir:      static,
		TestHooks:      flag("DLP_TEST_HOOKS", false),
		TrustProxy:     flag("DLP_TRUST_PROXY", false),
	}, mode, nil
}

// firstOf is the first value that is not empty.
func firstOf(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

// App is the running server: storage, configuration and the route table.
type App struct {
	DB  *DB
	Cfg *Config
	Mux *http.ServeMux
	Log *slog.Logger

	mu      sync.Mutex
	mfaMode string
	windows map[string][]time.Time
	// routes is the route table, for the description in OpenAPI (AP-01).
	routes []routeInfo
	// background counts the periodic work of the modules (Go), which the server lets finish before it exits.
	background sync.WaitGroup
}

// Go runs periodic work of a module in a goroutine of its own. The work must return once the context the module
// got is done; a stopping server waits for it (WaitBackground), so a pass is not cut off in the middle.
func (a *App) Go(work func()) {
	a.background.Add(1)
	go func() {
		defer a.background.Done()
		work()
	}()
}

// WaitBackground waits until the work started with Go has returned; false when the time ran out first.
func (a *App) WaitBackground(timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		a.background.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}

func NewApp(db *DB, cfg *Config, mfaMode string) *App {
	return &App{DB: db, Cfg: cfg, Mux: http.NewServeMux(), Log: slog.New(slog.NewJSONHandler(os.Stderr, nil)), mfaMode: mfaMode, windows: map[string][]time.Time{}}
}

// MFAMode is "required" (privileged roles must set MFA up before anything else), "optional" or "off"
// (neither required nor offered). An account that has MFA turned on is asked for its code in every mode.
func (a *App) MFAMode() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.mfaMode
}

func (a *App) SetMFAMode(mode string) {
	a.mu.Lock()
	a.mfaMode = mode
	a.mu.Unlock()
}

func (a *App) MFARequired() bool  { return a.MFAMode() == "required" }
func (a *App) MFAAvailable() bool { return a.MFAMode() != "off" }

// ResetRateLimits forgets the attempt counters (tests).
func (a *App) ResetRateLimits() {
	a.mu.Lock()
	a.windows = map[string][]time.Time{}
	a.mu.Unlock()
}

// ---- errors ----

// Error is an answer with an HTTP status: {"detail": ...} plus optional extra fields.
type Error struct {
	Status int
	Detail any
	Extra  M
}

func (e *Error) Error() string {
	if text, ok := e.Detail.(string); ok {
		return text
	}
	return http.StatusText(e.Status)
}

// Fail builds an error answer. An empty detail becomes the standard text of the status.
func Fail(status int, detail string) error {
	if detail == "" {
		detail = http.StatusText(status)
	}
	return &Error{Status: status, Detail: detail}
}

// NotFound is the answer for a missing record.
func NotFound() error { return Fail(http.StatusNotFound, "") }

// Invalid reports a request that failed validation (422). An empty field means the request as a whole.
// The shape is the one the console already reads: a list with the place and the message.
func Invalid(field, message string) error {
	place := []string{"body"}
	if field != "" {
		place = append(place, field)
	} else {
		message = "Value error, " + message
	}
	return &Error{Status: http.StatusUnprocessableEntity, Detail: []M{{"loc": place, "msg": message, "type": "value_error"}}}
}

// ---- answers ----

// Response is an answer that is not plain "200 + JSON".
type Response struct {
	Status      int
	Body        any    // encoded as JSON unless Raw is set
	Raw         []byte // sent as is
	ContentType string
	Headers     map[string]string
}

// Created answers 201 with a JSON body.
func Created(body any) *Response { return &Response{Status: http.StatusCreated, Body: body} }

// File answers with a download.
func File(name, contentType string, data []byte) *Response {
	disposition := mime.FormatMediaType("attachment", map[string]string{"filename": name})
	return &Response{Raw: data, ContentType: contentType, Headers: map[string]string{"Content-Disposition": disposition}}
}

// ---- request context ----

// Ctx is one request: its transaction, the signed-in user or agent, and the body.
type Ctx struct {
	App      *App
	W        http.ResponseWriter
	R        *http.Request
	Tx       *Tx
	User     *User     // set for Session and Permission routes
	Endpoint *Endpoint // set for Agent routes
	Body     []byte    // request body of POST, PUT and PATCH, already read and bounded
	ID       string    // correlation identifier, also sent as X-Request-ID
	// MailGateway: the request comes from this mail gateway (its token was checked); its letters may be refused or held.
	MailGateway string

	afterCommit []func()
}

// AfterCommit runs work once the request transaction is durable (sending mail, for example).
func (c *Ctx) AfterCommit(work func()) { c.afterCommit = append(c.afterCommit, work) }

// Commit makes everything done so far durable and continues in a fresh transaction.
// Use it when an error answer must still leave a trace (a failed sign-in in the audit log).
func (c *Ctx) Commit() error {
	if err := c.FinishTransaction(); err != nil {
		return err
	}
	tx, err := c.App.DB.Begin()
	if err != nil {
		return err
	}
	c.Tx = tx
	return nil
}

// FinishTransaction commits the request's database work and releases its connection.
// A handler can call it before waiting for an external service once it has finished using the database.
func (c *Ctx) FinishTransaction() error {
	if c.Tx == nil {
		return nil
	}
	if err := c.Tx.Commit(); err != nil {
		return err
	}
	c.Tx = nil
	return nil
}

// Param is a path value such as {policy_id}.
func (c *Ctx) Param(name string) string { return c.R.PathValue(name) }

// Query is a query-string value.
func (c *Ctx) Query(name string) string { return c.R.URL.Query().Get(name) }

// QueryInt is an integer query-string value; 422 when it is not a number.
func (c *Ctx) QueryInt(name string, fallback int) (int, error) {
	text := c.Query(name)
	if text == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(text)
	if err != nil {
		return 0, &Error{Status: 422, Detail: []M{{"loc": []string{"query", name}, "msg": "Input should be a valid integer", "type": "int_parsing"}}}
	}
	return value, nil
}

// QueryMoment is a moment of the query string (ISO 8601 with a time zone: «2026-11-20T00:00:00+05:00», «…Z») in the
// form moments are stored in, "" when absent; 422 when it is not a moment. Stored moments are compared as text, so a
// bound in another zone or form would cut the range at the wrong hour.
func (c *Ctx) QueryMoment(name string) (string, error) {
	text := strings.TrimSpace(c.Query(name))
	if text == "" {
		return "", nil
	}
	moment, err := ParseTime(text)
	if err != nil {
		return "", &Error{Status: 422, Detail: []M{{"loc": []string{"query", name}, "msg": "Дата и время должны быть в формате ISO 8601 с часовым поясом", "type": "datetime_parsing"}}}
	}
	return Stamp(moment), nil
}

// ClientIP is the address the request came from.
func (c *Ctx) ClientIP() string {
	if c.App.Cfg.TrustProxy {
		if forwarded := strings.TrimSpace(strings.Split(c.R.Header.Get("X-Forwarded-For"), ",")[0]); forwarded != "" {
			return forwarded
		}
	}
	host, _, err := net.SplitHostPort(c.R.RemoteAddr)
	if err != nil {
		return c.R.RemoteAddr
	}
	return host
}

// Bind decodes the JSON body into target; a malformed body or a wrong type is a 422.
func (c *Ctx) Bind(target any) error {
	if len(bytes.TrimSpace(c.Body)) == 0 {
		return Invalid("", "Требуется тело запроса в формате JSON")
	}
	if err := json.Unmarshal(c.Body, target); err != nil {
		var wrong *json.UnmarshalTypeError
		if errors.As(err, &wrong) {
			return Invalid(wrong.Field, "Недопустимый тип значения")
		}
		return Invalid("", "Тело запроса не является корректным JSON")
	}
	return nil
}

// Audit writes a sealed audit record in the request transaction.
func (c *Ctx) Audit(actor, action, target string, details any) error {
	return SignedAudit(c.Tx, actor, action, target, details)
}

// ---- validation ----

// Check collects the first validation problem of a request body.
type Check struct{ err error }

func (v *Check) fail(field, message string) {
	if v.err == nil {
		v.err = Invalid(field, message)
	}
}

// Err is the first problem found, or nil.
func (v *Check) Err() error { return v.err }

// Len requires the text to have between min and max characters.
func (v *Check) Len(field, value string, min, max int) {
	n := utf8.RuneCountInString(value)
	if n < min {
		if min == 1 {
			v.fail(field, "Поле обязательно")
		} else {
			v.fail(field, "Не короче "+strconv.Itoa(min)+" символов")
		}
	} else if max > 0 && n > max {
		v.fail(field, "Не длиннее "+strconv.Itoa(max)+" символов")
	}
}

// OneOf requires the value to be one of the allowed ones.
func (v *Check) OneOf(field, value string, allowed ...string) {
	for _, item := range allowed {
		if item == value {
			return
		}
	}
	v.fail(field, "Недопустимое значение")
}

// Pattern requires the value to match the expression.
func (v *Check) Pattern(field, value string, expression *regexp.Regexp) {
	if !expression.MatchString(value) {
		v.fail(field, "Недопустимый формат")
	}
}

// Range requires min <= value <= max.
func (v *Check) Range(field string, value, min, max int) {
	if value < min || value > max {
		v.fail(field, "Значение вне допустимых границ")
	}
}

// Max limits the number of items of a list.
func (v *Check) Max(field string, count, max int) {
	if count > max {
		v.fail(field, "Слишком много элементов")
	}
}

// That fails with the message unless ok. An empty field reports the request as a whole.
func (v *Check) That(ok bool, field, message string) {
	if !ok {
		v.fail(field, message)
	}
}

// ---- routes ----

// Handler serves one route. It returns the JSON body (status 200), a *Response, or an error
// (*Error for an answer with a status; anything else is logged and answered with 500).
type Handler func(c *Ctx) (any, error)

// Auth says who may call a route.
type Auth struct {
	kind       int
	permission string
	streamBody bool
}

var (
	Public       = Auth{kind: 0}                   // no sign-in
	PublicStream = Auth{kind: 0, streamBody: true} // the handler authenticates and bounds the unread body
	Session      = Auth{kind: 1}                   // any signed-in console user, even one that must still set up MFA
	Agent        = Auth{kind: 3}                   // a registered agent with its bearer token
)

// Permission requires a console user that holds the permission and has finished securing the account.
func Permission(name string) Auth { return Auth{kind: 2, permission: name} }

// SessionPermission requires a signed-in person with the permission.
func SessionPermission(name string) Auth { return Auth{kind: 4, permission: name} }

// Streaming lets an authenticated route bound and consume its own body after permission checks.
func (a Auth) Streaming() Auth {
	a.streamBody = true
	return a
}

var limited = map[string]bool{
	"/api/v1/auth/login":          true,
	"/api/v1/agents/enroll":       true,
	"/api/v1/auth/mfa/confirm":    true,
	"/api/v1/auth/mfa/setup":      true,
	"/api/v1/auth/password":       true,
	"/api/v1/auth/recovery-codes": true,
	"/api/v1/auth/sso/start":      true,
	"/api/v1/auth/sso/callback":   true,
}

// largeUploads are the routes that accept up to 100 MiB instead of 2 MiB.
var largeUploads = map[string]bool{"/api/v1/agent-releases": true, "/api/v1/inspection": true, "/api/v1/content-sets/fingerprints": true, "/api/v1/content-sets/edm": true, "/api/v1/agents/shadow-copies": true, "/api/v1/policies/corpus-test": true}

func (a *App) tooMany(key string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	window := a.windows[key]
	for len(window) > 0 && now.Sub(window[0]) > time.Minute {
		window = window[1:]
	}
	if len(window) >= 20 {
		a.windows[key] = window
		return true
	}
	a.windows[key] = append(window, now)
	if len(a.windows) > 10000 {
		for k, w := range a.windows {
			if len(w) == 0 || now.Sub(w[len(w)-1]) > time.Minute {
				delete(a.windows, k)
			}
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(body); err != nil {
		status, buffer = http.StatusInternalServerError, *bytes.NewBufferString(`{"detail":"Internal Server Error"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(buffer.Bytes())
}

func writeError(w http.ResponseWriter, err *Error) {
	body := M{"detail": err.Detail}
	for key, value := range err.Extra {
		body[key] = value
	}
	writeJSON(w, err.Status, body)
}

// Route registers a handler. pattern is "METHOD /path" in net/http form, for example "GET /api/v1/users/{user_id}".
func (a *App) Route(pattern string, auth Auth, handler Handler) {
	if method, path, found := strings.Cut(pattern, " "); found {
		module, operation := routeName(handler)
		a.mu.Lock()
		a.routes = append(a.routes, routeInfo{method: method, path: path, operation: operation, module: module, auth: auth})
		a.mu.Unlock()
	}
	a.Mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		c := &Ctx{App: a, W: w, R: r, ID: UID()}
		w.Header().Set("X-Request-ID", c.ID)
		if err := a.serve(c, auth, handler); err != nil {
			var answer *Error
			if !errors.As(err, &answer) {
				a.Log.Error("request failed", "id", c.ID, "method", r.Method, "path", r.URL.Path, "error", err.Error())
				answer = &Error{Status: http.StatusInternalServerError, Detail: "Internal Server Error"}
			}
			writeError(w, answer)
		}
	})
}

func (a *App) serve(c *Ctx, auth Auth, handler Handler) error {
	r := c.R
	path := r.URL.Path
	mutating := r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete
	if limited[path] && a.tooMany(c.ClientIP()+" "+path) {
		return Fail(http.StatusTooManyRequests, "Слишком много попыток. Повторите через минуту.")
	}
	if mutating {
		// A browser sends Origin with every cross-site write; it must be this very console.
		if origin := r.Header.Get("Origin"); origin != "" {
			scheme := "http"
			if r.TLS != nil || a.Cfg.TrustProxy && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
				scheme = "https"
			}
			if origin != scheme+"://"+r.Host {
				return Fail(http.StatusForbidden, "Недопустимый Origin")
			}
		}
	}
	withBody := mutating && r.Method != http.MethodDelete && !auth.streamBody
	readBody := func() error {
		limit := int64(2 << 20)
		if largeUploads[path] {
			limit = 100 << 20
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
		if err != nil {
			return Fail(http.StatusBadRequest, "Не удалось прочитать запрос")
		}
		if int64(len(body)) > limit {
			return Fail(http.StatusRequestEntityTooLarge, "Запрос превышает 2 MiB")
		}
		c.Body = body
		r.Body = io.NopCloser(bytes.NewReader(body)) // multipart forms are parsed from the bounded copy
		return nil
	}
	// A small body is read before the transaction opens, so a slow client never holds the database.
	if withBody && !largeUploads[path] {
		if err := readBody(); err != nil {
			return err
		}
	}
	tx, err := a.DB.Begin()
	if err != nil {
		return err
	}
	c.Tx = tx
	defer func() {
		if c.Tx != nil {
			_ = c.Tx.Rollback()
		}
	}()
	switch auth.kind {
	case 1:
		if c.User, err = CurrentUser(c); err != nil {
			return err
		}
	case 2, 4:
		// IG-03: an external system with its token instead of a person's session.
		if auth.kind == 2 {
			token, err := apiTokenOf(c)
			if err != nil {
				return err
			}
			if token != nil {
				c.User = apiUser(token)
				if err := authorizeToken(token, auth.permission); err != nil {
					_ = c.Tx.Commit()
					c.Tx = nil
					return err
				}
				break
			}
		}
		if c.User, err = CurrentUser(c); err != nil {
			return err
		}
		if err = Authorize(c, c.User, auth.permission); err != nil {
			// The session was just touched; keep that even though the request is refused.
			_ = c.Tx.Commit()
			c.Tx = nil
			return err
		}
	case 3:
		if c.Endpoint, err = CurrentAgent(c); err != nil {
			return err
		}
		// Heartbeat already records a server timestamp. Keep accepted policy polls and late event uploads separate.
		if agentContactRequest(path) && path != "/api/v1/agents/heartbeat" {
			if err := recordAgentContact(c); err != nil {
				return err
			}
		}
	}
	// PV-06: every request of an emergency account is recorded, also one that changes nothing or is refused, and the
	// record is committed before the request is served.
	if c.User != nil && c.User.Emergency {
		if err := c.Audit(c.User.Username, "emergency.request", path, M{"method": r.Method, "ip": c.ClientIP()}); err != nil {
			return err
		}
		if err := c.Commit(); err != nil {
			return err
		}
	}
	// A large upload is read only after its sender proved the right to send it.
	if withBody && largeUploads[path] {
		if err := readBody(); err != nil {
			return err
		}
	}
	result, err := handler(c)
	if err != nil {
		return err
	}
	if err := c.FinishTransaction(); err != nil {
		return err
	}
	for _, work := range c.afterCommit {
		work()
	}
	switch answer := result.(type) {
	case *Response:
		for key, value := range answer.Headers {
			c.W.Header().Set(key, value)
		}
		status := answer.Status
		if status == 0 {
			status = http.StatusOK
		}
		if answer.Raw != nil || answer.ContentType != "" {
			c.W.Header().Set("Content-Type", answer.ContentType)
			c.W.WriteHeader(status)
			_, _ = c.W.Write(answer.Raw)
		} else {
			writeJSON(c.W, status, answer.Body)
		}
	default:
		writeJSON(c.W, http.StatusOK, result)
	}
	return nil
}

// ServeHTTP adds the security headers, serves the API and, for everything else, the built console.
func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	header := w.Header()
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("X-Frame-Options", "DENY")
	header.Set("Referrer-Policy", "same-origin")
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'; object-src 'none'")
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if _, pattern := a.Mux.Handler(r); pattern == "" {
			writeJSON(w, http.StatusNotFound, M{"detail": "Not Found"})
			return
		}
		a.Mux.ServeHTTP(w, r)
		return
	}
	a.static(w, r)
}

func (a *App) static(w http.ResponseWriter, r *http.Request) {
	if a.Cfg.StaticDir == "" || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		writeJSON(w, http.StatusNotFound, M{"detail": "Not Found"})
		return
	}
	name := filepath.Join(a.Cfg.StaticDir, filepath.FromSlash(strings.TrimPrefix(filepath.ToSlash(filepath.Clean("/"+r.URL.Path)), "/")))
	if info, err := os.Stat(name); err != nil || info.IsDir() {
		name = filepath.Join(name, "index.html")
		if _, err := os.Stat(name); err != nil {
			writeJSON(w, http.StatusNotFound, M{"detail": "Not Found"})
			return
		}
	}
	if strings.Contains(name, string(filepath.Separator)+"assets"+string(filepath.Separator)) {
		// Built files carry a content hash in their name.
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	http.ServeFile(w, r, name)
}
