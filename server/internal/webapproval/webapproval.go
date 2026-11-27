// Package webapproval is the approval of what a person sends through a browser (ТЗ 2.1, PL-04 for the channel «web»).
//
// A rule of the channel «web» in the mode «approval» holds a file or a text: it does not leave the browser, and the
// window that says so lets the person ask the security officer for it, with a few words why. The agent reports the
// request as an event; this package keeps it, the officer approves it for a time or rejects it, and an approval
// travels to the agent of that computer with the policies. The same content — known by the hash of its bytes or of its
// text, which is all the server ever holds of it — sent to the same site then passes until the term ends.
package webapproval

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"universitydlp/internal/core"
)

func init() {
	core.RegisterModule(core.Module{Name: "webapproval", Routes: register})
	core.RegisterEventStored(stored)
	core.RegisterAgentPolicyPart(agentPart)
}

func register(app *core.App) {
	app.Route("GET /api/v1/web-approvals", core.Permission("read"), list)
	app.Route("GET /api/v1/web-approvals/attention", core.Permission("read"), attention)
	app.Route("POST /api/v1/web-approvals/{request_id}/decision", core.Permission("investigate"), decide)
	app.Route("POST /api/v1/web-approvals/{request_id}/revoke", core.Permission("investigate"), revoke)
}

const (
	// RequestedEvent is the event of an agent about a person who asks for a held file or text.
	RequestedEvent = "web.approval_requested"

	pending  = "pending"
	approved = "approved"
	rejected = "rejected"
	revoked  = "revoked" // an approval the officer took back before its term ended

	// How long an approval lasts when the officer names no term, and the longest term.
	defaultHours = 24
	maxHours     = 24 * 30
)

// Request is what a person asked to be let through.
type Request struct {
	ID            string `db:"id" json:"id"`
	EndpointID    string `db:"endpoint_id" json:"endpoint_id"`
	EventID       string `db:"event_id" json:"event_id"`
	Username      string `db:"username" json:"username"`
	Kind          string `db:"kind" json:"kind"` // file | text
	Name          string `db:"name" json:"name"`
	Site          string `db:"site" json:"site"`
	SHA256        string `db:"sha256" json:"sha256"`
	Size          int64  `db:"size" json:"size"`
	Policies      string `db:"policies" json:"policies"`
	Findings      string `db:"findings" json:"findings"`
	Reference     string `db:"reference" json:"reference"`
	Justification string `db:"justification" json:"justification"`
	Status        string `db:"status" json:"status"`
	CreatedAt     string `db:"created_at" json:"created_at"`
	DecidedBy     string `db:"decided_by" json:"decided_by"`
	DecidedAt     string `db:"decided_at" json:"decided_at"`
	Comment       string `db:"comment" json:"comment"`
	ValidUntil    string `db:"valid_until" json:"valid_until"`
	UsedAt        string `db:"used_at" json:"used_at"`
	Uses          int    `db:"uses" json:"uses"`
}

var hashShape = regexp.MustCompile(`^[0-9a-f]{64}$`)

func word(details core.M, name string) string {
	value, _ := details[name].(string)
	return strings.TrimSpace(value)
}

// findings writes what the detectors counted as the officer reads it: «kz_iin: 2, payment_card: 1».
func findings(details core.M) string {
	list, _ := details["classifications"].([]any)
	parts := []string{}
	for _, entry := range list {
		item, _ := entry.(core.M)
		id, _ := item["id"].(string)
		count, _ := item["count"].(float64)
		if id != "" {
			parts = append(parts, id+": "+strconv.Itoa(int(count)))
		}
	}
	return strings.Join(parts, ", ")
}

// stored keeps the request of a person, and notes when an approval was used.
func stored(t *core.Tx, endpoint *core.Endpoint, event *core.Event) error {
	details := event.Details.Map()
	if event.EventType != RequestedEvent {
		// A file or a text that passed under an approval names it.
		id := word(details, "approval_id")
		if id == "" || !strings.HasPrefix(event.EventType, "web.") || word(details, "enforcement_status") != "allowed" {
			return nil
		}
		_, err := t.Exec("UPDATE web_approvals SET uses=uses+1, used_at=CASE WHEN used_at='' THEN ? ELSE used_at END WHERE id=? AND endpoint_id=? AND status=?",
			event.OccurredAt, id, endpoint.ID, approved)
		return err
	}
	hash := strings.ToLower(word(details, "sha256"))
	site := strings.ToLower(core.Truncate(word(details, "domain"), 255))
	if !hashShape.MatchString(hash) || site == "" {
		return nil
	}
	kind := "file"
	if word(details, "kind") == "text" {
		kind = "text"
	}
	names := []string{}
	for _, entry := range event.Matches.List() {
		if match, ok := entry.(core.M); ok {
			if name, _ := match["name"].(string); name != "" {
				names = append(names, name)
			}
		}
	}
	size, _ := details["size"].(float64)
	justification := core.Truncate(word(details, "justification"), 1000)
	// The same content asked for again while the first request waits is the same request, with the latest words.
	if waiting, err := core.Get[Request](t, "SELECT * FROM web_approvals WHERE endpoint_id=? AND sha256=? AND site=? AND status=?"+t.ForUpdate(), endpoint.ID, hash, site, pending); err != nil {
		return err
	} else if waiting != nil {
		_, err := t.Exec("UPDATE web_approvals SET justification=?, created_at=?, event_id=?, reference=? WHERE id=?", justification, event.OccurredAt, event.ID,
			core.Truncate(word(details, "reference"), 40), waiting.ID)
		return err
	}
	// Content that is approved right now needs no second request.
	if valid, err := core.Scalar[string](t, "SELECT id FROM web_approvals WHERE endpoint_id=? AND sha256=? AND site=? AND status=? AND valid_until>?", endpoint.ID, hash, site, approved, core.Now()); err != nil || valid != "" {
		return err
	}
	request := Request{ID: core.UID(), EndpointID: endpoint.ID, EventID: event.ID, Username: core.Truncate(event.Username, 200), Kind: kind,
		Name: core.Truncate(word(details, "name"), 300), Site: site, SHA256: hash, Size: int64(size), Policies: core.Truncate(strings.Join(names, "; "), 1000),
		Findings: core.Truncate(findings(details), 500), Reference: core.Truncate(word(details, "reference"), 40), Justification: justification,
		Status: pending, CreatedAt: event.OccurredAt}
	if err := core.Insert(t, "web_approvals", &request); err != nil {
		return err
	}
	return core.SignedAudit(t, "agent:"+endpoint.Hostname, "web.approval_requested", request.ID, core.M{"name": request.Name, "site": request.Site, "user": request.Username,
		"hostname": endpoint.Hostname, "sha256": request.SHA256})
}

// agentPart tells an agent the approvals in force on its computer, and the decisions of the last day so that the
// person who asked hears of them.
func agentPart(t *core.Tx, endpoint *core.Endpoint, answer core.M) error {
	now := core.Now()
	valid, err := core.Select[Request](t, "SELECT * FROM web_approvals WHERE endpoint_id=? AND status=? AND valid_until>? ORDER BY decided_at LIMIT 200", endpoint.ID, approved, now)
	if err != nil {
		return err
	}
	recent, err := core.Select[Request](t, "SELECT * FROM web_approvals WHERE endpoint_id=? AND status IN (?, ?) AND decided_at>? ORDER BY decided_at LIMIT 50",
		endpoint.ID, approved, rejected, core.Stamp(time.Now().Add(-24*time.Hour)))
	if err != nil || (len(valid) == 0 && len(recent) == 0) {
		return err
	}
	grants, decisions := []core.M{}, []core.M{}
	for _, request := range valid {
		grants = append(grants, core.M{"id": request.ID, "sha256": request.SHA256, "site": request.Site, "valid_until": request.ValidUntil})
	}
	for _, request := range recent {
		decisions = append(decisions, core.M{"id": request.ID, "status": request.Status, "name": request.Name, "site": request.Site, "valid_until": request.ValidUntil, "comment": request.Comment})
	}
	answer["web_approvals"] = grants
	answer["web_approval_decisions"] = decisions
	return nil
}

type row struct {
	Request
	Hostname   string `db:"hostname" json:"hostname"`
	Department string `db:"department" json:"department"`
}

const columns = "w.*, x.hostname AS hostname, x.department AS department"

// state is the status as the officer reads it: an approval whose term has ended is «expired».
func state(request *Request) string {
	if request.Status == approved && request.ValidUntil <= core.Now() {
		return "expired"
	}
	return request.Status
}

func public(r *row) core.M {
	return core.M{"id": r.ID, "endpoint_id": r.EndpointID, "hostname": r.Hostname, "department": r.Department, "event_id": r.EventID, "username": r.Username,
		"kind": r.Kind, "name": r.Name, "site": r.Site, "sha256": r.SHA256, "size": r.Size, "policies": r.Policies, "findings": r.Findings, "reference": r.Reference,
		"justification": r.Justification, "status": state(&r.Request), "created_at": r.CreatedAt, "decided_by": r.DecidedBy, "decided_at": r.DecidedAt,
		"comment": r.Comment, "valid_until": r.ValidUntil, "used_at": r.UsedAt, "uses": r.Uses}
}

var views = map[string]string{
	"pending":  " AND w.status='pending'",
	"approved": " AND w.status='approved'",
	"rejected": " AND w.status IN ('rejected','revoked')",
	"all":      "",
}

func list(c *core.Ctx) (any, error) {
	offset, err := c.QueryInt("offset", 0)
	if err != nil {
		return nil, err
	}
	limit, err := c.QueryInt("limit", 50)
	if err != nil {
		return nil, err
	}
	view := c.Query("view")
	if view == "" {
		view = "pending"
	}
	if _, known := views[view]; !known {
		return nil, core.Invalid("view", "Вид списка: pending, approved, rejected или all")
	}
	where, args := " WHERE 1=1", []any{}
	if text := core.Truncate(c.Query("q"), 200); text != "" {
		where += " AND (" + core.Like("w.name", text, &args) + " OR " + core.Like("w.username", text, &args) + " OR " + core.Like("w.site", text, &args) + " OR " +
			core.Like("x.hostname", text, &args) + " OR " + core.Like("w.reference", text, &args) + ")"
	}
	from := " FROM web_approvals w JOIN endpoints x ON w.endpoint_id = x.id" + where
	counts := core.M{}
	for name, condition := range views {
		number, err := core.Scalar[int](c.Tx, "SELECT count(*)"+from+condition, args...)
		if err != nil {
			return nil, err
		}
		counts[name] = number
	}
	limit, offset = min(max(limit, 1), 500), max(offset, 0)
	rows, err := core.Select[row](c.Tx, "SELECT "+columns+from+views[view]+" ORDER BY w.created_at DESC, w.id LIMIT ? OFFSET ?", append(args, limit, offset)...)
	if err != nil {
		return nil, err
	}
	items := []core.M{}
	for i := range rows {
		items = append(items, public(&rows[i]))
	}
	return core.M{"items": items, "total": counts[view], "counts": counts, "offset": offset, "limit": limit}, nil
}

// attention is how many requests wait for the officer, for the mark beside the section.
func attention(c *core.Ctx) (any, error) {
	waiting, err := core.Scalar[int](c.Tx, "SELECT count(*) FROM web_approvals WHERE status=?", pending)
	if err != nil {
		return nil, err
	}
	return core.M{"pending": waiting}, nil
}

func find(c *core.Ctx) (*row, error) {
	found, err := core.Get[row](c.Tx, "SELECT "+columns+" FROM web_approvals w JOIN endpoints x ON w.endpoint_id = x.id WHERE w.id=?"+c.Tx.ForUpdate(), c.Param("request_id"))
	if err != nil {
		return nil, err
	}
	if found == nil {
		return nil, core.NotFound()
	}
	return found, nil
}

// decide approves a request for a time or rejects it. A reason is asked for either way: it goes to the audit log, and
// a rejection is told to the person with it.
func decide(c *core.Ctx) (any, error) {
	var body struct {
		Decision string `json:"decision"`
		Comment  string `json:"comment"`
		Hours    int    `json:"hours"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	body.Comment = strings.TrimSpace(body.Comment)
	if body.Hours == 0 {
		body.Hours = defaultHours
	}
	var v core.Check
	v.OneOf("decision", body.Decision, approved, rejected)
	v.Len("comment", body.Comment, 3, 500)
	v.Range("hours", body.Hours, 1, maxHours)
	if err := v.Err(); err != nil {
		return nil, err
	}
	request, err := find(c)
	if err != nil {
		return nil, err
	}
	if request.Status != pending {
		return nil, core.Fail(http.StatusConflict, "По этому запросу уже принято решение")
	}
	request.Status, request.DecidedBy, request.DecidedAt, request.Comment = body.Decision, c.User.Username, core.Now(), body.Comment
	if body.Decision == approved {
		request.ValidUntil = core.Stamp(time.Now().Add(time.Duration(body.Hours) * time.Hour))
	}
	if _, err := c.Tx.Exec("UPDATE web_approvals SET status=?, decided_by=?, decided_at=?, comment=?, valid_until=? WHERE id=?",
		request.Status, request.DecidedBy, request.DecidedAt, request.Comment, request.ValidUntil, request.ID); err != nil {
		return nil, err
	}
	action := "web.approval_rejected"
	if body.Decision == approved {
		action = "web.approval_approved"
	}
	if err := c.Audit(c.User.Username, action, request.ID, core.M{"name": request.Name, "site": request.Site, "user": request.Username, "hostname": request.Hostname,
		"sha256": request.SHA256, "comment": body.Comment, "valid_until": request.ValidUntil}); err != nil {
		return nil, err
	}
	return public(request), nil
}

// revoke takes an approval back before its term ends.
func revoke(c *core.Ctx) (any, error) {
	request, err := find(c)
	if err != nil {
		return nil, err
	}
	if state(&request.Request) != approved {
		return nil, core.Fail(http.StatusConflict, "Отозвать можно только действующее разрешение")
	}
	request.Status = revoked
	if _, err := c.Tx.Exec("UPDATE web_approvals SET status=?, valid_until=? WHERE id=?", revoked, core.Now(), request.ID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "web.approval_revoked", request.ID, core.M{"name": request.Name, "site": request.Site, "user": request.Username, "hostname": request.Hostname}); err != nil {
		return nil, err
	}
	return public(request), nil
}
