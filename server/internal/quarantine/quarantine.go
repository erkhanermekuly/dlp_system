// Package quarantine lists files agents took from removable media (US-05), cloud folders and browser downloads.
//
// A file a blocking rule does not allow on a medium is moved by the agent into its quarantine on that computer; the
// event about it is the only thing the server gets. This package keeps a line per such file, so the officer sees what
// is kept where without reading events, and can decide — with a reason, in the audit log — that a file may be on its
// medium after all (a false match, a transfer that was agreed). The decision travels to the agent with the policies;
// the agent puts the file back where it was taken from and reports what came of it. Browser downloads have no return
// action. The server never holds the file.
package quarantine

import (
	"net/http"
	"strings"
	"time"

	"universitydlp/internal/core"
)

func init() {
	core.RegisterModule(core.Module{Name: "quarantine", Routes: register})
	core.RegisterEventStored(stored)
	core.RegisterAgentPolicyPart(agentPart)
}

func register(app *core.App) {
	app.Route("GET /api/v1/quarantine", core.Permission("read"), list)
	app.Route("GET /api/v1/quarantine/storage", core.Permission("read"), listStorage)
	app.Route("POST /api/v1/quarantine/{item_id}/release", core.Permission("devices"), release)
	app.Route("POST /api/v1/quarantine/{item_id}/cancel", core.Permission("devices"), cancel)
}

const (
	// ReleaseCapability is what an agent that can give a file back names among its capabilities.
	ReleaseCapability = "file.quarantine.release"
	// ReleasedEvent is the event of an agent about a decision it carried out.
	ReleasedEvent = "file.quarantine_released"
	purgedEvent   = "agent.quarantine_purged"

	held      = "held"              // kept on the computer
	requested = "release_requested" // the officer decided to give it back; the agent has not answered yet
	released  = "released"          // back on its medium
	failed    = "failed"            // the agent could not give it back; still kept
	purged    = "purged"            // removed by the agent when its retention ran out
)

// Item is a file in the quarantine of an agent.
type Item struct {
	ID            string `db:"id" json:"id"`
	EndpointID    string `db:"endpoint_id" json:"endpoint_id"`
	EventID       string `db:"event_id" json:"event_id"`
	Path          string `db:"path" json:"path"`
	Size          int64  `db:"size" json:"size"`
	SHA256        string `db:"sha256" json:"sha256"`
	Policies      string `db:"policies" json:"policies"`
	Username      string `db:"username" json:"username"`
	Serial        string `db:"serial" json:"serial"`
	CloudProvider string `db:"cloud_provider" json:"cloud_provider"`
	Download      bool   `db:"download" json:"download"`
	QuarantinedAt string `db:"quarantined_at" json:"quarantined_at"`
	State         string `db:"state" json:"state"`
	RequestID     string `db:"request_id" json:"request_id"`
	RequestedBy   string `db:"requested_by" json:"requested_by"`
	RequestedAt   string `db:"requested_at" json:"requested_at"`
	Reason        string `db:"reason" json:"reason"`
	ResolvedAt    string `db:"resolved_at" json:"resolved_at"`
	Result        string `db:"result" json:"result"`
}

func word(details core.M, name string) string {
	value, _ := details[name].(string)
	return strings.TrimSpace(value)
}

// stored keeps what the events of an agent tell about its quarantine: a file taken, a decision carried out, files
// removed when their retention ran out.
func stored(t *core.Tx, endpoint *core.Endpoint, event *core.Event) error {
	details := event.Details.Map()
	switch event.EventType {
	case ReleasedEvent:
		return resolved(t, endpoint, details)
	case purgedEvent:
		days, _ := details["retention_days"].(float64)
		if days < 1 {
			return nil
		}
		// The agent tells how many files it removed, not which: those are the ones kept longer than its retention.
		before := core.Stamp(time.Now().Add(-time.Duration(days) * 24 * time.Hour))
		_, err := t.Exec("UPDATE quarantine_items SET state=?, resolved_at=? WHERE endpoint_id=? AND state IN (?, ?) AND quarantined_at<?",
			purged, core.Now(), endpoint.ID, held, failed, before)
		return err
	}
	id := word(details, "quarantine_id")
	if id == "" || len(id) > 64 || !strings.HasPrefix(event.EventType, "file.") {
		return nil
	}
	download := event.EventType == core.DownloadEvent
	if download && (event.Outcome != "blocked" && event.Outcome != "failed" || word(details, "sha256") == "") {
		return nil
	}
	// «quarantined»: the file is off the medium and kept. «failed» with an identifier: the copy was kept although the
	// original could not be removed — the officer finds it here too.
	if status := word(details, "enforcement_status"); status != "quarantined" && status != "failed" {
		return nil
	}
	names := []string{}
	for _, entry := range event.Matches.List() {
		if match, ok := entry.(core.M); ok {
			if name, _ := match["name"].(string); name != "" {
				names = append(names, name)
			}
		}
	}
	// A file the counting of mass export took names that rule: no published rule matched it.
	if marked, _ := details["bulk_export"].(bool); len(names) == 0 && (marked || event.EventType == core.BulkTakenEvent) {
		names = append(names, core.BulkExportName)
	}
	size, _ := details["size"].(float64)
	// A file taken out of a folder of cloud storage names the client of that storage instead of a medium.
	provider := ""
	if inCloud, _ := details["cloud_sync"].(bool); inCloud {
		if provider = core.Truncate(word(details, "cloud_provider"), 40); provider == "" {
			provider = "cloud"
		}
	}
	item := Item{ID: id, EndpointID: endpoint.ID, EventID: event.ID, Path: core.Truncate(word(details, "path"), 1000), Size: int64(size),
		SHA256: core.Truncate(word(details, "sha256"), 64), Policies: core.Truncate(strings.Join(names, "; "), 1000), Username: core.Truncate(event.Username, 200),
		Serial: core.Truncate(word(details, "serial"), 200), CloudProvider: provider, Download: download, QuarantinedAt: event.OccurredAt, State: held}
	// One line per file: the same file reported again (by the event of the write and by the event of the content check)
	// stays one.
	if known, err := core.Scalar[string](t, "SELECT id FROM quarantine_items WHERE id=?", id); err != nil || known != "" {
		return err
	}
	return core.Insert(t, "quarantine_items", &item)
}

// resolved writes down what the agent did about a decision of the officer.
func resolved(t *core.Tx, endpoint *core.Endpoint, details core.M) error {
	request := word(details, "request_id")
	if request == "" {
		return nil
	}
	// A decision the officer took back meanwhile still names its request: the agent may have carried it out first.
	item, err := core.Get[Item](t, "SELECT * FROM quarantine_items WHERE endpoint_id=? AND request_id=? AND state IN (?, ?)"+t.ForUpdate(), endpoint.ID, request, requested, held)
	if err != nil || item == nil {
		return err
	}
	state, action, reason := failed, "quarantine.release_failed", core.Truncate(word(details, "enforcement_reason"), 100)
	if word(details, "enforcement_status") == "restored" {
		state, action, reason = released, "quarantine.released", ""
	}
	if _, err := t.Exec("UPDATE quarantine_items SET state=?, resolved_at=?, result=? WHERE id=?", state, core.Now(), reason, item.ID); err != nil {
		return err
	}
	return core.SignedAudit(t, "agent:"+endpoint.Hostname, action, item.ID, core.M{"path": item.Path, "hostname": endpoint.Hostname, "sha256": item.SHA256, "reason": reason})
}

// agentPart tells an agent the decisions it has not answered yet.
func agentPart(t *core.Tx, endpoint *core.Endpoint, answer core.M) error {
	waiting, err := core.Select[Item](t, "SELECT * FROM quarantine_items WHERE endpoint_id=? AND state=? ORDER BY requested_at LIMIT 100", endpoint.ID, requested)
	if err != nil || len(waiting) == 0 {
		return err
	}
	releases := make([]core.M, 0, len(waiting))
	for _, item := range waiting {
		releases = append(releases, core.M{"id": item.RequestID, "quarantine_id": item.ID, "requested_at": item.RequestedAt})
	}
	answer["quarantine_releases"] = releases
	return nil
}

type row struct {
	Item
	Hostname     string    `db:"hostname" json:"hostname"`
	Department   string    `db:"department" json:"department"`
	Capabilities core.JSON `db:"capabilities" json:"-"`
	Registered   bool      `db:"registered" json:"-"`
	Enabled      bool      `db:"enabled" json:"-"`
}

const columns = "q.*, x.hostname AS hostname, x.department AS department, x.capabilities AS capabilities, x.registered AS registered, x.enabled AS enabled"

// canRelease tells whether the agent of the computer can carry a decision out.
func (r *row) canRelease() bool {
	if r.Download || !r.Registered || !r.Enabled {
		return false
	}
	for _, capability := range r.Capabilities.Strings() {
		if capability == ReleaseCapability {
			return true
		}
	}
	return false
}

func public(r *row) core.M {
	return core.M{"id": r.ID, "endpoint_id": r.EndpointID, "hostname": r.Hostname, "department": r.Department, "event_id": r.EventID, "path": r.Path, "size": r.Size,
		"sha256": r.SHA256, "policies": r.Policies, "username": r.Username, "serial": r.Serial, "cloud_provider": r.CloudProvider, "download": r.Download, "quarantined_at": r.QuarantinedAt, "state": r.State,
		"requested_by": r.RequestedBy, "requested_at": r.RequestedAt, "reason": r.Reason, "resolved_at": r.ResolvedAt, "result": r.Result,
		"can_release": (r.State == held || r.State == failed) && r.canRelease(), "agent_can_release": r.canRelease()}
}

// views are the views of the list: what is kept now (and may be given back), what waits for the agent, what was given
// back, everything.
var views = map[string]string{
	"kept":     " AND q.state IN ('held','failed')",
	"waiting":  " AND q.state='release_requested'",
	"released": " AND q.state='released'",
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
		view = "kept"
	}
	if _, known := views[view]; !known {
		return nil, core.Invalid("view", "Вид списка: kept, waiting, released или all")
	}
	where, args := " WHERE 1=1", []any{}
	if endpoint := c.Query("endpoint_id"); endpoint != "" {
		where += " AND q.endpoint_id=?"
		args = append(args, endpoint)
	}
	if text := core.Truncate(c.Query("q"), 200); text != "" {
		where += " AND (" + core.Like("q.path", text, &args) + " OR " + core.Like("q.username", text, &args) + " OR " + core.Like("x.hostname", text, &args) + " OR " + core.Like("q.serial", text, &args) + ")"
	}
	from := " FROM quarantine_items q JOIN endpoints x ON q.endpoint_id = x.id" + where
	counts := core.M{}
	for name, condition := range views {
		number, err := core.Scalar[int](c.Tx, "SELECT count(*)"+from+condition, args...)
		if err != nil {
			return nil, err
		}
		counts[name] = number
	}
	limit, offset = min(max(limit, 1), 500), max(offset, 0)
	rows, err := core.Select[row](c.Tx, "SELECT "+columns+from+views[view]+" ORDER BY q.quarantined_at DESC, q.id LIMIT ? OFFSET ?", append(args, limit, offset)...)
	if err != nil {
		return nil, err
	}
	items := []core.M{}
	for i := range rows {
		items = append(items, public(&rows[i]))
	}
	return core.M{"items": items, "total": counts[view], "counts": counts, "offset": offset, "limit": limit}, nil
}

func find(c *core.Ctx) (*row, error) {
	found, err := core.Get[row](c.Tx, "SELECT "+columns+" FROM quarantine_items q JOIN endpoints x ON q.endpoint_id = x.id WHERE q.id=?"+c.Tx.ForUpdate(), c.Param("item_id"))
	if err != nil {
		return nil, err
	}
	if found == nil {
		return nil, core.NotFound()
	}
	return found, nil
}

// release is the decision of the officer to give a file back to the medium, or the folder of cloud storage, it was
// taken from.
func release(c *core.Ctx) (any, error) {
	var body struct {
		Reason string `json:"reason"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	body.Reason = strings.TrimSpace(body.Reason)
	var v core.Check
	v.Len("reason", body.Reason, 3, 500)
	if err := v.Err(); err != nil {
		return nil, err
	}
	item, err := find(c)
	if err != nil {
		return nil, err
	}
	switch {
	case item.State == requested:
		return nil, core.Fail(http.StatusConflict, "Решение о возврате уже принято: ждём ответа агента")
	case item.State != held && item.State != failed:
		return nil, core.Fail(http.StatusConflict, "Файла больше нет в карантине")
	case item.Download:
		return nil, core.Fail(http.StatusConflict, "Скачанные файлы нельзя возвращать через эту консоль")
	case !item.canRelease():
		return nil, core.Fail(http.StatusConflict, "Агент этого компьютера не умеет возвращать файлы из карантина или не зарегистрирован: обновите агент")
	}
	item.RequestID, item.RequestedBy, item.RequestedAt, item.Reason, item.State, item.Result, item.ResolvedAt = core.UID(), c.User.Username, core.Now(), body.Reason, requested, "", ""
	if _, err := c.Tx.Exec("UPDATE quarantine_items SET state=?, request_id=?, requested_by=?, requested_at=?, reason=?, result='', resolved_at='' WHERE id=?",
		item.State, item.RequestID, item.RequestedBy, item.RequestedAt, item.Reason, item.ID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "quarantine.release_requested", item.ID, core.M{"path": item.Path, "hostname": item.Hostname, "username": item.Username,
		"sha256": item.SHA256, "policies": item.Policies, "reason": body.Reason}); err != nil {
		return nil, err
	}
	return public(item), nil
}

// cancel takes a decision back while the agent has not carried it out.
func cancel(c *core.Ctx) (any, error) {
	item, err := find(c)
	if err != nil {
		return nil, err
	}
	if item.State != requested {
		return nil, core.Fail(http.StatusConflict, "Отменить можно только решение, которое агент ещё не выполнил")
	}
	item.State = held
	if _, err := c.Tx.Exec("UPDATE quarantine_items SET state=? WHERE id=?", held, item.ID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "quarantine.release_cancelled", item.ID, core.M{"path": item.Path, "hostname": item.Hostname}); err != nil {
		return nil, err
	}
	return public(item), nil
}
