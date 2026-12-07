// Package live implements live control (the «Контроль» page): the information security officer watches the
// screen of a computer as it is right now.
//
// A viewing stores nothing of what is shown unless the officer records it. The agent sends pictures only while
// somebody watches, the server keeps the last picture of each computer in memory for the viewer to fetch, and
// forgets it when the viewing ends. What lasts is the list of computers under control (table
// controlled_endpoints) and the signed audit records: who put a computer under control and why, who watched it,
// when and with what reason. A viewing the officer records (recording.go) also keeps its pictures, sealed, for
// the period set on the page «Хранение данных» (180 days unless changed).
//
// The user sees the indicator on the screen while it is watched, when the settings of special control ask for
// it. No document has to be entered first (decision of the project owner, 16 Nov 2026).
//
// Exchange with the agent:
//
//	GET  /api/v1/agents/live        held up to 50 s; answers at once when somebody starts watching
//	POST /api/v1/agents/live-frame  the current picture, or the state without one (locked, paused…)
//
// Exchange with the console:
//
//	GET    /api/v1/control                          computers, their state, the rules
//	PUT    /api/v1/control/endpoints/{id}           put a computer under control (with the reason)
//	DELETE /api/v1/control/endpoints/{id}           take it off control (ends its viewings)
//	POST   /api/v1/control/endpoints/{id}/view      start watching (with the reason)
//	GET    /api/v1/control/views/{id}/frame?after=N the next picture, held up to 8 s
//	POST   /api/v1/control/views/{id}/end           stop watching
//	… and the recording of a viewing, see recording.go
//
// The live state is in the memory of this server process: a deployment with several server processes behind
// a balancer must send the agents and the console of one installation to the same process.
package live

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"universitydlp/internal/core"
	"universitydlp/internal/cryptomod"
)

func init() {
	core.RegisterModule(core.Module{Name: "live", Routes: register, Background: background})
	core.RegisterDemo(seedDemo)
	core.RegisterSignOut(endMine)
}

const (
	// How long the request of an agent waits for somebody to start watching.
	agentWait = 50 * time.Second
	// How long the request of a viewer waits for the next picture.
	viewerWait = 8 * time.Second
	// A viewer that has not asked for a picture this long has closed the page: the viewing ends.
	viewerGone = 30 * time.Second
	// An agent that has not asked for work this long is not connected to live control.
	agentGone = agentWait + 20*time.Second
	// An older picture no longer confirms the current capture state; the agent posts states every few seconds.
	captureStale = 10 * time.Second
	// Pause between two pictures the agent aims at.
	frameIntervalMs = 500
	maxFrameBytes   = 1536 * 1024
	// The capability an agent reports when it can show its screen live.
	Capability = "live.screen"
	// At most this many computers are listed at once; a search narrows the list on the server.
	listLimit = 2000
)

// picture is the last thing an agent sent: a JPEG with what was in front, or only a state.
type picture struct {
	seq            int64
	at, state      string
	process, title string
	width, height  int
	image          []byte
	received       time.Time
	monitor        int
	monitors       int
}

type view struct {
	id, endpointID, hostname, viewer, reason string
	// person: who was signed in on the computer when the viewing started.
	person          string
	started, polled time.Time
	frames          int
	// ending: somebody is ending this viewing (its audit record is being stored). It shows nothing more and nobody
	// else ends it; it leaves the hub once the record is durable.
	ending bool
	// viewerID identifies the account whose permission sustains the recording independently of any login session.
	viewerID string
	// recordingPending protects a start being committed from an automatic viewer departure.
	recordingPending bool
	// recording: the viewing is being recorded (nil when it is not).
	recording *recording
}

// channel is what the server knows about one computer right now.
type channel struct {
	frame    *picture
	agentAt  time.Time
	wake     chan struct{} // closed when somebody starts watching
	newFrame chan struct{} // closed when a picture arrives
}

type hub struct {
	mu       sync.Mutex
	channels map[string]*channel
	views    map[string]*view
	seq      int64
}

var state = &hub{channels: map[string]*channel{}, views: map[string]*view{}}

// holdsRecording includes a start in progress, so browser departure cannot cancel a recording being committed.
// The caller holds the lock.
func (v *view) holdsRecording() bool { return v.recordingPending || v.recording != nil }

// followed says whether a viewing still goes on. Recordings continue independently of viewer activity.
// The caller holds the lock.
func (v *view) followed(now time.Time) bool {
	return v.holdsRecording() || now.Sub(v.polled) < viewerGone
}

// channelOf returns the channel of a computer; the caller holds the lock.
func (h *hub) channelOf(endpointID string) *channel {
	ch := h.channels[endpointID]
	if ch == nil {
		ch = &channel{wake: make(chan struct{}), newFrame: make(chan struct{})}
		h.channels[endpointID] = ch
	}
	return ch
}

// watchers counts the viewings of a computer that are still followed; the caller holds the lock.
func (h *hub) watchers(endpointID string, now time.Time) int {
	count := 0
	for _, v := range h.views {
		if v.endpointID == endpointID && !v.ending && v.followed(now) {
			count++
		}
	}
	return count
}

// claim marks a viewing as being ended and returns a copy for its audit record. A browser departure only claims
// an ordinary viewing. An empty viewer matches any owner.
func claim(id, viewer string, leave bool) (view, bool) {
	state.mu.Lock()
	defer state.mu.Unlock()
	v := state.views[id]
	if v == nil || v.ending || (viewer != "" && v.viewer != viewer) || (leave && v.holdsRecording()) {
		return view{}, false
	}
	v.ending = true
	return *v, true
}

// drop takes ended viewings out of the hub once their audit records are stored.
func drop(ids ...string) {
	state.mu.Lock()
	defer state.mu.Unlock()
	now := time.Now()
	for _, id := range ids {
		if v := state.views[id]; v != nil {
			delete(state.views, id)
			state.forget(v.endpointID, now)
		}
	}
}

// unclaim gives back claims whose audit records could not be stored: the viewings go on as before.
func unclaim(ids ...string) {
	state.mu.Lock()
	defer state.mu.Unlock()
	for _, id := range ids {
		if v := state.views[id]; v != nil {
			v.ending = false
		}
	}
}

// forget drops the picture of a computer nobody watches any more; the caller holds the lock.
func (h *hub) forget(endpointID string, now time.Time) {
	if h.watchers(endpointID, now) == 0 {
		if ch := h.channels[endpointID]; ch != nil {
			ch.frame = nil
		}
	}
}

func notify(signal *chan struct{}) {
	close(*signal)
	*signal = make(chan struct{})
}

// release ends the request transaction before a long wait: the database (SQLite has a single connection)
// must never be held by a request that waits. resume opens a fresh one for the rest of the request.
func release(c *core.Ctx) error {
	if err := c.Tx.Commit(); err != nil {
		return err
	}
	c.Tx = nil
	return nil
}

func resume(c *core.Ctx) error {
	tx, err := c.App.DB.Begin()
	if err != nil {
		return err
	}
	c.Tx = tx
	return nil
}

func register(app *core.App) {
	app.Route("GET /api/v1/control", core.Permission("watch"), overview)
	app.Route("PUT /api/v1/control/endpoints/{endpoint_id}", core.Permission("watch"), putControl)
	app.Route("DELETE /api/v1/control/endpoints/{endpoint_id}", core.Permission("watch"), removeControl)
	app.Route("POST /api/v1/control/endpoints/{endpoint_id}/view", core.Permission("watch"), startView)
	app.Route("GET /api/v1/control/views/{view_id}/frame", core.Permission("watch"), nextFrame)
	app.Route("POST /api/v1/control/views/{view_id}/end", core.Permission("watch"), endView)
	app.Route("POST /api/v1/control/views/{view_id}/recording", core.Permission("watch"), startRecording)
	app.Route("DELETE /api/v1/control/views/{view_id}/recording", core.Permission("watch"), stopRecording)
	app.Route("GET /api/v1/control/recordings", core.Permission("watch"), listRecordings)
	app.Route("GET /api/v1/control/recordings/{recording_id}", core.Permission("watch"), recordingDetail)
	app.Route("GET /api/v1/control/recordings/{recording_id}/frames/{seq}", core.Permission("watch"), recordingFrame)
	app.Route("GET /api/v1/agents/live", core.Agent, agentLive)
	app.Route("POST /api/v1/agents/live-frame", core.Agent, agentFrame)
	if app.Cfg.TestHooks {
		// Deletes the recordings that would be expired that many days from now, as the background work does hourly.
		app.Route("POST /api/v1/_test/live-recordings-purge", core.Public, func(c *core.Ctx) (any, error) {
			var body struct {
				DaysAhead int `json:"days_ahead"`
			}
			_ = c.Bind(&body)
			if err := release(c); err != nil {
				return nil, err
			}
			deleted, err := purgeRecordings(c.App, time.Now().AddDate(0, 0, body.DaysAhead))
			if problem := resume(c); err == nil {
				err = problem
			}
			if err != nil {
				return nil, err
			}
			return core.M{"deleted": deleted}, nil
		})
		// Makes every viewing look as if its page last asked that many seconds ago: the officer left the page.
		app.Route("POST /api/v1/_test/live-age", core.Public, func(c *core.Ctx) (any, error) {
			var body struct {
				Seconds int `json:"seconds"`
			}
			_ = c.Bind(&body)
			state.mu.Lock()
			defer state.mu.Unlock()
			for _, v := range state.views {
				v.polled = v.polled.Add(-time.Duration(body.Seconds) * time.Second)
			}
			return core.M{"aged": len(state.views)}, nil
		})
		// Runs the same viewing cleanup as the background work.
		app.Route("POST /api/v1/_test/live-sweep", core.Public, func(c *core.Ctx) (any, error) {
			var body struct {
				AfterSeconds int `json:"after_seconds"`
			}
			_ = c.Bind(&body)
			ids, err := sweepViews(c.App, c.Tx, time.Now().Add(time.Duration(body.AfterSeconds)*time.Second))
			if err != nil {
				unclaim(ids...)
				return nil, err
			}
			c.AfterCommit(func() { drop(ids...) })
			return core.M{"ended": len(ids)}, nil
		})
	}
}

// background ends abandoned ordinary viewings and recordings whose authorization has been withdrawn. It also
// deletes the recordings whose retention period is over.
func background(ctx context.Context, app *core.App) {
	if app.Cfg.TestHooks {
		return
	}
	go func() {
		// A recording still open belongs to a viewing of the previous run of the server: it ended with that run.
		if err := closeOrphaned(app); err != nil {
			app.Log.Error("live control: closing recordings left open failed", "error", err.Error())
		}
		purge := func() {
			deleted, err := purgeRecordings(app, time.Now())
			if err != nil {
				app.Log.Error("live control: deleting expired recordings failed", "error", err.Error())
			} else if deleted > 0 {
				app.Log.Info("live control: expired recordings deleted", "count", deleted)
			}
		}
		purge()
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				purge()
			}
		}
	}()
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				state.mu.Lock()
				active := len(state.views) > 0
				state.mu.Unlock()
				if !active {
					continue
				}
				var ids []string
				if err := app.DB.InTx(func(t *core.Tx) error {
					var err error
					ids, err = sweepViews(app, t, time.Now())
					return err
				}); err != nil {
					// Not recorded: the viewings stay in the hub and the next round tries again.
					unclaim(ids...)
					app.Log.Error("live control: closing inactive viewings failed", "error", err.Error())
					continue
				}
				drop(ids...)
			}
		}
	}()
}

// sweepViews claims expired viewings or recordings whose authorization was withdrawn, then stores their ends.
// The caller drops the claims after commit, or gives them back if the transaction fails.
func sweepViews(app *core.App, t *core.Tx, now time.Time) ([]string, error) {
	state.mu.Lock()
	var recordings []view
	for _, v := range state.views {
		if !v.ending && v.recording != nil {
			recordings = append(recordings, *v)
		}
	}
	state.mu.Unlock()
	targets, viewers := map[string]string{}, map[string]bool{}
	reasons := map[string]string{}
	for _, v := range recordings {
		why, known := targets[v.endpointID]
		if !known {
			var err error
			why, err = recordingTargetEnd(t, v.endpointID)
			if err != nil {
				return nil, err
			}
			targets[v.endpointID] = why
		}
		if why == "" {
			allowed, known := viewers[v.viewerID]
			if !known {
				var err error
				allowed, err = recordingViewerAllowed(app, t, v.viewerID)
				if err != nil {
					return nil, err
				}
				viewers[v.viewerID] = allowed
			}
			if !allowed {
				why = "viewer_access_revoked"
			}
		}
		if why != "" {
			reasons[v.id] = why
		}
	}
	state.mu.Lock()
	var ended []view
	for _, v := range state.views {
		if v.ending {
			continue
		}
		if reasons[v.id] == "" {
			if v.followed(now) {
				continue
			}
			reasons[v.id] = "abandoned"
		}
		v.ending = true
		ended = append(ended, *v)
	}
	state.mu.Unlock()
	ids := make([]string, len(ended))
	for i, v := range ended {
		ids[i] = v.id
	}
	for _, v := range ended {
		if err := auditEnd(t, v, reasons[v.id]); err != nil {
			return ids, err
		}
	}
	return ids, nil
}

func recordingTargetEnd(t *core.Tx, id string) (string, error) {
	type target struct {
		Registered bool `db:"registered"`
		Enabled    bool `db:"enabled"`
		Controlled bool `db:"controlled"`
	}
	row, err := core.Get[target](t, `SELECT e.registered, e.enabled, (c.endpoint_id IS NOT NULL) AS controlled
		FROM endpoints e LEFT JOIN controlled_endpoints c ON c.endpoint_id=e.id WHERE e.id=?`, id)
	if err != nil {
		return "", err
	}
	switch {
	case row == nil || !row.Registered:
		return "unregistered", nil
	case !row.Enabled:
		return "disabled", nil
	case !row.Controlled:
		return "control_off", nil
	default:
		return "", nil
	}
}

func recordingViewerAllowed(app *core.App, t *core.Tx, id string) (bool, error) {
	viewer, err := core.Get[core.User](t, "SELECT * FROM users WHERE id=?", id)
	if err != nil || viewer == nil || !viewer.Enabled {
		return false, err
	}
	if err := core.Authorize(&core.Ctx{App: app, Tx: t}, viewer, "watch"); err != nil {
		var denied *core.Error
		if errors.As(err, &denied) && denied.Status == http.StatusForbidden {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// auditEnd records the end of a viewing, and of its recording when it was being recorded: however a viewing ends,
// its recording ends with it.
func auditEnd(t *core.Tx, v view, how string) error {
	if err := core.SignedAudit(t, v.viewer, "live.view_ended", v.endpointID, core.M{
		"hostname": v.hostname, "view_id": v.id, "seconds": int(time.Since(v.started).Seconds()), "frames": v.frames, "how": how,
	}); err != nil {
		return err
	}
	if v.recording != nil {
		return closeRecording(t, v.recording.id, v.viewer, how)
	}
	return nil
}

// ---- the console ----

type controlRow struct {
	EndpointID string `db:"endpoint_id"`
	Comment    string `db:"comment"`
	AddedBy    string `db:"added_by"`
	AddedAt    string `db:"added_at"`
}

func capable(endpoint *core.Endpoint) bool {
	for _, capability := range endpoint.Capabilities.Strings() {
		if capability == Capability {
			return true
		}
	}
	return false
}

func overview(c *core.Ctx) (any, error) {
	rules, err := core.WatchProcedure(c.Tx)
	if err != nil {
		return nil, err
	}
	days, err := keepDays(c.Tx)
	if err != nil {
		return nil, err
	}
	// Computers whose registration was revoked are kept for history but have no agent any more: they are counted,
	// not listed. The filters are in the query, so they never take places under the limit; a search looks through
	// every registered computer, not only the ones on the first page.
	where, args := "WHERE registered=?", []any{true}
	if q := core.Truncate(strings.TrimSpace(c.Query("q")), 200); q != "" {
		where += " AND (" + core.Like("hostname", q, &args) + " OR " + core.Like("username", q, &args) + " OR " +
			core.Like("department", q, &args) + " OR " + core.Like("ip", q, &args) + ")"
	}
	endpoints, err := core.LoadEndpoints(c.Tx, where+" ORDER BY hostname LIMIT "+strconv.Itoa(listLimit), args...)
	if err != nil {
		return nil, err
	}
	unregistered, err := core.Scalar[int](c.Tx, "SELECT count(*) FROM endpoints WHERE registered=?", false)
	if err != nil {
		return nil, err
	}
	offline, err := core.OfflineSeconds(c.Tx)
	if err != nil {
		return nil, err
	}
	rows, err := core.Select[controlRow](c.Tx, "SELECT * FROM controlled_endpoints")
	if err != nil {
		return nil, err
	}
	controlled := map[string]controlRow{}
	for _, row := range rows {
		controlled[row.EndpointID] = row
	}
	now := time.Now()
	state.mu.Lock()
	defer state.mu.Unlock()
	counts := map[string]int{}
	starts := map[string]time.Time{}
	// The officer's own recordings can be reopened on return. Other recordings only contribute device status.
	recorded := []core.M{}
	for _, v := range state.views {
		if v.ending || !v.followed(now) {
			continue
		}
		counts[v.endpointID]++
		if v.recording == nil {
			continue
		}
		if started := starts[v.endpointID]; started.IsZero() || v.recording.started.Before(started) {
			starts[v.endpointID] = v.recording.started
		}
		if v.viewer == c.User.Username {
			recorded = append(recorded, core.M{
				"view_id": v.id, "endpoint_id": v.endpointID, "hostname": v.hostname, "username": v.person,
				"recording": core.M{"id": v.recording.id, "started_at": core.Stamp(v.recording.started), "frames": v.recording.next},
			})
		}
	}
	list := []core.M{}
	for i := range endpoints {
		endpoint := &endpoints[i]
		row, under := controlled[endpoint.ID]
		ch := state.channels[endpoint.ID]
		ready := endpoint.Enabled && ch != nil && now.Sub(ch.agentAt) < agentGone
		shows, status := capable(endpoint), core.EndpointStatus(endpoint, offline)
		started := starts[endpoint.ID]
		recording := under && endpoint.Enabled && !started.IsZero()
		capture := ""
		if recording {
			if ready && ch.frame != nil && !ch.frame.received.Before(started) && now.Sub(ch.frame.received) < captureStale {
				capture = ch.frame.state
			} else {
				capture = liveState(ready, shows, status == "active" || status == "attention", endpoint.AgentVersion)
			}
		}
		list = append(list, core.M{
			"id": endpoint.ID, "hostname": endpoint.Hostname, "username": endpoint.Username, "department": endpoint.Department,
			"ip": endpoint.IP, "agent_version": endpoint.AgentVersion, "last_seen": endpoint.LastSeen,
			"status": status, "capable": shows, "agent_ready": ready,
			"controlled": under, "comment": row.Comment, "added_by": row.AddedBy, "added_at": row.AddedAt,
			"watchers": counts[endpoint.ID], "recording": recording, "recording_state": capture,
		})
	}
	sort.Slice(recorded, func(i, j int) bool { return recorded[i]["hostname"].(string) < recorded[j]["hostname"].(string) })
	return core.M{"show_indicator": rules.ShowIndicator, "endpoints": list, "unregistered": unregistered, "limited": len(endpoints) == listLimit,
		"recording_views": recorded, "keep_days": days}, nil
}

func liveState(ready, shows, online bool, version string) string {
	switch {
	case ready:
		return "connecting"
	case !shows && core.CompareVersions(version, LiveSince) < 0:
		return "agent_outdated"
	case !shows:
		return "no_live"
	case online:
		return "channel_pending"
	default:
		return "agent_offline"
	}
}

func endpointOf(c *core.Ctx) (*core.Endpoint, error) {
	endpoint, err := core.EndpointByID(c.Tx, c.Param("endpoint_id"))
	if err != nil {
		return nil, err
	}
	if endpoint == nil || !endpoint.Registered {
		return nil, core.Fail(http.StatusNotFound, "Компьютер не найден")
	}
	return endpoint, nil
}

// usable refuses a computer the administrator switched off: the server does not talk to its agent, so its
// screen could never be shown.
func usable(endpoint *core.Endpoint) error {
	if !endpoint.Enabled {
		return core.Fail(http.StatusConflict, "Компьютер отключён администратором: включите его в разделе «Устройства»")
	}
	return nil
}

// LiveSince is the first agent version that can show its screen.
const LiveSince = "0.7.0"

func putControl(c *core.Ctx) (any, error) {
	var body struct {
		Reason string `json:"reason"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	body.Reason = strings.TrimSpace(body.Reason)
	var v core.Check
	v.Len("reason", body.Reason, 10, 500)
	if err := v.Err(); err != nil {
		return nil, err
	}
	endpoint, err := endpointOf(c)
	if err != nil {
		return nil, err
	}
	if err := usable(endpoint); err != nil {
		return nil, err
	}
	known, err := core.Scalar[string](c.Tx, "SELECT endpoint_id FROM controlled_endpoints WHERE endpoint_id=?", endpoint.ID)
	if err != nil {
		return nil, err
	}
	if known == "" {
		_, err = c.Tx.Exec("INSERT INTO controlled_endpoints (endpoint_id, comment, added_by, added_at) VALUES (?, ?, ?, ?)", endpoint.ID, body.Reason, c.User.Username, core.Now())
	} else {
		_, err = c.Tx.Exec("UPDATE controlled_endpoints SET comment=? WHERE endpoint_id=?", body.Reason, endpoint.ID)
	}
	if err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "live.control_on", endpoint.ID, core.M{"hostname": endpoint.Hostname, "reason": body.Reason}); err != nil {
		return nil, err
	}
	return core.M{"endpoint_id": endpoint.ID, "controlled": true, "comment": body.Reason}, nil
}

func removeControl(c *core.Ctx) (any, error) {
	endpoint, err := endpointOf(c)
	if err != nil {
		return nil, err
	}
	if _, err := c.Tx.Exec("DELETE FROM controlled_endpoints WHERE endpoint_id=?", endpoint.ID); err != nil {
		return nil, err
	}
	// Whoever watches this computer stops: it is no longer under control. A viewing that starts at this very moment
	// and escapes the list is ended by its next request for a picture (nextFrame checks the control again).
	state.mu.Lock()
	var ended []view
	for _, v := range state.views {
		if v.endpointID == endpoint.ID && !v.ending {
			v.ending = true
			ended = append(ended, *v)
		}
	}
	state.mu.Unlock()
	ids := make([]string, len(ended))
	for i, v := range ended {
		ids[i] = v.id
	}
	for _, v := range ended {
		if err := auditEnd(c.Tx, v, "control_off"); err != nil {
			unclaim(ids...)
			return nil, err
		}
	}
	c.AfterCommit(func() { drop(ids...) })
	if err := c.Audit(c.User.Username, "live.control_off", endpoint.ID, core.M{"hostname": endpoint.Hostname, "viewings_ended": len(ended)}); err != nil {
		return nil, err
	}
	return core.M{"endpoint_id": endpoint.ID, "controlled": false}, nil
}

func startView(c *core.Ctx) (any, error) {
	var body struct {
		Reason string `json:"reason"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	body.Reason = strings.TrimSpace(body.Reason)
	var v core.Check
	v.Len("reason", body.Reason, 10, 1000)
	if err := v.Err(); err != nil {
		return nil, err
	}
	endpoint, err := endpointOf(c)
	if err != nil {
		return nil, err
	}
	known, err := core.Scalar[string](c.Tx, "SELECT endpoint_id FROM controlled_endpoints WHERE endpoint_id=?", endpoint.ID)
	if err != nil {
		return nil, err
	}
	if known == "" {
		return nil, core.Fail(http.StatusConflict, "Компьютер не на контроле: сначала включите контроль")
	}
	if err := usable(endpoint); err != nil {
		return nil, err
	}
	// An agent that cannot show its screen yet does not stop the viewing: the viewer says what to do, and the
	// picture comes by itself once a new agent of this computer connects.
	now := time.Now()
	watching := &view{id: core.UID(), endpointID: endpoint.ID, hostname: endpoint.Hostname, person: endpoint.Username, viewer: c.User.Username,
		viewerID: c.User.ID, reason: body.Reason, started: now, polled: now}
	if err := c.Audit(c.User.Username, "live.view_started", endpoint.ID, core.M{
		"hostname": endpoint.Hostname, "username": endpoint.Username, "reason": body.Reason, "view_id": watching.id,
	}); err != nil {
		return nil, err
	}
	// The viewing counts only once its audit record is stored.
	c.AfterCommit(func() {
		state.mu.Lock()
		defer state.mu.Unlock()
		state.views[watching.id] = watching
		notify(&state.channelOf(endpoint.ID).wake)
	})
	return core.Created(core.M{"view_id": watching.id, "endpoint_id": endpoint.ID, "hostname": endpoint.Hostname, "username": endpoint.Username}), nil
}

var viewingOver = core.Fail(http.StatusNotFound, "Просмотр завершён")

// viewOf returns a viewing of the signed-in officer; another officer's viewing is not found. A viewing being ended,
// or one its page stopped following (the agent has been told nobody watches), is over: it does not come back.
func viewOf(c *core.Ctx) (*view, error) {
	state.mu.Lock()
	defer state.mu.Unlock()
	v := state.views[c.Param("view_id")]
	now := time.Now()
	if v == nil || v.viewer != c.User.Username || v.ending || !v.followed(now) {
		return nil, viewingOver
	}
	v.polled = now
	return v, nil
}

// endNow ends a viewing on the server's own decision (the computer left control, was switched off or unregistered):
// the record is stored with this request, then the viewing leaves the hub and the page hears that it is over.
func endNow(c *core.Ctx, id, how string) (any, error) {
	if snapshot, ok := claim(id, "", false); ok {
		if err := auditEnd(c.Tx, snapshot, how); err != nil {
			unclaim(id)
			return nil, err
		}
		c.AfterCommit(func() { drop(id) })
	}
	return &core.Response{Status: http.StatusNotFound, Body: core.M{"detail": "Просмотр завершён"}}, nil
}

func nextFrame(c *core.Ctx) (any, error) {
	after, err := strconv.ParseInt(c.Query("after"), 10, 64)
	if err != nil {
		after = 0
	}
	watching, err := viewOf(c)
	if err != nil {
		return nil, err
	}
	// Whether the computer is on line by its heartbeats. Without a live channel the viewer is then told that the
	// agent is connecting (after a server restart it reconnects within a minute or two), not that the computer is off.
	online, shows, version := false, true, ""
	endpoint, err := core.EndpointByID(c.Tx, watching.endpointID)
	if err != nil {
		return nil, err
	}
	under, err := core.Scalar[string](c.Tx, "SELECT endpoint_id FROM controlled_endpoints WHERE endpoint_id=?", watching.endpointID)
	if err != nil {
		return nil, err
	}
	switch {
	case endpoint == nil || !endpoint.Registered:
		return endNow(c, watching.id, "unregistered")
	case !endpoint.Enabled:
		return endNow(c, watching.id, "disabled")
	case under == "":
		return endNow(c, watching.id, "control_off")
	}
	{
		shows, version = capable(endpoint), endpoint.AgentVersion
		offline, err := core.OfflineSeconds(c.Tx)
		if err != nil {
			return nil, err
		}
		status := core.EndpointStatus(endpoint, offline)
		online = status == "active" || status == "attention"
	}
	if err := release(c); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(viewerWait)
	var shown *picture
	ready := false
	for {
		state.mu.Lock()
		ch := state.channelOf(watching.endpointID)
		ready = time.Since(ch.agentAt) < agentGone
		if ch.frame != nil && ch.frame.seq > after {
			shown = ch.frame
		}
		arrived := ch.newFrame
		current, open := state.views[watching.id]
		open = open && !current.ending
		if open {
			watching.polled = time.Now()
		}
		state.mu.Unlock()
		if !open {
			if err := resume(c); err != nil {
				return nil, err
			}
			return nil, viewingOver
		}
		if shown != nil || !time.Now().Before(deadline) {
			break
		}
		timer := time.NewTimer(time.Until(deadline))
		select {
		case <-arrived:
		case <-timer.C:
		case <-c.R.Context().Done():
		}
		timer.Stop()
		if c.R.Context().Err() != nil {
			break
		}
	}
	if err := resume(c); err != nil {
		return nil, err
	}
	if shown == nil {
		waiting := liveState(ready, shows, online, version)
		return core.M{"seq": after, "state": waiting, "agent_ready": ready, "online": online, "agent_version": version, "image": "", "recording": recordingOf(watching.id)}, nil
	}
	// The viewing may have been ended while this request waited for the database: nothing is shown after its end.
	state.mu.Lock()
	current, open := state.views[watching.id]
	if open && !current.ending && len(shown.image) > 0 {
		current.frames++
	}
	state.mu.Unlock()
	if !open || current.ending {
		return nil, viewingOver
	}
	image := ""
	if len(shown.image) > 0 {
		image = base64.StdEncoding.EncodeToString(shown.image)
	}
	return core.M{
		"seq": shown.seq, "state": shown.state, "captured_at": shown.at, "received_at": core.Stamp(shown.received),
		"process": shown.process, "title": shown.title, "width": shown.width, "height": shown.height, "monitor": shown.monitor, "monitors": shown.monitors,
		"agent_ready": ready, "image": image, "recording": recordingOf(watching.id),
	}, nil
}

func endView(c *core.Ctx) (any, error) {
	leave := c.Query("leave") == "1"
	snapshot, ok := claim(c.Param("view_id"), c.User.Username, leave)
	if !ok {
		if leave {
			return core.M{"ended": false}, nil
		}
		return nil, viewingOver
	}
	why := "stopped"
	if leave {
		why = "abandoned"
	}
	if err := auditEnd(c.Tx, snapshot, why); err != nil {
		unclaim(snapshot.id)
		return nil, err
	}
	c.AfterCommit(func() { drop(snapshot.id) })
	return core.M{"ended": true, "frames": snapshot.frames}, nil
}

// endMine ends the officer's ordinary viewings on sign-out. Recordings belong to the account and can be resumed
// after signing in again.
func endMine(c *core.Ctx) error {
	state.mu.Lock()
	var ended []view
	for _, v := range state.views {
		if v.viewer == c.User.Username && !v.ending && !v.holdsRecording() {
			v.ending = true
			ended = append(ended, *v)
		}
	}
	state.mu.Unlock()
	ids := make([]string, len(ended))
	for i, v := range ended {
		ids[i] = v.id
	}
	for _, v := range ended {
		if err := auditEnd(c.Tx, v, "signed_out"); err != nil {
			unclaim(ids...)
			return err
		}
	}
	c.AfterCommit(func() { drop(ids...) })
	return nil
}

// ---- the agent ----

func agentLive(c *core.Ctx) (any, error) {
	wait, err := c.QueryInt("wait", int(agentWait.Seconds()))
	if err != nil {
		return nil, err
	}
	hold := time.Duration(min(max(wait, 0), int(agentWait.Seconds()))) * time.Second
	endpointID := c.Endpoint.ID
	if err := release(c); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(hold)
	watching := false
	for {
		state.mu.Lock()
		ch := state.channelOf(endpointID)
		ch.agentAt = time.Now()
		watching = state.watchers(endpointID, time.Now()) > 0
		wake := ch.wake
		state.mu.Unlock()
		if watching || !time.Now().Before(deadline) {
			break
		}
		timer := time.NewTimer(time.Until(deadline))
		select {
		case <-wake:
		case <-timer.C:
		case <-c.R.Context().Done():
		}
		timer.Stop()
		if c.R.Context().Err() != nil {
			break
		}
	}
	if err := resume(c); err != nil {
		return nil, err
	}
	// The settings in force when the answer is given: a change made during the wait is not lost.
	rules, err := core.WatchProcedure(c.Tx)
	if err != nil {
		return nil, err
	}
	return core.M{"watching": watching, "interval_ms": frameIntervalMs, "show_indicator": rules.ShowIndicator, "exclusions": rules.Exclusions}, nil
}

var frameStates = map[string]bool{"streaming": true, "starting": true, "locked": true, "paused": true, "no_session": true, "failed": true}

func agentFrame(c *core.Ctx) (any, error) {
	if err := c.R.ParseMultipartForm(2 << 20); err != nil {
		return nil, core.Invalid("frame", "Кадр передаётся как multipart/form-data")
	}
	form := func(name string) string { return strings.TrimSpace(c.R.FormValue(name)) }
	number := func(name string) int {
		value, err := strconv.Atoi(form(name))
		if err != nil {
			return 0
		}
		return value
	}
	shown := &picture{state: form("state"), process: core.Truncate(form("process"), 200), title: core.Truncate(form("window_title"), 300),
		width: number("width"), height: number("height"), monitor: number("monitor"), monitors: number("monitors"), received: time.Now()}
	captured, timeErr := core.ParseTime(form("captured_at"))
	var v core.Check
	v.That(frameStates[shown.state], "state", "Недопустимое значение")
	v.That(timeErr == nil, "captured_at", "Время кадра должно быть в формате ISO 8601 с часовым поясом")
	if err := v.Err(); err != nil {
		return nil, err
	}
	shown.at = core.Stamp(captured)
	if file, _, err := c.R.FormFile("frame"); err == nil {
		defer file.Close()
		image, err := io.ReadAll(io.LimitReader(file, maxFrameBytes+1))
		if err != nil {
			return nil, core.Fail(http.StatusBadRequest, "Не удалось прочитать кадр")
		}
		if len(image) > maxFrameBytes {
			return nil, core.Fail(http.StatusRequestEntityTooLarge, "Кадр больше 1,5 МиБ")
		}
		if !bytes.HasPrefix(image, []byte{0xFF, 0xD8, 0xFF}) {
			return nil, core.Invalid("frame", "Кадр должен быть изображением JPEG")
		}
		shown.image = image
	}
	if shown.state == "streaming" && len(shown.image) == 0 {
		return nil, core.Invalid("frame", "Поле обязательно")
	}
	if shown.state != "streaming" {
		// Only a picture of the screen in front of the user is shown; with any other state nothing is.
		shown.image = nil
	}
	// Every answer carries the settings: the indicator and the exclusions changed during a viewing reach it at once.
	rules, err := core.WatchProcedure(c.Tx)
	if err != nil {
		return nil, err
	}
	// The fingerprint of the picture: a recording keeps it only when it differs from the last one kept.
	sum := ""
	if len(shown.image) > 0 {
		digest := cryptomod.Sum(shown.image)
		sum = hex.EncodeToString(digest[:])
	}
	now := time.Now()
	state.mu.Lock()
	defer state.mu.Unlock()
	ch := state.channelOf(c.Endpoint.ID)
	ch.agentAt = now
	watching := state.watchers(c.Endpoint.ID, now) > 0
	recorded := false
	// A picture nobody waits for is not kept, not even in memory.
	if watching {
		state.seq++
		shown.seq = state.seq
		ch.frame = shown
		notify(&ch.newFrame)
		var keep []kept
		keep, recorded = state.toKeep(c.Endpoint.ID, shown, sum, now)
		if len(keep) > 0 {
			// Written once this request is committed and the hub is free: storing never holds the live picture back.
			app := c.App
			c.AfterCommit(func() { storeFrames(app, keep) })
		}
	}
	return core.M{"watching": watching, "recording": recorded, "show_indicator": rules.ShowIndicator, "exclusions": rules.Exclusions}, nil
}
