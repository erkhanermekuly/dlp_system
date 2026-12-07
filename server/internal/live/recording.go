package live

import (
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"universitydlp/internal/core"
)

// Recording a live viewing (the button «Записать видео»). The officer who watches a computer may record what is
// shown: the viewing goes on, and every picture that comes for it is also kept — sealed in the recordings folder
// like the recordings of special control — until the officer stops the recording or the viewing ends, whatever
// ends it. Browser departure and console sign-out leave a recording running on the server. The officer can
// reopen it after returning or signing in again (GET /api/v1/control lists it under «recording_views»). A picture
// equal to the one kept just before is not stored again (a still screen costs nothing); a
// state without a picture (locked, excluded window, nobody signed in) is kept as a row without a file. A
// recording is kept for its period from its start (keepDays), then deleted with its files by the background work.
//
//	POST   /api/v1/control/views/{id}/recording           start recording a viewing of the signed-in officer
//	DELETE /api/v1/control/views/{id}/recording           stop recording (the viewing goes on)
//	GET    /api/v1/control/recordings                     the recordings, newest first (?endpoint_id, ?q, ?limit)
//	GET    /api/v1/control/recordings/{id}                one recording and the list of its pictures (audited)
//	GET    /api/v1/control/recordings/{id}/frames/{seq}   one picture (JPEG), with ?access= of an opening

// keepDays is how long a recorded viewing is kept from its start: the period «Записи трансляций» of the page
// «Хранение данных» (180 days unless changed). A changed period applies to the recordings already kept (retained).
func keepDays(t *core.Tx) (int, error) { return core.RetentionDays(t, core.LiveRecordingsDays) }

func init() {
	core.RegisterRecordingKind(core.RecordingKind{Kind: "live", Order: 1, Summary: summary, Retained: retained})
}

// retained moves the end of every recording kept to its start plus the period in force.
func retained(t *core.Tx) error {
	days, err := keepDays(t)
	if err != nil {
		return err
	}
	type kept struct {
		ID        string `db:"id"`
		StartedAt string `db:"started_at"`
	}
	rows, err := core.Select[kept](t, "SELECT id, started_at FROM live_recordings")
	if err != nil {
		return err
	}
	for _, row := range rows {
		started, err := core.ParseTime(row.StartedAt)
		if err != nil {
			continue
		}
		if _, err := t.Exec("UPDATE live_recordings SET expires_at=? WHERE id=?", core.Stamp(started.AddDate(0, 0, days)), row.ID); err != nil {
			return err
		}
	}
	return nil
}

// summary is what the page «Хранение данных» shows of the recordings of live control.
func summary(t *core.Tx, now time.Time) (core.M, error) {
	days, err := keepDays(t)
	if err != nil {
		return nil, err
	}
	type totals struct {
		Count int64 `db:"count"`
		Bytes int64 `db:"bytes"`
	}
	all, err := core.Get[totals](t, "SELECT count(*) AS count, coalesce(sum(bytes), 0) AS bytes FROM live_recordings")
	if err != nil {
		return nil, err
	}
	going, err := core.Scalar[int64](t, "SELECT count(*) FROM live_recordings WHERE ended_at=''")
	if err != nil {
		return nil, err
	}
	due, err := core.Scalar[int64](t, "SELECT count(*) FROM live_recordings WHERE expires_at<=? AND ended_at<>''", core.Stamp(now))
	if err != nil {
		return nil, err
	}
	next, err := core.Scalar[string](t, "SELECT coalesce(min(expires_at), '') FROM live_recordings")
	if err != nil {
		return nil, err
	}
	return core.M{"count": all.Count, "bytes": all.Bytes, "going": going, "due": due, "next_due": next, "days": days,
		"counted_from": "start", "setting": core.LiveRecordingsDays}, nil
}

// accessTime is how long an opening of a recording gives its pictures; then the player opens it again.
const accessTime = 2 * time.Hour

// frameSpan is how long a picture lasts at the end of a recording that is still going: the pause between two
// pictures the agent aims at.
const frameSpan = frameIntervalMs * time.Millisecond

// recording is a viewing being recorded; next and last change under the hub lock.
type recording struct {
	id      string
	started time.Time
	// next is the number of the last picture kept; last tells it apart from the next picture (content and state).
	next int
	last string
}

// kept is one picture to store: picked under the hub lock, written after the agent's request is committed.
type kept struct {
	recordingID string
	seq         int
	atMs        int64
	frame       picture
	sum         string
}

const recordingColumns = "id, endpoint_id, hostname, username, view_id, reason, started_by, started_at, ended_at, ended_how, last_frame_at, frames, bytes, expires_at"

type recordingRow struct {
	ID          string `db:"id"`
	EndpointID  string `db:"endpoint_id"`
	Hostname    string `db:"hostname"`
	Username    string `db:"username"`
	ViewID      string `db:"view_id"`
	Reason      string `db:"reason"`
	StartedBy   string `db:"started_by"`
	StartedAt   string `db:"started_at"`
	EndedAt     string `db:"ended_at"`
	EndedHow    string `db:"ended_how"`
	LastFrameAt string `db:"last_frame_at"`
	Frames      int    `db:"frames"`
	Bytes       int64  `db:"bytes"`
	ExpiresAt   string `db:"expires_at"`
}

type recordedFrame struct {
	Seq        int    `db:"seq"`
	AtMs       int64  `db:"at_ms"`
	CapturedAt string `db:"captured_at"`
	State      string `db:"state"`
	Process    string `db:"process"`
	Title      string `db:"window_title"`
	Width      int    `db:"width"`
	Height     int    `db:"height"`
	Monitor    int    `db:"monitor"`
	Monitors   int    `db:"monitors"`
	Size       int    `db:"size"`
	StorageKey string `db:"storage_key"`
}

var errRecordingClosed = errors.New("live control: the recording is closed")

// recordingOf says whether a viewing is being recorded, for the page that shows it.
func recordingOf(viewID string) any {
	state.mu.Lock()
	defer state.mu.Unlock()
	v := state.views[viewID]
	if v == nil || v.recording == nil {
		return nil
	}
	return core.M{"id": v.recording.id, "started_at": core.Stamp(v.recording.started), "frames": v.recording.next}
}

// toKeep picks, for every recording of the computer's viewings, the picture to store; the caller holds the lock.
// The second result tells the agent whether its screen is being recorded.
func (h *hub) toKeep(endpointID string, shown *picture, sum string, now time.Time) ([]kept, bool) {
	var keep []kept
	recorded := false
	mark := sum + "|" + shown.state + "|" + shown.title
	for _, v := range h.views {
		if v.endpointID != endpointID || v.ending || v.recording == nil {
			continue
		}
		recorded = true
		if v.recording.last == mark {
			continue // the same picture as the last one kept: the player goes on showing that one
		}
		v.recording.last = mark
		v.recording.next++
		keep = append(keep, kept{recordingID: v.recording.id, seq: v.recording.next, atMs: now.Sub(v.recording.started).Milliseconds(), frame: *shown, sum: sum})
	}
	return keep, recorded
}

// storeFrames writes the pictures picked for recordings, each in a transaction of its own: a picture that cannot
// be stored is a gap in the recording, never a fault of the live viewing.
func storeFrames(app *core.App, frames []kept) {
	for _, f := range frames {
		if err := storeFrame(app, f); err != nil {
			app.Log.Error("live control: a recorded picture was not stored", "recording", f.recordingID, "error", err.Error())
		}
	}
}

func storeFrame(app *core.App, f kept) error {
	key, size := "", 0
	if len(f.frame.image) > 0 {
		key, size = "live/"+f.recordingID+"/"+strconv.Itoa(f.seq)+".bin", len(f.frame.image)
		if err := core.PutRecording(key, f.frame.image); err != nil {
			return err
		}
	}
	err := app.DB.InTx(func(t *core.Tx) error {
		open, err := core.Scalar[string](t, "SELECT id FROM live_recordings WHERE id=? AND ended_at=''", f.recordingID)
		if err != nil {
			return err
		}
		if open == "" {
			return errRecordingClosed // a picture that came while the recording was being stopped
		}
		if _, err := t.Exec(`INSERT INTO live_recording_frames (recording_id, seq, at_ms, captured_at, state, process, window_title, width, height, monitor, monitors, size, sha256, storage_key)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, f.recordingID, f.seq, f.atMs, f.frame.at, f.frame.state, f.frame.process, f.frame.title,
			f.frame.width, f.frame.height, f.frame.monitor, f.frame.monitors, size, f.sum, key); err != nil {
			return err
		}
		_, err = t.Exec("UPDATE live_recordings SET frames=frames+1, bytes=bytes+?, last_frame_at=? WHERE id=?", size, core.Stamp(f.frame.received), f.recordingID)
		return err
	})
	if err != nil && key != "" {
		// A file no row describes would never be shown nor deleted: it goes.
		if path, problem := core.RecordingPath(key); problem == nil {
			_ = os.Remove(path)
		}
	}
	if errors.Is(err, errRecordingClosed) {
		return nil
	}
	return err
}

// closeRecording ends a recording once, with its audit record: by the officer, with the viewing, or by the server.
func closeRecording(t *core.Tx, id, actor, how string) error {
	row, err := core.Get[recordingRow](t, "SELECT "+recordingColumns+" FROM live_recordings WHERE id=?", id)
	if err != nil || row == nil || row.EndedAt != "" {
		return err
	}
	now := time.Now()
	changed, err := t.Exec("UPDATE live_recordings SET ended_at=?, ended_how=? WHERE id=? AND ended_at=''", core.Stamp(now), how, id)
	if err != nil || changed == 0 {
		return err
	}
	seconds := 0
	if started, problem := core.ParseTime(row.StartedAt); problem == nil {
		seconds = int(now.Sub(started).Seconds())
	}
	return core.SignedAudit(t, actor, "live.recording_stopped", row.EndpointID, core.M{
		"hostname": row.Hostname, "recording_id": id, "view_id": row.ViewID, "how": how, "frames": row.Frames, "bytes": row.Bytes, "seconds": seconds,
	})
}

func startRecording(c *core.Ctx) (any, error) {
	watching, err := viewOf(c)
	if err != nil {
		return nil, err
	}
	state.mu.Lock()
	if state.views[watching.id] != watching || watching.ending {
		state.mu.Unlock()
		return nil, viewingOver
	}
	if watching.holdsRecording() {
		state.mu.Unlock()
		return nil, core.Fail(http.StatusConflict, "Этот просмотр уже записывается")
	}
	watching.recordingPending = true
	state.mu.Unlock()
	defer func() {
		state.mu.Lock()
		watching.recordingPending = false
		state.mu.Unlock()
	}()
	viewID, reason := watching.id, watching.reason
	endpoint, err := core.EndpointByID(c.Tx, watching.endpointID)
	if err != nil {
		return nil, err
	}
	if endpoint == nil || !endpoint.Registered || !endpoint.Enabled {
		return nil, viewingOver
	}
	days, err := keepDays(c.Tx)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	started := &recording{id: core.UID(), started: now}
	expires := core.Stamp(now.AddDate(0, 0, days))
	if _, err := c.Tx.Exec(`INSERT INTO live_recordings (`+recordingColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', '', '', 0, 0, ?)`,
		started.id, endpoint.ID, endpoint.Hostname, endpoint.Username, viewID, reason, c.User.Username, core.Stamp(now), expires); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "live.recording_started", endpoint.ID, core.M{
		"hostname": endpoint.Hostname, "username": endpoint.Username, "view_id": viewID, "recording_id": started.id, "expires_at": expires,
	}); err != nil {
		return nil, err
	}
	// Hold on to the pending reservation through the commit and attach only a durable recording. An explicit end
	// of the viewing or removal from control can still win this race.
	if err := c.FinishTransaction(); err != nil {
		return nil, err
	}
	state.mu.Lock()
	attached := state.views[viewID] == watching && !watching.ending
	if attached {
		watching.recording = started
	}
	state.mu.Unlock()
	if !attached {
		if err := c.App.DB.InTx(func(t *core.Tx) error { return closeRecording(t, started.id, "system", "not_started") }); err != nil {
			return nil, err
		}
		return nil, viewingOver
	}
	return core.Created(core.M{"recording_id": started.id, "started_at": core.Stamp(now), "expires_at": expires, "keep_days": days}), nil
}

func stopRecording(c *core.Ctx) (any, error) {
	watching, err := viewOf(c)
	if err != nil {
		return nil, err
	}
	state.mu.Lock()
	stopped := watching.recording
	watching.recording = nil // from now on no picture of this viewing is kept
	state.mu.Unlock()
	if stopped == nil {
		return nil, core.Fail(http.StatusConflict, "Этот просмотр не записывается")
	}
	if err := closeRecording(c.Tx, stopped.id, c.User.Username, "stopped"); err != nil {
		state.mu.Lock()
		if watching.recording == nil && !watching.ending {
			watching.recording = stopped
		}
		state.mu.Unlock()
		return nil, err
	}
	return core.M{"recording_id": stopped.id, "stopped": true}, nil
}

// describe is a recording as the console shows it: with its length and whether it is still going.
func describe(row recordingRow, now time.Time) core.M {
	end := row.EndedAt
	if end == "" {
		end = core.Stamp(now)
	}
	seconds := 0
	started, err1 := core.ParseTime(row.StartedAt)
	ended, err2 := core.ParseTime(end)
	if err1 == nil && err2 == nil && ended.After(started) {
		seconds = int(ended.Sub(started).Seconds())
	}
	return core.M{
		"id": row.ID, "endpoint_id": row.EndpointID, "hostname": row.Hostname, "username": row.Username, "view_id": row.ViewID,
		"reason": row.Reason, "started_by": row.StartedBy, "started_at": row.StartedAt, "ended_at": row.EndedAt, "ended_how": row.EndedHow,
		"frames": row.Frames, "bytes": row.Bytes, "expires_at": row.ExpiresAt, "seconds": seconds, "recording": row.EndedAt == "",
	}
}

func listRecordings(c *core.Ctx) (any, error) {
	limit, err := c.QueryInt("limit", 200)
	if err != nil {
		return nil, err
	}
	limit = min(max(limit, 1), 1000)
	where, args := "WHERE 1=1", []any{}
	if id := strings.TrimSpace(c.Query("endpoint_id")); id != "" {
		where += " AND endpoint_id=?"
		args = append(args, id)
	}
	if q := core.Truncate(strings.TrimSpace(c.Query("q")), 200); q != "" {
		where += " AND (" + core.Like("hostname", q, &args) + " OR " + core.Like("username", q, &args) + " OR " +
			core.Like("started_by", q, &args) + " OR " + core.Like("reason", q, &args) + ")"
	}
	rows, err := core.Select[recordingRow](c.Tx, "SELECT "+recordingColumns+" FROM live_recordings "+where+" ORDER BY started_at DESC LIMIT "+strconv.Itoa(limit+1), args...)
	if err != nil {
		return nil, err
	}
	limited := len(rows) > limit
	if limited {
		rows = rows[:limit]
	}
	now := time.Now()
	items := make([]core.M, 0, len(rows))
	for _, row := range rows {
		items = append(items, describe(row, now))
	}
	days, err := keepDays(c.Tx)
	if err != nil {
		return nil, err
	}
	return core.M{"items": items, "limited": limited, "keep_days": days}, nil
}

func recordingDetail(c *core.Ctx) (any, error) {
	row, err := core.Get[recordingRow](c.Tx, "SELECT "+recordingColumns+" FROM live_recordings WHERE id=?", c.Param("recording_id"))
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, core.NotFound()
	}
	frames, err := core.Select[recordedFrame](c.Tx, "SELECT seq, at_ms, captured_at, state, process, window_title, width, height, monitor, monitors, size, storage_key FROM live_recording_frames WHERE recording_id=? ORDER BY seq", row.ID)
	if err != nil {
		return nil, err
	}
	// Who watched which recording is kept like who watched the screen; the pictures are given to this opening only.
	access := core.UID()
	if _, err := c.Tx.Exec("INSERT INTO live_recording_access (id, recording_id, viewer, opened_at) VALUES (?, ?, ?, ?)", access, row.ID, c.User.Username, core.Now()); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "live.recording_opened", row.EndpointID, core.M{
		"hostname": row.Hostname, "recording_id": row.ID, "started_at": row.StartedAt, "started_by": row.StartedBy,
	}); err != nil {
		return nil, err
	}
	now := time.Now()
	recording := describe(*row, now)
	// The length of the timeline: to the end of the recording, or to the last picture and a little after while it goes.
	length := int64(recording["seconds"].(int)) * 1000
	if row.EndedAt == "" && len(frames) > 0 {
		length = frames[len(frames)-1].AtMs + frameSpan.Milliseconds()
	}
	list := make([]core.M, 0, len(frames))
	for _, f := range frames {
		length = max(length, f.AtMs)
		list = append(list, core.M{
			"seq": f.Seq, "at_ms": f.AtMs, "captured_at": f.CapturedAt, "state": f.State, "process": f.Process, "title": f.Title,
			"width": f.Width, "height": f.Height, "monitor": f.Monitor, "monitors": f.Monitors, "size": f.Size, "image": f.StorageKey != "",
		})
	}
	return core.M{"recording": recording, "frames": list, "length_ms": length, "access": access, "access_expires_in": int(accessTime.Seconds())}, nil
}

func recordingFrame(c *core.Ctx) (any, error) {
	// A picture is given only to an opening of its recording by the same officer: the audit log has it.
	opened, err := core.Scalar[string](c.Tx, "SELECT opened_at FROM live_recording_access WHERE id=? AND recording_id=? AND viewer=?",
		c.Query("access"), c.Param("recording_id"), c.User.Username)
	if err != nil {
		return nil, err
	}
	if moment, problem := core.ParseTime(opened); opened == "" || problem != nil || time.Since(moment) > accessTime {
		return nil, core.Fail(http.StatusForbidden, "Откройте запись заново: кадры выдаются только открытой записи")
	}
	seq, err := strconv.Atoi(c.Param("seq"))
	if err != nil {
		return nil, core.NotFound()
	}
	key, err := core.Scalar[string](c.Tx, "SELECT storage_key FROM live_recording_frames WHERE recording_id=? AND seq=?", c.Param("recording_id"), seq)
	if err != nil {
		return nil, err
	}
	if key == "" {
		return nil, core.NotFound()
	}
	image, err := core.GetRecording(key)
	if err != nil {
		return nil, core.Fail(http.StatusGone, "Кадр недоступен: файл записи отсутствует или повреждён")
	}
	// A stored picture never changes: the player may keep it.
	return &core.Response{Raw: image, ContentType: "image/jpeg", Headers: map[string]string{"Cache-Control": "private, max-age=86400"}}, nil
}

// closeOrphaned closes the recordings a previous run of the server left open: the viewings lived in its memory.
func closeOrphaned(app *core.App) error {
	return app.DB.InTx(func(t *core.Tx) error {
		ids, err := core.Column[string](t, "SELECT id FROM live_recordings WHERE ended_at=''")
		if err != nil {
			return err
		}
		for _, id := range ids {
			if err := closeRecording(t, id, "system", "server_restart"); err != nil {
				return err
			}
		}
		return nil
	})
}

// purgeRecordings deletes the recordings kept for their period, files first: a row deleted before its files would
// leave files nobody ever deletes. A recording still going is never deleted, even when a shortened period has run
// out: it goes once it ends. It returns how many went.
func purgeRecordings(app *core.App, now time.Time) (int, error) {
	deleted := 0
	for {
		var expired []recordingRow
		if err := app.DB.InTx(func(t *core.Tx) error {
			var err error
			expired, err = core.Select[recordingRow](t, "SELECT "+recordingColumns+" FROM live_recordings WHERE expires_at<=? AND ended_at<>'' ORDER BY expires_at LIMIT 100", core.Stamp(now))
			return err
		}); err != nil {
			return deleted, err
		}
		if len(expired) == 0 {
			return deleted, nil
		}
		for _, row := range expired {
			if err := core.RemoveRecordingFolder("live/" + row.ID); err != nil {
				return deleted, err
			}
			if err := app.DB.InTx(func(t *core.Tx) error {
				if _, err := t.Exec("DELETE FROM live_recording_frames WHERE recording_id=?", row.ID); err != nil {
					return err
				}
				if _, err := t.Exec("DELETE FROM live_recording_access WHERE recording_id=?", row.ID); err != nil {
					return err
				}
				if _, err := t.Exec("DELETE FROM live_recordings WHERE id=?", row.ID); err != nil {
					return err
				}
				days, err := keepDays(t)
				if err != nil {
					return err
				}
				return core.SignedAudit(t, "system", "live.recording_deleted", row.EndpointID, core.M{
					"hostname": row.Hostname, "recording_id": row.ID, "started_at": row.StartedAt, "started_by": row.StartedBy,
					"frames": row.Frames, "bytes": row.Bytes, "why": "retention", "keep_days": days,
				})
			}); err != nil {
				return deleted, err
			}
			deleted++
		}
	}
}
