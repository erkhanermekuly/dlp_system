package watch

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"universitydlp/internal/core"
	"universitydlp/internal/cryptomod"
)

const (
	maxFrameBytes = 1536 * 1024
	// A frame taken while the order was in force may arrive later (the computer was offline); the agent keeps
	// unsent frames for seven days.
	lateDelivery = 7 * 24 * time.Hour
	// An opened viewing lasts half an hour; after that the reason is asked again.
	viewingTime = 30 * time.Minute
	// The viewer receives at most this many frames in one page.
	framesAtOnce = 6000
	// How far a workstation clock may be behind the server's.
	clockTolerance = 10 * time.Minute
)

var orderIsOver = core.Fail(http.StatusConflict, "Постановка не действует для этого компьютера или пользователя")
var duplicateFrame = errors.New("the recording frame is already stored")

// acceptable decides whether something an agent recorded at a moment belongs to an order: the order covers
// this device and user, and the moment lies inside the time the order was in force.
func acceptable(order *core.WatchOrder, endpointID, username, moment string) bool {
	if order == nil || order.PurgedAt != "" || !order.Covers(endpointID, username) {
		return false
	}
	until := order.ExpiresAt
	switch order.Status {
	case "active":
	case "ended", "expired":
		if order.EndedAt != "" && order.EndedAt < until {
			until = order.EndedAt
		}
		if ended, err := core.ParseTime(until); err != nil || time.Since(ended) > lateDelivery {
			return false
		}
	default:
		return false
	}
	// The moment is the workstation's own time, and its clock may be behind the server's. The agent learns of
	// an order only after it is approved, so a moment a little before the start is still a moment of the order.
	started, err := core.ParseTime(order.StartsAt)
	if err != nil {
		return false
	}
	return moment >= core.Stamp(started.Add(-clockTolerance)) && moment <= until
}

// frameUpload is a screen picture as an agent sends it: multipart fields and the JPEG.
type frameUpload struct {
	Owner, FrameID, Moment, Trigger, Username, Process, Title string
	Monitor, Width, Height                                    int
	Image                                                     []byte
}

// readFrame parses and checks the multipart body of a picture. owner names the field that ties the picture to
// what it was taken for: "order_id" (special control) or "session_id" (a session on a server).
func readFrame(c *core.Ctx, owner, ownerProblem string, triggers ...string) (*frameUpload, error) {
	if err := c.R.ParseMultipartForm(2 << 20); err != nil {
		return nil, core.Invalid("frame", "Снимок передаётся как multipart/form-data")
	}
	form := func(name string) string { return strings.TrimSpace(c.R.FormValue(name)) }
	number := func(name string) int {
		value, err := strconv.Atoi(form(name))
		if err != nil {
			return -1
		}
		return value
	}
	f := &frameUpload{Owner: strings.ToLower(form(owner)), FrameID: strings.ToLower(form("frame_id")), Trigger: form("trigger"),
		Username: form("username"), Process: form("process"), Title: form("window_title"),
		Monitor: number("monitor"), Width: number("width"), Height: number("height")}
	captured, timeErr := core.ParseTime(form("captured_at"))
	var v core.Check
	v.That(core.IsUUID(f.Owner), owner, ownerProblem)
	v.That(core.IsUUID(f.FrameID), "frame_id", "Неверный идентификатор снимка")
	v.That(timeErr == nil, "captured_at", "Время снимка должно быть в формате ISO 8601 с часовым поясом")
	v.OneOf("trigger", f.Trigger, triggers...)
	v.Range("monitor", f.Monitor, 0, 15)
	v.Range("width", f.Width, 1, 16384)
	v.Range("height", f.Height, 1, 16384)
	v.Len("username", f.Username, 0, 200)
	if err := v.Err(); err != nil {
		return nil, err
	}
	f.Moment = core.Stamp(captured)
	file, _, err := c.R.FormFile("frame")
	if err != nil {
		return nil, core.Invalid("frame", "Поле обязательно")
	}
	defer file.Close()
	if f.Image, err = io.ReadAll(io.LimitReader(file, maxFrameBytes+1)); err != nil {
		return nil, core.Fail(http.StatusBadRequest, "Не удалось прочитать снимок")
	}
	if len(f.Image) > maxFrameBytes {
		return nil, core.Fail(http.StatusRequestEntityTooLarge, "Снимок больше 1,5 МиБ")
	}
	if !bytes.HasPrefix(f.Image, []byte{0xFF, 0xD8, 0xFF}) {
		return nil, core.Invalid("frame", "Снимок должен быть изображением JPEG")
	}
	return f, nil
}

func uploadFrame(c *core.Ctx) (any, error) {
	f, err := readFrame(c, "order_id", "Неверный идентификатор постановки", "interval", "window", "policy", "media", "print", "hourly")
	if err != nil {
		return nil, err
	}
	t := c.Tx
	order, err := core.Get[core.WatchOrder](t, "SELECT * FROM watch_orders WHERE id=?", f.Owner)
	if err != nil {
		return nil, err
	}
	if !acceptable(order, c.Endpoint.ID, f.Username, f.Moment) {
		return nil, orderIsOver
	}
	if f.Trigger == "hourly" && !order.HourlySnapshots {
		return nil, core.Invalid("trigger", "Для этой постановки не включены ежечасные снимки")
	}
	known, err := core.Scalar[string](t, "SELECT id FROM recording_frames WHERE id=?", f.FrameID)
	if err != nil {
		return nil, err
	}
	if known != "" {
		return core.M{"duplicate": true}, nil
	}
	if err := storeFrame(t, picture{ID: f.FrameID, OrderID: order.ID, EndpointID: c.Endpoint.ID, Username: f.Username, Moment: f.Moment, Trigger: f.Trigger,
		Monitor: f.Monitor, Process: f.Process, Title: f.Title, Width: f.Width, Height: f.Height}, f.Image); err != nil {
		if errors.Is(err, duplicateFrame) {
			return core.M{"duplicate": true}, nil
		}
		return nil, err
	}
	return core.M{"stored": true}, nil
}

// picture is a screen picture with what the agent knew at that moment.
type picture struct {
	ID, OrderID, EndpointID, Username, Moment, Trigger, Process, Title string
	Monitor, Width, Height                                             int
}

// storeFrame seals the picture in the storage and enters it in the recording of its order, computer, user
// and day: the unit the retention and the viewer work with.
func storeFrame(t *core.Tx, f picture, image []byte) error {
	day, user := f.Moment[:10], core.AccountName(f.Username)
	recordingID, err := core.Scalar[string](t, "SELECT id FROM session_recordings WHERE order_id=? AND endpoint_id=? AND username=? AND day=?", f.OrderID, f.EndpointID, user, day)
	if err != nil {
		return err
	}
	newRecording := false
	if recordingID == "" {
		id := core.UID()
		created, err := t.Exec(`INSERT INTO session_recordings (id, order_id, endpoint_id, username, day, started_at, ended_at, frames, bytes, storage)
			VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?) ON CONFLICT (order_id, endpoint_id, username, day) DO NOTHING`,
			id, f.OrderID, f.EndpointID, user, day, f.Moment, f.Moment, f.OrderID+"/"+day)
		if err != nil {
			return err
		}
		recordingID = id
		newRecording = created != 0
		if created == 0 {
			recordingID, err = core.Scalar[string](t, "SELECT id FROM session_recordings WHERE order_id=? AND endpoint_id=? AND username=? AND day=?", f.OrderID, f.EndpointID, user, day)
			if err != nil {
				return err
			}
		}
	}
	key := f.OrderID + "/" + day + "/" + f.ID + ".bin"
	sum := cryptomod.Sum(image)
	created, err := t.Exec(`INSERT INTO recording_frames (id, recording_id, order_id, captured_at, trigger_kind, monitor, process, window_title, width, height, size, sha256, storage_key)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO NOTHING`,
		f.ID, recordingID, f.OrderID, f.Moment, f.Trigger, f.Monitor, core.Truncate(f.Process, 200), core.Truncate(f.Title, 300),
		f.Width, f.Height, len(image), hex.EncodeToString(sum[:]), key)
	if err != nil {
		return err
	}
	if created == 0 {
		if newRecording {
			if _, err := t.Exec("DELETE FROM session_recordings WHERE id=?", recordingID); err != nil {
				return err
			}
		}
		return duplicateFrame
	}
	if err := putRecording(key, image); err != nil {
		return err
	}
	_, err = t.Exec("UPDATE session_recordings SET frames=frames+1, bytes=bytes+?, started_at=CASE WHEN started_at>? THEN ? ELSE started_at END, ended_at=CASE WHEN ended_at<? THEN ? ELSE ended_at END WHERE id=?",
		len(image), f.Moment, f.Moment, f.Moment, f.Moment, recordingID)
	return err
}

// url: a page opened in a browser (WT-04), its address without the query and its title.
var activityKinds = map[string]bool{"started": true, "stopped": true, "app": true, "window": true, "paused": true, "resumed": true, "throttled": true, "url": true}

func uploadActivity(c *core.Ctx) (any, error) {
	var body struct {
		OrderID string `json:"order_id"`
		Items   []struct {
			ID      string `json:"id"`
			At      string `json:"at"`
			Kind    string `json:"kind"`
			Process string `json:"process"`
			Title   string `json:"title"`
		} `json:"items"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.That(core.IsUUID(body.OrderID), "order_id", "Неверный идентификатор постановки")
	v.That(len(body.Items) >= 1 && len(body.Items) <= 200, "items", "В пакете должно быть от 1 до 200 записей")
	moments := make([]string, len(body.Items))
	for i, item := range body.Items {
		v.That(core.IsUUID(item.ID), "id", "Неверный идентификатор записи")
		v.That(activityKinds[item.Kind], "kind", "Недопустимое значение")
		moment, err := core.ParseTime(item.At)
		v.That(err == nil, "at", "Время должно быть в формате ISO 8601 с часовым поясом")
		if err == nil {
			moments[i] = core.Stamp(moment)
		}
	}
	if err := v.Err(); err != nil {
		return nil, err
	}
	t := c.Tx
	order, err := core.Get[core.WatchOrder](t, "SELECT * FROM watch_orders WHERE id=?", strings.ToLower(body.OrderID))
	if err != nil {
		return nil, err
	}
	// The journal carries no user of its own: it is written in the session the frames come from.
	user := core.AccountName(c.Endpoint.Username)
	if order != nil && order.Username != "" {
		user = core.AccountName(order.Username)
	}
	ids := make([]string, len(body.Items))
	for i, item := range body.Items {
		ids[i] = strings.ToLower(item.ID)
	}
	list, args := core.In(ids)
	stored, err := core.Column[string](t, "SELECT id FROM watch_activity WHERE id IN ("+list+")", args...)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, id := range stored {
		seen[id] = true
	}
	accepted, inForce := 0, false
	for i, item := range body.Items {
		if !acceptable(order, c.Endpoint.ID, user, moments[i]) {
			continue
		}
		inForce = true
		if seen[ids[i]] {
			continue
		}
		seen[ids[i]] = true
		if _, err := t.Exec("INSERT INTO watch_activity (id, order_id, endpoint_id, username, at, kind, process, title) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
			ids[i], order.ID, c.Endpoint.ID, user, moments[i], item.Kind, core.Truncate(strings.TrimSpace(item.Process), 200), core.Truncate(strings.TrimSpace(item.Title), 300)); err != nil {
			return nil, err
		}
		accepted++
	}
	if !inForce {
		return nil, orderIsOver
	}
	return core.M{"accepted": accepted}, nil
}

// ---- viewing ----

// openRecordings records who opens the recordings of an order and why; without it nothing is shown.
func openRecordings(c *core.Ctx) (any, error) {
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
	order, err := findOrder(c, c.Param("order_id"))
	if err != nil {
		return nil, err
	}
	access := core.UID()
	if _, err := c.Tx.Exec("INSERT INTO recording_access_log (id, order_id, viewer, reason, opened_at, frames_viewed) VALUES (?, ?, ?, ?, ?, 0)",
		access, order.ID, c.User.Username, body.Reason, core.Now()); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "watch.recordings_opened", order.ID, core.M{"number": order.Number, "reason": body.Reason}); err != nil {
		return nil, err
	}
	return core.M{"access_id": access, "expires_in": int(viewingTime.Seconds())}, nil
}

// checkAccess verifies that this user opened this order's recordings with a reason not long ago.
func checkAccess(c *core.Ctx, orderID string) (string, error) {
	access := c.Query("access")
	opened, err := core.Scalar[string](c.Tx, "SELECT opened_at FROM recording_access_log WHERE id=? AND order_id=? AND viewer=?", access, orderID, c.User.Username)
	if err != nil {
		return "", err
	}
	if moment, err := core.ParseTime(opened); opened == "" || err != nil || time.Since(moment) > viewingTime {
		return "", core.Fail(http.StatusForbidden, "Укажите основание просмотра записей")
	}
	return access, nil
}

func accessLog(c *core.Ctx) (any, error) {
	if err := requireAny(c, registerReaders...); err != nil {
		return nil, err
	}
	rows, err := c.Tx.Query("SELECT id, viewer, reason, opened_at, frames_viewed FROM recording_access_log WHERE order_id=? ORDER BY opened_at DESC LIMIT 500", c.Param("order_id"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.M{}
	for rows.Next() {
		var id, viewer, reason, opened string
		var frames int
		if err := rows.Scan(&id, &viewer, &reason, &opened, &frames); err != nil {
			return nil, err
		}
		out = append(out, core.M{"id": id, "viewer": viewer, "reason": reason, "opened_at": opened, "frames_viewed": frames})
	}
	return out, rows.Err()
}

type frameRow struct {
	ID          string `db:"id"`
	OrderID     string `db:"order_id"`
	CapturedAt  string `db:"captured_at"`
	Trigger     string `db:"trigger_kind"`
	Monitor     int    `db:"monitor"`
	Process     string `db:"process"`
	WindowTitle string `db:"window_title"`
	Width       int    `db:"width"`
	Height      int    `db:"height"`
	StorageKey  string `db:"storage_key"`
	Hostname    string `db:"hostname"`
}

type frameCursor struct {
	Order, From, To, Trigger, At, ID string
	Monitor                          int
}

// timeline returns what happened on the watched computer in a span of time: frames, the activity journal,
// events and incidents. Without a span it shows the day of the last frame.
func timeline(c *core.Ctx) (any, error) {
	t := c.Tx
	order, err := core.Get[core.WatchOrder](t, "SELECT * FROM watch_orders WHERE id=?", c.Param("order_id"))
	if err != nil {
		return nil, err
	}
	if order == nil {
		return nil, core.NotFound()
	}
	if _, err := checkAccess(c, order.ID); err != nil {
		return nil, err
	}
	var first, last *string
	var total int
	if err := t.Row("SELECT min(captured_at), max(captured_at), count(*) FROM recording_frames WHERE order_id=?", order.ID).Scan(&first, &last, &total); err != nil {
		return nil, err
	}
	from, to := c.Query("from"), c.Query("to")
	if from == "" || to == "" {
		end := time.Now()
		if last != nil {
			if moment, err := core.ParseTime(*last); err == nil {
				end = moment
			}
		}
		from, to = core.Stamp(end.Add(-24*time.Hour)), core.Stamp(end.Add(time.Second))
	} else {
		start, errFrom := core.ParseTime(from)
		end, errTo := core.ParseTime(to)
		if errFrom != nil || errTo != nil || !start.Before(end) || end.Sub(start) > 32*24*time.Hour {
			return nil, core.Invalid("from", "Укажите промежуток не длиннее месяца в формате ISO 8601")
		}
		from, to = core.Stamp(start), core.Stamp(end)
	}
	trigger := c.Query("trigger")
	where := "f.order_id=? AND f.captured_at>=? AND f.captured_at<?"
	frameArgs := []any{order.ID, from, to}
	if trigger != "" {
		if trigger != "hourly" {
			return nil, core.Invalid("trigger", "Допустим фильтр ежечасных снимков")
		}
		where += " AND f.trigger_kind=?"
		frameArgs = append(frameArgs, trigger)
	}
	if cursor := c.Query("frame_cursor"); cursor != "" {
		data, err := base64.RawURLEncoding.DecodeString(cursor)
		var anchor frameCursor
		if err != nil || json.Unmarshal(data, &anchor) != nil || anchor.Order != order.ID || anchor.From != from || anchor.To != to || anchor.Trigger != trigger ||
			anchor.At < from || anchor.At >= to || !core.IsUUID(anchor.ID) || anchor.Monitor < 0 || anchor.Monitor > 15 {
			return nil, core.Invalid("frame_cursor", "Недействительный указатель страницы записи")
		}
		where += " AND (f.captured_at, f.monitor, f.id)>(?, ?, ?)"
		frameArgs = append(frameArgs, anchor.At, anchor.Monitor, anchor.ID)
	}
	frames, err := core.Select[frameRow](t, `SELECT f.id, f.order_id, f.captured_at, f.trigger_kind, f.monitor, f.process, f.window_title, f.width, f.height, x.hostname AS hostname
		FROM recording_frames f JOIN session_recordings r ON r.id = f.recording_id JOIN endpoints x ON x.id = r.endpoint_id
		WHERE `+where+` ORDER BY f.captured_at, f.monitor, f.id LIMIT ?`, append(frameArgs, framesAtOnce+1)...)
	if err != nil {
		return nil, err
	}
	nextCursor := ""
	if len(frames) > framesAtOnce {
		// Keep the monitors of a capture together when possible. An oversized group still needs to advance the cursor.
		end := framesAtOnce
		for end > 0 && frames[end-1].CapturedAt == frames[framesAtOnce].CapturedAt {
			end--
		}
		if end == 0 {
			end = framesAtOnce
		}
		frames = frames[:end]
		anchor := frames[end-1]
		data, err := json.Marshal(frameCursor{Order: order.ID, From: from, To: to, Trigger: trigger, At: anchor.CapturedAt, ID: anchor.ID, Monitor: anchor.Monitor})
		if err != nil {
			return nil, err
		}
		nextCursor = base64.RawURLEncoding.EncodeToString(data)
	}
	frameList := []core.M{}
	for _, frame := range frames {
		frameList = append(frameList, core.M{"id": frame.ID, "captured_at": frame.CapturedAt, "trigger": frame.Trigger, "monitor": frame.Monitor,
			"process": frame.Process, "window_title": frame.WindowTitle, "width": frame.Width, "height": frame.Height, "hostname": frame.Hostname})
	}
	activity := []core.M{}
	rows, err := t.Query("SELECT at, kind, process, title FROM watch_activity WHERE order_id=? AND at>=? AND at<? ORDER BY at LIMIT 5000", order.ID, from, to)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var at, kind, process, title string
		if err := rows.Scan(&at, &kind, &process, &title); err != nil {
			rows.Close()
			return nil, err
		}
		activity = append(activity, core.M{"at": at, "kind": kind, "process": process, "title": title})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Events and incidents of the computers the recordings came from (or the computer of the order), by the same user.
	devices, err := core.Column[string](t, "SELECT DISTINCT endpoint_id FROM session_recordings WHERE order_id=?", order.ID)
	if err != nil {
		return nil, err
	}
	if order.EndpointID != nil {
		devices = append(devices, *order.EndpointID)
	}
	list, args := core.In(devices)
	events, err := core.Events().Find(t, core.EventQuery{ByEndpoint: true, Endpoints: devices, OccurredFrom: from, OccurredBefore: to,
		Order: core.OldestFirst, Limit: 2000})
	if err != nil {
		return nil, err
	}
	names, err := core.EventDevices(t, events)
	if err != nil {
		return nil, err
	}
	eventList := []core.M{}
	for _, event := range events {
		if order.Username != "" && core.AccountName(event.Username) != core.AccountName(order.Username) {
			continue
		}
		eventList = append(eventList, core.M{"id": event.ID, "occurred_at": event.OccurredAt, "event_type": event.EventType, "severity": event.Severity,
			"outcome": core.EventOutcome(&event), "hostname": names[event.EndpointID].Hostname, "details": event.Details.Map(), "matches": event.Matches.List()})
	}
	incidents, err := core.Select[core.Incident](t, "SELECT * FROM incidents WHERE endpoint_id IN ("+list+") AND created_at>=? AND created_at<? ORDER BY created_at LIMIT 500", append(args, from, to)...)
	if err != nil {
		return nil, err
	}
	incidentList := []core.M{}
	for _, incident := range incidents {
		incidentList = append(incidentList, core.M{"id": incident.ID, "number": incident.Number, "title": incident.Title, "severity": incident.Severity,
			"status": incident.Status, "created_at": incident.CreatedAt})
	}
	return core.M{"from": from, "to": to, "first": first, "last": last, "total": total, "truncated": nextCursor != "", "next_frame_cursor": nextCursor,
		"frames": frameList, "activity": activity, "events": eventList, "incidents": incidentList}, nil
}

func frameImage(c *core.Ctx) (any, error) {
	frame, err := core.Get[frameRow](c.Tx, "SELECT id, order_id, storage_key FROM recording_frames WHERE id=?", c.Param("frame_id"))
	if err != nil {
		return nil, err
	}
	if frame == nil {
		return nil, core.NotFound()
	}
	access, err := checkAccess(c, frame.OrderID)
	if err != nil {
		return nil, err
	}
	image, err := getRecording(frame.StorageKey)
	if err != nil {
		return nil, core.Fail(http.StatusGone, "Снимок недоступен: файл записи отсутствует или повреждён")
	}
	if _, err := c.Tx.Exec("UPDATE recording_access_log SET frames_viewed=frames_viewed+1 WHERE id=?", access); err != nil {
		return nil, err
	}
	return &core.Response{Raw: image, ContentType: "image/jpeg"}, nil
}

// ---- periodic work ----

// run is the periodic work of the module: orders of special control and sessions on servers. It returns the
// letters to send once the transaction is stored.
func run(t *core.Tx, clock time.Time) (core.M, []core.M, error) {
	result, err := runOrders(t, clock)
	if err != nil {
		return nil, nil, err
	}
	sessions, notices, err := runSessions(t, clock)
	if err != nil {
		return nil, nil, err
	}
	for key, value := range sessions {
		result[key] = value
	}
	return result, notices, nil
}

// runOrders ends orders whose term is over, marks those about to end for the reminder, and deletes recordings
// the period «Записи особого контроля» (30 days unless changed on the page «Хранение данных») after the end of an
// order unless its incident is confirmed.
func runOrders(t *core.Tx, clock time.Time) (core.M, error) {
	keep, err := core.RetentionDays(t, core.WatchRecordingsDays)
	if err != nil {
		return nil, err
	}
	now := core.Stamp(clock)
	expired, reminded, purged := 0, 0, 0
	orders, err := core.Select[core.WatchOrder](t, "SELECT * FROM watch_orders WHERE status='active' AND expires_at<=?"+t.ForUpdate(), now)
	if err != nil {
		return nil, err
	}
	for i := range orders {
		order := &orders[i]
		order.Status, order.EndedAt, order.EndedBy, order.Outcome = "expired", order.ExpiresAt, "system", "Срок особого контроля истёк"
		order.History = core.ToJSON(append(order.History.List(), core.M{"at": now, "actor": "system", "action": "expired", "comment": order.Outcome}))
		if err := core.Update(t, "watch_orders", order); err != nil {
			return nil, err
		}
		if err := core.SignedAudit(t, "system", "watch.expired", order.ID, core.M{"number": order.Number}); err != nil {
			return nil, err
		}
		expired++
	}
	soon := core.Stamp(clock.Add(72 * time.Hour))
	if orders, err = core.Select[core.WatchOrder](t, "SELECT * FROM watch_orders WHERE status='active' AND reminded_at='' AND expires_at<=?"+t.ForUpdate(), soon); err != nil {
		return nil, err
	}
	for _, order := range orders {
		if _, err := t.Exec("UPDATE watch_orders SET reminded_at=? WHERE id=?", now, order.ID); err != nil {
			return nil, err
		}
		if err := core.SignedAudit(t, "system", "watch.expiry_reminder", order.ID, core.M{"number": order.Number, "initiator": order.RequestedBy, "expires_at": order.ExpiresAt}); err != nil {
			return nil, err
		}
		reminded++
	}
	limit := core.Stamp(clock.Add(-time.Duration(keep) * 24 * time.Hour))
	if orders, err = core.Select[core.WatchOrder](t, "SELECT * FROM watch_orders WHERE status IN ('ended','expired') AND purged_at='' AND ended_at<=?"+t.ForUpdate(), limit); err != nil {
		return nil, err
	}
	for i := range orders {
		order := &orders[i]
		if order.IncidentID != nil {
			status, err := core.Scalar[string](t, "SELECT status FROM incidents WHERE id=?", *order.IncidentID)
			if err != nil {
				return nil, err
			}
			if status == "confirmed" {
				continue // kept for as long as the confirmed incident is
			}
		}
		frames, err := core.Scalar[int](t, "SELECT count(*) FROM recording_frames WHERE order_id=?", order.ID)
		if err != nil {
			return nil, err
		}
		for _, table := range []string{"recording_frames", "session_recordings", "watch_activity", "watch_shadow_copies", "watch_capture_reports"} {
			if _, err := t.Exec("DELETE FROM "+table+" WHERE order_id=?", order.ID); err != nil {
				return nil, err
			}
		}
		if err := removeRecordings(order.ID); err != nil {
			return nil, err
		}
		order.PurgedAt = now
		order.History = core.ToJSON(append(order.History.List(), core.M{"at": now, "actor": "system", "action": "recordings_purged", "comment": "Записи удалены по сроку хранения"}))
		if err := core.Update(t, "watch_orders", order); err != nil {
			return nil, err
		}
		if err := core.SignedAudit(t, "system", "watch.recordings_purged", order.ID, core.M{"number": order.Number, "frames": frames}); err != nil {
			return nil, err
		}
		purged++
	}
	return core.M{"checked_at": now, "expired": expired, "reminded": reminded, "purged": purged}, nil
}
