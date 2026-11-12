// Package watch implements special control (specification 7.18): the rules, the register of orders with the
// two-person decision, the intake and viewing of screen recordings, and the periodic work that ends orders
// at their term and deletes recordings when their retention is over.
package watch

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"time"

	"universitydlp/internal/core"
)

func init() {
	core.RegisterModule(core.Module{Name: "watch", Routes: register, Background: background})
	core.RegisterDemo(seedDemo)
	core.RegisterDemo(seedSessionsDemo)
}

func register(app *core.App) {
	app.Route("GET /api/v1/watch/procedure", core.Session, getProcedure)
	app.Route("PUT /api/v1/watch/procedure", core.Permission("watch_approve"), putProcedure)
	app.Route("GET /api/v1/watch/attention", core.Session, attention)
	app.Route("GET /api/v1/watch/orders", core.Session, listOrders)
	app.Route("POST /api/v1/watch/orders", core.Permission("watch"), createOrder)
	app.Route("GET /api/v1/watch/orders/{order_id}", core.Session, getOrder)
	app.Route("POST /api/v1/watch/orders/{order_id}/decision", core.Permission("watch_approve"), decideOrder)
	app.Route("POST /api/v1/watch/orders/{order_id}/end", core.Permission("watch"), endOrder)
	app.Route("POST /api/v1/watch/orders/{order_id}/incident", core.Permission("watch"), attachIncident)
	app.Route("POST /api/v1/watch/orders/{order_id}/access", core.Permission("recordings"), openRecordings)
	app.Route("GET /api/v1/watch/orders/{order_id}/access-log", core.Session, accessLog)
	app.Route("GET /api/v1/watch/orders/{order_id}/timeline", core.Permission("recordings"), timeline)
	app.Route("GET /api/v1/watch/frames/{frame_id}", core.Permission("recordings"), frameImage)
	app.Route("POST /api/v1/agents/recordings", core.Agent, uploadFrame)
	app.Route("POST /api/v1/agents/watch-activity", core.Agent, uploadActivity)
	registerSessions(app)
	if app.Cfg.TestHooks {
		app.Route("POST /api/v1/_test/watch-run", core.Public, func(c *core.Ctx) (any, error) {
			var body struct {
				Clock *string `json:"clock"`
			}
			_ = c.Bind(&body)
			clock := time.Now()
			if body.Clock != nil {
				moment, err := core.ParseTime(*body.Clock)
				if err != nil {
					return nil, core.Invalid("clock", "Время должно быть в формате ISO 8601")
				}
				clock = moment
			}
			result, notices, err := run(c.Tx, clock)
			c.AfterCommit(func() { mailNotices(notices) })
			return result, err
		})
	}
}

// background ends orders at their term, reminds and deletes old recordings once a minute. The tests drive
// the same work through a hook instead, at a moment of their choice.
func background(ctx context.Context, app *core.App) {
	if app.Cfg.TestHooks {
		return
	}
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				var notices []core.M
				if err := app.DB.InTx(func(t *core.Tx) (err error) {
					_, notices, err = run(t, time.Now())
					return err
				}); err != nil {
					app.Log.Error("special control: periodic work failed", "error", err.Error())
					continue
				}
				// Letters go out only after the change is stored.
				mailNotices(notices)
			}
		}
	}()
}

func mailNotices(notices []core.M) {
	for _, notice := range notices {
		core.MailSessionNotice(notice)
	}
}

// requireAny lets a signed-in user through when the account holds at least one of the permissions.
func requireAny(c *core.Ctx, permissions ...string) error {
	var refusal error
	for _, permission := range permissions {
		if refusal = c.Require(permission); refusal == nil {
			return nil
		}
	}
	return refusal
}

// The register is read by those who work with it and by the auditor.
var registerReaders = core.WatchReaders

// ---- rules ----

func rulesJSON(rules *core.WatchRules) core.M {
	return core.M{
		"document": rules.Document, "approved_on": rules.ApprovedOn, "show_indicator": rules.ShowIndicator,
		"interval_seconds": rules.IntervalSeconds, "exclusions": rules.Exclusions,
		"recorded_by": rules.RecordedBy, "recorded_at": rules.RecordedAt, "ready": rules.Ready(),
	}
}

func getProcedure(c *core.Ctx) (any, error) {
	if err := requireAny(c, registerReaders...); err != nil {
		return nil, err
	}
	rules, err := core.WatchProcedure(c.Tx)
	if err != nil {
		return nil, err
	}
	return rulesJSON(&rules), nil
}

var dateShape = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

func cleanList(items []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, item := range items {
		if item = strings.ToLower(strings.TrimSpace(item)); item != "" && !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}

func putProcedure(c *core.Ctx) (any, error) {
	body := core.WatchRules{ShowIndicator: true, IntervalSeconds: 15}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	body.Document = strings.TrimSpace(body.Document)
	body.Exclusions.Processes, body.Exclusions.Titles = cleanList(body.Exclusions.Processes), cleanList(body.Exclusions.Titles)
	var v core.Check
	v.Len("document", body.Document, 5, 300)
	v.Pattern("approved_on", body.ApprovedOn, dateShape)
	v.Range("interval_seconds", body.IntervalSeconds, 5, 300)
	v.Max("exclusions", len(body.Exclusions.Processes), 100)
	v.Max("exclusions", len(body.Exclusions.Titles), 100)
	for _, item := range append(append([]string{}, body.Exclusions.Processes...), body.Exclusions.Titles...) {
		v.Len("exclusions", item, 1, 100)
	}
	if err := v.Err(); err != nil {
		return nil, err
	}
	if _, err := time.Parse("2006-01-02", body.ApprovedOn); err != nil {
		return nil, core.Invalid("approved_on", "Укажите дату утверждения")
	}
	body.RecordedBy, body.RecordedAt = c.User.Username, core.Now()
	if err := core.PutSetting(c.Tx, "watch_procedure", &body); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "watch.procedure_updated", "", core.M{
		"document": body.Document, "approved_on": body.ApprovedOn, "show_indicator": body.ShowIndicator, "interval_seconds": body.IntervalSeconds,
		"excluded_processes": len(body.Exclusions.Processes), "excluded_titles": len(body.Exclusions.Titles),
	}); err != nil {
		return nil, err
	}
	return rulesJSON(&body), nil
}

// ---- the register ----

type orderRow struct {
	core.WatchOrder
	Hostname       *string `db:"hostname"`
	Department     *string `db:"department"`
	IncidentNumber *string `db:"incident_number"`
	IncidentStatus *string `db:"incident_status"`
	Frames         int     `db:"frames"`
}

const orderQuery = `SELECT o.*, x.hostname AS hostname, x.department AS department, i.number AS incident_number, i.status AS incident_status,
	(SELECT count(*) FROM recording_frames f WHERE f.order_id = o.id) AS frames
	FROM watch_orders o LEFT JOIN endpoints x ON x.id = o.endpoint_id LEFT JOIN incidents i ON i.id = o.incident_id `

func text(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func orderJSON(row *orderRow) core.M {
	// "Expiring" is what the initiator is reminded of: three days or less are left.
	expiring := row.Status == "active" && row.ExpiresAt <= core.Stamp(time.Now().Add(72*time.Hour))
	return core.M{
		"id": row.ID, "number": row.Number, "username": row.Username, "endpoint_id": row.EndpointID, "hostname": text(row.Hostname),
		"department": text(row.Department), "incident_id": row.IncidentID, "incident_number": text(row.IncidentNumber),
		"incident_status": text(row.IncidentStatus), "extends_id": row.ExtendsID, "basis": row.Basis, "reason": row.Reason,
		"days": row.Days, "interval_seconds": row.IntervalSeconds, "status": row.Status,
		"requested_by": row.RequestedBy, "requested_at": row.RequestedAt, "approver": row.Approver, "decided_at": row.DecidedAt,
		"decision_comment": row.DecisionComment, "starts_at": row.StartsAt, "expires_at": row.ExpiresAt, "ended_at": row.EndedAt,
		"ended_by": row.EndedBy, "outcome": row.Outcome, "purged_at": row.PurgedAt, "history": row.History.List(),
		"frames": row.Frames, "expiring": expiring,
	}
}

func findOrder(c *core.Ctx, id string) (*orderRow, error) {
	row, err := core.Get[orderRow](c.Tx, orderQuery+"WHERE o.id=?", id)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, core.NotFound()
	}
	return row, nil
}

func listOrders(c *core.Ctx) (any, error) {
	if err := requireAny(c, registerReaders...); err != nil {
		return nil, err
	}
	where, args := "WHERE 1=1", []any{}
	if status := c.Query("status"); status != "" {
		where += " AND o.status=?"
		args = append(args, status)
	}
	if endpoint := c.Query("endpoint_id"); endpoint != "" {
		where += " AND o.endpoint_id=?"
		args = append(args, endpoint)
	}
	if q := core.Truncate(c.Query("q"), 200); q != "" {
		where += " AND (" + core.Like("o.username", q, &args) + " OR " + core.Like("o.number", q, &args) + " OR " + core.Like("x.hostname", q, &args) + ")"
	}
	rows, err := core.Select[orderRow](c.Tx, orderQuery+where+" ORDER BY o.requested_at DESC LIMIT 500", args...)
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for i := range rows {
		out = append(out, orderJSON(&rows[i]))
	}
	return out, nil
}

func getOrder(c *core.Ctx) (any, error) {
	if err := requireAny(c, registerReaders...); err != nil {
		return nil, err
	}
	row, err := findOrder(c, c.Param("order_id"))
	if err != nil {
		return nil, err
	}
	return orderJSON(row), nil
}

// attention counts what waits for this user: orders of others to decide, and own orders about to end.
func attention(c *core.Ctx) (any, error) {
	out := core.M{"pending_approval": 0, "expiring": 0}
	_, permissions, err := core.Effective(c.Tx, c.User)
	if err != nil {
		return nil, err
	}
	if permissions["watch_approve"] {
		if out["pending_approval"], err = core.Scalar[int](c.Tx, "SELECT count(*) FROM watch_orders WHERE status='pending' AND requested_by<>?", c.User.Username); err != nil {
			return nil, err
		}
	}
	if permissions["watch"] {
		if out["expiring"], err = core.Scalar[int](c.Tx, "SELECT count(*) FROM watch_orders WHERE status='active' AND requested_by=? AND expires_at<=?",
			c.User.Username, core.Stamp(time.Now().Add(72*time.Hour))); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func appendHistory(order *core.WatchOrder, actor, action, comment string) {
	order.History = core.ToJSON(append(order.History.List(), core.M{"at": core.Now(), "actor": actor, "action": action, "comment": comment}))
}

func createOrder(c *core.Ctx) (any, error) {
	var body struct {
		Username        string `json:"username"`
		EndpointID      string `json:"endpoint_id"`
		IncidentID      string `json:"incident_id"`
		ExtendsID       string `json:"extends_id"`
		Basis           string `json:"basis"`
		Reason          string `json:"reason"`
		Days            int    `json:"days"`
		IntervalSeconds int    `json:"interval_seconds"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	t := c.Tx
	rules, err := core.WatchProcedure(t)
	if err != nil {
		return nil, err
	}
	if body.IntervalSeconds == 0 {
		body.IntervalSeconds = rules.IntervalSeconds
	}
	body.Username, body.Reason = strings.TrimSpace(body.Username), strings.TrimSpace(body.Reason)
	var v core.Check
	v.Len("username", body.Username, 0, 200)
	v.OneOf("basis", body.Basis, "open_incident", "internal_review", "dismissal")
	v.Len("reason", body.Reason, 10, 2000)
	v.That(body.Days >= 1 && body.Days <= 30, "days", "Срок особого контроля — от 1 до 30 дней")
	v.Range("interval_seconds", body.IntervalSeconds, 5, 300)
	v.That(body.Username != "" || body.EndpointID != "" || body.ExtendsID != "", "username", "Укажите пользователя или компьютер")
	if err := v.Err(); err != nil {
		return nil, err
	}
	if !rules.Ready() {
		return nil, core.Fail(http.StatusConflict, "Сначала внесите реквизиты утверждённого порядка особого контроля в разделе «Правила»: без него режим включать нельзя")
	}
	order := core.WatchOrder{ID: core.UID(), Number: "OK-" + strings.ToUpper(core.UID()[:8]), Username: body.Username, ExtendsID: body.ExtendsID,
		Basis: body.Basis, Reason: body.Reason, Days: body.Days, IntervalSeconds: body.IntervalSeconds, Status: "pending",
		RequestedBy: c.User.Username, RequestedAt: core.Now()}
	if body.EndpointID != "" {
		endpoint, err := core.EndpointByID(t, body.EndpointID)
		if err != nil {
			return nil, err
		}
		if endpoint == nil {
			return nil, core.Fail(http.StatusUnprocessableEntity, "Компьютер не найден")
		}
		order.EndpointID = &endpoint.ID
	}
	if body.IncidentID != "" {
		status, err := core.Scalar[string](t, "SELECT status FROM incidents WHERE id=?", body.IncidentID)
		if err != nil {
			return nil, err
		}
		if status == "" {
			return nil, core.Fail(http.StatusUnprocessableEntity, "Инцидент не найден")
		}
		if body.Basis == "open_incident" && (status == "closed" || status == "false_positive") {
			return nil, core.Fail(http.StatusUnprocessableEntity, "Основание «открытый инцидент» требует инцидента, расследование которого не завершено")
		}
		order.IncidentID = &body.IncidentID
	} else if body.Basis == "open_incident" {
		return nil, core.Fail(http.StatusUnprocessableEntity, "Для основания «открытый инцидент» укажите инцидент")
	}
	if body.ExtendsID != "" {
		previous, err := core.Get[core.WatchOrder](t, "SELECT * FROM watch_orders WHERE id=?", body.ExtendsID)
		if err != nil {
			return nil, err
		}
		if previous == nil || previous.Status == "pending" || previous.Status == "rejected" || previous.Status == "cancelled" {
			return nil, core.Fail(http.StatusUnprocessableEntity, "Продлить можно только действовавшую постановку")
		}
		order.Username, order.EndpointID = previous.Username, previous.EndpointID
	}
	// One order per subject at a time; an extension waits beside the order it prolongs.
	others, err := core.Select[core.WatchOrder](t, "SELECT * FROM watch_orders WHERE status IN ('pending','active') AND id<>?", body.ExtendsID)
	if err != nil {
		return nil, err
	}
	for _, other := range others {
		sameDevice := (other.EndpointID == nil) == (order.EndpointID == nil) && (other.EndpointID == nil || *other.EndpointID == *order.EndpointID)
		if sameDevice && core.AccountName(other.Username) == core.AccountName(order.Username) {
			return nil, core.Fail(http.StatusConflict, "Для этого пользователя или компьютера уже есть постановка "+other.Number)
		}
	}
	appendHistory(&order, c.User.Username, "requested", body.Reason)
	if err := core.Insert(t, "watch_orders", &order); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "watch.requested", order.ID, core.M{"number": order.Number, "username": order.Username,
		"endpoint_id": order.EndpointID, "incident_id": order.IncidentID, "basis": order.Basis, "days": order.Days}); err != nil {
		return nil, err
	}
	// One role, no separation of duties (decision of the project owner, 12 Nov 2026): the administrator who places
	// the order puts it into effect at once; the decision is recorded as his own.
	const comment = "Введено в действие администратором при постановке"
	if err := activateOrder(c, &order, comment); err != nil {
		return nil, err
	}
	if err := core.Update(t, "watch_orders", &order); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "watch.approved", order.ID, core.M{"number": order.Number, "comment": comment, "expires_at": order.ExpiresAt}); err != nil {
		return nil, err
	}
	row, err := findOrder(c, order.ID)
	if err != nil {
		return nil, err
	}
	return core.Created(orderJSON(row)), nil
}

func lockOrder(c *core.Ctx) (*core.WatchOrder, error) {
	order, err := core.Get[core.WatchOrder](c.Tx, "SELECT * FROM watch_orders WHERE id=?"+c.Tx.ForUpdate(), c.Param("order_id"))
	if err != nil {
		return nil, err
	}
	if order == nil {
		return nil, core.NotFound()
	}
	return order, nil
}

func answerOrder(c *core.Ctx, order *core.WatchOrder) (any, error) {
	if err := core.Update(c.Tx, "watch_orders", order); err != nil {
		return nil, err
	}
	row, err := findOrder(c, order.ID)
	if err != nil {
		return nil, err
	}
	return orderJSON(row), nil
}

// activateOrder puts an order into effect from now for its term; an order that prolongs another ends that one here.
func activateOrder(c *core.Ctx, order *core.WatchOrder, comment string) error {
	now := time.Now()
	order.Approver, order.DecidedAt, order.DecisionComment = c.User.Username, core.Stamp(now), comment
	order.Status, order.StartsAt, order.ExpiresAt = "active", core.Stamp(now), core.Stamp(now.Add(time.Duration(order.Days)*24*time.Hour))
	appendHistory(order, c.User.Username, "approved", comment)
	if order.ExtendsID == "" {
		return nil
	}
	previous, err := core.Get[core.WatchOrder](c.Tx, "SELECT * FROM watch_orders WHERE id=? AND status='active'"+c.Tx.ForUpdate(), order.ExtendsID)
	if err != nil || previous == nil {
		return err
	}
	previous.Status, previous.EndedAt, previous.EndedBy, previous.Outcome = "ended", core.Stamp(now), c.User.Username, "Продлён постановкой "+order.Number
	appendHistory(previous, c.User.Username, "ended", previous.Outcome)
	return core.Update(c.Tx, "watch_orders", previous)
}

// decideOrder approves or rejects an order still waiting for a decision (one placed before orders took effect at once).
func decideOrder(c *core.Ctx) (any, error) {
	var body struct {
		Approve *bool  `json:"approve"`
		Comment string `json:"comment"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	body.Comment = strings.TrimSpace(body.Comment)
	var v core.Check
	v.That(body.Approve != nil, "approve", "Поле обязательно")
	v.Len("comment", body.Comment, 5, 1000)
	if err := v.Err(); err != nil {
		return nil, err
	}
	order, err := lockOrder(c)
	if err != nil {
		return nil, err
	}
	if order.Status != "pending" {
		return nil, core.Fail(http.StatusConflict, "Решение по этой постановке уже принято")
	}
	action := "watch.rejected"
	if *body.Approve {
		rules, err := core.WatchProcedure(c.Tx)
		if err != nil {
			return nil, err
		}
		if !rules.Ready() {
			return nil, core.Fail(http.StatusConflict, "Порядок особого контроля не утверждён: постановку нельзя ввести в действие")
		}
		action = "watch.approved"
		if err := activateOrder(c, order, body.Comment); err != nil {
			return nil, err
		}
	} else {
		order.Approver, order.DecidedAt, order.DecisionComment = c.User.Username, core.Now(), body.Comment
		order.Status = "rejected"
		appendHistory(order, c.User.Username, "rejected", body.Comment)
	}
	if err := c.Audit(c.User.Username, action, order.ID, core.M{"number": order.Number, "comment": body.Comment, "expires_at": order.ExpiresAt}); err != nil {
		return nil, err
	}
	return answerOrder(c, order)
}

// endOrder ends an order before its term (with the outcome), or withdraws one that is not decided yet.
func endOrder(c *core.Ctx) (any, error) {
	var body struct {
		Outcome string `json:"outcome"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	body.Outcome = strings.TrimSpace(body.Outcome)
	var v core.Check
	v.Len("outcome", body.Outcome, 5, 2000)
	if err := v.Err(); err != nil {
		return nil, err
	}
	order, err := lockOrder(c)
	if err != nil {
		return nil, err
	}
	action := "watch.ended"
	switch order.Status {
	case "active":
		order.Status = "ended"
	case "pending":
		order.Status, action = "cancelled", "watch.cancelled"
	default:
		return nil, core.Fail(http.StatusConflict, "Постановка уже не действует")
	}
	order.EndedAt, order.EndedBy, order.Outcome = core.Now(), c.User.Username, body.Outcome
	appendHistory(order, c.User.Username, order.Status, body.Outcome)
	if err := c.Audit(c.User.Username, action, order.ID, core.M{"number": order.Number, "outcome": body.Outcome}); err != nil {
		return nil, err
	}
	return answerOrder(c, order)
}

// attachIncident ties the order to an incident: recordings of an order whose incident is confirmed are kept
// for as long as the incident is.
func attachIncident(c *core.Ctx) (any, error) {
	var body struct {
		IncidentID string `json:"incident_id"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	order, err := lockOrder(c)
	if err != nil {
		return nil, err
	}
	number, err := core.Scalar[string](c.Tx, "SELECT number FROM incidents WHERE id=?", body.IncidentID)
	if err != nil {
		return nil, err
	}
	if number == "" {
		return nil, core.Fail(http.StatusUnprocessableEntity, "Инцидент не найден")
	}
	order.IncidentID = &body.IncidentID
	appendHistory(order, c.User.Username, "incident_attached", number)
	if err := c.Audit(c.User.Username, "watch.incident_attached", order.ID, core.M{"number": order.Number, "incident": number}); err != nil {
		return nil, err
	}
	return answerOrder(c, order)
}
