// Package mailgate is the DLP of the mail server of the university (ТЗ 2.1, EM-01 … EM-03, PL-04): the mail server
// asks the DLP server about every letter one of its users sends — a plugin of rspamd (deploy/mail/rspamd/dlp.lua), or
// any filter that can make an HTTP request — and refuses, holds or passes it on the answer.
//
// The DLP server reads the letter itself: the subject, the text of every text part, and every attachment through the
// same isolated reader of documents as a file a person checks in the console (archives, PDF, Office, pictures with
// OCR, containers of keys). The policies of the channel «Электронная почта» decide: Block refuses the letter, Approval
// holds it until the security officer lets it go or refuses it, Alert and Audit record it. A letter, and each of its
// attachments, is an event; a match opens an incident as any other event does.
//
// A held letter is kept encrypted with the key of the evidence. Let go, it is sent on by the DLP server through the
// relay of the mail server (set in the console, «Почтовые сервисы», or by DLP_MAIL_RELAY_*) with a mark
// (X-University-DLP-Release) that the check recognises, so it is not held a second time.
package mailgate

import (
	"context"
	"encoding/hex"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"universitydlp/internal/core"
	"universitydlp/internal/cryptomod"
	"universitydlp/internal/inspect"
)

func init() {
	core.RegisterModule(core.Module{Name: "mailgate", Routes: register, Background: background})
}

// TokenPrefix starts the token of a mail gateway, so that it is told from the tokens of agents and of the API.
const TokenPrefix = "dlpmail_"

// ReleaseHeader marks a letter the DLP server sends on after the officer let it go.
const ReleaseHeader = "X-University-DLP-Release"

// Gateway is a mail server that asks about letters.
type Gateway struct {
	ID          string `db:"id"`
	Name        string `db:"name"`
	EndpointID  string `db:"endpoint_id"`
	TokenHash   string `db:"token_hash"`
	Enabled     bool   `db:"enabled"`
	Enforce     bool   `db:"enforce"`
	HoldHours   int    `db:"hold_hours"`
	CreatedAt   string `db:"created_at"`
	CreatedBy   string `db:"created_by"`
	LastSeen    string `db:"last_seen"`
	LastVersion string `db:"last_version"`
	Checked     int64  `db:"checked"`
	Refused     int64  `db:"refused"`
	Held        int64  `db:"held"`
}

func register(app *core.App) {
	app.Route("GET /api/v1/mail-gateways", core.Permission("settings"), gateways)
	app.Route("POST /api/v1/mail-gateways", core.Permission("settings"), createGateway)
	app.Route("PATCH /api/v1/mail-gateways/{gateway_id}", core.Permission("settings"), changeGateway)
	app.Route("POST /api/v1/mail-gateways/{gateway_id}/token", core.Permission("settings"), renewToken)
	app.Route("POST /api/v1/mail-gateway/check", core.PublicStream, check)
	app.Route("GET /api/v1/mail/status", core.Permission("read"), mailStatus)
	app.Route("GET /api/v1/settings/mail-relay", core.Permission("settings"), getRelay)
	app.Route("PUT /api/v1/settings/mail-relay", core.Permission("settings"), putRelay)
	app.Route("POST /api/v1/settings/mail-relay/check", core.Permission("settings"), checkRelay)
	app.Route("GET /api/v1/mail/held", core.Permission("read"), heldList)
	app.Route("GET /api/v1/mail/held/{held_id}", core.Permission("evidence"), heldLetter)
	app.Route("POST /api/v1/mail/held/{held_id}/decision", core.Permission("investigate"), decide)
	if app.Cfg.TestHooks {
		app.Route("POST /api/v1/_test/mail-run", core.Public, func(c *core.Ctx) (any, error) {
			// The tests run a pass of the background work at once instead of waiting for it.
			if err := c.Tx.Commit(); err != nil {
				return nil, err
			}
			c.Tx = nil
			done := RunOnce(c.R.Context(), c.App, true)
			var err error
			c.Tx, err = c.App.DB.Begin()
			return done, err
		})
	}
}

// ---- the gateways, as the console sees them ----

func describeGateway(t *core.Tx, gateway *Gateway) (core.M, error) {
	waiting, err := core.Scalar[int](t, "SELECT count(*) FROM mail_held WHERE gateway_id=? AND status='held'", gateway.ID)
	if err != nil {
		return nil, err
	}
	return core.M{"id": gateway.ID, "name": gateway.Name, "endpoint_id": gateway.EndpointID, "enabled": gateway.Enabled, "enforce": gateway.Enforce,
		"hold_hours": gateway.HoldHours, "created_at": gateway.CreatedAt, "created_by": gateway.CreatedBy, "last_seen": gateway.LastSeen,
		"last_version": gateway.LastVersion, "checked": gateway.Checked, "refused": gateway.Refused, "held": gateway.Held, "waiting": waiting}, nil
}

func gateways(c *core.Ctx) (any, error) {
	rows, err := core.Select[Gateway](c.Tx, "SELECT * FROM mail_gateways ORDER BY created_at")
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for i := range rows {
		item, err := describeGateway(c.Tx, &rows[i])
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, nil
}

type gatewayInput struct {
	Name      *string `json:"name"`
	Enabled   *bool   `json:"enabled"`
	Enforce   *bool   `json:"enforce"`
	HoldHours *int    `json:"hold_hours"`
}

func (in *gatewayInput) apply(gateway *Gateway) error {
	var v core.Check
	if in.Name != nil {
		gateway.Name = strings.TrimSpace(*in.Name)
	}
	if in.Enabled != nil {
		gateway.Enabled = *in.Enabled
	}
	if in.Enforce != nil {
		gateway.Enforce = *in.Enforce
	}
	if in.HoldHours != nil {
		gateway.HoldHours = *in.HoldHours
	}
	v.Len("name", gateway.Name, 3, 200)
	v.Range("hold_hours", gateway.HoldHours, 1, 24*14)
	return v.Err()
}

// createGateway adds a mail server. It speaks for an endpoint record of its own, which is no agent: not registered, it
// receives no policy and counts for no licence; the device list does not show it.
func createGateway(c *core.Ctx) (any, error) {
	if err := core.RequireConfirmation(c); err != nil {
		return nil, err
	}
	var body gatewayInput
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	gateway := Gateway{ID: core.UID(), Enabled: true, HoldHours: 72, CreatedAt: core.Now(), CreatedBy: c.User.Username}
	if err := body.apply(&gateway); err != nil {
		return nil, err
	}
	endpoint := core.Endpoint{ID: core.UID(), Hostname: gateway.Name, OS: "Почтовый сервер", Department: "", EnrolledAt: core.Now(), LastSeen: core.Now(),
		Enabled: true, TokenHash: core.Digest(core.Token(48)), PolicyState: core.ToJSON(core.M{}), Capabilities: core.ToJSON([]string{"mail.gateway"}),
		UserGroups: core.ToJSON([]string{}), Registered: false}
	if err := core.Insert(c.Tx, "endpoints", &endpoint); err != nil {
		return nil, err
	}
	gateway.EndpointID = endpoint.ID
	token := TokenPrefix + core.Token(32)
	gateway.TokenHash = core.Digest(token)
	if err := core.Insert(c.Tx, "mail_gateways", &gateway); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "mail.gateway_created", gateway.ID, core.M{"name": gateway.Name, "enforce": gateway.Enforce}); err != nil {
		return nil, err
	}
	item, err := describeGateway(c.Tx, &gateway)
	if err != nil {
		return nil, err
	}
	item["token"] = token
	item["note"] = "Скопируйте токен сейчас: сервер хранит только его хеш. Токен вписывается в настройку модуля почтового сервера."
	return core.Created(item), nil
}

func loadGateway(c *core.Ctx) (*Gateway, error) {
	gateway, err := core.Get[Gateway](c.Tx, "SELECT * FROM mail_gateways WHERE id=?", c.Param("gateway_id"))
	if err != nil {
		return nil, err
	}
	if gateway == nil {
		return nil, core.NotFound()
	}
	return gateway, nil
}

func changeGateway(c *core.Ctx) (any, error) {
	var body gatewayInput
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	gateway, err := loadGateway(c)
	if err != nil {
		return nil, err
	}
	before := *gateway
	if err := body.apply(gateway); err != nil {
		return nil, err
	}
	// Switching blocking off lets every letter go: a password confirms it, as it confirms other weakening of protection.
	if before.Enforce && !gateway.Enforce || before.Enabled && !gateway.Enabled {
		if err := core.RequireConfirmation(c); err != nil {
			return nil, err
		}
	}
	if _, err := c.Tx.Exec("UPDATE mail_gateways SET name=?, enabled=?, enforce=?, hold_hours=? WHERE id=?", gateway.Name, gateway.Enabled, gateway.Enforce, gateway.HoldHours, gateway.ID); err != nil {
		return nil, err
	}
	if _, err := c.Tx.Exec("UPDATE endpoints SET hostname=? WHERE id=?", gateway.Name, gateway.EndpointID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "mail.gateway_changed", gateway.ID, core.M{"name": gateway.Name, "enabled": gateway.Enabled, "enforce": gateway.Enforce, "hold_hours": gateway.HoldHours}); err != nil {
		return nil, err
	}
	return describeGateway(c.Tx, gateway)
}

func renewToken(c *core.Ctx) (any, error) {
	if err := core.RequireConfirmation(c); err != nil {
		return nil, err
	}
	gateway, err := loadGateway(c)
	if err != nil {
		return nil, err
	}
	token := TokenPrefix + core.Token(32)
	if _, err := c.Tx.Exec("UPDATE mail_gateways SET token_hash=? WHERE id=?", core.Digest(token), gateway.ID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "mail.gateway_token_renewed", gateway.ID, core.M{"name": gateway.Name}); err != nil {
		return nil, err
	}
	return core.M{"token": token, "note": "Прежний токен больше не действует. Впишите новый в настройку модуля почтового сервера."}, nil
}

func mailStatus(c *core.Ctx) (any, error) {
	waiting, err := core.Scalar[int](c.Tx, "SELECT count(*) FROM mail_held WHERE status='held'")
	if err != nil {
		return nil, err
	}
	failed, err := core.Scalar[int](c.Tx, "SELECT count(*) FROM mail_held WHERE status='released' AND delivery IN ('failed','no_relay')")
	if err != nil {
		return nil, err
	}
	count, err := core.Scalar[int](c.Tx, "SELECT count(*) FROM mail_gateways WHERE enabled=?", true)
	if err != nil {
		return nil, err
	}
	relay := relayConfiguration(c.Tx)
	return core.M{"gateways": count, "waiting": waiting, "undelivered": failed, "relay": relay.Host != "", "relay_host": relay.Host, "relay_port": relay.Port}, nil
}

// ---- the check of a letter ----

// authenticate finds the gateway of the bearer token of a request.
func authenticate(c *core.Ctx) (*Gateway, error) {
	secret, found := strings.CutPrefix(c.R.Header.Get("Authorization"), "Bearer ")
	secret = strings.TrimSpace(secret)
	if !found || !strings.HasPrefix(secret, TokenPrefix) {
		return nil, core.Fail(http.StatusUnauthorized, "")
	}
	gateway, err := core.Get[Gateway](c.Tx, "SELECT * FROM mail_gateways WHERE token_hash=?", core.Digest(secret))
	if err != nil {
		return nil, err
	}
	if gateway == nil || !gateway.Enabled {
		return nil, core.Fail(http.StatusUnauthorized, "")
	}
	return gateway, nil
}

// envelope reads the addresses the mail server gives with a letter: X-DLP-Mail-Rcpt, one header per address or a list.
func envelope(r *http.Request) (from, user string, recipients []string, complete bool) {
	from = strings.ToLower(strings.Trim(strings.TrimSpace(r.Header.Get("X-DLP-Mail-From")), "<>"))
	user = strings.TrimSpace(r.Header.Get("X-DLP-Mail-User"))
	for _, line := range r.Header.Values("X-DLP-Mail-Rcpt") {
		for _, address := range strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
			if address = strings.ToLower(strings.Trim(strings.TrimSpace(address), "<>")); address == "" {
				continue
			}
			if len(recipients) >= 5000 {
				return from, user, recipients, false
			}
			recipients = append(recipients, address)
		}
	}
	return from, user, recipients, true
}

// contentKey names a letter by what decides about it, so that the second scan of one letter is known as such.
func contentKey(gateway, sender string, letter *Letter) string {
	recipients := append([]string(nil), letter.Recipients...)
	sort.Strings(recipients)
	parts := []string{gateway, sender, strings.Join(recipients, ","), letter.Subject, letter.Text}
	for _, file := range letter.Files {
		parts = append(parts, file.Name, hex.EncodeToString(cryptomod.Sum(file.Data)))
	}
	return hex.EncodeToString(cryptomod.Sum([]byte(strings.Join(parts, "\x00"))))
}

// repeatWindow keeps the response for repeated checks of the same letter under the same decision.
const repeatWindow = 30 * time.Minute

// inspected is what the reader of documents found in one attachment.
type inspected struct {
	file   Attachment
	sha    string
	result inspect.Result
}

func readLetter(r *http.Request) ([]byte, int, error) {
	const maxRequestBytes = 100 << 20
	tooLarge := core.Fail(http.StatusRequestEntityTooLarge, "Запрос превышает 100 МиБ")
	if r.ContentLength > maxRequestBytes {
		return nil, 0, tooLarge
	}
	if r.ContentLength > MaxLetterBytes {
		return nil, int(r.ContentLength), nil
	}
	limited := &io.LimitedReader{R: r.Body, N: maxRequestBytes + 1}
	raw, err := io.ReadAll(io.LimitReader(limited, MaxLetterBytes+1))
	if err != nil {
		return nil, 0, core.Fail(http.StatusBadRequest, "Не удалось прочитать письмо")
	}
	if len(raw) <= MaxLetterBytes {
		return raw, len(raw), nil
	}
	// Oversized letters still go through the policies for unread content. Count without retaining their bytes.
	rest, err := io.Copy(io.Discard, limited)
	if err != nil {
		return nil, 0, core.Fail(http.StatusBadRequest, "Не удалось прочитать письмо")
	}
	if limited.N == 0 {
		return nil, 0, tooLarge
	}
	return nil, len(raw) + int(rest), nil
}

func check(c *core.Ctx) (any, error) {
	if _, err := authenticate(c); err != nil {
		return nil, err
	}
	if err := c.Tx.Commit(); err != nil {
		return nil, err
	}
	c.Tx = nil
	raw, size, err := readLetter(c.R)
	if err != nil {
		return nil, err
	}
	if size == 0 {
		return nil, core.Invalid("", "Нужен текст письма (message/rfc822)")
	}
	if c.Tx, err = c.App.DB.Begin(); err != nil {
		return nil, err
	}
	// The gateway might have been disabled or its token renewed while the request was being read.
	gateway, err := authenticate(c)
	if err != nil {
		return nil, err
	}
	version := core.Truncate(strings.TrimSpace(c.R.Header.Get("X-DLP-Gateway-Version")), 100)
	if _, err := c.Tx.Exec("UPDATE mail_gateways SET last_seen=?, last_version=?, checked=checked+1 WHERE id=?", core.Now(), version, gateway.ID); err != nil {
		return nil, err
	}
	from, user, recipients, completeEnvelope := envelope(c.R)
	if raw != nil && completeEnvelope && from != "" && len(recipients) > 0 {
		if number, err := acceptRelease(c.Tx, gateway.ID, from, recipients, raw); err != nil {
			return nil, err
		} else if number != "" {
			return core.M{"action": "accept", "released": number, "message": ""}, nil
		}
	}
	// Reading the letter takes time (archives, OCR): the database is not held meanwhile (SQLite has one connection).
	if err := c.Tx.Commit(); err != nil {
		return nil, err
	}
	c.Tx = nil
	var letter *Letter
	var parseError error
	if raw != nil {
		letter, parseError = Parse(raw, recipients)
	}
	if letter == nil {
		letter = &Letter{Recipients: recipients, Size: size}
	}
	sender := from
	if sender == "" {
		sender = letter.From
	}
	account := user
	if account == "" {
		account = sender
	}
	key := contentKey(gateway.ID, sender, letter)
	var files []inspected
	for _, file := range letter.Files {
		var result inspect.Result
		if len(file.Data) > inspect.MaxDocumentBytes {
			result = inspect.Result{Status: "not_inspected", Reason: "size_limit", KeyContainers: core.KeyContainers(file.Data)}
		} else {
			result = inspect.Isolated(file.Name, file.Data)
		}
		files = append(files, inspected{file: file, sha: hex.EncodeToString(cryptomod.Sum(file.Data)), result: result})
	}
	if c.Tx, err = c.App.DB.Begin(); err != nil {
		return nil, err
	}
	// Judge with the gateway configuration that is current after the inspection.
	gateway, err = authenticate(c)
	if err != nil {
		return nil, err
	}
	enforcing := gateway.Enforce && c.R.Header.Get("X-DLP-Mail-Enforce") != "0"

	endpoint, err := core.EndpointByID(c.Tx, gateway.EndpointID)
	if err != nil {
		return nil, err
	}
	if endpoint == nil {
		return nil, core.Fail(http.StatusConflict, "Запись почтового сервера повреждена: добавьте его заново")
	}
	active, err := core.AssignedPolicies(c.Tx, endpoint)
	if err != nil {
		return nil, err
	}
	mailPolicies := []core.ActivePolicy{}
	for _, policy := range active {
		if policy.Config.Channel == "email" {
			mailPolicies = append(mailPolicies, policy)
		}
	}
	// Reference documents and exports of exact data named by the rules for mail.
	configs := make([]core.PolicyConfig, len(mailPolicies))
	for i := range mailPolicies {
		configs[i] = mailPolicies[i].Config
	}
	var sets []core.ActiveContentSet
	var edmKey []byte
	if ids := core.ReferencedContentSets(configs); len(ids) > 0 {
		if sets, err = core.LoadContentSets(c.Tx, ids); err != nil {
			return nil, err
		}
		if edmKey, err = core.EDMKey(c.Tx); err != nil {
			return nil, err
		}
	}
	findingsOf := func(text string, extra []core.M) []any {
		tally := core.NewTally()
		tally.Add(text)
		out := []any{}
		for _, item := range tally.Result() {
			out = append(out, item)
		}
		for _, item := range extra {
			out = append(out, item)
		}
		if len(sets) > 0 {
			for _, item := range core.MatchContentSets(text, edmKey, sets) {
				out = append(out, item)
			}
		}
		return out
	}

	shown := letter.Recipients
	if len(shown) > 50 {
		shown = shown[:50]
	}
	external := 0
	senderDomain := domainOf(sender)
	for _, address := range letter.Recipients {
		if senderDomain == "" || domainOf(address) != senderDomain {
			external++
		}
	}
	common := func() core.M {
		return core.M{"sender": sender, "recipients": toAny(shown), "recipients_count": len(letter.Recipients), "recipients_truncated": len(letter.Recipients) > len(shown),
			"external_recipients": external, "subject": core.Truncate(letter.Subject, 150), "gateway": gateway.Name, "gateway_id": gateway.ID,
			"message_id": core.Truncate(letter.MessageID, 200), "enforcement_mechanism": core.MailMechanism}
	}
	letterText := strings.TrimSpace(letter.Subject + "\n" + letter.Text)
	letterDetails := common()
	letterDetails["size"] = letter.Size
	letterDetails["attachments"] = len(letter.Files)
	letterDetails["text"] = letterText
	letterDetails["classifications"] = findingsOf(letterText, nil)
	letterDetails["key_containers"] = []any{}
	switch {
	case raw == nil:
		letterDetails["inspection_status"], letterDetails["reason"] = "not_inspected", "size_limit"
	case parseError != nil:
		letterDetails["inspection_status"], letterDetails["reason"] = "not_inspected", "damaged"
	default:
		letterDetails["inspection_status"], letterDetails["reason"] = "inspected", ""
		if len(letter.Problems) > 0 {
			letterDetails["partial"] = true
		}
	}
	if letter.TextCut {
		letterDetails["text_cut"] = true
	}
	if letter.FilesCut {
		letterDetails["attachments_cut"] = true
	}
	now := core.Now()
	batch := core.BatchInput{Events: []core.EventInput{{EventID: core.UID(), EventType: "email.message", OccurredAt: now, Username: account, Details: letterDetails}}}
	for _, item := range files {
		details := common()
		details["filename"] = core.Truncate(item.file.Name, 255)
		details["size"] = len(item.file.Data)
		details["sha256"] = item.sha
		details["content_type"] = core.Truncate(item.file.ContentType, 100)
		if item.file.Inline {
			details["inline"] = true
		}
		keys := []any{}
		for _, kind := range item.result.KeyContainers {
			keys = append(keys, kind)
		}
		details["key_containers"] = keys
		details["inspection_status"], details["reason"] = item.result.Status, item.result.Reason
		if item.result.Status == "inspected" {
			details["text"] = item.result.Text
			details["classifications"] = append(toAny(item.result.Classifications), contentSetFindings(item.result.Text, edmKey, sets)...)
		} else {
			details["classifications"] = toAny(item.result.Classifications)
		}
		inspect.Describe(item.result, details)
		batch.Events = append(batch.Events, core.EventInput{EventID: core.UID(), EventType: "email.attachment", OccurredAt: now, Username: account, Details: details})
	}

	// The decision: the strictest rule any part of the letter matched.
	type matched struct {
		policy *core.ActivePolicy
		event  int
	}
	var hits []matched
	for n := range batch.Events {
		for i := range mailPolicies {
			result := core.Evaluate(&mailPolicies[i].Config, batch.Events[n].EventType, batch.Events[n].Details, false)
			if result["matched"] == true {
				hits = append(hits, matched{&mailPolicies[i], n})
			}
		}
	}
	decision := "accept"
	var deciding []string
	findings := map[string]int{}
	for _, hit := range hits {
		switch {
		case hit.policy.Config.BlocksInMail():
			if decision != "reject" {
				decision, deciding = "reject", nil
			}
			deciding = appendOnce(deciding, hit.policy.Name)
		case hit.policy.Config.HoldsInMail() && decision != "reject":
			decision = "hold"
			deciding = appendOnce(deciding, hit.policy.Name)
		}
	}
	if decision == "hold" && raw == nil {
		decision = "reject" // An unread oversized letter has no complete copy that the relay could send.
	}
	for _, event := range batch.Events {
		found, _ := event.Details["classifications"].([]any)
		for _, item := range found {
			entry, _ := item.(core.M)
			if id, _ := entry["id"].(string); id != "" && !strings.HasPrefix(id, core.FingerprintPrefix) && !strings.HasPrefix(id, core.EDMPrefix) {
				count, _ := entry["count"].(int)
				if number, isFloat := entry["count"].(float64); isFloat {
					count = int(number)
				}
				findings[id] += max(count, 1)
			}
		}
		if keys, _ := event.Details["key_containers"].([]any); len(keys) > 0 {
			findings[core.EDSKeyClassifier] += len(keys)
		}
	}
	options := []string{}
	for id, count := range findings {
		options = append(options, id+":"+itoa(count))
	}
	sort.Strings(options)
	action := decision
	if !enforcing {
		action = "accept"
	}
	// Evaluate every delivery against current policy and inspection results. Only reuse the reporting and
	// approval response when the current decision agrees with the previous one for this sender and mode.
	checkKey := ""
	if raw != nil && parseError == nil && completeEnvelope {
		if _, err := core.Scalar[string](c.Tx, "SELECT id FROM endpoints WHERE id=?"+c.Tx.ForUpdate(), endpoint.ID); err != nil {
			return nil, err
		}
		inspection := make([][]any, 0, len(batch.Events))
		for _, event := range batch.Events {
			inspection = append(inspection, []any{event.Details["inspection_status"], event.Details["reason"]})
		}
		checkKey = hex.EncodeToString(cryptomod.Sum(core.Canonical([]any{"mail-check-v2", key, account, enforcing, decision, mailPolicies, deciding,
			options, inspection, letter.TextCut, letter.FilesCut, letter.Problems})))
		if previous, err := core.Get[struct {
			Answer    string `db:"answer"`
			CheckedAt string `db:"checked_at"`
		}](c.Tx, "SELECT answer, checked_at FROM mail_checks WHERE content_key=?", checkKey); err != nil {
			return nil, err
		} else if previous != nil && previous.CheckedAt >= core.Stamp(time.Now().Add(-repeatWindow)) {
			out := core.JSON(previous.Answer).Map()
			out["repeat"] = true
			return out, nil
		}
	}
	// What each part of the letter tells about the decision: a part a deciding rule matched is the one refused or held.
	for n := range batch.Events {
		details := batch.Events[n].Details
		details["letter_decision"] = action
		if !enforcing && decision != "accept" {
			details["would"] = decision
		}
		status := "audit"
		for _, hit := range hits {
			if hit.event == n && enforcing && (decision == "reject" && hit.policy.Config.BlocksInMail() || decision == "hold" && hit.policy.Config.HoldsInMail()) {
				status = map[string]string{"reject": "blocked", "hold": "held"}[decision]
			}
		}
		details["enforcement_status"] = status
	}
	c.MailGateway = gateway.ID
	if _, err := core.Ingest(c, endpoint, &batch); err != nil {
		return nil, err
	}
	answer := core.M{"action": action, "message": "", "findings": options, "event_id": batch.Events[0].EventID}
	if decision != "accept" && !enforcing {
		answer["would"] = decision
	}
	switch action {
	case "reject":
		answer["message"] = "Письмо не отправлено: в нём защищаемые сведения (" + core.Truncate(strings.Join(deciding, "; "), 300) +
			"). Если отправка необходима, обратитесь в службу информационной безопасности. University DLP"
		if _, err := c.Tx.Exec("UPDATE mail_gateways SET refused=refused+1 WHERE id=?", gateway.ID); err != nil {
			return nil, err
		}
	case "hold":
		held, err := holdLetter(c, gateway, letter, raw, sender, batch.Events[0].EventID, key, deciding, options)
		if err != nil {
			return nil, err
		}
		answer["held"] = held.Number
		answer["message"] = "Письмо задержано University DLP до решения службы информационной безопасности (номер " + held.Number +
			"). Если его разрешат, оно уйдёт получателям само; о решении придёт письмо."
		if _, err := c.Tx.Exec("UPDATE mail_gateways SET held=held+1 WHERE id=?", gateway.ID); err != nil {
			return nil, err
		}
	}
	if checkKey != "" {
		if err := rememberAnswer(c.Tx, checkKey, gateway.ID, answer); err != nil {
			return nil, err
		}
	}
	return answer, nil
}

func rememberAnswer(t *core.Tx, key, gateway string, answer core.M) error {
	if _, err := t.Exec("DELETE FROM mail_checks WHERE content_key=?", key); err != nil {
		return err
	}
	_, err := t.Exec("INSERT INTO mail_checks (content_key, gateway_id, answer, checked_at) VALUES (?, ?, ?, ?)", key, gateway, string(core.ToJSON(answer)), core.Now())
	return err
}

func contentSetFindings(text string, key []byte, sets []core.ActiveContentSet) []any {
	out := []any{}
	if len(sets) == 0 {
		return out
	}
	for _, item := range core.MatchContentSets(text, key, sets) {
		out = append(out, item)
	}
	return out
}

func domainOf(address string) string {
	if at := strings.LastIndex(address, "@"); at >= 0 {
		return strings.ToLower(address[at+1:])
	}
	return ""
}

func toAny[T any](items []T) []any {
	out := make([]any, len(items))
	for i := range items {
		out[i] = items[i]
	}
	return out
}

func appendOnce(list []string, item string) []string {
	for _, existing := range list {
		if existing == item {
			return list
		}
	}
	return append(list, item)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	digits := []byte{}
	for ; n > 0; n /= 10 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
	}
	return string(digits)
}

// cut bounds a text to n characters.
func cut(text string, n int) string {
	if utf8.RuneCountInString(text) <= n {
		return text
	}
	return string([]rune(text)[:n])
}

func background(ctx context.Context, app *core.App) {
	if app.Cfg.TestHooks {
		return // the tests drive the passes through a hook
	}
	app.Go(func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				RunOnce(ctx, app, false)
			}
		}
	})
}
