package mailgate

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"universitydlp/internal/core"
	"universitydlp/internal/cryptomod"
)

// Held is a letter held until the officer decides (PL-04, EM-03).
type Held struct {
	ID               string `db:"id"`
	Number           string `db:"number"`
	GatewayID        string `db:"gateway_id"`
	EventID          string `db:"event_id"`
	ContentKey       string `db:"content_key"`
	Sender           string `db:"sender"`
	Recipients       string `db:"recipients"`
	Subject          string `db:"subject"`
	MessageID        string `db:"message_id"`
	Size             int    `db:"size"`
	Attachments      int    `db:"attachments"`
	Policies         string `db:"policies"`
	Findings         string `db:"findings"`
	Encrypted        string `db:"encrypted"`
	Status           string `db:"status"` // held | released | refused | expired
	HeldAt           string `db:"held_at"`
	ExpiresAt        string `db:"expires_at"`
	DecidedBy        string `db:"decided_by"`
	DecidedAt        string `db:"decided_at"`
	DecisionReason   string `db:"decision_reason"`
	Delivery         string `db:"delivery"` // "" | pending | sending | sent | passed | failed | no_relay
	DeliveryError    string `db:"delivery_error"`
	DeliveryAttempts int    `db:"delivery_attempts"`
	DeliveredAt      string `db:"delivered_at"`
}

// keepDays is how long the content of a decided letter is kept: long enough to look at it again in an investigation.
func keepDays() int {
	if days, err := strconv.Atoi(os.Getenv("DLP_MAIL_HELD_KEEP_DAYS")); err == nil && days >= 1 && days <= 3650 {
		return days
	}
	return 30
}

// holdLetter keeps a letter until it is decided. Its content is encrypted with the key of the evidence; the columns
// hold only what the list of held letters shows.
func holdLetter(c *core.Ctx, gateway *Gateway, letter *Letter, raw []byte, sender, eventID, key string, policies, findings []string) (*Held, error) {
	waiting, err := core.Get[Held](c.Tx, "SELECT * FROM mail_held WHERE content_key=? AND status='held'", key)
	if err != nil || waiting != nil {
		return waiting, err
	}
	evidence, err := core.EvidenceKey()
	if err != nil {
		return nil, err
	}
	sealed, err := core.Encrypt(evidence, raw)
	if err != nil {
		return nil, err
	}
	id := core.UID()
	held := Held{ID: id, Number: "MAIL-" + strings.ToUpper(id[:8]), GatewayID: gateway.ID, EventID: eventID, ContentKey: key, Sender: core.Truncate(sender, 320),
		Recipients: string(core.ToJSON(letter.Recipients)), Subject: core.Truncate(letter.Subject, 300), MessageID: core.Truncate(letter.MessageID, 300),
		Size: len(raw), Attachments: len(letter.Files), Policies: string(core.ToJSON(policies)), Findings: string(core.ToJSON(findings)), Encrypted: string(sealed),
		Status: "held", HeldAt: core.Now(), ExpiresAt: core.Stamp(time.Now().Add(time.Duration(gateway.HoldHours) * time.Hour))}
	if err := core.Insert(c.Tx, "mail_held", &held); err != nil {
		return nil, err
	}
	// The letter waits for a person: the event of it stays past the retention of events, as an incident keeps it.
	if err := core.HoldEvent(c.Tx, eventID); err != nil {
		return nil, err
	}
	return &held, core.SignedAudit(c.Tx, "mail:"+gateway.Name, "mail.held", held.ID, core.M{"number": held.Number, "policies": policies, "recipients": len(letter.Recipients)})
}

func describeHeld(held *Held) core.M {
	recipients := core.JSON(held.Recipients).Strings()
	shown := recipients
	if len(shown) > 20 {
		shown = shown[:20]
	}
	return core.M{"id": held.ID, "number": held.Number, "gateway_id": held.GatewayID, "event_id": held.EventID, "sender": held.Sender,
		"recipients": shown, "recipients_count": len(recipients), "subject": held.Subject, "size": held.Size, "attachments": held.Attachments,
		"policies": core.JSON(held.Policies).Strings(), "findings": core.JSON(held.Findings).Strings(), "status": held.Status, "held_at": held.HeldAt,
		"expires_at": held.ExpiresAt, "decided_by": held.DecidedBy, "decided_at": held.DecidedAt, "decision_reason": held.DecisionReason,
		"delivery": held.Delivery, "delivery_error": held.DeliveryError, "delivered_at": held.DeliveredAt, "content_kept": held.Encrypted != ""}
}

func heldList(c *core.Ctx) (any, error) {
	status := c.Query("status")
	var v core.Check
	if status != "" {
		v.OneOf("status", status, "held", "released", "refused", "expired")
	}
	limit, err := c.QueryInt("limit", 100)
	if err != nil {
		return nil, err
	}
	v.Range("limit", limit, 1, 500)
	if err := v.Err(); err != nil {
		return nil, err
	}
	query, args := "SELECT * FROM mail_held", []any{}
	if status != "" {
		query, args = query+" WHERE status=?", append(args, status)
	}
	rows, err := core.Select[Held](c.Tx, query+" ORDER BY held_at DESC LIMIT ?", append(args, limit)...)
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for i := range rows {
		out = append(out, describeHeld(&rows[i]))
	}
	return out, nil
}

func loadHeld(c *core.Ctx, lock bool) (*Held, error) {
	query := "SELECT * FROM mail_held WHERE id=?"
	if lock {
		query += c.Tx.ForUpdate()
	}
	held, err := core.Get[Held](c.Tx, query, c.Param("held_id"))
	if err != nil {
		return nil, err
	}
	if held == nil {
		return nil, core.NotFound()
	}
	return held, nil
}

// heldLetter opens a held letter for the officer who decides about it. As with evidence (AC-04), the officer states
// why, the password is confirmed, and the opening is in the audit log; the letter itself is not stored anywhere else.
func heldLetter(c *core.Ctx) (any, error) {
	reason := strings.TrimSpace(c.Query("reason"))
	if n := utf8.RuneCountInString(reason); n < 3 || n > 500 {
		return nil, core.Invalid("reason", "Укажите основание просмотра письма (от 3 до 500 символов)")
	}
	if err := core.RequireConfirmation(c); err != nil {
		return nil, err
	}
	held, err := loadHeld(c, false)
	if err != nil {
		return nil, err
	}
	out := describeHeld(held)
	if held.Encrypted == "" {
		out["note"] = "Содержимое письма удалено по сроку хранения: остались сведения о нём и решение."
	} else {
		key, err := core.EvidenceKey()
		if err != nil {
			return nil, err
		}
		raw, err := core.Decrypt(key, []byte(held.Encrypted))
		if err != nil {
			return nil, core.Fail(http.StatusConflict, "Письмо не расшифровывается: ключ доказательств сервера сменился")
		}
		letter, err := Parse(raw, core.JSON(held.Recipients).Strings())
		if err != nil {
			out["note"] = "Письмо не разбирается как письмо: показаны только сведения о нём."
		} else {
			files := []core.M{}
			for _, file := range letter.Files {
				files = append(files, core.M{"name": file.Name, "size": len(file.Data), "content_type": file.ContentType, "inline": file.Inline})
			}
			out["from"] = letter.From
			out["text"] = cut(letter.Text, 20000)
			out["text_cut"] = letter.TextCut || utf8.RuneCountInString(letter.Text) > 20000
			out["files"] = files
			out["all_recipients"] = letter.Recipients
		}
	}
	if err := c.Audit(c.User.Username, "mail.held_viewed", held.ID, core.M{"number": held.Number, "reason": reason}); err != nil {
		return nil, err
	}
	return out, nil
}

// decide lets a held letter go or refuses it. Letting it go is confirmed with the password: protected data leaves
// the university on this decision.
func decide(c *core.Ctx) (any, error) {
	var body struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	body.Reason = strings.TrimSpace(body.Reason)
	var v core.Check
	v.OneOf("decision", body.Decision, "release", "refuse")
	v.Len("reason", body.Reason, 3, 1000)
	if err := v.Err(); err != nil {
		return nil, err
	}
	if body.Decision == "release" {
		if err := core.RequireConfirmation(c); err != nil {
			return nil, err
		}
	}
	held, err := loadHeld(c, true)
	if err != nil {
		return nil, err
	}
	if held.Status != "held" {
		return nil, core.Fail(http.StatusConflict, "Решение по письму уже принято: "+statusText[held.Status])
	}
	held.DecidedBy, held.DecidedAt, held.DecisionReason = c.User.Username, core.Now(), body.Reason
	action := "mail.refused"
	if body.Decision == "release" {
		held.Status, held.Delivery, action = "released", "pending", "mail.released"
		if relayConfiguration(c.Tx).Host == "" {
			held.Delivery = "no_relay"
		}
	} else {
		held.Status = "refused"
	}
	if _, err := c.Tx.Exec("UPDATE mail_held SET status=?, decided_by=?, decided_at=?, decision_reason=?, delivery=? WHERE id=?",
		held.Status, held.DecidedBy, held.DecidedAt, held.DecisionReason, held.Delivery, held.ID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, action, held.ID, core.M{"number": held.Number, "reason": body.Reason, "sender": held.Sender}); err != nil {
		return nil, err
	}
	tellSender(held)
	if held.Status == "released" && held.Delivery == "pending" {
		app := c.App
		c.AfterCommit(func() { app.Go(func() { RunOnce(context.Background(), app, false) }) })
	}
	return describeHeld(held), nil
}

var statusText = map[string]string{"held": "ждёт решения", "released": "письмо выпущено", "refused": "письмо отклонено", "expired": "срок ожидания истёк"}

// tellSender writes to the sender what became of the letter, when the server can send mail (DLP_SMTP_*).
func tellSender(held *Held) {
	if held.Sender == "" || !strings.Contains(held.Sender, "@") {
		return
	}
	subject := "University DLP: письмо «" + core.Truncate(held.Subject, 80) + "»"
	lines := []string{"Письмо " + held.Number + " от " + strings.Replace(held.HeldAt, "T", " ", 1)[:16] + " (UTC), тема «" + core.Truncate(held.Subject, 120) + "»."}
	switch held.Status {
	case "released":
		lines = append(lines, "Служба информационной безопасности разрешила его отправку: оно уходит получателям.")
	case "refused":
		lines = append(lines, "Служба информационной безопасности не разрешила его отправку: получатели его не получат.", "Причина: "+core.Truncate(held.DecisionReason, 500))
	case "expired":
		lines = append(lines, "Решение о нём не принято за отведённое время: письмо не отправлено. Если оно нужно, обратитесь в службу информационной безопасности.")
	default:
		return
	}
	core.MailNotice([]string{held.Sender}, subject, lines)
}

// ---- sending a letter let go ----

// noRelay is what the console says about a letter let go that has no mail server to leave through.
const noRelay = "Не задан почтовый сервер для отправки выпущенных писем: «Почтовые сервисы → Проверка писем»"

// send hands a letter to the relay: the envelope of the original letter, the letter as it was written with the mark of
// the release on top (and a Message-ID when it had none).
func send(config core.SMTPAccount, from string, recipients []string, message []byte) error {
	client, err := core.SMTPOpen(config, 2*time.Minute)
	if err != nil {
		return err
	}
	defer client.Close()
	if err := client.Mail(from); err != nil {
		return err
	}
	if len(recipients) == 0 {
		return errors.New("no recipients")
	}
	for _, recipient := range recipients {
		if err := client.Rcpt(recipient); err != nil {
			return err
		}
	}
	writer, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := writer.Write(message); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	// Closing DATA received the relay's acceptance. A failed QUIT cannot undo it.
	_ = client.Quit()
	return nil
}

const releaseLifetime = 10 * time.Minute

// smtpDigest hashes the message after SMTP's CRLF normalization and final line break.
func smtpDigest(raw []byte) string {
	hash := cryptomod.NewDigest()
	newline, carriageReturn := []byte{'\n'}, []byte{'\r'}
	for len(raw) > 0 {
		line, tail, _ := bytes.Cut(raw, newline)
		_, _ = hash.Write(bytes.TrimSuffix(line, carriageReturn))
		_, _ = hash.Write(newline)
		raw = tail
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func releaseMark(id, gateway, sender, attempt string, recipients []string, raw []byte) (string, error) {
	key, err := core.EvidenceKey()
	if err != nil {
		return "", err
	}
	ordered := slices.Clone(recipients)
	slices.Sort(ordered)
	binding := core.Canonical([]any{"mail-release-v2", id, gateway, sender, slices.Compact(ordered), attempt, smtpDigest(raw)})
	return id + "." + core.HMACHex(key, binding), nil
}

// marked places the release proof first, followed by the exact message the relay must check at SMTP DATA.
func marked(held *Held, attempt string, recipients []string, raw []byte) ([]byte, error) {
	if held.MessageID == "" {
		raw = append([]byte("Message-ID: <"+held.ID+"@university-dlp>\r\n"), raw...)
	}
	mark, err := releaseMark(held.ID, held.GatewayID, held.Sender, attempt, recipients, raw)
	if err != nil {
		return nil, err
	}
	return append([]byte(ReleaseHeader+": "+mark+"\r\n"), raw...), nil
}

// releaseProof allows a relay to prepend trace headers. Everything below the mark is covered by the digest.
func releaseProof(raw []byte) (string, []byte) {
	limit := min(len(raw), 64<<10)
	for at := 0; at < limit; {
		end := bytes.IndexByte(raw[at:limit], '\n')
		if end < 0 {
			break
		}
		line := raw[at : at+end]
		at += end + 1
		name, value, found := strings.Cut(string(line), ":")
		if !found {
			break
		}
		switch strings.ToLower(name) {
		case strings.ToLower(ReleaseHeader):
			if len(line) <= 200 {
				return strings.TrimSpace(value), raw[at:]
			}
			return "", nil
		case "received", "return-path", "delivered-to":
			for at < limit && (raw[at] == ' ' || raw[at] == '\t') {
				end := bytes.IndexByte(raw[at:limit], '\n')
				if end < 0 {
					return "", nil
				}
				at += end + 1
			}
		default:
			return "", nil
		}
	}
	return "", nil
}

// acceptRelease consumes the current delivery attempt if its gateway, envelope and message match the release proof.
func acceptRelease(t *core.Tx, gateway, sender string, recipients []string, raw []byte) (string, error) {
	mark, message := releaseProof(raw)
	id, signature, found := strings.Cut(mark, ".")
	if !found || !core.IsUUID(id) || len(signature) != 64 {
		return "", nil
	}
	held, err := core.Get[Held](t, "SELECT id, number, delivered_at FROM mail_held WHERE id=? AND gateway_id=? AND status='released' AND delivery IN ('sending','sent') AND delivered_at>=?",
		id, gateway, core.Stamp(time.Now().Add(-releaseLifetime)))
	if err != nil || held == nil {
		return "", err
	}
	expected, err := releaseMark(id, gateway, sender, held.DeliveredAt, recipients, message)
	if err != nil || !core.SameText(expected, mark) {
		return "", err
	}
	changed, err := t.Exec("UPDATE mail_held SET delivery='passed' WHERE id=? AND status='released' AND delivery IN ('sending','sent') AND delivered_at=?", id, held.DeliveredAt)
	if err != nil || changed == 0 {
		return "", err
	}
	return held.Number, nil
}

// RunOnce sends on the letters let go, refuses for good the letters nobody decided about in time, removes the
// content of letters decided long ago and forgets old answers. It returns what it did.
func RunOnce(ctx context.Context, app *core.App, now bool) core.M {
	done := core.M{"sent": 0, "failed": 0, "expired": 0, "cleared": 0}
	var due []Held
	var config core.SMTPAccount
	stale := core.Stamp(time.Now().Add(-releaseLifetime))
	if err := app.DB.InTx(func(t *core.Tx) (err error) {
		config = relayConfiguration(t)
		due, err = core.Select[Held](t, "SELECT * FROM mail_held WHERE status='released' AND (delivery IN ('pending','failed','no_relay') OR (delivery='sending' AND delivered_at<?)) AND delivery_attempts<30 ORDER BY decided_at LIMIT 20", stale)
		return err
	}); err != nil {
		app.Log.Error("mail: cannot read letters let go", "error", err.Error())
		return done
	}
	key, keyErr := core.EvidenceKey()
	for i := range due {
		held := &due[i]
		if ctx.Err() != nil {
			break
		}
		// Another try after a failure waits a minute more for every failed one.
		if !now && held.Delivery == "failed" && held.DeliveryAttempts > 0 {
			last, err := core.ParseTime(held.DeliveredAt)
			if err == nil && time.Since(last) < time.Duration(held.DeliveryAttempts)*time.Minute {
				continue
			}
		}
		if config.Host == "" && held.Delivery == "no_relay" {
			continue // nothing changed: the relay is still not set
		}
		// One pass sends a letter: the one that marks it as being sent (the decision starts a pass at once, the
		// background starts its own). A mark older than the time a sending takes is that of a server that stopped.
		claimed := int64(0)
		attempt := core.Now()
		if err := app.DB.InTx(func(t *core.Tx) (err error) {
			claimed, err = t.Exec("UPDATE mail_held SET delivery='sending', delivered_at=? WHERE id=? AND status='released' AND (delivery IN ('pending','failed','no_relay') OR (delivery='sending' AND delivered_at<?)) AND delivery_attempts<30",
				attempt, held.ID, stale)
			return err
		}); err != nil || claimed == 0 {
			continue
		}
		status, problem := "sent", ""
		switch {
		case config.Host == "":
			status, problem = "no_relay", noRelay
		case keyErr != nil || held.Encrypted == "":
			status, problem = "failed", "Содержимое письма недоступно"
		default:
			raw, err := core.Decrypt(key, []byte(held.Encrypted))
			if err == nil {
				recipients := core.JSON(held.Recipients).Strings()
				var message []byte
				if message, err = marked(held, attempt, recipients, raw); err == nil {
					err = send(config, held.Sender, recipients, message)
				}
			}
			if err != nil {
				status, problem = "failed", core.Truncate(err.Error(), 500)
			}
		}
		attempts := held.DeliveryAttempts
		if status != "no_relay" {
			attempts++
		}
		finished := attempt
		if status != "sent" {
			finished = core.Now()
		}
		_ = app.DB.InTx(func(t *core.Tx) error {
			// A letter the mail server already passed back through the check («passed») keeps that state.
			changed, err := t.Exec("UPDATE mail_held SET delivery=CASE WHEN delivery='passed' AND ?='sent' THEN 'passed' ELSE ? END, delivery_error=?, delivery_attempts=?, delivered_at=? WHERE id=? AND status='released' AND delivered_at=?",
				status, status, problem, attempts, finished, held.ID, attempt)
			if err == nil && changed > 0 && status == "sent" {
				err = core.SignedAudit(t, "system", "mail.delivered", held.ID, core.M{"number": held.Number})
			}
			return err
		})
		if status == "sent" {
			done["sent"] = done["sent"].(int) + 1
		} else {
			done["failed"] = done["failed"].(int) + 1
		}
	}
	// Letters nobody decided about in time are refused for good: no letter waits for ever.
	var expired []Held
	_ = app.DB.InTx(func(t *core.Tx) (err error) {
		expired, err = core.Select[Held](t, "SELECT * FROM mail_held WHERE status='held' AND expires_at<?", core.Now())
		for i := range expired {
			if _, err = t.Exec("UPDATE mail_held SET status='expired', decided_by='system', decided_at=? WHERE id=? AND status='held'", core.Now(), expired[i].ID); err != nil {
				return err
			}
			expired[i].Status = "expired"
			if err = core.SignedAudit(t, "system", "mail.expired", expired[i].ID, core.M{"number": expired[i].Number}); err != nil {
				return err
			}
		}
		return err
	})
	for i := range expired {
		tellSender(&expired[i])
	}
	done["expired"] = len(expired)
	_ = app.DB.InTx(func(t *core.Tx) error {
		cleared, err := t.Exec("UPDATE mail_held SET encrypted='' WHERE status<>'held' AND encrypted<>'' AND decided_at<? AND (status<>'released' OR delivery IN ('sent','passed'))",
			core.Stamp(time.Now().AddDate(0, 0, -keepDays())))
		if err != nil {
			return err
		}
		done["cleared"] = int(cleared)
		_, err = t.Exec("DELETE FROM mail_checks WHERE checked_at<?", core.Stamp(time.Now().Add(-24*time.Hour)))
		return err
	})
	return done
}
