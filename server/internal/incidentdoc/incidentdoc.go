// Package incidentdoc makes the official act about every incident and mails it to the information security officer at
// once: «Акт № DLP-А-2026/000001 рассмотрения события DLP-системы» on the form ДЦРИТ-Ф-16 of the university — nineteen
// lines, of which the system fills those its records answer (who, where, when, by which rule, what was found and what
// the system did — never the content) and leaves the rest to be written by hand, the export of the events as an
// appendix, and the lines for the signatures. Every act is registered in the journal of documents with its number
// within the year and its SHA-256 and kept exactly as issued (encrypted with the key of the evidence), so a printed or
// mailed copy can be checked against the journal. The mail server can be set in the console when the deployment names
// none.
package incidentdoc

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"universitydlp/internal/core"
	"universitydlp/internal/cryptomod"
	"universitydlp/internal/inspect"
)

func init() {
	core.RegisterModule(core.Module{Name: "incidentdoc", Routes: register, Background: background})
	core.RegisterIncidentOpened(opened)
}

const (
	settingsKey   = "incident_documents"
	mailServerKey = "mail_server"
)

// Settings are the requisites printed on the acts and when they are mailed.
type Settings struct {
	Enabled      bool     `json:"enabled"`
	Minimum      string   `json:"minimum_severity"`
	Recipients   []string `json:"recipients"`
	Organization string   `json:"organization"`
	Unit         string   `json:"unit"`
	City         string   `json:"city"`
	UTCOffset    int      `json:"utc_offset_hours"`
	// The names written into the lines for the signatures: the director of the IT centre and the specialist.
	Head       string `json:"head"`
	Specialist string `json:"specialist"`
}

// DefaultSettings: every incident gets its act and the act is mailed, as soon as a mail server is known.
func DefaultSettings() Settings {
	return Settings{Enabled: true, Minimum: "low", Recipients: []string{}, Organization: "Казахский университет технологии и бизнеса",
		Unit: "Служба информационной безопасности", City: "г. Астана", UTCOffset: 5}
}

var current atomic.Pointer[Settings]

// saved counts the savings of settings on this server. The pass of every minute reads the database and may end after
// an officer saved new settings: what it read is then older than what is in force, and it is dropped — otherwise the
// acts of the next minute would be made by the settings (and sent through the mail server) of before the saving.
var saved struct {
	sync.Mutex
	times int
}

// putInForce puts in force what a saving on this server has just stored.
func putInForce(put func()) {
	saved.Lock()
	defer saved.Unlock()
	saved.times++
	put()
}

func settingsNow() Settings {
	if s := current.Load(); s != nil {
		return *s
	}
	return DefaultSettings()
}

func readSettings(t *core.Tx) (Settings, error) {
	out := DefaultSettings()
	raw, found, err := core.GetSetting(t, settingsKey)
	if err != nil || !found {
		return out, err
	}
	err = raw.Decode(&out)
	if out.Recipients == nil {
		out.Recipients = []string{}
	}
	return out, err
}

var (
	emailShape = regexp.MustCompile(`^[^\s@<>,;"]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}$`)
	hostShape  = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)
	severities = map[string]int{"low": 0, "medium": 1, "high": 2, "critical": 3}
)

func checkAddresses(v *core.Check, field string, list []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, address := range list {
		address = strings.TrimSpace(address)
		if address == "" || seen[strings.ToLower(address)] {
			continue
		}
		seen[strings.ToLower(address)] = true
		v.That(emailShape.MatchString(address), field, "Неверный адрес электронной почты: "+core.Truncate(address, 80))
		out = append(out, address)
	}
	v.Max(field, len(out), 20)
	return out
}

func (s *Settings) validate() error {
	var v core.Check
	s.Recipients = checkAddresses(&v, "recipients", s.Recipients)
	_, known := severities[s.Minimum]
	v.That(known, "minimum_severity", "Критичность: low, medium, high или critical")
	s.Organization, s.Unit, s.City, s.Head = strings.TrimSpace(s.Organization), strings.TrimSpace(s.Unit), strings.TrimSpace(s.City), strings.TrimSpace(s.Head)
	s.Specialist = strings.TrimSpace(s.Specialist)
	v.Len("organization", s.Organization, 2, 300)
	v.Len("unit", s.Unit, 0, 300)
	v.Len("city", s.City, 0, 100)
	v.Len("head", s.Head, 0, 200)
	v.Len("specialist", s.Specialist, 0, 200)
	v.Range("utc_offset_hours", s.UTCOffset, -12, 14)
	return v.Err()
}

func register(app *core.App) {
	app.Route("GET /api/v1/settings/incident-documents", core.Permission("read"), func(c *core.Ctx) (any, error) { return readSettings(c.Tx) })
	app.Route("PUT /api/v1/settings/incident-documents", core.Permission("settings"), putSettings)
	app.Route("GET /api/v1/settings/mail-server", core.Permission("settings"), getMailServer)
	app.Route("PUT /api/v1/settings/mail-server", core.Permission("settings"), putMailServer)
	app.Route("POST /api/v1/settings/mail-server/test", core.Permission("settings"), testMailServer)
	app.Route("GET /api/v1/incident-documents", core.Permission("read"), listDocuments)
	app.Route("GET /api/v1/incident-documents/{document_id}/file", core.Permission("investigate"), documentFile)
	app.Route("POST /api/v1/incident-documents/{document_id}/send", core.Permission("investigate"), resend)
	app.Route("POST /api/v1/incident-documents/verify", core.Permission("read"), verify)
	app.Route("POST /api/v1/incidents/{incident_id}/documents", core.Permission("investigate"), issueByOfficer)
}

// background keeps the settings of this server in step with the database: at the start and every minute (another
// server of the installation may have changed them).
func background(ctx context.Context, app *core.App) {
	load := func() {
		saved.Lock()
		before := saved.times
		saved.Unlock()
		var settings *Settings
		var server *mailServer
		_ = app.DB.InTx(func(t *core.Tx) error {
			if read, err := readSettings(t); err == nil {
				settings = &read
			}
			if read, err := readMailServer(t); err == nil {
				server = &read
			}
			return nil
		})
		saved.Lock()
		defer saved.Unlock()
		if saved.times != before {
			return
		}
		if settings != nil {
			current.Store(settings)
		}
		if server != nil {
			core.SetMailServer(server.inForce())
		}
	}
	load()
	app.Go(func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				load()
			}
		}
	})
}

func putSettings(c *core.Ctx) (any, error) {
	settings := DefaultSettings()
	if err := c.Bind(&settings); err != nil {
		return nil, err
	}
	if err := settings.validate(); err != nil {
		return nil, err
	}
	if err := core.PutSetting(c.Tx, settingsKey, settings); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "settings.incident_documents_changed", "", core.M{"enabled": settings.Enabled, "minimum_severity": settings.Minimum,
		"recipients": settings.Recipients, "organization": settings.Organization}); err != nil {
		return nil, err
	}
	stored := settings
	c.AfterCommit(func() { putInForce(func() { current.Store(&stored) }) })
	return settings, nil
}

// recipients of the acts: those of the settings, or the recipients of incident warnings.
func recipients(settings Settings) []string {
	if len(settings.Recipients) > 0 {
		return settings.Recipients
	}
	return core.MailRecipients()
}

// opened issues the act of every new incident of the severity asked for, in the background, and mails it. The letter
// with the act replaces the plain warning about the incident whenever it can be sent.
func opened(app *core.App, incidents []core.OpenedIncident) map[string]bool {
	settings := settingsNow()
	handled := map[string]bool{}
	if !settings.Enabled {
		return handled
	}
	wanted := []core.OpenedIncident{}
	mailing := core.MailCanSend() && len(recipients(settings)) > 0
	for _, incident := range incidents {
		if severities[incident.Severity] >= severities[settings.Minimum] {
			wanted = append(wanted, incident)
			handled[incident.ID] = mailing
		}
	}
	if len(wanted) == 0 {
		return handled
	}
	app.Go(func() {
		for _, incident := range wanted {
			var document *Document
			var data []byte
			err := app.DB.InTx(func(t *core.Tx) error {
				var err error
				document, data, err = issue(t, incident.ID, "system", settings, mailing)
				return err
			})
			if err != nil {
				// The incident stays; the officer can make its act from the incident card.
				slog.Warn("the act of an incident was not made", "incident", incident.Number, "error", fmt.Sprintf("%T", err))
				continue
			}
			send(app, document, data, settings)
		}
	})
	return handled
}

// issueByOfficer makes a new act of an incident now (after the investigation, for one) and mails it when asked.
func issueByOfficer(c *core.Ctx) (any, error) {
	body := struct {
		Send bool `json:"send"`
	}{}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	settings, err := readSettings(c.Tx)
	if err != nil {
		return nil, err
	}
	document, data, err := issue(c.Tx, c.Param("incident_id"), c.User.Username, settings, body.Send && core.MailCanSend() && len(recipients(settings)) > 0)
	if err != nil {
		return nil, err
	}
	if body.Send {
		document.MailStatus = "queued"
		if _, err := c.Tx.Exec("UPDATE incident_documents SET mail_status='queued' WHERE id=?", document.ID); err != nil {
			return nil, err
		}
		app, made := c.App, *document
		c.AfterCommit(func() { send(app, &made, data, settings) })
	}
	return core.Created(documentJSON(document, "", "", "")), nil
}

// issue registers and writes an act; the caller's transaction holds the number.
func issue(t *core.Tx, incidentID, by string, settings Settings, mailed bool) (*Document, []byte, error) {
	facts, err := gather(t, incidentID)
	if err != nil {
		return nil, nil, err
	}
	zone := time.FixedZone(fmt.Sprintf("UTC%+d", settings.UTCOffset), settings.UTCOffset*3600)
	now := time.Now().In(zone)
	var document *Document
	// The number of the year: the next after the greatest; a concurrent act of another server takes the number first
	// and this one takes the next.
	for attempt := 0; attempt < 5 && document == nil; attempt++ {
		last, err := core.Scalar[int](t, "SELECT COALESCE(MAX(sequence), 0) FROM incident_documents WHERE year=?", now.Year())
		if err != nil {
			return nil, nil, err
		}
		candidate := &Document{Row: Row{ID: core.UID(), Year: now.Year(), Sequence: last + 1, IncidentID: facts.incident.ID, Kind: "act", CreatedAt: core.Now(),
			CreatedBy: by, MailedTo: "[]", MailStatus: "off", MailError: "", MailedAt: ""},
			IncidentNumber: facts.incident.Number, IncidentTitle: facts.incident.Title, Severity: facts.incident.Severity}
		if facts.endpoint != nil {
			candidate.Hostname, candidate.Department = facts.endpoint.Hostname, facts.endpoint.Department
		}
		// «DLP-А-» is the index of the form (the letter is Cyrillic: «акт»); acts made before it keep «ИБ-».
		candidate.Number = fmt.Sprintf("DLP-А-%d/%06d", candidate.Year, candidate.Sequence)
		notified := []string{}
		if mailed {
			notified = recipients(settings)
		}
		data, err := render(facts, candidate, settings, now, notified)
		if err != nil {
			return nil, nil, err
		}
		key, err := core.EvidenceKey()
		if err != nil {
			return nil, nil, err
		}
		sealed, err := core.Encrypt(key, data)
		if err != nil {
			return nil, nil, err
		}
		candidate.SHA256, candidate.Size, candidate.Encrypted = hex.EncodeToString(cryptomod.Sum(data)), len(data), string(sealed)
		if err := t.Savepoint(func() error { return core.Insert(t, "incident_documents", &candidate.Row) }); err != nil {
			if core.IsUnique(err) {
				continue
			}
			return nil, nil, err
		}
		if err := core.SignedAudit(t, by, "incident.document_issued", facts.incident.ID, core.M{"number": candidate.Number, "incident": facts.incident.Number,
			"sha256": candidate.SHA256}); err != nil {
			return nil, nil, err
		}
		document = candidate
		return document, data, nil
	}
	return nil, nil, core.Fail(409, "Номер акта занят: повторите")
}

// send mails an act to the officers; the journal learns how it ended.
func send(app *core.App, document *Document, data []byte, settings Settings) {
	to := recipients(settings)
	mark := func(status, problem string, addresses []string) {
		_ = app.DB.InTx(func(t *core.Tx) error {
			_, err := t.Exec("UPDATE incident_documents SET mail_status=?, mail_error=?, mailed_at=?, mailed_to=? WHERE id=?",
				status, problem, core.Now(), string(core.ToJSON(addresses)), document.ID)
			return err
		})
	}
	if !core.MailCanSend() || len(to) == 0 {
		mark("not_configured", "Почтовый сервер или получатели не заданы", []string{})
		return
	}
	subject, lines := letter(document, settings)
	queued := core.MailDocument(to, subject, lines, []core.MailAttachment{{Name: "Акт " + strings.ReplaceAll(document.Number, "/", "-") + ".pdf",
		ContentType: "application/pdf", Data: data}}, func(err error) {
		if err != nil {
			mark("failed", fmt.Sprintf("%T", err), to)
			return
		}
		mark("sent", "", to)
	})
	if queued {
		mark("queued", "", to)
	} else {
		mark("failed", "Очередь писем переполнена или почта выключена", to)
	}
}

// Row is a row of the journal of documents.
type Row struct {
	ID         string `db:"id"`
	Number     string `db:"number"`
	Year       int    `db:"year"`
	Sequence   int    `db:"sequence"`
	IncidentID string `db:"incident_id"`
	Kind       string `db:"kind"`
	SHA256     string `db:"sha256"`
	Size       int    `db:"size"`
	Encrypted  string `db:"encrypted"`
	CreatedAt  string `db:"created_at"`
	CreatedBy  string `db:"created_by"`
	MailedTo   string `db:"mailed_to"`
	MailStatus string `db:"mail_status"`
	MailError  string `db:"mail_error"`
	MailedAt   string `db:"mailed_at"`
}

// Document is a row of the journal with its incident.
type Document struct {
	Row
	IncidentNumber string `db:"incident_number"`
	IncidentTitle  string `db:"incident_title"`
	Severity       string `db:"severity"`
	Hostname       string `db:"hostname"`
	Department     string `db:"department"`
}

func documentJSON(d *Document, number, title, severity string) core.M {
	if number == "" {
		number, title, severity = d.IncidentNumber, d.IncidentTitle, d.Severity
	}
	return core.M{"id": d.ID, "number": d.Number, "incident_id": d.IncidentID, "incident_number": number, "incident_title": title, "severity": severity,
		"kind": d.Kind, "sha256": d.SHA256, "size": d.Size, "created_at": d.CreatedAt, "created_by": d.CreatedBy, "mailed_to": core.JSON(d.MailedTo).Strings(),
		"mail_status": d.MailStatus, "mail_error": d.MailError, "mailed_at": d.MailedAt}
}

const journal = `SELECT d.id, d.number, d.year, d.sequence, d.incident_id, d.kind, d.sha256, d.size, '' AS encrypted, d.created_at, d.created_by,
	d.mailed_to, d.mail_status, d.mail_error, d.mailed_at, COALESCE(i.number, '') AS incident_number, COALESCE(i.title, '') AS incident_title,
	COALESCE(i.severity, '') AS severity, COALESCE(e.hostname, '') AS hostname, COALESCE(e.department, '') AS department
	FROM incident_documents d LEFT JOIN incidents i ON i.id = d.incident_id LEFT JOIN endpoints e ON e.id = i.endpoint_id`

func listDocuments(c *core.Ctx) (any, error) {
	where, args := " WHERE 1=1", []any{}
	if incident := strings.TrimSpace(c.Query("incident_id")); incident != "" {
		where += " AND d.incident_id=?"
		args = append(args, incident)
	}
	if q := core.Truncate(strings.TrimSpace(c.Query("q")), 100); q != "" {
		where += " AND (" + core.Like("d.number", q, &args) + " OR " + core.Like("i.number", q, &args) + " OR " + core.Like("i.title", q, &args) + ")"
	}
	rows, err := core.Select[Document](c.Tx, journal+where+" ORDER BY d.created_at DESC LIMIT 500", args...)
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for i := range rows {
		out = append(out, documentJSON(&rows[i], "", "", ""))
	}
	return core.M{"items": out, "mail": core.MailStatus(), "settings": settingsNow()}, nil
}

func loadDocument(c *core.Ctx) (*Document, error) {
	document, err := core.Get[Document](c.Tx, `SELECT d.*, COALESCE(i.number, '') AS incident_number, COALESCE(i.title, '') AS incident_title,
		COALESCE(i.severity, '') AS severity, COALESCE(e.hostname, '') AS hostname, COALESCE(e.department, '') AS department
		FROM incident_documents d LEFT JOIN incidents i ON i.id = d.incident_id LEFT JOIN endpoints e ON e.id = i.endpoint_id WHERE d.id=?`, c.Param("document_id"))
	if err != nil {
		return nil, err
	}
	if document == nil {
		return nil, core.NotFound()
	}
	return document, nil
}

func opening(document *Document) ([]byte, error) {
	key, err := core.EvidenceKey()
	if err != nil {
		return nil, err
	}
	return core.Decrypt(key, []byte(document.Encrypted))
}

func documentFile(c *core.Ctx) (any, error) {
	document, err := loadDocument(c)
	if err != nil {
		return nil, err
	}
	data, err := opening(document)
	if err != nil {
		return nil, core.Fail(500, "Акт не открывается: ключ доказательств изменился")
	}
	if err := c.Audit(c.User.Username, "incident.document_downloaded", document.IncidentID, core.M{"number": document.Number}); err != nil {
		return nil, err
	}
	return core.File("Акт "+strings.ReplaceAll(document.Number, "/", "-")+".pdf", "application/pdf", data), nil
}

func resend(c *core.Ctx) (any, error) {
	document, err := loadDocument(c)
	if err != nil {
		return nil, err
	}
	data, err := opening(document)
	if err != nil {
		return nil, core.Fail(500, "Акт не открывается: ключ доказательств изменился")
	}
	settings, err := readSettings(c.Tx)
	if err != nil {
		return nil, err
	}
	if !core.MailCanSend() || len(recipients(settings)) == 0 {
		return nil, core.Invalid("", "Почтовый сервер или получатели не заданы: «Акты об инцидентах → Почта и реквизиты»")
	}
	if _, err := c.Tx.Exec("UPDATE incident_documents SET mail_status='queued', mail_error='' WHERE id=?", document.ID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "incident.document_sent", document.IncidentID, core.M{"number": document.Number, "to": recipients(settings)}); err != nil {
		return nil, err
	}
	app, made := c.App, *document
	c.AfterCommit(func() { send(app, &made, data, settings) })
	document.MailStatus = "queued"
	return documentJSON(document, "", "", ""), nil
}

// verify finds an act by the SHA-256 of a file: a copy that was printed to PDF again, edited or made elsewhere is not found.
func verify(c *core.Ctx) (any, error) {
	file, _, err := c.R.FormFile("file")
	if err != nil {
		return nil, core.Invalid("file", "Выберите файл акта (PDF)")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, inspect.MaxDocumentBytes+1))
	if err != nil || len(data) > inspect.MaxDocumentBytes {
		return nil, core.Invalid("file", "Файл не прочитан или слишком велик")
	}
	sum := hex.EncodeToString(cryptomod.Sum(data))
	document, err := core.Get[Document](c.Tx, journal+" WHERE d.sha256=?", sum)
	if err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "incident.document_verified", sum, core.M{"found": document != nil}); err != nil {
		return nil, err
	}
	if document == nil {
		return core.M{"found": false, "sha256": sum}, nil
	}
	return core.M{"found": true, "sha256": sum, "document": documentJSON(document, "", "", "")}, nil
}
