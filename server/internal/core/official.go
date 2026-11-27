package core

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"universitydlp/internal/cryptomod"
	"universitydlp/internal/pdfdoc"
)

// Every paper the system hands out is an official document of the organisation: the act about an incident, a report,
// an extract of a journal, a list. This file holds what they share — the requisites printed on them, the way a date
// and a moment are written, the words that stand for the codes of the system, and the journal of issued documents:
// each document gets a registration number within its year and its series, and its SHA-256 is kept, so a printed or
// mailed copy can be told from a changed one («Акты об инцидентах → Проверить подлинность»).

// Requisites are what an official document says about who issues it and who signs it. They are set in the console
// («Акты об инцидентах → Реквизиты») and kept in one setting with the settings of the acts.
type Requisites struct {
	Organization string `json:"organization"`
	Unit         string `json:"unit"`
	City         string `json:"city"`
	UTCOffset    int    `json:"utc_offset_hours"`
	// The names written into the lines for the signatures: the director of the IT centre and the specialist.
	Head       string `json:"head"`
	Specialist string `json:"specialist"`
	// The order of the Rector that approved the regulation on the use of the DLP system, as the act about an incident
	// names it: its number and its date as they are written («12.09.2026»). Empty ones are left to be written by hand.
	RegulationNumber string `json:"regulation_number"`
	RegulationDate   string `json:"regulation_date"`
	// The journal of events and incidents: its index in the nomenclature of files and how long it is kept.
	JournalIndex     string `json:"journal_index"`
	JournalRetention string `json:"journal_retention"`
}

// RequisitesKey is the setting the requisites are kept in.
const RequisitesKey = "incident_documents"

// DefaultRequisites are those of the university the system was made for.
func DefaultRequisites() Requisites {
	return Requisites{Organization: "Казахский университет технологии и бизнеса имени К. Кулажанова", Unit: "Служба информационной безопасности", City: "г. Астана", UTCOffset: 5}
}

// ReadRequisites are the requisites in force.
func ReadRequisites(t *Tx) (Requisites, error) {
	out := DefaultRequisites()
	raw, found, err := GetSetting(t, RequisitesKey)
	if err != nil || !found {
		return out, err
	}
	err = raw.Decode(&out)
	return out, err
}

// Zone is the time of the organisation: documents give every moment in it.
func (r Requisites) Zone() *time.Location { return time.FixedZone(r.ZoneName(), r.UTCOffset*3600) }

// ZoneName is how a document names that time: «UTC+5».
func (r Requisites) ZoneName() string { return fmt.Sprintf("UTC%+d", r.UTCOffset) }

var monthsOf = [...]string{"января", "февраля", "марта", "апреля", "мая", "июня", "июля", "августа", "сентября", "октября", "ноября", "декабря"}

// OfficialDate writes a date as documents do: «25» ноября 2026 г.
func OfficialDate(at time.Time) string {
	return fmt.Sprintf("«%02d» %s %d г.", at.Day(), monthsOf[at.Month()-1], at.Year())
}

// stored reads a moment as the database and the agents write it.
func stored(value string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999", "2006-01-02 15:04:05", "2006-01-02"} {
		if at, err := time.Parse(layout, value); err == nil {
			return at, true
		}
	}
	return time.Time{}, false
}

// OfficialMoment writes a stored moment in the time of the organisation: «24.11.2026 11:55». Nothing stays nothing; a
// text that is no moment is given as it is.
func OfficialMoment(value string, zone *time.Location) string {
	if at, ok := stored(value); ok {
		return at.In(zone).Format("02.01.2006 15:04")
	}
	return value
}

// OfficialDay writes the day of a stored moment: «24.11.2026».
func OfficialDay(value string, zone *time.Location) string {
	if at, ok := stored(value); ok {
		return at.In(zone).Format("02.01.2006")
	}
	return value
}

// ---- the words of documents ----

// A document writes words instead of the codes of the system — the words of the console (consolewords.go, written
// from the labels of the console), so paper and screen say the same. A code the console has no word for is given as
// it is: a document never loses a value.
func titled(words map[string]string, code string) string {
	if word := words[code]; word != "" {
		return word
	}
	return code
}

// SeverityTitle, IncidentStatusTitle, EndpointStatusTitle, OutcomeTitle, EventTitle and AuditTitle are the words of a
// level, of the state of an incident or of a computer, of what became of an event, of a kind of event and of an action
// of the audit journal.
func SeverityTitle(code string) string       { return titled(consoleSeverity, code) }
func IncidentStatusTitle(code string) string { return titled(consoleIncidentStatus, code) }
func EndpointStatusTitle(code string) string { return titled(consoleEndpointStatus, code) }
func OutcomeTitle(code string) string        { return titled(consoleOutcome, code) }
func EventTitle(code string) string          { return titled(consoleEvent, code) }
func AuditTitle(action string) string        { return titled(consoleAudit, action) }

// ActorTitle is who did something, as a document names them: the platform itself is «система».
func ActorTitle(actor string) string {
	switch {
	case actor == "system" || actor == "":
		return "система"
	case strings.HasPrefix(actor, "agent:"):
		return "агент " + strings.TrimPrefix(actor, "agent:")
	}
	return actor
}

var (
	unitsOf    = [...]string{"", "один", "два", "три", "четыре", "пять", "шесть", "семь", "восемь", "девять", "десять", "одиннадцать", "двенадцать", "тринадцать", "четырнадцать", "пятнадцать", "шестнадцать", "семнадцать", "восемнадцать", "девятнадцать"}
	tensOf     = [...]string{"", "", "двадцать", "тридцать", "сорок", "пятьдесят", "шестьдесят", "семьдесят", "восемьдесят", "девяносто"}
	hundredsOf = [...]string{"", "сто", "двести", "триста", "четыреста", "пятьсот", "шестьсот", "семьсот", "восемьсот", "девятьсот"}
)

// under1000 writes a number below a thousand in words; feminine for the thousands («одна», «две»).
func under1000(n int, feminine bool) []string {
	words := []string{}
	if n >= 100 {
		words = append(words, hundredsOf[n/100])
		n %= 100
	}
	if n >= 20 {
		words = append(words, tensOf[n/10])
		n %= 10
	}
	switch {
	case n == 1 && feminine:
		words = append(words, "одна")
	case n == 2 && feminine:
		words = append(words, "две")
	case n > 0:
		words = append(words, unitsOf[n])
	}
	return words
}

// form picks the form of a word that goes with a number: 1 запись, 2 записи, 5 записей.
func form(n int, one, few, many string) string {
	n %= 100
	if n >= 11 && n <= 14 {
		return many
	}
	switch n % 10 {
	case 1:
		return one
	case 2, 3, 4:
		return few
	}
	return many
}

// InWords writes a count in words, as documents repeat a number: 2001 — «две тысячи один». Counts of a million and
// more are left in figures.
func InWords(n int) string {
	switch {
	case n == 0:
		return "ноль"
	case n < 0 || n >= 1000000:
		return strconv.Itoa(n)
	}
	words := []string{}
	if thousands := n / 1000; thousands > 0 {
		words = append(words, under1000(thousands, true)...)
		words = append(words, form(thousands, "тысяча", "тысячи", "тысяч"))
	}
	return strings.Join(append(words, under1000(n%1000, false)...), " ")
}

// Counted is the line under a table of records: «Всего записей: 9 (девять).»
func Counted(n int) string {
	return fmt.Sprintf("Всего записей: %d (%s).", n, InWords(n))
}

// ---- the journal of issued documents ----

// IssuedDocument is a line of the journal of issued documents. The document itself is not kept: its number, what it
// is, who asked for it and the SHA-256 of the file are.
type IssuedDocument struct {
	ID        string `db:"id"`
	Number    string `db:"number"`
	Series    string `db:"series"`
	Year      int    `db:"year"`
	Sequence  int    `db:"sequence"`
	Kind      string `db:"kind"`
	Title     string `db:"title"`
	SHA256    string `db:"sha256"`
	Size      int    `db:"size"`
	CreatedAt string `db:"created_at"`
	CreatedBy string `db:"created_by"`
}

// The series of the numbers: «DLP-О-2026/000004». The letters are Cyrillic, as «А» of the acts is.
const (
	SeriesReport  = "О" // отчёт
	SeriesJournal = "Ж" // выписка из журнала
	SeriesNotice  = "С" // сведения
	SeriesList    = "П" // перечень
)

// Issue says what document is being issued.
type Issue struct {
	Series string // one of the series above
	Kind   string // «report.operational», «journal.incidents»: what the journal of issued documents sorts by
	Title  string // as the journal names the document: «Отчёт о работе DLP-системы за 30 дней»
	File   string // the name of the file, without the number and «.pdf»: «Отчёт о работе DLP-системы»
	// The audit record of the issue: its action, its target, and what else it says (the number and the SHA-256 are added).
	Action, Target string
	Details        M
}

// Paper is what the writer of a document is given: its number, the moment of the issue in the time of the
// organisation, who asked for it, and the requisites.
type Paper struct {
	Number string
	At     time.Time
	By     string
	Requisites
}

// Open starts the official document of a paper: the organisation, the unit and the place at the top, then the title,
// what it is about and the lines that say what it covers.
func (p Paper) Open(title, subject, footer string, lines []string, landscape bool) *pdfdoc.Doc {
	return pdfdoc.NewOfficial(pdfdoc.Official{Organization: p.Organization, Unit: p.Unit, City: p.City, Title: title, Subject: subject, Lines: lines,
		Footer: footer + " № " + p.Number, Landscape: landscape, Size: 14, TableSize: 10.5})
}

// Registered is the title line of a document with its number and date: «ОТЧЁТ № DLP-О-2026/000004 от «26» ноября 2026 г.»
func (p Paper) Registered(word string) string {
	return word + " № " + p.Number + " от " + OfficialDate(p.At)
}

// Moment and Day write a stored moment in the time of the organisation.
func (p Paper) Moment(value string) string { return OfficialMoment(value, p.Zone()) }
func (p Paper) Day(value string) string    { return OfficialDay(value, p.Zone()) }

// AsOf is the line of a document that holds the records of this moment: «по состоянию на 26.11.2026 14:05 (UTC+5)».
func (p Paper) AsOf() string {
	return "по состоянию на " + p.At.Format("02.01.2006 15:04") + " (" + p.ZoneName() + ")"
}

// Close ends a document: the lines for the signatures and how the document was made.
func (p Paper) Close(doc *pdfdoc.Doc, signers ...[2]string) {
	doc.KeepTogether(doc.Closing(0.8, len(signers)))
	doc.Space(0.8)
	for _, signer := range signers {
		doc.Sign(signer[0], signer[1])
	}
	doc.Note(fmt.Sprintf("Документ сформирован DLP-системой University DLP %s в %s (%s) по запросу учётной записи %s и зарегистрирован в журнале "+
		"выданных документов под № %s. Время в документе указано по %s. Подлинность электронного экземпляра проверяется по контрольной сумме "+
		"SHA-256 в консоли системы: раздел «Акты об инцидентах», кнопка «Проверить подлинность».",
		p.At.Format("02.01.2006"), p.At.Format("15:04"), p.ZoneName(), p.By, p.Number, p.ZoneName()))
}

// Records is a document that lists records: an extract of a journal, a list. Its rows are numbered («№ п/п»), counted
// under the table in figures and in words, and signed by the specialist.
type Records struct {
	Title, Subject string    // «ЖУРНАЛ УЧЁТА ИНЦИДЕНТОВ DLP-СИСТЕМЫ», «Выписка № … от …»
	Footer         string    // «Выписка из журнала учёта инцидентов»: at the foot of every page, before the number
	Lines          []string  // what the document covers: the moment or the period, the selection
	Columns        []string  // without «№ п/п»
	Widths         []float64 // shares of the width, one for every column
	Rows           [][]string
	Total          int64  // how many records matched, when more than the rows the document holds
	Signer         string // who signs and for what: «Выписка верна. Специалист по ИБ»
}

// Records writes such a document.
func (p Paper) Records(r Records) ([]byte, error) {
	doc := p.Open(r.Title, r.Subject, r.Footer, r.Lines, true)
	share := 0.0
	for _, width := range r.Widths {
		share += width
	}
	rows := make([][]string, len(r.Rows))
	for i, row := range r.Rows {
		rows[i] = append([]string{strconv.Itoa(i + 1)}, row...)
	}
	doc.Table(append([]string{"№ п/п"}, r.Columns...), append([]float64{share * 0.04}, r.Widths...), rows)
	// The count of the records goes with the signature: a signature is not left alone on a page.
	doc.KeepTogether(doc.Closing(3, 1))
	doc.Text(Counted(len(rows)), "L", false)
	if note := ExportCut(len(rows), max(r.Total, int64(len(rows)))); note != "" {
		doc.Text(note, "L", false)
	}
	p.Close(doc, [2]string{r.Signer, p.Specialist})
	return doc.Bytes()
}

// Extract is the title pair of an extract of a journal: the name of the journal, then «Выписка № … от …».
func (p Paper) Extract() string { return p.Registered("Выписка") }

// IssueDocument registers a document and writes it: it takes the next number of the series within the year, lets
// build write the document with that number, keeps the SHA-256 of the file in the journal of issued documents and in
// the audit record, and answers with the file. A number taken meanwhile by another server is not used twice: the
// document is written again with the next one.
func IssueDocument(c *Ctx, issue Issue, build func(paper Paper) ([]byte, error)) (any, error) {
	requisites, err := ReadRequisites(c.Tx)
	if err != nil {
		return nil, err
	}
	now := time.Now().In(requisites.Zone())
	for attempt := 0; attempt < 5; attempt++ {
		last, err := Scalar[int](c.Tx, "SELECT COALESCE(MAX(sequence), 0) FROM issued_documents WHERE year=? AND series=?", now.Year(), issue.Series)
		if err != nil {
			return nil, err
		}
		row := IssuedDocument{ID: UID(), Series: issue.Series, Year: now.Year(), Sequence: last + 1, Kind: issue.Kind, Title: Truncate(issue.Title, 300),
			CreatedAt: Now(), CreatedBy: c.User.Username}
		row.Number = fmt.Sprintf("DLP-%s-%d/%06d", row.Series, row.Year, row.Sequence)
		data, err := build(Paper{Number: row.Number, At: now, By: c.User.Username, Requisites: requisites})
		if err != nil {
			return nil, err
		}
		row.SHA256, row.Size = hex.EncodeToString(cryptomod.Sum(data)), len(data)
		if err := c.Tx.Savepoint(func() error { return Insert(c.Tx, "issued_documents", &row) }); err != nil {
			if IsUnique(err) {
				continue
			}
			return nil, err
		}
		details := M{"number": row.Number, "sha256": row.SHA256}
		for key, value := range issue.Details {
			details[key] = value
		}
		if err := c.Audit(c.User.Username, issue.Action, issue.Target, details); err != nil {
			return nil, err
		}
		return File(issue.File+" "+strings.ReplaceAll(row.Number, "/", "-")+".pdf", "application/pdf", data), nil
	}
	return nil, Fail(409, "Номер документа занят: повторите")
}

// FindIssued is the line of the journal of issued documents a file belongs to, by its SHA-256; nil when it has none.
func FindIssued(t *Tx, sha256 string) (*IssuedDocument, error) {
	return Get[IssuedDocument](t, "SELECT * FROM issued_documents WHERE sha256=? ORDER BY created_at DESC LIMIT 1", sha256)
}

// IssuedJSON is a line of the journal as the console reads it.
func IssuedJSON(d *IssuedDocument) M {
	return M{"id": d.ID, "number": d.Number, "kind": d.Kind, "title": d.Title, "sha256": d.SHA256, "size": d.Size, "created_at": d.CreatedAt, "created_by": d.CreatedBy}
}
