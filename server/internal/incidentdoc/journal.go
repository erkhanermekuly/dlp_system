package incidentdoc

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"universitydlp/internal/core"
	"universitydlp/internal/pdfdoc"
)

// The journal of events and incidents of the DLP system follows the form of the university («Журнал учёта событий и
// инцидентов DLP-системы», 27.11.2026). Every incident gets a line with its number within the year; the line keeps
// what the records of the system said when it was written. The result of the review — the code of the form — is told
// by people: «Л», a false positive, is read from the state of the incident; «Н» (the regulation was broken, nothing
// went to third parties) and «И» (an incident: the information did go to third parties) are set in the card of the
// incident, with the notification of the authorised body when personal data security was breached. The act
// names its line of the journal as its ground.

// Entry is a line of the journal.
type Entry struct {
	IncidentID   string `db:"incident_id"`
	Year         int    `db:"year"`
	Sequence     int    `db:"sequence"`
	RegisteredAt string `db:"registered_at"`
	Channel      string `db:"channel"`
	Policy       string `db:"policy"`
	Worker       string `db:"worker"`
	Department   string `db:"department"`
	Category     string `db:"category"`
	Action       string `db:"action"`
	Code         string `db:"code"`
	NoticeDate   string `db:"notice_date"`
	NoticeNumber string `db:"notice_number"`
	UpdatedAt    string `db:"updated_at"`
	UpdatedBy    string `db:"updated_by"`
}

// The results of a review people set, as the table keeps them and as the console names them.
const (
	codeViolation = "N"
	codeIncident  = "I"
)

var (
	codeOf   = map[string]string{"": "", "violation": codeViolation, "incident": codeIncident}
	codeName = map[string]string{"": "", codeViolation: "violation", codeIncident: "incident"}
)

// codeLetter is the code of the form for an incident: «Л», «Н», «И», or nothing while the review has not said.
func codeLetter(status, code string) string {
	switch {
	case status == "false_positive":
		return "Л"
	case code == codeViolation:
		return "Н"
	case code == codeIncident:
		return "И"
	}
	return ""
}

// yearOf is the year of a stored moment in the time of the organisation.
func yearOf(moment string, zone *time.Location) int {
	day := core.OfficialDay(moment, zone)
	if len(day) >= 4 {
		if year, err := strconv.Atoi(day[len(day)-4:]); err == nil {
			return year
		}
	}
	return time.Now().In(zone).Year()
}

// described fills the words of a line from the records of the system.
func (e *Entry) described(f *facts) {
	e.Channel, e.Policy = core.Truncate(f.transfer(), 300), core.Truncate(f.policy, 300)
	e.Worker, e.Department = core.Truncate(f.account(), 200), ""
	if f.endpoint != nil {
		e.Department = core.Truncate(f.endpoint.Department, 200)
	}
	e.Category, e.Action = core.Truncate(f.kinds(), 300), core.Truncate(f.reaction(), 300)
}

// The lines one pass writes: a pass is one transaction of the background, so a server that finds thousands of
// incidents without a line (the first start of this version) does not hold the database for long.
const registerBatch = 500

// sketched fills the words of a line from the incident and its rule alone, without reading its events: the channel of
// the rule, what the rule looks for, what its mode does. It is how the lines of many incidents are written at once;
// described gives the exact words when the events are read (for a new incident, and whenever an act is made).
func (e *Entry) sketched(title, username, policy string, config core.JSON, department string) {
	f := &facts{policy: title, mode: "system"}
	e.Category = "Не определена"
	if policy != "" {
		rule := core.ParsePolicy(config)
		f.policy, f.mode, f.channel = policy, rule.Mode, rule.Channel
		switch {
		case rule.Condition == "classifier" && core.PersonalData[rule.Value]:
			e.Category = "Персональные данные"
		case rule.Condition == "classifier" && confidential[rule.Value]:
			e.Category = "Конфиденциальная информация"
		}
	}
	e.Channel, e.Policy = core.Truncate(f.transfer(), 300), core.Truncate(f.policy, 300)
	e.Worker, e.Department = core.Truncate(username, 200), core.Truncate(department, 200)
	e.Action = map[string]string{"block": "Заблокировано", "approval": "Задержано до решения специалиста по ИБ"}[f.mode]
	if e.Action == "" {
		e.Action = "Зарегистрировано"
	}
}

// registerSome writes the lines of up to registerBatch incidents that have none, the earliest first, so the numbers
// of a year follow the order the incidents were registered in, and tells how many it wrote. Another server may write
// a line at the same moment: a number it took is not used twice, the next one is taken.
func registerSome(t *core.Tx, zone *time.Location) (int, error) {
	missing, err := core.Select[struct {
		ID         string    `db:"id"`
		CreatedAt  string    `db:"created_at"`
		Title      string    `db:"title"`
		Username   string    `db:"username"`
		Policy     string    `db:"policy_name"`
		Config     core.JSON `db:"policy_config"`
		Department string    `db:"department"`
	}](t, `SELECT i.id, i.created_at, i.title, i.username, COALESCE(p.name, '') AS policy_name, COALESCE(p.config, '{}') AS policy_config,
		COALESCE(e.department, '') AS department
		FROM incidents i LEFT JOIN incident_journal j ON j.incident_id = i.id LEFT JOIN policies p ON p.id = i.policy_id
		LEFT JOIN endpoints e ON e.id = i.endpoint_id
		WHERE j.incident_id IS NULL ORDER BY i.created_at, i.id LIMIT `+strconv.Itoa(registerBatch))
	if err != nil {
		return 0, err
	}
	last := map[int]int{}
	for _, incident := range missing {
		entry := Entry{IncidentID: incident.ID, Year: yearOf(incident.CreatedAt, zone), RegisteredAt: incident.CreatedAt, UpdatedAt: core.Now(), UpdatedBy: "system"}
		entry.sketched(incident.Title, incident.Username, incident.Policy, incident.Config, incident.Department)
		if _, counted := last[entry.Year]; !counted {
			if last[entry.Year], err = core.Scalar[int](t, "SELECT COALESCE(MAX(sequence), 0) FROM incident_journal WHERE year=?", entry.Year); err != nil {
				return 0, err
			}
		}
		entry.Sequence = last[entry.Year] + 1
		err := t.Savepoint(func() error { return core.Insert(t, "incident_journal", &entry) })
		if core.IsUnique(err) {
			// The number, or the line itself, was written meanwhile by another server: look again.
			err = place(t, &entry)
		}
		if err != nil {
			return 0, err
		}
		last[entry.Year] = max(last[entry.Year], entry.Sequence)
	}
	return len(missing), nil
}

// registerMissing writes the lines of every incident that has none.
func registerMissing(t *core.Tx, zone *time.Location) error {
	for {
		written, err := registerSome(t, zone)
		if err != nil || written == 0 {
			return err
		}
	}
}

// refresh writes into the line of an incident what its events say now.
func refresh(t *core.Tx, incidentID string, zone *time.Location) (*Entry, *facts, error) {
	found, err := gather(t, incidentID)
	if err != nil {
		return nil, nil, err
	}
	entry, err := entryOf(t, incidentID, zone)
	if err != nil {
		return nil, nil, err
	}
	entry.described(found)
	if _, err := t.Exec("UPDATE incident_journal SET channel=?, policy=?, worker=?, department=?, category=?, action=? WHERE incident_id=?",
		entry.Channel, entry.Policy, entry.Worker, entry.Department, entry.Category, entry.Action, entry.IncidentID); err != nil {
		return nil, nil, err
	}
	return entry, found, nil
}

// place gives a line the next number of its year and writes it.
func place(t *core.Tx, entry *Entry) error {
	for attempt := 0; attempt < 8; attempt++ {
		last, err := core.Scalar[int](t, "SELECT COALESCE(MAX(sequence), 0) FROM incident_journal WHERE year=?", entry.Year)
		if err != nil {
			return err
		}
		entry.Sequence = last + 1
		err = t.Savepoint(func() error { return core.Insert(t, "incident_journal", entry) })
		if err == nil {
			return nil
		}
		if !core.IsUnique(err) {
			return err
		}
		// Either the number was taken meanwhile, or the line itself was written by another server.
		written, err := core.Scalar[int](t, "SELECT count(*) FROM incident_journal WHERE incident_id=?", entry.IncidentID)
		if err != nil || written > 0 {
			return err
		}
	}
	return core.Fail(409, "Номер записи журнала занят: повторите")
}

// entryOf is the line of an incident, written now when it was not there yet.
func entryOf(t *core.Tx, incidentID string, zone *time.Location) (*Entry, error) {
	if err := registerMissing(t, zone); err != nil {
		return nil, err
	}
	entry, err := core.Get[Entry](t, "SELECT * FROM incident_journal WHERE incident_id=?", incidentID)
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return nil, core.NotFound()
	}
	return entry, nil
}

func entryJSON(entry *Entry, status string) core.M {
	code := codeName[entry.Code]
	if status == "false_positive" {
		code = "false_positive"
	}
	return core.M{"incident_id": entry.IncidentID, "year": entry.Year, "number": entry.Sequence, "registered_at": entry.RegisteredAt, "code": code,
		"letter": codeLetter(status, entry.Code), "notice_date": entry.NoticeDate, "notice_number": entry.NoticeNumber, "updated_at": entry.UpdatedAt, "updated_by": entry.UpdatedBy}
}

// journalEntry is the line of an incident, for its card.
func journalEntry(c *core.Ctx) (any, error) {
	incident, err := core.AccessibleIncident(c.Tx, c.Param("incident_id"), false)
	if err != nil {
		return nil, err
	}
	requisites, err := core.ReadRequisites(c.Tx)
	if err != nil {
		return nil, err
	}
	entry, err := entryOf(c.Tx, c.Param("incident_id"), requisites.Zone())
	if err != nil {
		return nil, err
	}
	return entryJSON(entry, incident.Status), nil
}

// review writes the result of the review of an incident into its line: the code people set and, for an incident, the
// notification of the authorised body.
func review(c *core.Ctx) (any, error) {
	var body struct {
		Code         string `json:"code"`
		NoticeDate   string `json:"notice_date"`
		NoticeNumber string `json:"notice_number"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	body.NoticeDate, body.NoticeNumber = strings.TrimSpace(body.NoticeDate), strings.TrimSpace(body.NoticeNumber)
	var v core.Check
	v.OneOf("code", body.Code, "", "violation", "incident")
	_, dateErr := time.Parse("2006-01-02", body.NoticeDate)
	v.That(body.NoticeDate == "" || dateErr == nil, "notice_date", "Дата уведомления: ГГГГ-ММ-ДД")
	v.Len("notice_number", body.NoticeNumber, 0, 100)
	v.That(body.Code != "" || (body.NoticeDate == "" && body.NoticeNumber == ""), "notice_date",
		"Уведомление уполномоченного органа указывается для кода «Н» или «И»")
	if err := v.Err(); err != nil {
		return nil, err
	}
	incident, err := core.AccessibleIncident(c.Tx, c.Param("incident_id"), true)
	if err != nil {
		return nil, err
	}
	status := incident.Status
	if status == "false_positive" && body.Code != "" {
		return nil, core.Invalid("code", "Инцидент отмечен как ложное срабатывание: его код — «Л». Чтобы поставить другой код, смените состояние инцидента")
	}
	requisites, err := core.ReadRequisites(c.Tx)
	if err != nil {
		return nil, err
	}
	entry, err := entryOf(c.Tx, c.Param("incident_id"), requisites.Zone())
	if err != nil {
		return nil, err
	}
	entry.Code, entry.NoticeDate, entry.NoticeNumber, entry.UpdatedAt, entry.UpdatedBy = codeOf[body.Code], body.NoticeDate, body.NoticeNumber, core.Now(), c.User.Username
	if _, err := c.Tx.Exec("UPDATE incident_journal SET code=?, notice_date=?, notice_number=?, updated_at=?, updated_by=? WHERE incident_id=?",
		entry.Code, entry.NoticeDate, entry.NoticeNumber, entry.UpdatedAt, entry.UpdatedBy, entry.IncidentID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "incident.review_recorded", entry.IncidentID, core.M{"journal_number": entry.Sequence, "year": entry.Year,
		"code": codeLetter(status, entry.Code), "notice_date": entry.NoticeDate, "notice_number": entry.NoticeNumber}); err != nil {
		return nil, err
	}
	return entryJSON(entry, status), nil
}

// The codes of the form, as its last table explains them.
var codeTable = [][]string{
	{"Л", "Ложное срабатывание", "Не составляется", "Не направляется"},
	{"Н", "Нарушение Положения без передачи информации третьим лицам", "Составляется", "Направляется при нарушении безопасности персональных данных"},
	{"И", "Инцидент: информация фактически передана третьим лицам", "Составляется", "Направляется при нарушении безопасности персональных данных"},
}

// dayText writes a day kept as «2026-11-27» the way documents do: «27.11.2026».
func dayText(day string) string {
	if parts := strings.Split(day, "-"); len(parts) == 3 {
		return parts[2] + "." + parts[1] + "." + parts[0]
	}
	return day
}

// blankDate is a date left to be written by hand.
const blankDate = "«___» ____________ 20__ г."

// The lines one document of the journal holds.
const journalRows = 5000

// journalOfEvents is the journal of a year as a document on the form of the university.
func journalOfEvents(c *core.Ctx) (any, error) {
	requisites, err := core.ReadRequisites(c.Tx)
	if err != nil {
		return nil, err
	}
	zone := requisites.Zone()
	now := time.Now().In(zone)
	year, err := c.QueryInt("year", now.Year())
	if err != nil {
		return nil, err
	}
	if year < 2000 || year > now.Year() {
		return nil, core.Invalid("year", "Год журнала: от 2000 до текущего")
	}
	period, err := core.ReadReportBounds(c)
	if err != nil {
		return nil, err
	}
	if err := registerMissing(c.Tx, zone); err != nil {
		return nil, err
	}
	restricted, restrictedArgs, err := core.RestrictedIncidents(c.Tx, "i")
	if err != nil {
		return nil, err
	}
	type line struct {
		Entry
		Number    string `db:"number"`
		Status    string `db:"status"`
		ActNumber string `db:"act_number"`
		ActDate   string `db:"act_date"`
	}
	timeFilter, timeArgs := period.SQL("j.registered_at")
	from := " FROM incident_journal j JOIN incidents i ON i.id = j.incident_id WHERE j.year=?" + restricted + timeFilter
	args := append(append([]any{year}, restrictedArgs...), timeArgs...)
	const latestAct = " FROM incident_documents d WHERE d.incident_id=j.incident_id ORDER BY d.created_at DESC, d.id DESC LIMIT 1"
	lines, err := core.Select[line](c.Tx, "SELECT j.*, i.number AS number, i.status AS status, COALESCE((SELECT d.number"+latestAct+"),'') AS act_number, "+
		"COALESCE((SELECT d.created_at"+latestAct+"),'') AS act_date"+from+" ORDER BY j.sequence LIMIT "+strconv.Itoa(journalRows), args...)
	if err != nil {
		return nil, err
	}
	total := int64(len(lines))
	if len(lines) == journalRows {
		if total, err = core.Scalar[int64](c.Tx, "SELECT count(*)"+from, args...); err != nil {
			return nil, err
		}
	}
	issue := core.Issue{Series: core.SeriesJournal, Kind: "journal.events", Title: fmt.Sprintf("Журнал учёта событий и инцидентов DLP-системы за %d год", year),
		File: "Журнал учёта событий и инцидентов", Action: "report.exported", Target: "incident-journal.pdf", Details: core.M{"year": year, "rows": len(lines), "total": total}}
	return core.IssueDocument(c, issue, func(p core.Paper) ([]byte, error) {
		context := []string{p.Extract(), fmt.Sprintf("за %d год, %s", year, p.AsOf())}
		if period.Since != "" {
			context = append(context, "Регистрация с "+p.Moment(period.Since))
		}
		if period.Until != "" {
			context = append(context, "Регистрация по "+p.Moment(period.Until))
		}
		doc := pdfdoc.NewOfficial(pdfdoc.Official{Organization: p.Organization, Title: "ЖУРНАЛ", Subject: "учёта событий и инцидентов DLP-системы",
			Lines:  context,
			Footer: "Журнал учёта событий и инцидентов DLP-системы № " + p.Number, Landscape: true, Size: 12, TableSize: 9})
		// Begun with its first line; ended when its year is over.
		begun, ended := blankDate, blankDate
		if len(lines) > 0 {
			begun = p.Day(lines[0].RegisteredAt)
			if year < p.At.Year() && total == int64(len(lines)) {
				ended = p.Day(lines[len(lines)-1].RegisteredAt)
			}
		}
		keeper := ""
		if p.Specialist != "" {
			keeper = p.Specialist + ", специалист по информационной безопасности"
		}
		doc.Form([3]string{"", "Реквизит", "Значение"}, [][2]string{
			{"Начат", begun},
			{"Окончен", ended},
			{"Ответственный за ведение (ФИО, должность)", keeper},
			{"Индекс дела по номенклатуре", p.JournalIndex},
			{"Срок хранения", p.JournalRetention},
			{"Количество листов (пронумеровано, прошнуровано, скреплено печатью)", ""},
		})
		doc.Heading("Таблица регистрации")
		rows := make([][]string, 0, len(lines))
		for i := range lines {
			entry := &lines[i]
			code := codeLetter(entry.Status, entry.Code)
			act, notice := "", ""
			if entry.ActNumber != "" {
				act = "№ " + entry.ActNumber + "\nот " + p.Day(entry.ActDate)
			}
			if entry.NoticeDate != "" {
				notice = dayText(entry.NoticeDate)
			}
			if entry.NoticeNumber != "" {
				notice = strings.TrimSpace(notice + "\nисх. № " + entry.NoticeNumber)
			}
			if code == "Л" {
				if notice == "" {
					notice = "не направляется"
				}
				if act == "" {
					act = "не составляется"
				}
			}
			rows = append(rows, []string{strconv.Itoa(entry.Sequence), p.Moment(entry.RegisteredAt), entry.Number, entry.Channel + "\n«" + entry.Policy + "»",
				strings.TrimSpace(entry.Worker + "\n" + entry.Department), entry.Category, entry.Action, code, act, notice, ""})
		}
		doc.Table([]string{"№ п/п", "Дата и время регистрации", "Идентификатор события в DLP", "Канал и политика", "Работник, подразделение", "Категория информации",
			"Действие системы", "Код итога (Л, Н, И)", "Акт: № и дата", "Уведомление уполномоченного органа: дата, исх. №", "Подпись ответственного"},
			[]float64{9, 22.5, 26, 28, 25, 24, 28, 12, 30, 30, 28}, rows)
		doc.Text(core.Counted(len(rows)), "L", false)
		if int64(len(rows)) < total {
			doc.Text(fmt.Sprintf("В выписку вошли первые %d строк журнала из %d подходящих. Чтобы получить остальные, уточните период регистрации.", len(rows), total), "L", false)
		}
		doc.Heading("Коды итога рассмотрения")
		doc.Table([]string{"Код", "Значение", "Акт", "Уведомление уполномоченного органа"}, []float64{8, 46, 20, 36}, codeTable)
		doc.Note("В журнал вносится каждое срабатывание DLP-системы, по которому зарегистрирован инцидент, включая ложные. Код итога ставится после " +
			"рассмотрения в карточке инцидента; у нерассмотренных записей он не заполнен. Категория информации и действие системы приведены по записям " +
			"системы на момент регистрации; содержимое файлов, писем и сообщений в журнал не вносится.")
		p.Close(doc, [2]string{"Ответственный за ведение журнала", p.Specialist})
		return doc.Bytes()
	})
}
