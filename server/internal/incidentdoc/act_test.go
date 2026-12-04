package incidentdoc

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"universitydlp/internal/core"
	"universitydlp/internal/inspect"
	"universitydlp/internal/pdfdoc"
)

// sample is an incident as the records hold it: a list of students with their numbers sent to a cloud through the
// browser and stopped, then written to a stick and taken into quarantine.
func sample() (*facts, *Document, Settings, *Entry) {
	details := func(value core.M) core.JSON { return core.ToJSON(value) }
	found := []core.M{{"id": "kz_iin", "count": 14}, {"id": "kz_phone", "count": 4}, {"id": "confidential_marker", "count": 1}}
	f := &facts{
		incident: &core.Incident{ID: "i-1", Number: "INC-2026-000042", Title: "ИИН при отправке через браузер", Severity: "high", Status: "new",
			CreatedAt: "2026-11-24T06:52:10.000000+00:00", Username: "aigerim.s"},
		policy: "ИИН при отправке через браузер: блокировка", mode: "block", channel: "web",
		endpoint: &core.Endpoint{Hostname: "BUH-PC-07", Department: "Бухгалтерия", IP: "10.20.30.47", Username: `KAZTBU\aigerim.s`},
		events: []core.Event{
			{ID: "5f0c1d6e-8a41-4b6f-9d52-3c7e21a4b901", EventType: "web.upload", OccurredAt: "2026-11-24T06:52:04.000000+00:00", Username: `KAZTBU\aigerim.s`,
				Outcome: "blocked", Details: details(core.M{"filename": `C:\Users\aigerim.s\Documents\Ведомость группы ИС-21.xlsx`, "domain": "drive.google.com",
					"classifications": found, "sha256": strings.Repeat("ab12", 16), "reference": "DLP-7F3A21C4"})},
			{ID: "e2", EventType: "file.removable_write", OccurredAt: "2026-11-24T06:58:40.000000+00:00", Username: `KAZTBU\aigerim.s`, Outcome: "blocked",
				Details: details(core.M{"filename": "Ведомость группы ИС-21.xlsx", "serial": "4C530001230912", "vendor": "SanDisk", "model": "Ultra",
					"classifications": found, "enforcement_status": "quarantined"})},
		},
		sets: map[string]string{},
	}
	document := &Document{Row: Row{Number: "DLP-А-2026/000017", CreatedBy: "system"}, IncidentNumber: f.incident.Number, IncidentTitle: f.incident.Title, Severity: "high"}
	settings := DefaultSettings()
	settings.Specialist = "Ахметова Д. К."
	entry := &Entry{IncidentID: "i-1", Year: 2026, Sequence: 42, RegisteredAt: f.incident.CreatedAt}
	return f, document, settings, entry
}

func TestTheActFollowsTheFormOfTheUniversity(t *testing.T) {
	f, document, settings, entry := sample()
	now := time.Date(2026, 11, 24, 11, 52, 30, 0, settings.Zone())
	data, err := render(f, document, settings, entry, now, []string{"ib.specialist@kaztbu.edu.kz"})
	if err != nil {
		t.Fatal(err)
	}
	if path := os.Getenv("DLP_ACT_SAMPLE"); path != "" {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Set in Times New Roman, or in Tinos where the computer has none; never in the font of the reports.
	family := map[string]string{"Times New Roman": "timesnewroman", "Tinos": "tinos"}[pdfdoc.SerifName()]
	if lower := bytes.ToLower(data); !bytes.HasPrefix(data, []byte("%PDF-")) || family == "" || !bytes.Contains(lower, []byte(family)) || bytes.Contains(lower, []byte("roboto")) {
		t.Fatalf("the act is not set in %q: %d bytes", pdfdoc.SerifName(), len(data))
	}
	read := inspect.Inspect(data)
	text := strings.Join(strings.Fields(read.Text), " ")
	for _, expected := range []string{
		// The head of the form.
		"КАЗАХСКИЙ УНИВЕРСИТЕТ ТЕХНОЛОГИИ И БИЗНЕСА ИМЕНИ К. КУЛАЖАНОВА", "АКТ № DLP-А-2026/000017", "о выявлении и рассмотрении события DLP-системы",
		"г. Астана", "«24» ноября 2026 г.",
		// Its parts, in its words.
		"1. Основание", "зарегистрированное в Журнале учёта событий и инцидентов DLP-системы под № 42 от 24.11.2026 г.",
		"Положение о применении DLP-системы, утверждённое приказом Ректора № _____ от «___» ____________ 20__ г.",
		"2. Состав комиссии", "Роль в комиссии ФИО Должность, подразделение", "Председатель (руководитель подразделения работника)",
		"Член комиссии (уполномоченное лицо подразделения по ИБ и ПД)", "Член комиссии (специалист по информационной безопасности)", "Ахметова Д. К.",
		"Член комиссии (представитель отдела кадров)", "Член комиссии (юрист, при необходимости)",
		"3. Сведения о событии", "Реквизит Значение", "Дата и время события", "Идентификатор события в DLP-системе", "Сработавшая политика",
		"Канал передачи (электронная почта, съёмный носитель, облачное хранилище, печать, веб-ресурс)",
		"Действие DLP-системы (зарегистрировано, заблокировано, помещено в карантин)", "Работник: ФИО, должность, подразделение", "Учётная запись и рабочая станция",
		"Получатель или направление передачи", "Категория информации по Перечню контролируемой информации",
		"Объём (количество файлов; количество субъектов персональных данных)",
		"4. Установленные обстоятельства", "5. Объяснение работника", "Объяснение работника получено «___» ____________ 20__ г. (Приложение 2).",
		"От предоставления объяснения работник отказался.", "6. Принятые и предлагаемые меры", "Мера Исполнитель Дата исполнения",
		"Вопрос о дисциплинарной ответственности рассматривается Ректором по представлению руководителя подразделения работника.",
		// What the system knows.
		"24.11.2026 11:52 (UTC+5)", "Инцидент INC-2026-000042", "Событие (первое из 2) 5f0c1d6e-8a41-4b6f-9d52-3c7e21a4b901",
		"«ИИН при отправке через браузер: блокировка»", "Уровень: высокий; режим: блокировка", "Облачное хранилище (drive.google.com)",
		"Подразделение: Бухгалтерия", `Учётная запись: KAZTBU\aigerim.s`, "Рабочая станция: BUH-PC-07 (10.20.30.47)", "Домен: drive.google.com",
		"SanDisk Ultra, серийный номер 4C530001230912", "Персональные данные: ИИН РК, Номер телефона РК", "Конфиденциальная: Конфиденциальные материалы",
		"Событий: 2", "Файлов: 1", "Найденных значений защищаемых данных: 38", "Заблокировано — 1; помещено в карантин — 1",
		// The appendices and the signatures.
		"Приложения: 1. Выгрузка из DLP-системы на 1 л. 2. Объяснение работника на ___ л.", "Председатель комиссии",
		"С актом ознакомлен(а), экземпляр получил(а):", "Работник", "Приложение 1", "ВЫГРУЗКА ИЗ DLP-СИСТЕМЫ", "Отправка файла через браузер", "убрано в карантин",
		"SHA-256: " + strings.Repeat("ab12", 4), "Акт направлен специалисту по ИБ электронной почтой: ib.specialist@kaztbu.edu.kz.",
	} {
		if !strings.Contains(text, expected) {
			t.Errorf("the act lacks %q", expected)
		}
	}
	// The form of before is gone.
	for _, gone := range []string{"ДЦРИТ", "Директор ЦИТ"} {
		if strings.Contains(text, gone) {
			t.Errorf("the act still says %q", gone)
		}
	}
	if t.Failed() {
		t.Logf("the text of the act:\n%s", read.Text)
	}
	// Never the folders of a file, the number of the window shown to the worker is not a secret but the path is.
	if strings.Contains(text, `C:\Users`) || strings.Contains(text, "Documents") {
		t.Error("the act names the folders of a file")
	}
	// A line of the journal says the same in a few words.
	entry.described(f)
	if entry.Channel != "Облачное хранилище (drive.google.com)" || entry.Category != "Персональные данные; конфиденциальная информация" ||
		entry.Action != "Заблокировано — 1; помещено в карантин — 1" || entry.Worker != `KAZTBU\aigerim.s` || entry.Department != "Бухгалтерия" {
		t.Errorf("the line of the journal: %+v", entry)
	}
}

// An incident the records say little about (an agent that was stopped: no rule, no file, nobody named) still gets the
// whole form, with what is unknown said so or left to be written by hand; the order of the Rector that the requisites
// name is written in.
func TestActReactionUsesConfirmedBulkOutcome(t *testing.T) {
	partial := core.Event{EventType: core.BulkExportEvent, Outcome: "blocked",
		Details: core.ToJSON(core.M{"channel": "usb", "files": 20, "taken_back": 19})}
	if got := result(&partial); got != "блокировка не удалась" {
		t.Errorf("partial bulk result: %q", got)
	}
	unverified := core.Event{EventType: core.BulkTakenEvent, Outcome: "unverified",
		Details: core.ToJSON(core.M{"enforcement_status": "quarantined"})}
	if got := result(&unverified); got != "блокировка не подтверждена" {
		t.Errorf("unverified quarantine result: %q", got)
	}
	f := facts{events: []core.Event{partial, unverified}}
	if got := f.reaction(); got != "Блокировка не удалась — 1; блокировка не подтверждена — 1" {
		t.Errorf("reaction for incomplete and unverified events: %q", got)
	}
}

func TestAnIncidentWithoutEventsStillGetsTheWholeForm(t *testing.T) {
	f := &facts{incident: &core.Incident{Number: "INC-2026-000043", Title: "Служба агента остановлена без разрешения", Severity: "critical", Status: "false_positive",
		Resolution: "Плановое обслуживание компьютера", CreatedAt: "2026-11-24T07:00:00+00:00"}, policy: "Служба агента остановлена без разрешения", mode: "system",
		sets: map[string]string{}}
	settings := DefaultSettings()
	settings.RegulationNumber, settings.RegulationDate = "214-ОД", "12.09.2026 г."
	entry := &Entry{Year: 2026, Sequence: 43, RegisteredAt: f.incident.CreatedAt}
	data, err := render(f, &Document{Row: Row{Number: "DLP-А-2026/000018", CreatedBy: "admin"}}, settings, entry, time.Date(2026, 11, 25, 9, 0, 0, 0, settings.Zone()), nil)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(inspect.Inspect(data).Text), " ")
	for _, expected := range []string{"АКТ № DLP-А-2026/000018", "«25» ноября 2026 г.", "под № 43 от 24.11.2026 г.", "приказом Ректора № 214-ОД от 12.09.2026 г.",
		"Иное: вмешательство в работу агента DLP-системы", "Не установлено по записям системы", "Системой не определена", "Зарегистрировано",
		"Учётная запись: в событиях не указана",
		"По карточке инцидента INC-2026-000043: ложное срабатывание, код итога рассмотрения по журналу — «Л». Плановое обслуживание компьютера",
		"6. Принятые и предлагаемые меры", "по запросу admin"} {
		if !strings.Contains(text, expected) {
			t.Errorf("the act lacks %q", expected)
		}
	}
}

// A line written for many incidents at once says what the rule alone tells; nothing of the events is read for it.
func TestALineIsSketchedFromTheRuleAlone(t *testing.T) {
	rule := core.ToJSON(core.M{"channel": "web", "mode": "block", "condition": "classifier", "value": "kz_iin"})
	line := Entry{}
	line.sketched("ИИН в браузере", "aigerim.s", "ИИН при отправке через браузер: блокировка", rule, "Бухгалтерия")
	if line.Channel != "Веб-ресурс" || line.Policy != "ИИН при отправке через браузер: блокировка" || line.Worker != "aigerim.s" ||
		line.Department != "Бухгалтерия" || line.Category != "Персональные данные" || line.Action != "Заблокировано" {
		t.Errorf("the line of a rule: %+v", line)
	}
	// An incident of the system itself has no rule.
	own := Entry{}
	own.sketched("Служба агента остановлена без разрешения", "", "", core.JSON("{}"), "Ректорат")
	if own.Channel != "Иное: вмешательство в работу агента DLP-системы" || own.Policy != "Служба агента остановлена без разрешения" ||
		own.Category != "Не определена" || own.Action != "Зарегистрировано" {
		t.Errorf("the line of an incident of the system: %+v", own)
	}
}

func TestTheCodeOfTheJournal(t *testing.T) {
	for _, known := range []struct{ status, code, letter string }{{"new", "", ""}, {"false_positive", "", "Л"}, {"false_positive", codeIncident, "Л"},
		{"confirmed", codeViolation, "Н"}, {"closed", codeIncident, "И"}, {"closed", "", ""}} {
		if got := codeLetter(known.status, known.code); got != known.letter {
			t.Errorf("an incident %q with the code %q is %q in the journal, not %q", known.status, known.code, got, known.letter)
		}
	}
	if dayText("2026-11-27") != "27.11.2026" || dayText("") != "" {
		t.Error("a day of a notification is not written as documents write it")
	}
}
