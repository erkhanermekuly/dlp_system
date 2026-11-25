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
func sample() (*facts, *Document, Settings) {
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
	settings.Head, settings.Specialist = "Сериков А. Б.", "Ахметова Д. К."
	return f, document, settings
}

func TestTheActFollowsTheFormOfTheUniversity(t *testing.T) {
	f, document, settings := sample()
	now := time.Date(2026, 11, 24, 11, 52, 30, 0, zoneOf(settings))
	data, err := render(f, document, settings, now, []string{"ib.specialist@kaztbu.edu.kz"})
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
		"Форма ДЦРИТ-Ф-16", "КАЗАХСКИЙ УНИВЕРСИТЕТ ТЕХНОЛОГИИ И БИЗНЕСА", "АКТ № DLP-А-2026/000017 от «24» ноября 2026 г.", "рассмотрения события DLP-системы",
		"№ Сведения Значение",
		// The nineteen lines of the form, by their beginnings.
		"Номер события по журналу ДЦРИТ-Ж-12", "DLP-система: наименование, версия, сервер", "Дата и время события; дата и время обнаружения",
		"Сработавшее правило (политика) DLP-системы, уровень", "Канал передачи: корпоративная почта", "Работник: Ф.И.О., должность",
		"Получатель или место назначения", "Категория информации: персональные данные", "Объём: число файлов, записей", "Действие DLP-системы: заблокировано",
		"Выгрузка доказательств: имя файла", "Ознакомлен ли работник под подпись с актом работодателя ДЦРИТ-ПК-06", "Подтверждение руководителя подразделения",
		"Объяснение работника", "Заключение: ложное срабатывание", "Принятые меры: отзыв письма", "Номер инцидента по журналу ДЦРИТ-Ж-09",
		"Уведомления: ответственный за организацию обработки", "Предложения: обучение работника",
		// What the system knows.
		"Инцидент в DLP-системе: INC-2026-000042", "Событие (первое из 2):", "University DLP, версия " + core.Version, "Событие: 24.11.2026 11:52 (UTC+5)",
		"Обнаружение: 24.11.2026 11:52 (UTC+5)", "«ИИН при отправке через браузер: блокировка»", "Уровень: высокий", "Режим: блокировка",
		"Облачное хранилище (drive.google.com)", "Подразделение: Бухгалтерия", `Учётная запись: KAZTBU\aigerim.s`, "Рабочее место: BUH-PC-07 (10.20.30.47)",
		"Домен: drive.google.com", "SanDisk Ultra, серийный номер 4C530001230912", "Персональные данные: ИИН РК, Номер телефона РК",
		"Конфиденциальная: Конфиденциальные материалы", "Событий: 2", "Файлов: 1", "Найденных значений защищаемых данных: 38",
		"Заблокировано — 1; помещено в карантин — 1", "SHA-256: " + strings.Repeat("ab12", 4), "Специалист по ИБ: ib.specialist@kaztbu.edu.kz — 24.11.2026 11:52",
		// The appendices and the signatures of the form.
		"Приложения: выгрузка из DLP-системы на 1 л.; объяснение работника на ___ л.", "Специалист по ИБ", "Ахметова Д. К.", "Директор ЦИТ", "Сериков А. Б.",
		"Руководитель подразделения", "С актом ознакомлен(а), экземпляр получил(а):", "Работник",
		"Приложение 1", "ВЫГРУЗКА ИЗ DLP-СИСТЕМЫ", "Отправка файла через браузер", "убрано в карантин",
	} {
		if !strings.Contains(text, expected) {
			t.Errorf("the act lacks %q", expected)
		}
	}
	if t.Failed() {
		t.Logf("the text of the act:\n%s", read.Text)
	}
	// Never the folders of a file, the number of the window shown to the worker is not a secret but the path is.
	if strings.Contains(text, `C:\Users`) || strings.Contains(text, "Documents") {
		t.Error("the act names the folders of a file")
	}
}

// An incident the records say little about (an agent that was stopped: no rule, no file, nobody named) still gets the
// whole form, with what is unknown said so or left to be written by hand.
func TestAnIncidentWithoutEventsStillGetsTheWholeForm(t *testing.T) {
	f := &facts{incident: &core.Incident{Number: "INC-2026-000043", Title: "Служба агента остановлена без разрешения", Severity: "critical", Status: "false_positive",
		Resolution: "Плановое обслуживание компьютера", CreatedAt: "2026-11-24T07:00:00+00:00"}, policy: "Служба агента остановлена без разрешения", mode: "system",
		sets: map[string]string{}}
	settings := DefaultSettings()
	data, err := render(f, &Document{Row: Row{Number: "DLP-А-2026/000018", CreatedBy: "admin"}}, settings, time.Date(2026, 11, 25, 9, 0, 0, 0, zoneOf(settings)), nil)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(inspect.Inspect(data).Text), " ")
	for _, expected := range []string{"АКТ № DLP-А-2026/000018 от «25» ноября 2026 г.", "Иное: вмешательство в работу агента DLP-системы", "Не установлено по записям системы",
		"Системой не определена", "Только зарегистрировано", "Учётная запись: в событиях не указана", "По карточке инцидента INC-2026-000043: ложное срабатывание. Плановое обслуживание компьютера",
		"Предложения: обучение работника", "по запросу admin"} {
		if !strings.Contains(text, expected) {
			t.Errorf("the act lacks %q", expected)
		}
	}
}
