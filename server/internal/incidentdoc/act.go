package incidentdoc

import (
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"universitydlp/internal/core"
	"universitydlp/internal/pdfdoc"
)

// facts are what the records of the system say about an incident.
type facts struct {
	incident  *core.Incident
	policy    string
	mode      string
	channel   string
	endpoint  *core.Endpoint
	events    []core.Event
	devices   map[string]core.Device
	sets      map[string]string // reference documents and exports by id
	watched   string            // the order of special control in force, if any
	privilege bool
}

func gather(t *core.Tx, incidentID string) (*facts, error) {
	incident, err := core.Get[core.Incident](t, "SELECT * FROM incidents WHERE id=?", incidentID)
	if err != nil {
		return nil, err
	}
	if incident == nil {
		return nil, core.NotFound()
	}
	f := &facts{incident: incident, policy: incident.Title, mode: "system", sets: map[string]string{}}
	if incident.PolicyID != "" {
		policy, err := core.Get[core.Policy](t, "SELECT * FROM policies WHERE id=?", incident.PolicyID)
		if err != nil {
			return nil, err
		}
		if policy != nil {
			config := core.ParsePolicy(policy.Config)
			f.policy, f.mode, f.channel = policy.Name, config.Mode, config.Channel
		}
	}
	if f.endpoint, err = core.Get[core.Endpoint](t, "SELECT * FROM endpoints WHERE id=?", incident.EndpointID); err != nil {
		return nil, err
	}
	if f.events, err = core.Events().Find(t, core.EventQuery{Incident: incident.ID, Order: core.OldestFirst}); err != nil {
		return nil, err
	}
	if f.devices, err = core.EventDevices(t, f.events); err != nil {
		return nil, err
	}
	sets, err := core.Select[struct {
		ID   string `db:"id"`
		Name string `db:"name"`
	}](t, "SELECT id, name FROM content_sets")
	if err != nil {
		return nil, err
	}
	for _, set := range sets {
		f.sets[set.ID] = set.Name
	}
	for i := range f.events {
		details := f.events[i].Details.Map()
		if number, _ := details["special_control"].(string); number != "" {
			f.watched = number
		}
		if privileged, _ := details["privileged_account"].(bool); privileged {
			f.privilege = true
		}
	}
	return f, nil
}

var severityLabel = map[string]string{"low": "Низкий", "medium": "Средний", "high": "Высокий", "critical": "Критический"}

var modeLabel = map[string]string{
	"block":    "Блокировка: передача запрещается",
	"alert":    "Оповещение: передача регистрируется, служба ИБ оповещается",
	"audit":    "Аудит: передача только регистрируется",
	"approval": "Согласование: передача задерживается до решения специалиста ИБ",
	"system":   "Системное событие: попытка вмешательства в работу агента DLP",
}

var channelLabel = map[string]string{"usb": "съёмные носители", "file": "файлы на компьютере", "web": "веб-сайты, облака и мессенджеры в браузере",
	"email": "электронная почта", "print": "печать", "app": "программы и мессенджеры", "discovery": "данные в покое", "agent": "агент",
	"screen": "снимки экрана"}

var statusLabel = map[string]string{"new": "Новый", "assigned": "Назначен", "investigating": "Расследуется", "waiting": "Ожидает", "confirmed": "Подтверждён",
	"false_positive": "Ложное срабатывание", "closed": "Закрыт"}

var actionLabel = map[string]string{
	"usb.volume_connected": "Подключён съёмный носитель", "usb.device_connected": "Подключено USB-устройство", "usb.media_blocked": "Съёмный носитель заблокирован",
	"usb.access_requested": "Запрошен доступ к носителю", "file.created": "Файл создан", "file.modified": "Файл изменён", "file.deleted": "Файл удалён",
	"file.renamed": "Файл переименован или перемещён", "file.inspected": "Содержимое файла проверено", "file.removable_write": "Запись на съёмный носитель",
	"web.upload": "Отправка файла через браузер", "web.message": "Отправка письма или текста через браузер", "web.request_observed": "Веб-запрос",
	"email.message": "Отправка письма", "email.attachment": "Вложение письма", "email.delivery_observed": "Отправка почты",
	"app.launch_blocked": "Запуск программы заблокирован", "app.launched": "Запуск программы", "app.file_transfer": "Передача файла в программе",
	"print.document": "Печать документа", "command.executed": "Команда привилегированной учётной записи",
	"device.connected": "Подключено устройство", "discovery.finding": "Защищаемые данные в покое", "screen.capture": "Снимок экрана",
}

var outcomeLabel = map[string]string{"blocked": "заблокировано", "audit": "зарегистрировано", "unverified": "заблокировано агентом",
	"failed": "блокировка не удалась", "allowed": "разрешено", "approval_pending": "задержано до решения", "held": "задержано до решения"}

func zoneOf(settings Settings) *time.Location {
	return time.FixedZone(fmt.Sprintf("UTC%+d", settings.UTCOffset), settings.UTCOffset*3600)
}

// moment writes a stored moment in the time of the university: «24.11.2026 11:55».
func moment(value string, zone *time.Location) string {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999", "2006-01-02 15:04:05"} {
		if at, err := time.Parse(layout, value); err == nil {
			return at.In(zone).Format("02.01.2006 15:04")
		}
	}
	return value
}

func text(details core.M, keys ...string) string {
	for _, key := range keys {
		if value, ok := details[key].(string); ok && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// object names what was sent or touched: the name of the file (never its folders), the site, the medium, the program.
func object(event *core.Event) string {
	details := event.Details.Map()
	parts := []string{}
	if name := text(details, "filename", "file", "name", "path"); name != "" {
		parts = append(parts, "файл «"+core.Truncate(path.Base(strings.ReplaceAll(name, `\`, "/")), 120)+"»")
	}
	if subject := text(details, "subject"); subject != "" {
		parts = append(parts, "тема «"+core.Truncate(subject, 120)+"»")
	}
	if domain := text(details, "domain", "site"); domain != "" {
		parts = append(parts, "сайт "+core.Truncate(domain, 100))
	}
	if count, ok := details["recipients_count"].(float64); ok && count > 0 {
		parts = append(parts, "получателей: "+strconv.Itoa(int(count)))
	} else if list, ok := details["recipients"].([]any); ok && len(list) > 0 {
		parts = append(parts, "получателей: "+strconv.Itoa(len(list)))
	}
	if serial := text(details, "serial"); serial != "" {
		parts = append(parts, "носитель "+core.Truncate(serial, 60))
	}
	if program := text(details, "application_name", "program", "process"); program != "" {
		parts = append(parts, "программа "+core.Truncate(program, 60))
	}
	if printer := text(details, "printer"); printer != "" {
		parts = append(parts, "принтер "+core.Truncate(printer, 60))
	}
	if len(parts) == 0 {
		return "—"
	}
	return strings.Join(parts, "; ")
}

// found names the kinds of protected data the checks found, with their counts; never the values.
func (f *facts) found(event *core.Event) string {
	details := event.Details.Map()
	list, _ := details["classifications"].([]any)
	names := []string{}
	for _, entry := range list {
		item, _ := entry.(core.M)
		id, _ := item["id"].(string)
		count := 0
		if number, ok := item["count"].(float64); ok {
			count = int(number)
		}
		if id == "" || count <= 0 {
			continue
		}
		switch {
		case strings.HasPrefix(id, core.FingerprintPrefix):
			names = append(names, fmt.Sprintf("фрагмент документа «%s» (%d %%)", f.sets[strings.TrimPrefix(id, core.FingerprintPrefix)], count))
		case strings.HasPrefix(id, core.EDMPrefix):
			names = append(names, fmt.Sprintf("строки выгрузки «%s»: %d", f.sets[strings.TrimPrefix(id, core.EDMPrefix)], count))
		default:
			name := id
			for _, known := range core.Catalog {
				if known.ID == id {
					name = known.Name
				}
			}
			names = append(names, fmt.Sprintf("%s: %d", name, count))
		}
	}
	if len(names) == 0 {
		return "—"
	}
	return strings.Join(names, "; ")
}

func result(event *core.Event) string {
	details := event.Details.Map()
	if text(details, "enforcement_status") == "quarantined" {
		return "убрано в карантин"
	}
	if event.EventType == "screen.capture" && event.Outcome == "blocked" {
		return "снимок удалён"
	}
	if label, known := outcomeLabel[event.Outcome]; known {
		return label
	}
	return event.Outcome
}

func (f *facts) account() string {
	if f.endpoint != nil && f.endpoint.Username != "" && core.AccountName(f.endpoint.Username) == f.incident.Username {
		return f.endpoint.Username
	}
	for i := range f.events {
		if f.events[i].Username != "" {
			return f.events[i].Username
		}
	}
	if f.incident.Username != "" {
		return f.incident.Username
	}
	return "не указана в событиях"
}

func plural(n int, one, few, many string) string {
	switch {
	case n%10 == 1 && n%100 != 11:
		return one
	case n%10 >= 2 && n%10 <= 4 && (n%100 < 10 || n%100 >= 20):
		return few
	}
	return many
}

// render writes the act.
func render(f *facts, document *Document, settings Settings, now time.Time, mailed bool) ([]byte, error) {
	zone := zoneOf(settings)
	offset := fmt.Sprintf("UTC%+d", settings.UTCOffset)
	incident := f.incident
	doc := pdfdoc.NewOfficial(pdfdoc.Official{Organization: settings.Organization, Unit: settings.Unit, Title: "АКТ", Number: document.Number,
		Subject: "о выявлении инцидента информационной безопасности", SubjectKK: "Ақпараттық қауіпсіздік инцидентін анықтау туралы акт",
		Date: now.Format("02.01.2006"), City: settings.City, Footer: "Акт № " + document.Number + " · инцидент " + incident.Number + " · University DLP"})
	detected := moment(incident.CreatedAt, zone)
	doc.Paragraph(fmt.Sprintf("%s (%s) системой предотвращения утечек данных University DLP (организация: %s) зарегистрирован "+
		"инцидент информационной безопасности. Акт составлен автоматически на основании записей системы и передан на рассмотрение "+
		"подразделения: %s.", detected, offset, settings.Organization, settings.Unit))

	doc.Heading("1. Сведения об инциденте")
	mode := modeLabel[f.mode]
	if mode == "" {
		mode = f.mode
	}
	channel := channelLabel[f.channel]
	if channel == "" {
		channel = "—"
	}
	doc.Fields([][2]string{
		{"Номер инцидента", incident.Number},
		{"Регистрационный номер акта", document.Number},
		{"Дата и время выявления", detected + " (" + offset + ")"},
		{"Правило (политика)", f.policy},
		{"Режим правила", mode},
		{"Канал передачи", channel},
		{"Критичность", severityLabel[incident.Severity]},
		{"Состояние на момент акта", statusLabel[incident.Status]},
	})

	doc.Heading("2. Сведения о работнике и рабочем месте")
	marks := []string{}
	if f.privilege {
		marks = append(marks, "учётная запись входит в перечень привилегированных")
	}
	if f.watched != "" {
		marks = append(marks, "работник находится под особым контролем (постановка "+f.watched+")")
	}
	if len(marks) == 0 {
		marks = append(marks, "нет")
	}
	hostname, department, address := "—", "—", "—"
	if f.endpoint != nil {
		hostname, department, address = f.endpoint.Hostname, f.endpoint.Department, f.endpoint.IP
	}
	doc.Fields([][2]string{{"Учётная запись", f.account()}, {"Подразделение", department}, {"Компьютер", hostname}, {"IP-адрес", address},
		{"Особые отметки", strings.Join(marks, "; ")}})

	doc.Heading("3. Обстоятельства")
	total := len(f.events)
	doc.Paragraph(fmt.Sprintf("К инциденту относится %d %s. Последовательность действий по записям системы:", total, plural(total, "событие", "события", "событий")))
	rows := [][]string{}
	references := []string{}
	outcomes := map[string]int{}
	for i := range f.events {
		event := &f.events[i]
		label := actionLabel[event.EventType]
		if label == "" {
			label = event.EventType
		}
		outcomes[result(event)]++
		if reference := text(event.Details.Map(), "reference"); reference != "" {
			references = append(references, reference)
		}
		if len(rows) < 30 {
			rows = append(rows, []string{strconv.Itoa(i + 1), moment(event.OccurredAt, zone), label, object(event), f.found(event), result(event)})
		}
	}
	doc.Table([]string{"№", "Дата и время", "Действие", "Объект", "Найдено", "Результат"}, []float64{0.35, 1.05, 1.9, 2.3, 1.8, 1.5}, rows)
	if total > len(rows) {
		doc.Note(fmt.Sprintf("Показаны первые %d событий из %d; остальные — в карточке инцидента %s в консоли.", len(rows), total, incident.Number))
	}
	doc.Note("Содержимое файлов, писем и сообщений в акте не приводится; найденные значения персональных и иных защищаемых данных не раскрываются — " +
		"указаны только их категории и количество. Время указано по " + offset + ".")

	doc.Heading("4. Меры, принятые системой")
	measures := []string{}
	keys := make([]string, 0, len(outcomes))
	for key := range outcomes {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		measures = append(measures, fmt.Sprintf("Действие %s: %d %s.", key, outcomes[key], plural(outcomes[key], "событие", "события", "событий")))
	}
	if len(references) > 0 {
		measures = append(measures, "Работнику показано окно о запрете; номера: "+strings.Join(references, ", ")+".")
	}
	measures = append(measures, "Сведения сохранены в журнале событий системы; события инцидента не удаляются по сроку хранения, пока инцидент не закрыт.")
	if mailed {
		measures = append(measures, "Настоящий акт направлен специалисту по информационной безопасности электронной почтой.")
	} else {
		measures = append(measures, "Инцидент и настоящий акт доступны специалисту по информационной безопасности в консоли системы.")
	}
	doc.Numbered(measures)

	doc.Heading("5. Порядок дальнейших действий")
	doc.Numbered([]string{
		"В течение одного рабочего дня рассмотреть инцидент " + incident.Number + " в консоли University DLP (раздел «Инциденты») и установить, " +
			"является ли срабатывание нарушением или ложным срабатыванием.",
		"При подтверждении нарушения уведомить руководителя подразделения работника, получить от работника письменное объяснение, " +
			"сохранить доказательства в карточке инцидента.",
		"Если затронуты персональные данные, подготовить в карточке инцидента «Сведения для уполномоченного органа» и решить вопрос " +
			"об уведомлении в порядке, установленном законодательством Республики Казахстан о персональных данных и их защите.",
		"Внести итог проверки в карточку инцидента и в заключение настоящего акта. Меры ответственности применяются только по итогам " +
			"проверки, в соответствии с трудовым законодательством и внутренними документами университета.",
	})
	doc.Note("Срабатывание правила само по себе не подтверждает утечку и не является основанием для мер ответственности без проверки.")

	doc.Heading("6. Правовые основания")
	doc.Paragraph("Закон Республики Казахстан от 21 мая 2013 года № 94-V «О персональных данных и их защите»; Закон Республики Казахстан " +
		"от 24 ноября 2015 года № 418-V «Об информатизации»; внутренние документы университета по защите информации, " +
		"персональных данных и служебной тайны.")

	doc.Heading("7. Заключение по итогам проверки")
	doc.Paragraph("[   ] нарушение подтверждено        [   ] ложное срабатывание        [   ] требуется дополнительная проверка")
	doc.Blank("Выводы и принятые меры:", 4)

	doc.Heading("Подписи")
	worker := f.account()
	if worker == "не указана в событиях" {
		worker = ""
	}
	doc.Signatures([][2]string{
		{"Специалист по информационной безопасности", ""},
		{"Руководитель подразделения информационной безопасности", settings.Head},
		{"Руководитель структурного подразделения работника", ""},
		{"С актом ознакомлен(а) работник", worker},
	})
	how := "при регистрации инцидента"
	if document.CreatedBy != "system" {
		how = "по запросу " + document.CreatedBy
	}
	doc.Note(fmt.Sprintf("Акт сформирован автоматически системой University DLP %s в %s (%s) %s. Подлинность электронного экземпляра "+
		"проверяется по контрольной сумме SHA-256 в журнале актов системы (раздел «Акты об инцидентах», кнопка «Проверить подлинность»).",
		now.Format("02.01.2006"), now.Format("15:04"), offset, how))
	return doc.Bytes()
}

// letter is the covering letter of an act.
func letter(document *Document, settings Settings) (string, []string) {
	severity := severityLabel[document.Severity]
	subject := fmt.Sprintf("[DLP] Акт № %s — инцидент %s: %s (%s)", document.Number, document.IncidentNumber, document.IncidentTitle, strings.ToLower(severity))
	lines := []string{
		"Уважаемый специалист по информационной безопасности!",
		"",
		"Система University DLP зарегистрировала инцидент информационной безопасности и составила акт о его выявлении.",
		"",
		"Акт: № " + document.Number,
		"Инцидент: " + document.IncidentNumber + " — " + document.IncidentTitle,
		"Критичность: " + severity,
		"Компьютер: " + document.Hostname,
		"Подразделение: " + document.Department,
		"",
		"Акт приложен к письму (PDF). Рассмотрите инцидент в течение одного рабочего дня, заполните заключение и подпишите акт.",
		"Срабатывание правила требует проверки и не подтверждает утечку.",
		"",
		"Контрольная сумма акта (SHA-256): " + document.SHA256,
		"По ней подлинность проверяется в консоли: раздел «Акты об инцидентах», кнопка «Проверить подлинность».",
		"",
		settings.Unit + ", " + settings.Organization,
		"Письмо сформировано автоматически.",
	}
	return subject, lines
}
