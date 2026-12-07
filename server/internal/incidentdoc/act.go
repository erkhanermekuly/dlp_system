package incidentdoc

import (
	"fmt"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"universitydlp/internal/core"
	"universitydlp/internal/pdfdoc"
)

// The act follows the form of the university of 27.11.2026 («Акт о выявлении и рассмотрении события DLP-системы»,
// in place of the form ДЦРИТ-Ф-16 used before): the ground — the line of the journal of events and incidents and the
// regulation, the commission, the table «Сведения о событии», the circumstances, the explanation of the worker, the
// measures, the appendices and the signatures. The system writes into it what its records show; what only people know
// (who sits in the commission, what they established, what the worker explained, the measures) is left empty to be
// written by hand.
const (
	actSubject = "о выявлении и рассмотрении события DLP-системы"
	// The sizes of the text and of the tables of the act, points.
	textSize  = 12
	tableSize = 11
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
	evidence  []proof           // files the officers attached to the incident
	privilege bool
}

// proof is a file of evidence: its name and its checksum, never its content.
type proof struct {
	Filename string `db:"filename"`
	SHA256   string `db:"sha256"`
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
	if f.evidence, err = core.Select[proof](t, "SELECT filename, sha256 FROM evidence WHERE incident_id=? ORDER BY created_at", incident.ID); err != nil {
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
		if privileged, _ := f.events[i].Details.Map()["privileged_account"].(bool); privileged {
			f.privilege = true
		}
	}
	return f, nil
}

// The words of the act for a kind of event and for its result. The appendix of the act says what the system did in
// its own words («блокировка не подтверждена»); levels and states are worded as everywhere (core.SeverityTitle).
var actionLabel = map[string]string{
	"usb.volume_connected": "Подключён съёмный носитель", "usb.device_connected": "Подключено USB-устройство", "usb.media_blocked": "Съёмный носитель заблокирован",
	"usb.access_requested": "Запрошен доступ к носителю", "file.created": "Файл создан", "file.modified": "Файл изменён", "file.deleted": "Файл удалён",
	"file.renamed": "Файл переименован или перемещён", "file.inspected": "Содержимое файла проверено", "file.removable_write": "Запись на съёмный носитель",
	"web.upload": "Отправка файла через браузер", "web.message": "Отправка письма или текста через браузер", "web.request_observed": "Веб-запрос",
	"email.message": "Отправка письма", "email.attachment": "Вложение письма", "email.delivery_observed": "Отправка почты",
	"app.launch_blocked": "Запуск программы заблокирован", "app.launched": "Запуск программы", "app.file_transfer": "Передача файла в программе",
	"print.document": "Печать документа", "command.executed": "Команда привилегированной учётной записи",
	"device.connected": "Подключено устройство", "discovery.finding": "Защищаемые данные в покое", "screen.capture": "Снимок экрана", core.ClipboardCopyEvent: "Копирование в буфер обмена",
	core.DownloadEvent: "Проверка скачанного файла",
}

var outcomeLabel = map[string]string{"blocked": "заблокировано", "audit": "зарегистрировано", "unverified": "блокировка не подтверждена",
	"failed": "блокировка не удалась", "allowed": "разрешено", "approval_pending": "задержано до решения", "held": "задержано до решения"}

var modeLabel = map[string]string{"block": "блокировка", "alert": "оповещение", "audit": "аудит (регистрация)", "approval": "согласование",
	"system": "защита агента DLP-системы"}

func text(details core.M, keys ...string) string {
	for _, key := range keys {
		if value, ok := details[key].(string); ok && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// fileName is the name of the file of an event, without its folders; "" when the event is not about a file.
func fileName(details core.M) string {
	name := text(details, "filename", "file", "name", "path")
	if name == "" {
		return ""
	}
	return core.Truncate(path.Base(strings.ReplaceAll(name, `\`, "/")), 120)
}

// object names what was sent or touched: the name of the file (never its folders), the site, the medium, the program.
func object(event *core.Event) string {
	details := event.Details.Map()
	parts := []string{}
	if name := fileName(details); name != "" {
		parts = append(parts, "файл «"+name+"»")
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

// finding is a kind of protected data the checks found in an event, with its count; never the values.
type finding struct {
	id    string
	name  string
	count int
}

func (f *facts) findings(event *core.Event) []finding {
	list, _ := event.Details.Map()["classifications"].([]any)
	out := []finding{}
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
			out = append(out, finding{id, fmt.Sprintf("фрагмент документа «%s»", f.sets[strings.TrimPrefix(id, core.FingerprintPrefix)]), count})
		case strings.HasPrefix(id, core.EDMPrefix):
			out = append(out, finding{id, fmt.Sprintf("строки выгрузки «%s»", f.sets[strings.TrimPrefix(id, core.EDMPrefix)]), count})
		default:
			name := id
			for _, known := range core.Catalog {
				if known.ID == id {
					name = known.Name
				}
			}
			out = append(out, finding{id, name, count})
		}
	}
	return out
}

// found names the kinds of protected data of an event with their counts, for the export of events.
func (f *facts) found(event *core.Event) string {
	names := []string{}
	for _, item := range f.findings(event) {
		if strings.HasPrefix(item.id, core.FingerprintPrefix) {
			names = append(names, fmt.Sprintf("%s (%d %%)", item.name, item.count))
		} else {
			names = append(names, fmt.Sprintf("%s: %d", item.name, item.count))
		}
	}
	if len(names) == 0 {
		return "—"
	}
	return strings.Join(names, "; ")
}

func result(event *core.Event) string {
	outcome := core.EventOutcome(event)
	if outcome == "blocked" {
		switch {
		case text(event.Details.Map(), "enforcement_status") == "quarantined":
			return "убрано в карантин"
		case event.EventType == "screen.capture":
			return "снимок удалён"
		}
	}
	if label, known := outcomeLabel[outcome]; known {
		return label
	}
	return outcome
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
	return f.incident.Username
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

// listed joins the first items of a list and says how many more there are.
func listed(items []string, most int) string {
	if len(items) <= most {
		return strings.Join(items, ", ")
	}
	return strings.Join(items[:most], ", ") + fmt.Sprintf(" и ещё %d", len(items)-most)
}

// unique keeps the first of every value, in order.
func unique(items []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, item := range items {
		if item != "" && !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}

// serverName is how the server of the system is known: the address of the console, else the name of the computer.
func serverName() string {
	if address := strings.TrimSpace(os.Getenv("DLP_PUBLIC_URL")); address != "" {
		if parsed, err := url.Parse(address); err == nil && parsed.Host != "" {
			return parsed.Host
		}
	}
	if name, err := os.Hostname(); err == nil && name != "" {
		return name
	}
	return "—"
}

// siteKind is the category of a site among those the system knows («cloud», «messengers», «webmail»…), or "".
func siteKind(domain string) string {
	domain = strings.ToLower(strings.TrimSpace(domain))
	for _, category := range core.SiteCategories {
		for _, known := range category.Domains {
			if domain == known || strings.HasSuffix(domain, "."+known) {
				return category.Key
			}
		}
	}
	return ""
}

// transfer is the channel in the words of the form, with what the events add to it.
func (f *facts) transfer() string {
	domains, programs, removable := []string{}, []string{}, false
	for i := range f.events {
		details := f.events[i].Details.Map()
		domains = append(domains, strings.ToLower(text(details, "domain", "site")))
		programs = append(programs, text(details, "application_name", "program"))
		if f.events[i].EventType == "file.removable_write" || strings.HasPrefix(f.events[i].EventType, "usb.") {
			removable = true
		}
	}
	domains, programs = unique(domains), unique(programs)
	switch f.channel {
	case "usb":
		return "Съёмный носитель"
	case "file":
		if removable {
			return "Съёмный носитель"
		}
		return "Иное: файлы на рабочем месте"
	case "email":
		return "Электронная почта"
	case "print":
		return "Печать"
	case "web":
		kind, site := "Веб-ресурс", ""
		if len(domains) > 0 {
			site = " (" + listed(domains, 3) + ")"
			switch siteKind(domains[0]) {
			case "cloud":
				kind = "Облачное хранилище"
			case "messengers":
				kind = "Мессенджер"
			case "webmail":
				kind = "Веб-ресурс: веб-почта"
			case "ai":
				kind = "Веб-ресурс: ИИ-сервис"
			case "filesharing":
				kind = "Веб-ресурс: файлообменник"
			}
		}
		return kind + site
	case "app":
		if len(programs) > 0 {
			return "Мессенджер или программа (" + listed(programs, 3) + ")"
		}
		return "Мессенджер или программа"
	case "screen":
		return "Иное: снимок экрана"
	case "discovery":
		return "Иное: хранение на рабочем месте (данные в покое)"
	}
	if removable {
		return "Съёмный носитель"
	}
	return "Иное: вмешательство в работу агента DLP-системы"
}

// destination is where the data were going — addresses, sites, media, printers, programs.
func (f *facts) destination() string {
	addresses, sites, media, printers, programs := []string{}, []string{}, []string{}, []string{}, []string{}
	for i := range f.events {
		details := f.events[i].Details.Map()
		if list, ok := details["recipients"].([]any); ok {
			for _, entry := range list {
				if address, ok := entry.(string); ok {
					addresses = append(addresses, core.Truncate(strings.TrimSpace(address), 100))
				}
			}
		}
		sites = append(sites, core.Truncate(strings.ToLower(text(details, "domain", "site")), 100))
		if serial := text(details, "serial"); serial != "" {
			medium := strings.TrimSpace(text(details, "vendor") + " " + text(details, "model"))
			if medium != "" {
				medium += ", "
			}
			media = append(media, core.Truncate(medium+"серийный номер "+serial, 120))
		}
		printers = append(printers, core.Truncate(text(details, "printer"), 80))
		programs = append(programs, core.Truncate(text(details, "application_name", "program"), 80))
	}
	lines := []string{}
	for _, part := range []struct {
		label string
		items []string
	}{{"Адреса: ", addresses}, {"Домен: ", sites}, {"Съёмный носитель: ", media}, {"Принтер: ", printers}, {"Программа: ", programs}} {
		if items := unique(part.items); len(items) > 0 {
			lines = append(lines, part.label+listed(items, 5))
		}
	}
	if len(lines) == 0 {
		return "Не установлено по записям системы"
	}
	return strings.Join(lines, "\n")
}

// confidential are the detectors whose findings are confidential information rather than personal data.
var confidential = map[string]bool{"confidential_marker": true, "credentials": true, core.EDSKeyClassifier: true}

// kinds is the category of the information in a few words, for a line of the journal.
func (f *facts) kinds() string {
	personal, secret := false, false
	for i := range f.events {
		for _, item := range f.findings(&f.events[i]) {
			switch {
			case core.PersonalData[item.id] || strings.HasPrefix(item.id, core.EDMPrefix):
				personal = true
			case confidential[item.id] || strings.HasPrefix(item.id, core.FingerprintPrefix):
				secret = true
			}
		}
	}
	switch {
	case personal && secret:
		return "Персональные данные; конфиденциальная информация"
	case personal:
		return "Персональные данные"
	case secret:
		return "Конфиденциальная информация"
	}
	return "Не определена"
}

// category is the categories of information by what the checks found.
func (f *facts) category() string {
	personal, secret, other := []string{}, []string{}, []string{}
	for i := range f.events {
		for _, item := range f.findings(&f.events[i]) {
			switch {
			case core.PersonalData[item.id] || strings.HasPrefix(item.id, core.EDMPrefix):
				personal = append(personal, item.name)
			case confidential[item.id] || strings.HasPrefix(item.id, core.FingerprintPrefix):
				secret = append(secret, item.name)
			default:
				other = append(other, item.name)
			}
		}
	}
	lines := []string{}
	if items := unique(personal); len(items) > 0 {
		lines = append(lines, "Персональные данные: "+listed(items, 6))
	}
	if items := unique(secret); len(items) > 0 {
		lines = append(lines, "Конфиденциальная: "+listed(items, 6))
	}
	if items := unique(other); len(items) > 0 {
		lines = append(lines, "Иные признаки: "+listed(items, 6))
	}
	if len(lines) == 0 {
		return "Системой не определена: защищаемые данные в содержимом не найдены либо содержимое не проверялось"
	}
	return strings.Join(lines, "\n")
}

// volume is how much was found. How many people the data are about is not known to the system.
func (f *facts) volume() string {
	files, values := []string{}, 0
	for i := range f.events {
		files = append(files, fileName(f.events[i].Details.Map()))
		for _, item := range f.findings(&f.events[i]) {
			// The count of a fragment of a reference document is a share in per cent, not a number of values.
			if !strings.HasPrefix(item.id, core.FingerprintPrefix) {
				values += item.count
			}
		}
	}
	return fmt.Sprintf("Событий: %d\nФайлов: %d\nНайденных значений защищаемых данных: %d\nСубъектов персональных данных: __________",
		len(f.events), len(unique(files)), values)
}

// reaction is what the system did, in the words of the form: registered, blocked, put into quarantine.
func (f *facts) reaction() string {
	order := []string{}
	counts := map[string]int{}
	for i := range f.events {
		event := &f.events[i]
		done := "зарегистрировано"
		switch core.EventOutcome(event) {
		case "blocked":
			done = "заблокировано"
			if text(event.Details.Map(), "enforcement_status") == "quarantined" {
				done = "помещено в карантин"
			}
		case "unverified":
			done = "блокировка не подтверждена"
		case "approval_pending", "held":
			done = "задержано до решения специалиста по ИБ"
		case "failed":
			done = "блокировка не удалась"
		}
		if counts[done] == 0 {
			order = append(order, done)
		}
		counts[done]++
	}
	if len(order) == 0 {
		return "Зарегистрировано"
	}
	parts := []string{}
	for _, done := range order {
		if len(f.events) > 1 {
			done += fmt.Sprintf(" — %d", counts[done])
		}
		parts = append(parts, done)
	}
	return capital(strings.Join(parts, "; "))
}

// capital starts a text with a capital letter.
func capital(text string) string {
	letters := []rune(text)
	if len(letters) == 0 {
		return text
	}
	return strings.ToUpper(string(letters[:1])) + string(letters[1:])
}

// proofs are the files of evidence with their checksums and where they are kept, for the appendix of the act.
func (f *facts) proofs() string {
	lines := []string{}
	for i, file := range f.evidence {
		if i == 5 {
			lines = append(lines, fmt.Sprintf("и ещё %d", len(f.evidence)-i))
			break
		}
		lines = append(lines, "«"+core.Truncate(file.Filename, 120)+"», SHA-256: "+file.SHA256)
	}
	if len(lines) > 0 {
		return strings.Join(lines, "\n") + "\nМесто хранения: хранилище доказательств сервера DLP-системы, карточка инцидента " + f.incident.Number
	}
	seen := map[string]bool{}
	for i := range f.events {
		details := f.events[i].Details.Map()
		sum, name := text(details, "sha256"), fileName(details)
		if sum == "" || seen[sum] || len(lines) == 3 {
			continue
		}
		seen[sum] = true
		lines = append(lines, "«"+name+"», SHA-256: "+sum)
	}
	if len(lines) > 0 {
		return strings.Join(lines, "\n") + "\nФайл в DLP-систему не выгружался; запись события хранится в журнале DLP-системы"
	}
	return "Файлы не выгружались. Записи событий хранятся в журнале DLP-системы (приложение 1)"
}

// rows are the lines of the table «Сведения о событии» of the form.
func (f *facts) rows(zone *time.Location, offset string) [][2]string {
	incident := f.incident
	happened := core.OfficialMoment(incident.CreatedAt, zone)
	known := "Инцидент " + incident.Number
	if len(f.events) > 0 {
		happened = core.OfficialMoment(f.events[0].OccurredAt, zone)
	}
	if len(f.events) == 1 {
		known += "\nСобытие " + f.events[0].ID
	} else if len(f.events) > 1 {
		known += fmt.Sprintf("\nСобытие (первое из %d) %s", len(f.events), f.events[0].ID)
	}
	mode := modeLabel[f.mode]
	if mode == "" {
		mode = f.mode
	}
	hostname, department, address := "__________", "__________", ""
	if f.endpoint != nil {
		hostname, department = f.endpoint.Hostname, f.endpoint.Department
		if f.endpoint.IP != "" {
			address = " (" + f.endpoint.IP + ")"
		}
	}
	account := f.account()
	if account == "" {
		account = "в событиях не указана"
	} else if f.privilege {
		account += " (привилегированная)"
	}
	return [][2]string{
		{"Дата и время события", happened + " (" + offset + ")\nОбнаружено: " + core.OfficialMoment(incident.CreatedAt, zone)},
		{"Идентификатор события в DLP-системе", known},
		{"Сработавшая политика", "«" + f.policy + "»\nУровень: " + strings.ToLower(core.SeverityTitle(incident.Severity)) + "; режим: " + mode},
		{"Канал передачи (электронная почта, съёмный носитель, облачное хранилище, печать, веб-ресурс)", f.transfer()},
		{"Действие DLP-системы (зарегистрировано, заблокировано, помещено в карантин)", f.reaction()},
		{"Работник: ФИО, должность, подразделение", "ФИО: ____________\nДолжность: ____________\nПодразделение: " + department},
		{"Учётная запись и рабочая станция", "Учётная запись: " + account + "\nРабочая станция: " + hostname + address},
		{"Получатель или направление передачи", f.destination()},
		{"Категория информации по Перечню контролируемой информации", f.category()},
		{"Объём (количество файлов; количество субъектов персональных данных)", f.volume()},
	}
}

// commission are the lines of the table «Состав комиссии»: who sits in it is written by hand, but for the specialist
// whose name the requisites give.
func commission(settings Settings) [][]string {
	return [][]string{
		{"Председатель (руководитель подразделения работника)", "", ""},
		{"Член комиссии (уполномоченное лицо подразделения по ИБ и ПД)", "", ""},
		{"Член комиссии (специалист по информационной безопасности)", settings.Specialist, ""},
		{"Член комиссии (представитель отдела кадров)", "", ""},
		{"Член комиссии (юрист, при необходимости)", "", ""},
	}
}

// The events of an incident the export of the appendix lists; the rest are in the card of the incident.
const exportRows = 30

// write sets the act with the number of sheets of its first appendix written in (0: left to be written by hand) and
// tells how many pages that appendix took.
func write(f *facts, document *Document, settings Settings, entry *Entry, now time.Time, notified []string, sheets int) ([]byte, int, error) {
	zone := settings.Zone()
	offset := settings.ZoneName()
	incident := f.incident
	doc := pdfdoc.NewOfficial(pdfdoc.Official{Organization: settings.Organization, Title: "АКТ № " + document.Number, Subject: actSubject,
		Footer: "Акт № " + document.Number, Size: textSize, TableSize: tableSize})
	doc.Sides(settings.City, core.OfficialDate(now))

	doc.Heading("1. Основание")
	order, ordered := "_____", blankDate
	if settings.RegulationNumber != "" {
		order = settings.RegulationNumber
	}
	if settings.RegulationDate != "" {
		ordered = settings.RegulationDate
	}
	doc.Text(fmt.Sprintf("Срабатывание политики DLP-системы, зарегистрированное в Журнале учёта событий и инцидентов DLP-системы под № %d от %s г.; "+
		"Положение о применении DLP-системы, утверждённое приказом Ректора № %s от %s", entry.Sequence, core.OfficialDay(entry.RegisteredAt, zone), order, ordered), "J", false)

	doc.Heading("2. Состав комиссии")
	doc.Table([]string{"Роль в комиссии", "ФИО", "Должность, подразделение"}, []float64{44, 24, 32}, commission(settings))

	doc.Heading("3. Сведения о событии")
	doc.Form([3]string{"", "Реквизит", "Значение"}, f.rows(zone, offset))

	doc.Heading("4. Установленные обстоятельства")
	if incident.Status == "false_positive" || incident.Status == "confirmed" || incident.Status == "closed" {
		conclusion := "По карточке инцидента " + incident.Number + ": " + strings.ToLower(core.IncidentStatusTitle(incident.Status))
		if code := codeLetter(incident.Status, entry.Code); code != "" {
			conclusion += ", код итога рассмотрения по журналу — «" + code + "»"
		}
		if resolution := strings.TrimSpace(incident.Resolution); resolution != "" {
			conclusion += ". " + core.Truncate(resolution, 600)
		}
		doc.Text(conclusion, "J", false)
	}
	doc.Blanks(3)

	// The form numbers this part with the fourth and goes on with the sixth: its heading is given here.
	doc.Heading("5. Объяснение работника")
	doc.Check("Объяснение работника получено «___» ____________ 20__ г. (Приложение 2).")
	doc.Check("От предоставления объяснения работник отказался.")

	doc.Heading("6. Принятые и предлагаемые меры")
	doc.Table([]string{"Мера", "Исполнитель", "Дата исполнения"}, []float64{50, 28, 22}, [][]string{{"\n"}, {"\n"}, {"\n"}})
	doc.Text("Вопрос о дисциплинарной ответственности рассматривается Ректором по представлению руководителя подразделения работника.", "J", false)
	doc.Space(0.5)

	attached := "___"
	if sheets > 0 {
		attached = strconv.Itoa(sheets)
	}
	doc.Text("Приложения: 1. Выгрузка из DLP-системы на "+attached+" л. 2. Объяснение работника на ___ л.", "L", false)
	doc.Space(0.5)
	doc.Sign("Председатель комиссии", "")
	doc.Sign("Член комиссии (уполномоченное лицо подразделения по ИБ и ПД)", "")
	doc.Sign("Член комиссии (специалист по информационной безопасности)", settings.Specialist)
	doc.Sign("Член комиссии (представитель отдела кадров)", "")
	doc.Sign("Член комиссии (юрист, при необходимости)", "")
	doc.Text("С актом ознакомлен(а), экземпляр получил(а):", "L", false)
	doc.Sign("Работник", "")

	doc.NewPage()
	first := doc.Page()
	doc.Text("Приложение 1\nк акту № "+document.Number+"\nот "+core.OfficialDate(now), "R", false)
	doc.Space(0.6)
	doc.Text("ВЫГРУЗКА ИЗ DLP-СИСТЕМЫ", "C", true)
	doc.Space(0.4)
	total := len(f.events)
	doc.Text(fmt.Sprintf("Инцидент %s: %d %s. Последовательность действий по записям системы:", incident.Number, total,
		plural(total, "событие", "события", "событий")), "L", false)
	doc.Space(0.3)
	rows := [][]string{}
	for i := range f.events {
		if i == exportRows {
			break
		}
		event := &f.events[i]
		label := actionLabel[event.EventType]
		if label == "" {
			label = event.EventType
		}
		rows = append(rows, []string{strconv.Itoa(i + 1), core.OfficialMoment(event.OccurredAt, zone), label, object(event), f.found(event), result(event)})
	}
	doc.Table([]string{"№", "Дата и время", "Действие", "Объект", "Найдено", "Результат"}, []float64{9, 26, 30, 38, 32, 35}, rows)
	if total > len(rows) {
		doc.Note(fmt.Sprintf("Показаны первые %d событий из %d; остальные — в карточке инцидента %s в консоли DLP-системы.", len(rows), total, incident.Number))
	}
	doc.Note("Доказательства: " + strings.ReplaceAll(f.proofs(), "\n", "; ") + ".")
	doc.Note("Содержимое файлов, писем и сообщений не приводится; найденные значения персональных и иных защищаемых данных не раскрываются — " +
		"указаны только их категории и количество. Время указано по " + offset + ".")
	how := "при регистрации инцидента"
	if document.CreatedBy != "system" {
		how = "по запросу " + document.CreatedBy
	}
	sent := ""
	if len(notified) > 0 {
		sent = " Акт направлен специалисту по ИБ электронной почтой: " + listed(notified, 5) + "."
	}
	doc.Note(fmt.Sprintf("Акт и выгрузка сформированы DLP-системой University DLP %s в %s (%s) %s; раздел 3 заполнен по записям системы, остальное "+
		"заполняет комиссия.%s Подлинность электронного экземпляра проверяется по контрольной сумме SHA-256 в журнале актов системы "+
		"(раздел «Акты об инцидентах», кнопка «Проверить подлинность»).",
		now.Format("02.01.2006"), now.Format("15:04"), offset, how, sent))
	pages := doc.Page() - first + 1
	data, err := doc.Bytes()
	return data, pages, err
}

// render writes the act. It is set once to learn how many sheets its appendix takes and again with that number in
// the line «Приложения».
func render(f *facts, document *Document, settings Settings, entry *Entry, now time.Time, notified []string) ([]byte, error) {
	data, pages, err := write(f, document, settings, entry, now, notified, 0)
	for sheets := 0; err == nil && pages != sheets; {
		sheets = pages
		data, pages, err = write(f, document, settings, entry, now, notified, sheets)
	}
	return data, err
}

// letter is the covering letter of an act.
func letter(document *Document, settings Settings) (string, []string) {
	severity := core.SeverityTitle(document.Severity)
	subject := fmt.Sprintf("[DLP] Акт № %s — инцидент %s: %s (%s)", document.Number, document.IncidentNumber, document.IncidentTitle, strings.ToLower(severity))
	lines := []string{
		"Уважаемый специалист по информационной безопасности!",
		"",
		"Система University DLP зарегистрировала инцидент информационной безопасности, внесла его в Журнал учёта событий и инцидентов DLP-системы и подготовила акт о выявлении и рассмотрении события DLP-системы.",
		"",
		"Акт: № " + document.Number,
		"Инцидент: " + document.IncidentNumber + " — " + document.IncidentTitle,
		"Критичность: " + severity,
		"Компьютер: " + document.Hostname,
		"Подразделение: " + document.Department,
		"",
		"Акт приложен к письму (PDF). Раздел «Сведения о событии» заполнен по записям системы; состав комиссии, установленные обстоятельства, объяснение работника и меры заполняет комиссия.",
		"После рассмотрения поставьте в карточке инцидента код итога (Л, Н или И): он попадает в журнал. Акт составляется по событиям с кодом «Н» или «И».",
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
