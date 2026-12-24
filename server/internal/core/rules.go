package core

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// PolicyConfig is the content of a policy version, as edited in the console and delivered to agents.
type PolicyConfig struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Channel     string   `json:"channel"`   // usb | file | web | download | email | print | app | screen | clipboard
	Category    string   `json:"category"`  // data category label
	Condition   string   `json:"condition"` // any | untrusted | keyword | regex | extension | classifier | application
	Value       string   `json:"value"`
	Department  string   `json:"department"`
	Group       string   `json:"group"`
	ADGroups    []string `json:"ad_groups"` // PL-02: people of these groups of the directory («DOMAIN\group» or «group»)
	EndpointIDs []string `json:"endpoint_ids"`
	Exceptions  []string `json:"exceptions"`
	Severity    string   `json:"severity"` // low | medium | high | critical
	Mode        string   `json:"mode"`     // audit | alert | block | approval
	// CreateIncident: a match opens (or joins) an incident.
	CreateIncident bool `json:"create_incident"`
	// InspectContent allows the agent to look inside documents for this rule.
	InspectContent bool `json:"inspect_content"`
	MinimumMatches int  `json:"minimum_matches"`
	// USBAction: deny_write makes removable disks read-only; deny_all forbids reading as well.
	USBAction string `json:"usb_action"` // observe | deny_write | deny_all
	// Location limits a file rule to files written to removable media (optionally untrusted media only).
	Location string `json:"location"` // any | removable | untrusted_removable
	// EffectiveFrom: ISO 8601 with a time zone, or empty for immediate effect after publication.
	EffectiveFrom string `json:"effective_from"`
	// NotifyUser asks the agent to show the workstation user a notice when the rule matches.
	NotifyUser bool `json:"notify_user"`
	// Sites limits a rule of the channel «web» to these domains and categories («category:cloud»), WB-04.
	Sites []string `json:"sites"`
}

// PolicyChannels lists the channels available to both policy configuration and coverage reports.
func PolicyChannels() []string {
	return []string{"usb", "file", "email", "web", "download", "print", "app", "screen", "clipboard"}
}

// DefaultPolicy holds the values of fields a request or an older stored version does not carry.
func DefaultPolicy() PolicyConfig {
	return PolicyConfig{Channel: "usb", Category: "confidential", Condition: "untrusted", EndpointIDs: []string{}, ADGroups: []string{}, Exceptions: []string{}, Severity: "high", Mode: "alert", CreateIncident: true, MinimumMatches: 1, USBAction: "observe", Location: "any", Sites: []string{}}
}

// ParsePolicy reads a stored configuration; missing fields take their defaults.
func ParsePolicy(raw JSON) PolicyConfig {
	config := DefaultPolicy()
	_ = raw.Decode(&config)
	if config.EndpointIDs == nil {
		config.EndpointIDs = []string{}
	}
	if config.Exceptions == nil {
		config.Exceptions = []string{}
	}
	if config.ADGroups == nil {
		config.ADGroups = []string{}
	}
	if config.Sites == nil {
		config.Sites = []string{}
	}
	return config
}

// BindPolicy decodes and validates a policy sent by the console.
func BindPolicy(data []byte) (PolicyConfig, error) {
	config := DefaultPolicy()
	if err := json.Unmarshal(data, &config); err != nil {
		return config, Invalid("", "Политика передана в неверном формате")
	}
	return config, config.Validate()
}

// Validate checks the fields and normalises the start date to UTC.
func (p *PolicyConfig) Validate() error {
	if p.EndpointIDs == nil {
		p.EndpointIDs = []string{}
	}
	if p.Exceptions == nil {
		p.Exceptions = []string{}
	}
	if p.Sites == nil {
		p.Sites = []string{}
	}
	sites, problem := CheckSites(p.Sites)
	if problem != "" {
		return Invalid("sites", problem)
	}
	if len(sites) > 0 && p.Channel != "web" {
		return Invalid("sites", "Сайты задаются только у политик канала «Веб и облака»")
	}
	p.Sites = sites
	var v Check
	v.Len("name", p.Name, 3, 200)
	p.ADGroups = cleanGroups(p.ADGroups)
	v.Max("ad_groups", len(p.ADGroups), 50)
	for _, group := range p.ADGroups {
		v.Len("ad_groups", group, 1, 256)
	}
	v.Len("description", p.Description, 0, 2000)
	v.OneOf("channel", p.Channel, PolicyChannels()...)
	v.Len("category", p.Category, 0, 100)
	v.OneOf("condition", p.Condition, "any", "untrusted", "keyword", "regex", "extension", "classifier", "uninspected", "fingerprint", "edm", "application")
	v.Len("value", p.Value, 0, 500)
	v.Len("department", p.Department, 0, 200)
	v.Len("group", p.Group, 0, 200)
	v.Max("endpoint_ids", len(p.EndpointIDs), 500)
	v.Max("exceptions", len(p.Exceptions), 100)
	v.OneOf("severity", p.Severity, "low", "medium", "high", "critical")
	v.OneOf("mode", p.Mode, "audit", "alert", "block", "approval")
	v.Range("minimum_matches", p.MinimumMatches, 1, 1000)
	v.OneOf("usb_action", p.USBAction, "observe", "deny_write", "deny_all")
	v.OneOf("location", p.Location, "any", "removable", "untrusted_removable", "cloud")
	v.Len("effective_from", p.EffectiveFrom, 0, 40)
	if err := v.Err(); err != nil {
		return err
	}
	if start := strings.TrimSpace(p.EffectiveFrom); start != "" {
		moment, err := ParseTime(start)
		if err != nil {
			if _, naive := time.Parse("2006-01-02T15:04:05", start); naive == nil {
				return Invalid("", "Укажите часовой пояс даты начала действия")
			}
			return Invalid("", "Дата начала действия должна быть в формате ISO 8601")
		}
		p.EffectiveFrom = Stamp(moment)
	} else {
		p.EffectiveFrom = ""
	}
	switch {
	case p.Location != "any" && p.Channel != "file":
		return Invalid("", "Ограничение «съёмный носитель» или «папка облачного диска» применимо только к файловому каналу")
	case p.Channel == "screen" && (p.Condition == "extension" || p.Condition == "untrusted" || p.Condition == "uninspected"):
		return Invalid("condition", "Снимок экрана проверяется по тексту на нём: выберите классификатор, ключевые слова, выражение, эталон или выгрузку — или «любой снимок»")
	case p.Channel == "clipboard" && !slices.Contains([]string{"any", "classifier", "keyword", "regex", "fingerprint", "edm"}, p.Condition):
		return Invalid("condition", "Выберите условие проверки текста в буфере обмена")
	case p.Channel == "clipboard" && p.Condition != "any" && !p.InspectContent:
		return Invalid("inspect_content", "Включите проверку содержимого буфера обмена")
	case p.Channel == "clipboard" && len(p.Exceptions) > 0:
		return Invalid("exceptions", "В канале «Буфер обмена» исключения по содержимому и адресатам недоступны")
	case p.Channel == "download" && p.Condition == "untrusted":
		return Invalid("condition", "Условие проверки доверенного носителя неприменимо к скачиванию")
	case p.Channel == "download" && p.Mode == "approval":
		return Invalid("mode", "Для скачивания недоступен режим согласования")
	case p.Channel == "app" && p.Condition != "application":
		return Invalid("condition", "Для канала «Программы и мессенджеры» выберите условие «Программы из списка»")
	case p.Condition == "application" && p.Channel != "app":
		return Invalid("condition", "Условие «Программы из списка» относится только к каналу «Программы и мессенджеры»")
	case p.Condition == "application":
		programs, problem := programList(p.Value)
		if problem != "" {
			return Invalid("value", problem)
		}
		// A program is known by what it is, not by what it holds: content inspection has nothing to do here.
		p.Value, p.InspectContent = strings.Join(programs, ","), false
	case (p.Condition == "keyword" || p.Condition == "regex" || p.Condition == "extension") && strings.TrimSpace(p.Value) == "":
		return Invalid("", "Укажите значение условия")
	case p.Condition == "classifier" && !KnownClassifier(p.Value):
		return Invalid("", "Неизвестный классификатор")
	case p.Condition == "classifier" && !p.InspectContent:
		return Invalid("", "Включите разрешённую проверку содержимого")
	case (p.Condition == "fingerprint" || p.Condition == "edm") && !p.InspectContent:
		return Invalid("", "Включите разрешённую проверку содержимого")
	case (p.Condition == "fingerprint" || p.Condition == "edm") && len(strings.TrimSpace(p.Value)) != 36:
		return Invalid("value", "Выберите эталонный документ или выгрузку")
	case p.Condition == "fingerprint" && p.MinimumMatches > 100:
		return Invalid("minimum_matches", "Доля документа — от 1 до 100 %")
	case p.Condition == "uninspected" && !p.InspectContent:
		return Invalid("", "Включите разрешённую проверку содержимого: без неё файл не проверяется вовсе")
	case p.Condition == "uninspected" && p.Channel != "file" && p.Channel != "web" && p.Channel != "email" && p.Channel != "download":
		return Invalid("", "Условие «Содержимое не проверено» применимо к файловым операциям и вложениям писем")
	case p.Condition == "uninspected":
		reasons := []string{}
		for _, reason := range strings.Split(p.Value, ",") {
			if reason = strings.TrimSpace(reason); reason == "" {
				continue
			}
			if !KnownUnreadReason(reason) {
				return Invalid("value", "Неизвестная причина: "+reason)
			}
			reasons = append(reasons, reason)
		}
		p.Value = strings.Join(reasons, ",")
	}
	if p.Condition == "regex" {
		// RE2 syntax: matching time is linear in the text, so a rule cannot stall event intake.
		if _, err := regexp.Compile("(?i)" + p.Value); err != nil {
			return Invalid("", "Некорректное регулярное выражение")
		}
	}
	return nil
}

// SameRule reports whether two configurations detect the same thing in the same scope.
func (p *PolicyConfig) SameRule(other *PolicyConfig) bool {
	same := func(a, b []string) bool {
		if len(a) != len(b) {
			return false
		}
		for i := range a {
			if a[i] != b[i] {
				return false
			}
		}
		return true
	}
	return p.Channel == other.Channel && p.Condition == other.Condition && p.Value == other.Value && p.Department == other.Department &&
		p.Group == other.Group && same(p.EndpointIDs, other.EndpointIDs) && same(p.ADGroups, other.ADGroups) && same(p.Exceptions, other.Exceptions) &&
		p.MinimumMatches == other.MinimumMatches && p.InspectContent == other.InspectContent && p.USBAction == other.USBAction && p.Location == other.Location &&
		same(SiteDomains(p.Sites), SiteDomains(other.Sites))
}

// cleanGroups trims the groups of a rule and drops repeats (the case of a name in the directory does not matter).
func cleanGroups(groups []string) []string {
	out, seen := []string{}, map[string]bool{}
	for _, group := range groups {
		group = strings.TrimSpace(group)
		if key := strings.ToLower(group); group != "" && !seen[key] {
			seen[key] = true
			out = append(out, group)
		}
	}
	return out
}

// InDirectoryGroups says whether the person of the groups `member` («DOMAIN\group», as the agent read them) is in one
// of the groups of a rule. A group of the rule without a domain matches that group of any domain.
func InDirectoryGroups(wanted []string, member []string) bool {
	for _, group := range wanted {
		group = strings.ToLower(strings.TrimSpace(group))
		for _, held := range member {
			held = strings.ToLower(held)
			_, name, hasDomain := strings.Cut(held, "\\")
			if held == group || (!strings.Contains(group, "\\") && hasDomain && name == group) {
				return true
			}
		}
	}
	return false
}

// Assigned reports whether the policy applies to the device: department, group, the groups of the directory of the
// person at it (PL-02) and explicit list all have to agree.
func Assigned(config *PolicyConfig, endpoint *Endpoint) bool {
	if config.Department != "" && config.Department != endpoint.Department {
		return false
	}
	if config.Group != "" && !endpoint.InGroup(config.Group) {
		return false
	}
	if len(config.ADGroups) > 0 && !InDirectoryGroups(config.ADGroups, endpoint.UserGroups.Strings()) {
		return false
	}
	if len(config.EndpointIDs) > 0 {
		for _, id := range config.EndpointIDs {
			if id == endpoint.ID {
				return true
			}
		}
		return false
	}
	return true
}

// text renders a metadata value the way it takes part in keyword matching.
func text(value any) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return v
	case bool:
		if v {
			return "True"
		}
		return "False"
	case float64:
		if v == math.Trunc(v) && math.Abs(v) < 1e15 {
			return strconv.FormatInt(int64(v), 10)
		}
		return strconv.FormatFloat(v, 'g', -1, 64)
	default:
		return fmt.Sprint(v)
	}
}

func wholeNumber(value any) (int, bool) {
	number, ok := value.(float64)
	if !ok || number != math.Trunc(number) {
		return 0, false
	}
	return int(number), true
}

type ruleError struct{ reason string }

func (e *ruleError) Error() string { return e.reason }

// LetterEvent is a letter sent from web mail, decided by the agent before it left the browser.
const LetterEvent = "web.message"

// uninspectedEvents are the events of an attempted inspection of a file: only they can say «content not inspected».
var uninspectedEvents = map[string]bool{"file.inspected": true, "file.inspection_failed": true, DownloadEvent: true, "web.upload": true, "email.attachment": true}

// UnreadReasons names why the content of a file could not be read, as the agent and the parser of the server report it.
var UnreadReasons = []Classifier{
	{"encrypted", "Зашифрован или защищён паролем", "Архив ZIP, RAR, 7z или документ Word, Excel, PowerPoint, PDF с паролем"},
	{"damaged", "Повреждён", "Файл не читается как файл своего типа"},
	{"unsupported_format", "Формат не поддерживается", "Тип файла, из которого текст не извлекается (программа, видео, старый формат Office)"},
	{"size_limit", "Слишком большой", "Файл или член архива больше предела проверки"},
	{"archive_limit", "Слишком много файлов в архиве", "Превышено число или общий объём распакованных файлов"},
	{"archive_depth", "Слишком глубокая вложенность архивов", "Архив в архиве глубже пяти уровней"},
	{"time_limit", "Проверка не уложилась во время", "Чтение файла не завершилось за отведённое время"},
	{"timeout", "Проверка не уложилась во время", "Процесс разбора остановлен по времени"},
	{"no_extractable_text", "Нет текста", "Документ без текста, например скан без распознавания"},
	{"ocr_unavailable", "Нет распознавания текста", "Картинка или скан, а распознавание текста недоступно"},
	{"unread_picture", "Фото или скан не прочитан", "Картинку или страницу скана не удалось прочитать: формат, который не открывается (HEIC, JPEG 2000, DjVu), повреждённый файл, либо проверка не успела дойти до неё"},
	{"parser_failed", "Ошибка разбора", "Процесс разбора завершился с ошибкой"},
	{"empty_archive", "Пустой архив", "В архиве нет файлов"},
	{"page_limit", "Слишком много страниц", "Документ длиннее предела проверки"},
	{"unreadable", "Файл не открылся", "Файл занят другой программой или исчез"},
	{"access_denied", "Нет доступа", "У агента нет прав на чтение файла"},
}

// KnownUnreadReason reports whether a reason of «content not inspected» is one the agent and the server give.
func KnownUnreadReason(reason string) bool {
	for _, item := range UnreadReasons {
		if item.ID == reason {
			return true
		}
	}
	return false
}

// messengers is the catalogue of desktop messengers a rule of the channel «app» names by identifier (MS-02, MS-03);
// the agent knows the programs of each. Any other program is named by its executable file («anydesk.exe»).
var messengers = []string{"telegram", "whatsapp", "viber", "signal", "discord", "skype", "wechat"}

// AIApplications is the catalogue of the desktop applications of AI services, named in a rule of the channel «app»
// like the messengers. The agent also knows the site of the service of each: what is about to be pasted into the
// application is judged by the rules of the channel «web» for that site (WB-05).
var AIApplications = []string{"codex", "chatgpt", "claude", "copilot", "perplexity", "deepseek"}

var programFile = regexp.MustCompile(`^[a-z0-9._-]+\.exe$`)

// programList reads the value of a rule of the channel «app»: 1 to 20 messengers or AI applications of the catalogue
// or names of executable files, lower-cased, each once. problem says what is wrong with the value, or is empty.
func programList(value string) (programs []string, problem string) {
	for _, item := range strings.Split(value, ",") {
		item = strings.ToLower(strings.TrimSpace(item))
		switch {
		case item == "" || slices.Contains(programs, item):
			continue
		case !slices.Contains(messengers, item) && !slices.Contains(AIApplications, item) && !programFile.MatchString(item):
			return nil, "В списке есть неизвестная программа. Выберите программу из списка или укажите имя файла программы, например anydesk.exe"
		}
		programs = append(programs, item)
	}
	if len(programs) < 1 || len(programs) > 20 {
		return nil, "Укажите от 1 до 20 программ"
	}
	return programs, ""
}

// recipientsExcepted tells whether the exceptions of a rule spare every recipient of a letter: «@kaztbu.edu.kz» lets
// through a letter written only to addresses of the university, not one that also goes outside. An exception matches
// the end of the address (its domain), so a crafted «x@kaztbu.edu.kz.evil.com» is not spared by «@kaztbu.edu.kz».
func recipientsExcepted(value any, exceptions []string) bool {
	list, _ := value.([]any)
	if len(list) == 0 || len(exceptions) == 0 {
		return false
	}
	for _, item := range list {
		address := strings.ToLower(text(item))
		spared := false
		for _, exception := range exceptions {
			spared = spared || strings.HasSuffix(address, exception)
		}
		if !spared {
			return false
		}
	}
	return true
}

// OnDomains tells whether a site is one of the «@domain» exceptions or a subdomain of one: «@kaztbu.edu.kz» covers
// «mail.kaztbu.edu.kz», not «kaztbu.edu.kz.evil.com».
func OnDomains(site string, exceptions []string) bool {
	site = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(site)), ".")
	if site == "" {
		return false
	}
	for _, exception := range exceptions {
		if domain, isDomain := strings.CutPrefix(exception, "@"); isDomain && domain != "" && (site == domain || strings.HasSuffix(site, "."+domain)) {
			return true
		}
	}
	return false
}

// matches decides whether an event satisfies the rule. localMatch: the agent already matched this
// keyword or regex rule against content that never leaves the workstation.
func matches(config *PolicyConfig, eventType string, details M, localMatch bool) (bool, error) {
	if EventChannel(eventType) != config.Channel {
		return false, nil
	}
	if config.Channel == "download" && eventType != DownloadEvent {
		return false, nil
	}
	if config.Channel == "clipboard" && eventType != ClipboardCopyEvent {
		return false, nil
	}
	if config.Location == "cloud" {
		// The agent marks files written into a folder a client of cloud storage keeps in step with the cloud
		// (OneDrive, Google Drive, Dropbox, Yandex Disk): such a file leaves the computer without a browser.
		if cloud, _ := details["cloud_sync"].(bool); !cloud {
			return false, nil
		}
	} else if config.Location != "any" && config.Location != "" {
		// The agent marks files written to removable media; whether the medium is trusted is decided by the server.
		if removable, _ := details["removable"].(bool); !removable {
			return false, nil
		}
		if trusted, isBool := details["trusted"].(bool); config.Location == "untrusted_removable" && (!isBool || trusted) {
			return false, nil
		}
	}
	// WB-04: a rule limited to sites concerns only those sites and their subdomains.
	if len(config.Sites) > 0 && !OnSite(text(details["domain"]), SiteDomains(config.Sites)) {
		return false, nil
	}
	// A letter sent from web mail has no file: it is decided by its content only, never by «any file» or an extension.
	if eventType == LetterEvent && (config.Condition == "any" || config.Condition == "extension") {
		return false, nil
	}
	// The printer of a printed document (PR-01) too: a rule may spare a printer of the office by an exception.
	keys := []string{"path", "filename"}
	var downloadedText string
	if eventType == DownloadEvent {
		downloadedText = text(details["text"]) // only available in a simulation
	} else {
		keys = append(keys, "text", "domain", "serial", "device_type", "printer")
	}
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, text(details[key]))
	}
	haystack := strings.ToLower(strings.Join(parts, " "))
	excepted := []string{}
	for _, exception := range config.Exceptions {
		if exception == "" {
			continue
		}
		exception = strings.ToLower(exception)
		// «@domain» names a domain of recipients or of sites, never a word of the content: a letter that only
		// mentions «ivanov@kaztbu.edu.kz» in its signature is not written to the university.
		if !strings.HasPrefix(exception, "@") && strings.Contains(haystack, exception) {
			return false, nil
		}
		excepted = append(excepted, exception)
	}
	// A letter whose recipient list was cut (too many to send) is never spared by a recipient exception: a dropped
	// address could be an outside one. The agent decided the same way.
	if truncated, _ := details["recipients_truncated"].(bool); !truncated && recipientsExcepted(details["recipients"], excepted) {
		return false, nil
	}
	// A file sent to a site is spared by «@domain» when the site is that domain (the university portal, its web mail);
	// a letter or a message only by its recipients.
	if eventType != LetterEvent && !strings.HasPrefix(eventType, "email.") && OnDomains(text(details["domain"]), excepted) {
		return false, nil
	}
	switch config.Condition {
	case "any":
		return true, nil
	case "untrusted":
		trusted, isBool := details["trusted"].(bool)
		return isBool && !trusted, nil
	case "application":
		// A program the rule lists was started or sent a file: a messenger of the catalogue is known by the identifier
		// the agent gives it, any other program by the name of its executable file. A file transfer is only registered:
		// a rule that closes the program leaves nothing to transfer.
		if eventType == "app.file_transfer" && config.Mode != "audit" && config.Mode != "alert" {
			return false, nil
		}
		application, program := strings.ToLower(text(details["application"])), strings.ToLower(text(details["program"]))
		for _, item := range strings.Split(config.Value, ",") {
			if file := strings.HasSuffix(item, ".exe"); file && item == program || !file && item == application {
				return true, nil
			}
		}
		return false, nil
	case "uninspected":
		// A file that could not be read (CI-09): decided by the reasons the rule names, or by any reason when it names
		// none. Only events of an attempted inspection count: a «file.created» was never meant to be read.
		if !uninspectedEvents[eventType] {
			return false, nil
		}
		if status, _ := details["inspection_status"].(string); status != "not_inspected" {
			return false, nil
		}
		reason := text(details["reason"])
		if strings.TrimSpace(config.Value) == "" {
			return true, nil
		}
		for _, wanted := range strings.Split(config.Value, ",") {
			if strings.EqualFold(strings.TrimSpace(wanted), reason) {
				return true, nil
			}
		}
		return false, nil
	case "fingerprint", "edm":
		// The percent of a reference document or the rows of an export found, counted by the agent or by the parser of
		// the server among the classifications.
		prefix := FingerprintPrefix
		if config.Condition == "edm" {
			prefix = EDMPrefix
		}
		found, _ := details["classifications"].([]any)
		for _, item := range found {
			entry, _ := item.(M)
			count, whole := wholeNumber(entry["count"])
			if entry != nil && entry["id"] == prefix+config.Value && whole && count >= max(config.MinimumMatches, 1) {
				return true, nil
			}
		}
		return false, nil
	case "classifier":
		// Counts made per document (the agent, the parser of the server for an archive) come first; a bare text is
		// classified here.
		found, counted := details["classifications"].([]any)
		if content, present := details["text"]; present && !counted {
			for _, item := range Classify(text(content)) {
				found = append(found, item)
			}
		}
		// A container of private keys is known by the bytes of the file (KeyContainers), not by its text.
		if kinds, _ := details["key_containers"].([]any); len(kinds) > 0 {
			found = append(found, M{"id": EDSKeyClassifier, "count": float64(len(kinds))})
		}
		for _, item := range found {
			entry, _ := item.(M)
			count, whole := wholeNumber(entry["count"])
			if entry != nil && entry["id"] == config.Value && whole && count >= max(config.MinimumMatches, 1) {
				return true, nil
			}
		}
		return false, nil
	}
	// Channel and exceptions above still apply to a result computed on the agent.
	if localMatch && (config.Condition == "keyword" || config.Condition == "regex") {
		return true, nil
	}
	switch config.Condition {
	case "keyword":
		body := strings.ToLower(downloadedText)
		for _, word := range strings.Split(config.Value, ",") {
			if word = strings.ToLower(strings.TrimSpace(word)); word != "" && (strings.Contains(haystack, word) || strings.Contains(body, word)) {
				return true, nil
			}
		}
		return false, nil
	case "extension":
		name, present := details["path"]
		if !present || eventType == DownloadEvent && text(details["filename"]) != "" {
			name = details["filename"]
		}
		lower := strings.ToLower(text(name))
		for _, extension := range strings.Split(config.Value, ",") {
			if extension = strings.TrimLeft(strings.ToLower(strings.TrimSpace(extension)), "."); strings.TrimSpace(extension) != "" && strings.HasSuffix(lower, "."+extension) {
				return true, nil
			}
		}
		return false, nil
	}
	expression, err := regexp.Compile("(?i)" + config.Value)
	if err != nil {
		// A rule stored by an earlier release may use syntax this engine does not accept.
		return false, &ruleError{"unsupported expression"}
	}
	return expression.MatchString(Truncate(haystack, 100000)) || downloadedText != "" && expression.MatchString(Truncate(downloadedText, 100000)), nil
}

// Evaluate applies a rule to an event and says what the rule asks for. It never blocks anything itself.
func Evaluate(config *PolicyConfig, eventType string, details M, localMatch bool) M {
	matched, err := matches(config, eventType, details, localMatch)
	if err != nil {
		return M{"matched": false, "evaluation_status": "timeout", "requested_action": "review", "enforcement_status": "failed", "note": "Лимит времени правила. Проверка не завершена."}
	}
	requested, enforcement := "none", "allowed"
	if matched {
		requested = config.Mode
		switch receipt := AgentReceipt(config); {
		case receipt != "":
			enforcement = receipt
		case config.Mode == "block" || config.Mode == "approval":
			enforcement = "unsupported"
		case config.Mode == "audit":
			enforcement = "audit"
		default:
			enforcement = "alert"
		}
	}
	return M{"matched": matched, "evaluation_status": "complete", "requested_action": requested, "enforcement_status": enforcement, "note": "Обнаружение не является подтверждением утечки. Проверка правила не выполняет блокировку."}
}

// ---- classification: counts and classifier identifiers, never the matched text ----

// Classifier describes a built-in content detector.
type Classifier struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

var Catalog = []Classifier{
	{"kz_iin", "ИИН РК", "12 цифр с датой рождения и признаком века и пола — слитно или группами через пробел или дефис. Контрольный разряд не требуется: число такого вида считается ИИН и с изменённой последней цифрой. ИИН из 11 цифр — потерявший первый ноль в таблице Excel — тоже считается; реестр не проверяется"},
	{"kz_bin", "БИН РК", "12 цифр: год и месяц регистрации, тип организации (5-я цифра 4, 5 или 6), контрольный разряд как у ИИН"},
	{"iban_kz", "Банковский счёт KZ IBAN", "20 символов и контроль MOD97"},
	{"payment_card", "Номер платёжной карты", "13–19 цифр (можно группами через пробел или дефис) с известным префиксом платёжной системы и проверкой по алгоритму Луна"},
	{"kz_phone", "Номер телефона РК", "+7 или 8, затем код, начинающийся с 7, и 7 цифр; номера России (+7 9…) не считаются"},
	{"kz_id_document", "Удостоверение личности или паспорт РК", "9 цифр удостоверения или N и 8 цифр паспорта рядом со словами «удостоверение личности», «жеке куәлік», «паспорт», «ID card»"},
	{"credentials", "Учётные данные и приватные ключи", "Маркеры приватного ключа и присваивания паролей/API-ключей"},
	{EDSKeyClassifier, "Ключи ЭЦП и закрытые ключи", "Контейнеры PKCS#12 (.p12, .pfx — ключи НУЦ РК), хранилища ключей Java (JKS, JCEKS), закрытые ключи PEM и PuTTY. Определяются по содержимому файла, а не по имени или расширению"},
	{"student_records", "Учебные ведомости", "Ведомости, списки студентов, зачётные книжки, транскрипты — на русском, казахском и английском"},
	{"confidential_marker", "Конфиденциальные материалы", "Грифы конфиденциальности и ограниченного распространения на русском, казахском и английском"},
	{"personal_data_marker", "Персональные данные", "Упоминание персональных данных на русском, казахском и английском (персональные данные, дербес деректер, personal data)"},
	{"medical_data", "Медицинские сведения", "Медицинская карта, справка или заключение, диагноз, история болезни, лист нетрудоспособности, справка об инвалидности, полис медицинского страхования — на русском, казахском и английском"},
}

// PersonalData are the detectors whose findings are personal data; the others (keys, markings, company numbers) are not.
var PersonalData = map[string]bool{"kz_iin": true, "kz_phone": true, "kz_id_document": true, "iban_kz": true, "payment_card": true,
	"student_records": true, "medical_data": true, "personal_data_marker": true}

// KnownClassifier reports whether id names a built-in detector.
func KnownClassifier(id string) bool {
	for _, item := range Catalog {
		if item.ID == id {
			return true
		}
	}
	return false
}

// kzDigits reads 12 digits that are not all the same.
func kzDigits(value string) ([]int, bool) {
	if len(value) != 12 {
		return nil, false
	}
	digits := make([]int, 12)
	same := true
	for i, r := range value {
		if r < '0' || r > '9' {
			return nil, false
		}
		digits[i] = int(r - '0')
		same = same && digits[i] == digits[0]
	}
	return digits, !same
}

// ValidIIN checks a Kazakhstan individual identification number: the date of birth (YYMMDD), the digit of century
// and sex (0 for some foreign citizens, 1–6) and the control digit.
func ValidIIN(value string) bool {
	digits, ok := kzDigits(value)
	if !ok {
		return false
	}
	month, day := digits[2]*10+digits[3], digits[4]*10+digits[5]
	if month < 1 || month > 12 || day < 1 || day > 31 || digits[6] > 6 {
		return false
	}
	return kzControl(digits)
}

// ValidBIN checks a Kazakhstan business identification number: year and month of registration (YYMM), the type of
// organisation (4 resident, 5 non-resident, 6 individual entrepreneur in joint venture), an attribute digit 0–3 and
// the control digit, computed as for the IIN.
func ValidBIN(value string) bool {
	digits, ok := kzDigits(value)
	if !ok {
		return false
	}
	month := digits[2]*10 + digits[3]
	if month < 1 || month > 12 || digits[4] < 4 || digits[4] > 6 || digits[5] > 3 {
		return false
	}
	return kzControl(digits)
}

// IINShaped tells twelve digits that have the shape of an ИИН: a date of birth (YYMMDD) and the digit of century and
// sex 0–6, whatever the control digit. A БИН never has this shape: its fifth and sixth digits (40–63) are no day of a
// month.
func IINShaped(candidate string) bool {
	digits, ok := kzDigits(candidate)
	if !ok {
		return false
	}
	month, day := digits[2]*10+digits[3], digits[4]*10+digits[5]
	return month >= 1 && month <= 12 && day >= 1 && day <= 31 && digits[6] <= 6
}

// IINsByShape lists, each once, the numbers of a text that have the shape of an ИИН: written together (060613555221)
// or as a whole number in groups split by single spaces or dashes (060613 555221, 0606-1355-5221). Only the whole
// grouped number counts, never a part of a longer one: the first twelve digits of a card are no ИИН.
//
// An ИИН is told by its shape and not by its control digit (decisions of the owner: 16.11.2026 for letters, after a
// letter with an ИИН whose last digit was changed went out; 25.11.2026 for every file and every picture — «любой файл
// с ИИН, любое фото с ИИН не должен пройти»). The control digit is computed from the other eleven, so a changed one
// hides nothing; and a reader of pictures now and then takes one digit for another, which must not let a photo of an
// identity card through. The agent counts the same way (agent/crates/dlp-core/src/content.rs), and so does the
// rspamd module for the time the server does not answer (deploy/mail/rspamd/dlp.lua).
//
// A number of eleven digits is looked at with a zero before it: the ИИН of everybody born in 2000–2009 begins with a
// zero, and a spreadsheet that takes the ИИН for a number drops it («60203550486»). A telephone number never fits:
// after the zero its third and fourth digits are no month.
//
// Digits inside a code of letters and digits (insideCode) are no ИИН: a table of UUIDs on the screen gave one now and
// then («70520026-721d-48e5-…»), and the screenshot was deleted. Only digits written together, with no letter glued to
// them and a right control digit, count even there: a file name or a link may carry an ИИН beside such a code.
func IINsByShape(text string) []string {
	seen := map[string]bool{}
	var out []string
	consider := func(candidate string, start, end int, together bool) {
		if len(candidate) == 11 {
			candidate = "0" + candidate
		}
		if len(candidate) != 12 || seen[candidate] || !IINShaped(candidate) {
			return
		}
		if inside, glued := insideCode(text, start, end); inside && (glued || !together || !ValidIIN(candidate)) {
			return
		}
		seen[candidate] = true
		out = append(out, candidate)
	}
	digit := func(c byte) bool { return c >= '0' && c <= '9' }
	for i, n := 0, len(text); i < n; {
		if !digit(text[i]) || i > 0 && digit(text[i-1]) {
			i++
			continue
		}
		var groups []string
		var current strings.Builder
		j := i
		for j < n {
			c := text[j]
			if digit(c) {
				current.WriteByte(c)
				j++
			} else if (c == ' ' || c == '-') && current.Len() > 0 && j+1 < n && digit(text[j+1]) {
				groups = append(groups, current.String())
				current.Reset()
				j++
			} else {
				break
			}
		}
		if current.Len() > 0 {
			groups = append(groups, current.String())
		}
		at := i
		for _, group := range groups {
			consider(group, at, at+len(group), true)
			at += len(group) + 1
		}
		if whole := strings.Join(groups, ""); len(groups) > 1 && (len(whole) == 12 || len(whole) == 11) {
			consider(whole, i, j, false)
		}
		i = max(j, i+1)
	}
	return out
}

const (
	// codeReach is how far from the digits a code is looked at, in bytes on either side: longer than a UUID.
	codeReach = 64
	// codeChanges is how many times letters and digits meet in a code. A label beside a number («ИИН060613555221»,
	// «ИС21-060613555221-v2») gives one or two; a UUID gives about ten, and a piece of it still several.
	codeChanges = 3
)

// codeSign is what a sign is to a code: a letter, a digit, a dash, or a sign the code ends at.
type codeSign int

const (
	codeEnd codeSign = iota
	codeLetter
	codeDigit
	codeDash
)

func signOf(c byte) codeSign {
	switch {
	case c >= '0' && c <= '9':
		return codeDigit
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		return codeLetter
	case c == '-':
		return codeDash
	}
	return codeEnd
}

// letterOfTwo tells the two bytes of a Latin letter with a mark (U+00C0–U+027F) or of a Cyrillic one (U+0400–U+04FF, the
// Kazakh letters among them).
func letterOfTwo(first, second byte) bool {
	return (first >= 0xC3 && first <= 0xC9 || first >= 0xD0 && first <= 0xD3) && second >= 0x80 && second <= 0xBF
}

// signBefore and signAfter give the sign that ends or begins at a place of a text, and its width in bytes.
func signBefore(text string, at int) (codeSign, int) {
	if at < 1 {
		return codeEnd, 0
	}
	if at > 1 && letterOfTwo(text[at-2], text[at-1]) {
		return codeLetter, 2
	}
	return signOf(text[at-1]), 1
}

func signAfter(text string, at int) (codeSign, int) {
	if at >= len(text) {
		return codeEnd, 0
	}
	if at+1 < len(text) && letterOfTwo(text[at], text[at+1]) {
		return codeLetter, 2
	}
	return signOf(text[at]), 1
}

// insideCode tells whether the digits text[start:end] are a piece of a code in which letters and digits alternate — a
// UUID, a hash, the number of a request — and not a number of their own, and whether they are glued to a letter of it.
// The code is what stands around the digits without a break: Latin and Cyrillic letters (a reader of pictures takes «a»
// and «c» for the Cyrillic ones, and «e» for «é»), digits and dashes. The agent (agent/crates/dlp-core/src/content.rs)
// and the rspamd module decide the same way.
func insideCode(text string, start, end int) (inside, glued bool) {
	changes := 0
	walk := func(at, step int, look func(string, int) (codeSign, int)) {
		last := codeDigit
		for from := at; (at-from)*step < codeReach && changes < codeChanges; {
			next, width := look(text, at)
			if next == codeEnd {
				return
			}
			if last == codeDigit && next == codeLetter || last == codeLetter && next == codeDigit {
				changes++
			}
			last, at = next, at+step*width
		}
	}
	walk(start, -1, signBefore)
	walk(end, 1, signAfter)
	before, _ := signBefore(text, start)
	after, _ := signAfter(text, end)
	return changes >= codeChanges, before == codeLetter || after == codeLetter
}

// kzControl checks the twelfth digit of an IIN or a BIN: weights 1…11, and 3…11,1,2 when the first sum gives 10.
func kzControl(digits []int) bool {
	check := 0
	for i := 0; i < 11; i++ {
		check += digits[i] * (i + 1)
	}
	check %= 11
	if check == 10 {
		check = 0
		for i, weight := range []int{3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2} {
			check += digits[i] * weight
		}
		check %= 11
	}
	return check != 10 && check == digits[11]
}

var ibanShape = regexp.MustCompile(`^KZ[0-9]{2}[A-Z0-9]{16}$`)

// ValidIBAN checks a Kazakhstan IBAN: shape and MOD 97.
func ValidIBAN(value string) bool {
	value = strings.ToUpper(strings.Join(strings.Fields(value), ""))
	if !ibanShape.MatchString(value) {
		return false
	}
	remainder := 0
	for _, r := range value[4:] + value[:4] {
		if r >= 'A' && r <= 'Z' {
			remainder = (remainder*100 + int(r-'A') + 10) % 97
		} else {
			remainder = (remainder*10 + int(r-'0')) % 97
		}
	}
	return remainder == 1
}

// ValidCard checks a payment card number: length, a prefix of a known payment system and the Luhn sum.
func ValidCard(number string) bool {
	n := len(number)
	if n < 13 || n > 19 {
		return false
	}
	for _, r := range number {
		if r < '0' || r > '9' {
			return false
		}
	}
	prefix := func(width int) int {
		v := 0
		for _, r := range number[:width] {
			v = v*10 + int(r-'0')
		}
		return v
	}
	known := false
	switch {
	case number[0] == '4': // Visa
		known = n == 13 || n == 16 || n == 19
	case prefix(2) >= 51 && prefix(2) <= 55, prefix(4) >= 2221 && prefix(4) <= 2720: // Mastercard
		known = n == 16
	case prefix(2) == 34 || prefix(2) == 37: // American Express
		known = n == 15
	case prefix(4) >= 2200 && prefix(4) <= 2204, prefix(2) == 62, prefix(2) == 35: // Мир, UnionPay, JCB
		known = n >= 16
	}
	if !known {
		return false
	}
	sum, double := 0, false
	for i := n - 1; i >= 0; i-- {
		d := int(number[i] - '0')
		if double {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

var (
	ibanCandidate = regexp.MustCompile(`(?i)KZ[0-9]{2}(?:[\p{Zs}\t]*[A-Z0-9]{4}){4}`)
	privateKey    = regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`)
	secretAssign  = regexp.MustCompile(unicodeSpace(`(?i)(?:password|пароль|api[_-]?key|secret)\s*[:=]\s*\S{6,}`))
	// Digits in groups split by single spaces or dashes, 13–19 digits in all.
	cardCandidate = regexp.MustCompile(`[0-9](?:[ -]?[0-9]){12,18}`)
	// +7 or 8, then a code beginning with 7 (Kazakhstan; Russia's codes begin with 3, 4, 8 or 9) and seven digits.
	kzPhone = regexp.MustCompile(`(?:\+7|8)[ \t(-]*7[0-9]{2}[ \t)-]*[0-9]{3}[ \t-]*[0-9]{2}[ \t-]*[0-9]{2}`)
	// The number of an identity card (9 digits) or passport (N and 8 digits) shortly after a word that names it. On
	// a photo read by OCR the number may stand on the next line, so line breaks are allowed between the word and the
	// number. That the number does not run on into further digits is checked where the matches are counted.
	kzDocument = regexp.MustCompile(unicodeSpace(`(?i)(?:удостоверени[еяю]\s+личности|уд\.\s*личн\.?|жеке\s+куәлі[кг]\S*|төлқұжат\S*|паспорт\S*|identity\s+card|id\s+card|passport)[^0-9]{0,40}?(?:№\s*)?(N?[0-9]{8,9})`))
)

// digitRun is a stretch of ASCII digits joined by single spaces or dashes, «4111 1111-1111 1111», split into its
// groups of digits; start and end are byte offsets in the text.
type digitRun struct {
	start, end int
	groups     []string
}

// digitGroupRuns finds the stretches of groups of digits joined by single spaces or dashes in a text.
func digitGroupRuns(content string) []digitRun {
	var runs []digitRun
	digit := func(at int) bool { return at < len(content) && content[at] >= '0' && content[at] <= '9' }
	for at := 0; at < len(content); {
		if !digit(at) {
			at++
			continue
		}
		run := digitRun{start: at}
		for {
			begin := at
			for digit(at) {
				at++
			}
			run.groups = append(run.groups, content[begin:at])
			if at < len(content) && (content[at] == ' ' || content[at] == '-') && digit(at+1) {
				at++
				continue
			}
			break
		}
		run.end = at
		runs = append(runs, run)
	}
	return runs
}

// CardsInGroups finds the card numbers made of whole consecutive groups of one run of digits, the longest from each
// group on. A card is 13 to 19 digits whose groups but the last have at least four digits — amounts printed with the
// thousands apart («1 234 567 890») are no card — and whose neighbouring groups differ in length from its own first
// and last group: a table of four-digit numbers or a list of thirteen-digit barcodes is no card either. The agent
// finds cards the same way (agent/crates/dlp-content/src/tally.rs).
func CardsInGroups(groups []string) []string {
	var out []string
	for first := 0; first < len(groups); {
		found, number, digits := -1, "", 0
		for last := first; last < len(groups); last++ {
			if last > first && len(groups[last-1]) < 4 {
				break
			}
			if digits += len(groups[last]); digits > 19 {
				break
			}
			bounded := (first == 0 || len(groups[first-1]) != len(groups[first])) && (last == len(groups)-1 || len(groups[last+1]) != len(groups[last]))
			if digits >= 13 && bounded {
				if candidate := strings.Join(groups[first:last+1], ""); ValidCard(candidate) {
					found, number = last, candidate
				}
			}
		}
		if found >= 0 {
			out = append(out, number)
			first = found + 1
		} else {
			first++
		}
	}
	return out
}

// unicodeSpace gives \s and \S of an expression the meaning they had in the detectors of the Windows agent: every
// space of Unicode — a no-break space among them, which a typesetter puts between the words of «удостоверение
// личности» and before the colon of «пароль :» — where \s of this engine is five characters.
func unicodeSpace(expression string) string {
	return strings.NewReplacer(`\s`, `[\f\n\r\t\v\x{85}\p{Z}]`, `\S`, `[^\f\n\r\t\v\x{85}\p{Z}]`).Replace(expression)
}

// Dictionaries of the markers, in Russian, Kazakh and English (ТЗ 2.1, CI-03). Each is a regular expression over the
// lower-cased text, so that the inflected forms of a word are found too. Between the words of a marker any space may
// stand, a line break among them: on a photo read by OCR, and in a narrow column of a document, the words of «для
// служебного пользования» fall on different lines.
//
// Medical data (decision of the owner of 25.11.2026: «мед страховка, медицинские сведения не должны пройти») are told
// by the documents that carry them — a medical card or certificate, a diagnosis, a sick leave, a policy of medical
// insurance — and not by the words of bookkeeping: «взносы на обязательное социальное медицинское страхование» of a
// payroll is no medical document.
var markerDictionaries = map[string]*regexp.Regexp{
	"student_records": marker(`список\S*\s+студент|экзаменационн\S*\s+ведомост|ведомост\S*\s+успеваемост|зач[её]тн\S*\s+книжк|журнал\S*\s+успеваемост|транскрипт|` +
		`студенттер\s+тізім|емтихан\s+ведомос|бағалау\s+ведомос|сынақ\s+кітапша|` +
		`student\s+roster|grade\s?book|grade\s+report|transcript\s+of\s+records`),
	"confidential_marker": marker(`конфиденциальн|коммерческ\S*\s+тайн|для\s+служебного\s+пользования|не\s+для\s+распространения|` +
		`құпия|қызметтік\s+пайдалану\s+үшін|таратуға\s+жатпайды|` +
		`confidential|internal\s+use\s+only|not\s+for\s+distribution|do\s+not\s+distribute`),
	"personal_data_marker": marker(`персональн\S*\s+данн|` +
		`дербес\s+деректер|жеке\s+деректер|` +
		`personal\s+data|personally\s+identifiable|personal\s+information`),
	"medical_data": marker(`медицинск\S*\s+карт|врачебн\S*\s+тайн|диагноз|` +
		`медицинск\S*\s+справк|медицинск\S*\s+заключени|истори\S*\s+болезн|амбулаторн\S*\s+карт|эпикриз|анамнез|` +
		`лист\S*\s+(?:временной\s+)?нетрудоспособност|больничн\S*\s+лист|справк\S*\s+об\s+инвалидности|групп\S*\s+инвалидности|075/[уy]|086/[уy]|` +
		`медицинск\S*\s+страховк|медицинск\S*\s+полис|страхов\S*\s+медицинск\S*\s+полис|полис\S*\s+(?:\S+\s+){0,3}медицинск\S*\s+страхован|` +
		`медициналық\s+карта|дәрігерлік\s+құпия|диагнозы|` +
		`медициналық\s+анықтама|медициналық\s+қорытынды|ауру\s+тарихы|еңбекке\s+жарамсыздық\s+парағ|мүгедектік\s+тобы|медициналық\s+сақтандыру\s+полис|` +
		`medical\s+record|diagnosis|health\s+record|` +
		`medical\s+certificate|medical\s+history|sick\s+leave|discharge\s+summary|health\s+insurance|medical\s+insurance`),
}

func marker(expression string) *regexp.Regexp { return regexp.MustCompile(unicodeSpace(expression)) }

func wordRune(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) }

// Classify counts what the built-in detectors find in a text (at most the first 100 000 characters).
func Classify(content string) []M {
	tally := NewTally()
	tally.add(Truncate(content, 100000))
	return tally.Result()
}

// MaxTallyRunes is the longest text of one document a tally searches; the rest of a longer text is not searched.
const MaxTallyRunes = 2000000

// Tally counts what the built-in detectors find in the texts of all documents of one file (an archive holds many):
// each distinct value once across all of them, as the agent counts (agent-windows/Detectors.cs). The values stay in
// the tally; only the counts come out.
type Tally struct {
	distinct    map[string]map[string]bool
	occurrences map[string]int
}

func NewTally() *Tally {
	return &Tally{distinct: map[string]map[string]bool{}, occurrences: map[string]int{}}
}

func (t *Tally) value(id, value string) {
	set := t.distinct[id]
	if set == nil {
		set = map[string]bool{}
		t.distinct[id] = set
	}
	if len(set) < 100000 {
		set[value] = true
	}
}

// Add counts the text of one document.
func (t *Tally) Add(content string) { t.add(Truncate(content, MaxTallyRunes)) }

// AddKeyContainers counts containers of private keys found by the bytes of a file (classifier eds_key).
func (t *Tally) AddKeyContainers(count int) { t.occurrences[EDSKeyClassifier] += count }

func (t *Tally) add(content string) {
	runes := []rune(content)
	lower := strings.ToLower(content)

	// An ИИН is counted by its shape, in every text: a file, a picture read by OCR, a letter (IINsByShape).
	for _, candidate := range IINsByShape(content) {
		t.value("kz_iin", candidate)
	}
	// Runs of exactly 12 digits that are a БИН (it never has the shape of an ИИН).
	for i := 0; i < len(runes); {
		if runes[i] < '0' || runes[i] > '9' {
			i++
			continue
		}
		start := i
		for i < len(runes) && runes[i] >= '0' && runes[i] <= '9' {
			i++
		}
		if candidate := string(runes[start:i]); i-start == 12 && ValidBIN(candidate) {
			t.value("kz_bin", candidate)
		}
	}

	// Numbers must stand apart from other digits: a card inside a longer run of digits is not a card.
	apart := func(start, end int) bool {
		before, _ := lastRune(content[:start])
		after, _ := firstRune(content[end:])
		return !unicode.IsDigit(before) && !unicode.IsDigit(after)
	}
	for _, span := range cardCandidate.FindAllStringIndex(content, -1) {
		if !apart(span[0], span[1]) {
			continue
		}
		if number := strings.NewReplacer(" ", "", "-", "").Replace(content[span[0]:span[1]]); ValidCard(number) {
			t.value("payment_card", number)
		}
	}
	// A card printed next to another number: after an IIN in a row of a table («900515300018 4400 4301 2345 6789») or
	// before its expiry date («4111 1111 1111 1111 12/27»). The leftmost run above takes digits of the neighbour there
	// and finds nothing, so the whole groups of each run are tried as well (CardsInGroups).
	for _, run := range digitGroupRuns(content) {
		if !apart(run.start, run.end) {
			continue
		}
		for _, number := range CardsInGroups(run.groups) {
			t.value("payment_card", number)
		}
	}
	for _, span := range kzPhone.FindAllStringIndex(content, -1) {
		if !apart(span[0], span[1]) {
			continue
		}
		digits := strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' {
				return r
			}
			return -1
		}, content[span[0]:span[1]])
		t.value("kz_phone", digits[len(digits)-10:])
	}
	for _, match := range kzDocument.FindAllStringSubmatchIndex(content, -1) {
		if after, _ := firstRune(content[match[3]:]); !unicode.IsDigit(after) {
			t.value("kz_id_document", strings.ToUpper(content[match[2]:match[3]]))
		}
	}
	for _, span := range ibanCandidate.FindAllStringIndex(content, -1) {
		before, _ := lastRune(content[:span[0]])
		after, _ := firstRune(content[span[1]:])
		if candidate := strings.ToUpper(strings.Join(strings.Fields(content[span[0]:span[1]]), "")); !wordRune(before) && !wordRune(after) && ValidIBAN(candidate) {
			t.value("iban_kz", candidate)
		}
	}

	t.occurrences["credentials"] += len(privateKey.FindAllStringIndex(content, -1))
	for _, span := range secretAssign.FindAllStringIndex(content, -1) {
		if before, _ := lastRune(content[:span[0]]); !wordRune(before) {
			t.occurrences["credentials"]++
		}
	}
	for id, dictionary := range markerDictionaries {
		t.occurrences[id] += len(dictionary.FindAllStringIndex(lower, -1))
	}
}

// Result lists the classifiers that found something, in the order of the catalog, with their counts.
func (t *Tally) Result() []M {
	out := []M{}
	for _, item := range Catalog {
		if count := len(t.distinct[item.ID]) + t.occurrences[item.ID]; count > 0 {
			out = append(out, M{"id": item.ID, "count": float64(count)})
		}
	}
	return out
}

func lastRune(s string) (rune, bool) {
	if s == "" {
		return 0, false
	}
	runes := []rune(s[max(0, len(s)-4):])
	return runes[len(runes)-1], true
}

func firstRune(s string) (rune, bool) {
	for _, r := range s {
		return r, true
	}
	return 0, false
}

var withheld = map[string]bool{"text": true, "content": true, "password": true, "secret": true, "token": true, "body": true, "raw": true, "authorization": true}

// MinimizeMetadata drops fields that could carry document content or secrets and bounds the rest.
func MinimizeMetadata(value any, depth int) any {
	if depth > 8 {
		return "[depth_limit]"
	}
	switch v := value.(type) {
	case map[string]any:
		out := M{}
		for key, item := range v {
			if !withheld[strings.ToLower(key)] {
				out[Truncate(key, 100)] = MinimizeMetadata(item, depth+1)
			}
		}
		return out
	case []any:
		if len(v) > 100 {
			v = v[:100]
		}
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = MinimizeMetadata(item, depth+1)
		}
		return out
	case string:
		return Truncate(v, 2000)
	}
	return value
}
