package core

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// PolicyConfig is the content of a policy version, as edited in the console and delivered to agents.
type PolicyConfig struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Channel     string   `json:"channel"`   // usb | file | web | email | print
	Category    string   `json:"category"`  // data category label
	Condition   string   `json:"condition"` // any | untrusted | keyword | regex | extension | classifier
	Value       string   `json:"value"`
	Department  string   `json:"department"`
	Group       string   `json:"group"`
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
}

// DefaultPolicy holds the values of fields a request or an older stored version does not carry.
func DefaultPolicy() PolicyConfig {
	return PolicyConfig{Channel: "usb", Category: "confidential", Condition: "untrusted", EndpointIDs: []string{}, Exceptions: []string{}, Severity: "high", Mode: "alert", CreateIncident: true, MinimumMatches: 1, USBAction: "observe", Location: "any"}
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
	var v Check
	v.Len("name", p.Name, 3, 200)
	v.Len("description", p.Description, 0, 2000)
	v.OneOf("channel", p.Channel, "usb", "file", "web", "email", "print")
	v.Len("category", p.Category, 0, 100)
	v.OneOf("condition", p.Condition, "any", "untrusted", "keyword", "regex", "extension", "classifier")
	v.Len("value", p.Value, 0, 500)
	v.Len("department", p.Department, 0, 200)
	v.Len("group", p.Group, 0, 200)
	v.Max("endpoint_ids", len(p.EndpointIDs), 500)
	v.Max("exceptions", len(p.Exceptions), 100)
	v.OneOf("severity", p.Severity, "low", "medium", "high", "critical")
	v.OneOf("mode", p.Mode, "audit", "alert", "block", "approval")
	v.Range("minimum_matches", p.MinimumMatches, 1, 1000)
	v.OneOf("usb_action", p.USBAction, "observe", "deny_write", "deny_all")
	v.OneOf("location", p.Location, "any", "removable", "untrusted_removable")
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
		return Invalid("", "Ограничение «съёмный носитель» применимо только к файловому каналу")
	case (p.Condition == "keyword" || p.Condition == "regex" || p.Condition == "extension") && strings.TrimSpace(p.Value) == "":
		return Invalid("", "Укажите значение условия")
	case p.Condition == "classifier" && !KnownClassifier(p.Value):
		return Invalid("", "Неизвестный классификатор")
	case p.Condition == "classifier" && !p.InspectContent:
		return Invalid("", "Включите разрешённую проверку содержимого")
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
		p.Group == other.Group && same(p.EndpointIDs, other.EndpointIDs) && same(p.Exceptions, other.Exceptions) &&
		p.MinimumMatches == other.MinimumMatches && p.InspectContent == other.InspectContent && p.USBAction == other.USBAction && p.Location == other.Location
}

// Assigned reports whether the policy applies to the device: department, group and explicit list all have to agree.
func Assigned(config *PolicyConfig, endpoint *Endpoint) bool {
	if config.Department != "" && config.Department != endpoint.Department {
		return false
	}
	if config.Group != "" && !endpoint.InGroup(config.Group) {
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

// matches decides whether an event satisfies the rule. localMatch: the agent already matched this
// keyword or regex rule against content that never leaves the workstation.
func matches(config *PolicyConfig, eventType string, details M, localMatch bool) (bool, error) {
	if strings.SplitN(eventType, ".", 2)[0] != config.Channel {
		return false, nil
	}
	if config.Location != "any" && config.Location != "" {
		// The agent marks files written to removable media; whether the medium is trusted is decided by the server.
		if removable, _ := details["removable"].(bool); !removable {
			return false, nil
		}
		if trusted, isBool := details["trusted"].(bool); config.Location == "untrusted_removable" && (!isBool || trusted) {
			return false, nil
		}
	}
	// A letter sent from web mail has no file: it is decided by its content only, never by «any file» or an extension.
	if eventType == LetterEvent && (config.Condition == "any" || config.Condition == "extension") {
		return false, nil
	}
	parts := make([]string, 0, 6)
	for _, key := range []string{"path", "filename", "text", "domain", "serial", "device_type"} {
		parts = append(parts, text(details[key]))
	}
	haystack := strings.ToLower(strings.Join(parts, " "))
	excepted := []string{}
	for _, exception := range config.Exceptions {
		if exception == "" {
			continue
		}
		if strings.Contains(haystack, strings.ToLower(exception)) {
			return false, nil
		}
		excepted = append(excepted, strings.ToLower(exception))
	}
	// A letter whose recipient list was cut (too many to send) is never spared by a recipient exception: a dropped
	// address could be an outside one. The agent decided the same way.
	if truncated, _ := details["recipients_truncated"].(bool); !truncated && recipientsExcepted(details["recipients"], excepted) {
		return false, nil
	}
	switch config.Condition {
	case "any":
		return true, nil
	case "untrusted":
		trusted, isBool := details["trusted"].(bool)
		return isBool && !trusted, nil
	case "classifier":
		var found []any
		if content, present := details["text"]; present {
			for _, item := range Classify(text(content)) {
				found = append(found, item)
			}
		} else {
			found, _ = details["classifications"].([]any)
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
		for _, word := range strings.Split(config.Value, ",") {
			if word = strings.ToLower(strings.TrimSpace(word)); word != "" && strings.Contains(haystack, word) {
				return true, nil
			}
		}
		return false, nil
	case "extension":
		name, present := details["path"]
		if !present {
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
	return expression.MatchString(Truncate(haystack, 100000)), nil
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
		switch {
		case config.BlocksOnRemovable():
			enforcement = "quarantine"
		case config.BlocksInBrowser():
			enforcement = "browser"
		case config.DeniesUntrustedMedia():
			enforcement = "eject"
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
	{"kz_iin", "ИИН РК", "12 цифр: дата рождения, признак века и пола, контрольный разряд по двум циклам весов; реестр не проверяется"},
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
	{"medical_data", "Медицинские сведения", "Медицинская карта, диагноз, врачебная тайна — на русском, казахском и английском"},
}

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
	ibanCandidate = regexp.MustCompile(`(?i)KZ[0-9]{2}[A-Z0-9]{16}`)
	privateKey    = regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`)
	secretAssign  = regexp.MustCompile(`(?i)(?:password|пароль|api[_-]?key|secret)\s*[:=]\s*\S{6,}`)
	// Digits in groups split by single spaces or dashes, 13–19 digits in all.
	cardCandidate = regexp.MustCompile(`[0-9](?:[ -]?[0-9]){12,18}`)
	// +7 or 8, then a code beginning with 7 (Kazakhstan; Russia's codes begin with 3, 4, 8 or 9) and seven digits.
	kzPhone = regexp.MustCompile(`(?:\+7|8)[ \t(-]*7[0-9]{2}[ \t)-]*[0-9]{3}[ \t-]*[0-9]{2}[ \t-]*[0-9]{2}`)
	// The number of an identity card (9 digits) or passport (N and 8 digits) shortly after a word that names it.
	kzDocument = regexp.MustCompile(`(?i)(?:удостоверени[еяю]\s+личности|уд\.\s*личн\.?|жеке\s+куәлі[кг]\S*|төлқұжат\S*|паспорт\S*|identity\s+card|id\s+card|passport)[^0-9\n]{0,30}?(?:№\s*)?(N?[0-9]{8,9})\b`)
)

// Dictionaries of the markers, in Russian, Kazakh and English (ТЗ 2.1, CI-03). Each is a regular expression over the
// lower-cased text, so that the inflected forms of a word are found too.
var markerDictionaries = map[string]*regexp.Regexp{
	"student_records": regexp.MustCompile(`список\S* студент|экзаменационн\S* ведомост|ведомост\S* успеваемост|зач[её]тн\S* книжк|журнал\S* успеваемост|транскрипт|` +
		`студенттер тізім|емтихан ведомос|бағалау ведомос|сынақ кітапша|` +
		`student roster|grade ?book|grade report|transcript of records`),
	"confidential_marker": regexp.MustCompile(`конфиденциальн|коммерческ\S* тайн|для служебного пользования|не для распространения|` +
		`құпия|қызметтік пайдалану үшін|таратуға жатпайды|` +
		`confidential|internal use only|not for distribution|do not distribute`),
	"personal_data_marker": regexp.MustCompile(`персональн\S* данн|` +
		`дербес деректер|жеке деректер|` +
		`personal data|personally identifiable|personal information`),
	"medical_data": regexp.MustCompile(`медицинск\S* карт|врачебн\S* тайн|диагноз|` +
		`медициналық карта|дәрігерлік құпия|диагнозы|` +
		`medical record|diagnosis|health record`),
}

func wordRune(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) }

// Classify counts what the built-in detectors find in a text (at most the first 100 000 characters).
func Classify(content string) []M {
	runes := []rune(Truncate(content, 100000))
	content = string(runes)
	lower := strings.ToLower(content)
	counts := map[string]int{}

	// Runs of exactly 12 digits, each distinct value once.
	seen := map[string]bool{}
	for i := 0; i < len(runes); {
		if runes[i] < '0' || runes[i] > '9' {
			i++
			continue
		}
		start := i
		for i < len(runes) && runes[i] >= '0' && runes[i] <= '9' {
			i++
		}
		if candidate := string(runes[start:i]); i-start == 12 && !seen[candidate] {
			seen[candidate] = true
			switch {
			case ValidIIN(candidate):
				counts["kz_iin"]++
			case ValidBIN(candidate):
				counts["kz_bin"]++
			}
		}
	}

	// Numbers must stand apart from other digits: a card inside a longer run of digits is not a card.
	apart := func(start, end int) bool {
		before, _ := lastRune(content[:start])
		after, _ := firstRune(content[end:])
		return !unicode.IsDigit(before) && !unicode.IsDigit(after)
	}
	seen = map[string]bool{}
	for _, span := range cardCandidate.FindAllStringIndex(content, -1) {
		if !apart(span[0], span[1]) {
			continue
		}
		number := strings.NewReplacer(" ", "", "-", "").Replace(content[span[0]:span[1]])
		if !seen[number] && ValidCard(number) {
			seen[number] = true
			counts["payment_card"]++
		}
	}
	seen = map[string]bool{}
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
		number := digits[len(digits)-10:]
		if !seen[number] {
			seen[number] = true
			counts["kz_phone"]++
		}
	}
	seen = map[string]bool{}
	for _, match := range kzDocument.FindAllStringSubmatch(content, -1) {
		if number := match[1]; !seen[number] {
			seen[number] = true
			counts["kz_id_document"]++
		}
	}

	seen = map[string]bool{}
	for _, span := range ibanCandidate.FindAllStringIndex(content, -1) {
		before, _ := lastRune(content[:span[0]])
		after, _ := firstRune(content[span[1]:])
		candidate := content[span[0]:span[1]]
		if wordRune(before) || wordRune(after) || seen[candidate] {
			continue
		}
		seen[candidate] = true
		if ValidIBAN(candidate) {
			counts["iban_kz"]++
		}
	}

	counts["credentials"] = len(privateKey.FindAllStringIndex(content, -1))
	for _, span := range secretAssign.FindAllStringIndex(content, -1) {
		if before, _ := lastRune(content[:span[0]]); !wordRune(before) {
			counts["credentials"]++
		}
	}
	for id, dictionary := range markerDictionaries {
		counts[id] += len(dictionary.FindAllStringIndex(lower, -1))
	}
	out := []M{}
	for _, item := range Catalog {
		if counts[item.ID] > 0 {
			out = append(out, M{"id": item.ID, "count": float64(counts[item.ID])})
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
