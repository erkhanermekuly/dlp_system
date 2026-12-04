package core

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// The formats below are shared with release 0.5.0 and with standard tools; each test pins one of them
// to a published vector, so a change that would orphan stored data fails here first.

func TestFernetSpecificationVector(t *testing.T) {
	key := []byte("cw_0x689RpI-jtRR7oE8h_eQsKImvJapLeSbXpwF4e4=")
	token := []byte("gAAAAAAdwJ6wAAECAwQFBgcICQoLDA0ODy021cpGVWKZ_eEwCGM4BLLF_5CV9dOPmrhuVUPgJobwOz7JcbmrR64jVmpU4IwqDA==")
	plain, err := Decrypt(key, token)
	if err != nil || string(plain) != "hello" {
		t.Fatalf("Decrypt = %q, %v; want hello", plain, err)
	}
	sealed, err := Encrypt(key, []byte("секрет"))
	if err != nil {
		t.Fatal(err)
	}
	if back, err := Decrypt(key, sealed); err != nil || string(back) != "секрет" {
		t.Fatalf("round trip = %q, %v", back, err)
	}
	sealed[len(sealed)-3] ^= 1
	if _, err := Decrypt(key, sealed); err == nil {
		t.Fatal("a changed token was accepted")
	}
}

func TestTOTPRFC6238Vector(t *testing.T) {
	// RFC 6238, appendix B, SHA-1: at T=59 the 8-digit code is 94287082; six digits are its tail.
	code, err := totpOfStep("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", TOTPStep(time.Unix(59, 0)))
	if err != nil || code != "287082" {
		t.Fatalf("TOTP = %q, %v; want 287082", code, err)
	}
}

// TestTOTPAcceptsTheStepJustEnded: the code of the current step and of the one before it are taken (RFC 6238, 5.2),
// each reported with its own step so that the caller can refuse it the second time; older and later codes are not.
func TestTOTPAcceptsTheStepJustEnded(t *testing.T) {
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	moment := time.Unix(1_800_000_003, 0) // three seconds into a step
	step := TOTPStep(moment)
	code := func(offset time.Duration) string {
		value, err := totpOfStep(secret, TOTPStep(moment.Add(offset)))
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	for _, check := range []struct {
		offset time.Duration
		want   int64
	}{{0, step}, {-30 * time.Second, step - 1}, {-60 * time.Second, 0}, {30 * time.Second, 0}} {
		if got := verifyTOTPAt(secret, " "+code(check.offset)+" ", moment); got != check.want {
			t.Errorf("the code of %v matched step %d, want %d", check.offset, got, check.want)
		}
	}
	if verifyTOTPAt(secret, "", moment) != 0 || verifyTOTPAt(secret, "abcdef", moment) != 0 || verifyTOTPAt("not base32!", code(0), moment) != 0 {
		t.Fatal("an empty code, a word or a broken secret was accepted")
	}
}

func TestPasswordHash(t *testing.T) {
	hash := HashPassword("Correct-Horse-Battery-1")
	if !VerifyPassword("Correct-Horse-Battery-1", hash) || VerifyPassword("correct-horse-battery-1", hash) {
		t.Fatal("password verification is wrong")
	}
	if VerifyPassword("x", "$argon2id$v=19$m=999999999,t=3,p=4$c2FsdA$aGFzaA") {
		t.Fatal("a hash asking for absurd memory was computed")
	}
}

func TestSyncRBACPreservesLegacyAccountGrants(t *testing.T) {
	db := scratchDB(t)
	err := db.InTx(func(tx *Tx) error {
		if err := SyncRBAC(tx); err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO roles (id, name) VALUES ('auditor', 'Auditor'), ('manager', 'Manager')"); err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO role_permissions (role_id, permission_id) VALUES ('auditor', 'audit'), ('manager', 'reports')"); err != nil {
			return err
		}
		legacy := &User{ID: UID(), Username: "legacy-auditor", Name: "Legacy Auditor", Role: "auditor", Enabled: true, Source: "local"}
		if err := Insert(tx, "users", legacy); err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO user_roles (user_id, role_id) VALUES (?, 'manager')", legacy.ID); err != nil {
			return err
		}
		if err := SyncRBAC(tx); err != nil {
			return err
		}
		stored, err := Get[User](tx, "SELECT * FROM users WHERE id=?", legacy.ID)
		if err != nil {
			return err
		}
		if stored == nil || stored.Role != "auditor" || !stored.Enabled {
			t.Fatalf("legacy account assignment changed: %+v", stored)
		}
		roles, permissions, err := Effective(tx, stored)
		if err != nil {
			return err
		}
		if strings.Join(Keys(roles), ",") != "auditor,manager" || strings.Join(Keys(permissions), ",") != "audit,reports" {
			t.Fatalf("legacy account access changed: roles %v, permissions %v", roles, permissions)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCanonicalJSON(t *testing.T) {
	got := string(Canonical(M{"b": 1, "a": "я \"x\"\n", "c": []any{true, nil, 1.5}, "d": M{"z": 0, "y": "</a>"}}))
	want := `{"a":"я \"x\"\n","b":1,"c":[true,null,1.5],"d":{"y":"</a>","z":0}}`
	if got != want {
		t.Fatalf("Canonical =\n%s\nwant\n%s", got, want)
	}
	// Numbers keep the form they were stored in: a seal computed over 1.0 must not be checked against 1.
	if got := string(Canonical(M{"n": JSON("1.0")})); got != `{"n":1.0}` {
		t.Fatalf("Canonical kept %s", got)
	}
}

func TestKazakhstanIdentifiers(t *testing.T) {
	// Twelve digits with a correct control digit, built here rather than taken from a person.
	digits := []int{9, 0, 0, 1, 0, 1, 3, 0, 0, 1, 2}
	sum := 0
	for i, d := range digits {
		sum += d * (i + 1)
	}
	if sum%11 == 10 {
		t.Skip("the sample needs the second weight row")
	}
	iin := ""
	for _, d := range append(digits, sum%11) {
		iin += string(rune('0' + d))
	}
	if !ValidIIN(iin) || ValidIIN("000000000000") || ValidIIN(iin[:11]+string(rune('0'+(sum%11+1)%10))) {
		t.Fatalf("ValidIIN is wrong for %s", iin)
	}
	if ValidIBAN("KZ00000000000000000000") {
		t.Fatal("an IBAN with a wrong check number was accepted")
	}
	found := Classify("ИИН " + iin + ", пароль: hunter2secret")
	seen := map[string]bool{}
	for _, item := range found {
		seen[item["id"].(string)] = true
	}
	if !seen["kz_iin"] || !seen["credentials"] {
		t.Fatalf("Classify = %v", found)
	}
}

// withControl completes 11 digits with the control digit of an IIN or a BIN ("" when the number cannot have one).
func withControl(eleven string) string {
	digits := make([]int, 11)
	for i, r := range eleven {
		digits[i] = int(r - '0')
	}
	check := 0
	for i, d := range digits {
		check += d * (i + 1)
	}
	if check %= 11; check == 10 {
		check = 0
		for i, w := range []int{3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2} {
			check += digits[i] * w
		}
		if check %= 11; check == 10 {
			return ""
		}
	}
	return eleven + string(rune('0'+check))
}

func counted(text string) map[string]int {
	out := map[string]int{}
	for _, item := range Classify(text) {
		out[item["id"].(string)] = int(item["count"].(float64))
	}
	return out
}

func TestKazakhstanDetectors(t *testing.T) {
	// Generated numbers, not anyone's: a person born 1 Feb 1995 (male, 1900s) and a resident company of May 2010.
	iin, bin := withControl("95020130012"), withControl("10054000123")
	if iin == "" || bin == "" {
		t.Fatal("pick other samples")
	}
	if !ValidIIN(iin) || ValidBIN(iin) || !ValidBIN(bin) || ValidIIN(bin) {
		t.Fatalf("IIN %s BIN %s", iin, bin)
	}
	if bad := withControl("95130130012"); bad != "" && ValidIIN(bad) { // month 13
		t.Fatal("an IIN with month 13 was accepted")
	}
	if bad := withControl("95020170012"); bad != "" && ValidIIN(bad) { // century digit 7
		t.Fatal("an IIN with century digit 7 was accepted")
	}

	// Cards: test numbers of the payment systems, valid by Luhn.
	for _, card := range []string{"4111111111111111", "5555555555554444", "378282246310005", "2200000000000004"} {
		if !ValidCard(card) {
			t.Errorf("card %s rejected", card)
		}
	}
	for _, card := range []string{"4111111111111112", "1234567812345670", "9111111111111111"} {
		if ValidCard(card) {
			t.Errorf("card %s accepted", card)
		}
	}

	text := "Студент: ИИН " + iin + ", БИН работодателя " + bin + ".\n" +
		"Карта 4111 1111 1111 1111, ещё раз 4111-1111-1111-1111; и 5555555555554444.\n" +
		"Не карта: 41111111111111111111 (20 цифр), счёт 1234567812345670.\n" +
		"Тел.: +7 (701) 234-56-78, 8 727 250 10 20; российский +7 916 123-45-67 не считается.\n" +
		"Удостоверение личности № 043512345, паспорт N12345678; просто число 987654321.\n" +
		"Жеке куәлік 012345678. Personal data of the student; дербес деректер; персональных данных.\n" +
		"СТРОГО КОНФИДЕНЦИАЛЬНО. Құпия. Internal use only.\n" +
		"Зачётная книжка, экзаменационная ведомость, емтихан ведомосі, gradebook.\n" +
		"Медицинская карта, диагноз; медициналық карта; medical record."
	got := counted(text)
	want := map[string]int{"kz_iin": 1, "kz_bin": 1, "payment_card": 2, "kz_phone": 2, "kz_id_document": 3,
		"personal_data_marker": 3, "confidential_marker": 3, "student_records": 4, "medical_data": 4}
	for id, n := range want {
		if got[id] != n {
			t.Errorf("%s: %d, want %d (all: %v)", id, got[id], n, got)
		}
	}
	for _, id := range []string{"iban_kz", "credentials"} {
		if got[id] != 0 {
			t.Errorf("%s found in %v", id, got)
		}
	}
	for _, item := range Catalog {
		if item.Name == "" || item.Description == "" || !KnownClassifier(item.ID) {
			t.Errorf("catalog entry %+v", item)
		}
	}
}

func TestRuleEvaluation(t *testing.T) {
	policy := DefaultPolicy()
	policy.Name, policy.Channel, policy.Condition, policy.Value, policy.Exceptions = "rule", "file", "regex", `договор\s+№\d+`, []string{"public"}
	if err := policy.Validate(); err != nil {
		t.Fatal(err)
	}
	hit := Evaluate(&policy, "file.created", M{"path": `C:\docs\Договор №17.docx`}, false)
	miss := Evaluate(&policy, "file.created", M{"path": `C:\public\Договор №17.docx`}, false)
	other := Evaluate(&policy, "usb.device_connected", M{"path": `Договор №17`}, false)
	if hit["matched"] != true || miss["matched"] != false || other["matched"] != false {
		t.Fatalf("matched: %v %v %v", hit["matched"], miss["matched"], other["matched"])
	}
	policy.Value = `(?<=x)y` // look-behind is not RE2
	if policy.Validate() == nil {
		t.Fatal("an expression the engine cannot run was accepted")
	}
}

// A letter from web mail is decided by its content only, and an exception spares it only when it spares every
// recipient.
func TestLetterRules(t *testing.T) {
	found := []any{M{"id": "kz_iin", "count": float64(1)}}
	letter := func(recipients ...any) M {
		return M{"subject": "Список", "domain": "mail.kaztbu.edu.kz", "recipients": recipients, "classifications": found}
	}
	cut := func(recipients ...any) M {
		m := letter(recipients...)
		m["recipients_truncated"] = true
		return m
	}
	rule := DefaultPolicy()
	rule.Channel, rule.Condition, rule.Value, rule.Exceptions, rule.Mode = "web", "classifier", "kz_iin", []string{"@kaztbu.edu.kz"}, "block"
	tally := DefaultPolicy()
	tally.Channel, tally.Condition, tally.Value, tally.Mode = "web", "any", "", "audit"
	cases := []struct {
		name    string
		policy  *PolicyConfig
		event   string
		details M
		want    bool
	}{
		{"one recipient outside", &rule, LetterEvent, letter("dean@kaztbu.edu.kz", "someone@gmail.com"), true},
		{"all recipients inside", &rule, LetterEvent, letter("dean@kaztbu.edu.kz", "HR@KAZTBU.EDU.KZ"), false},
		{"inside but the list was cut", &rule, LetterEvent, cut("dean@kaztbu.edu.kz"), true},
		{"no recipients known", &rule, LetterEvent, letter(), true},
		{"a rule on any file, a letter", &tally, LetterEvent, letter("someone@gmail.com"), false},
		{"a rule on any file, a file", &tally, "web.upload", M{"filename": "a.pdf", "domain": "mail.kaztbu.edu.kz"}, true},
	}
	for _, c := range cases {
		if got := Evaluate(c.policy, c.event, c.details, false)["matched"]; got != c.want {
			t.Errorf("%s: matched %v, want %v", c.name, got, c.want)
		}
	}
}

// A rule of the channel «app» knows a messenger by the identifier the agent gives it and any other program by the
// name of its file; a rule that closes a program has nothing to register of what the program sends.
func TestProgramRules(t *testing.T) {
	policy := DefaultPolicy()
	policy.Name, policy.Channel, policy.Condition, policy.Value, policy.Mode, policy.InspectContent = "programs", "app", "application", " Telegram, AnyDesk.EXE ,telegram", "block", true
	if err := policy.Validate(); err != nil {
		t.Fatal(err)
	}
	if policy.Value != "telegram,anydesk.exe" || policy.InspectContent {
		t.Fatalf("normalised to %q, inspect_content %v", policy.Value, policy.InspectContent)
	}
	matched := func(config PolicyConfig, eventType, application, program string) bool {
		return Evaluate(&config, eventType, M{"application": application, "program": program}, false)["matched"] == true
	}
	watching := policy
	watching.Mode = "alert"
	for name, ok := range map[string]bool{
		"a messenger of the list":            matched(policy, "app.launch_blocked", "telegram", "Telegram.exe"),
		"another program by its file":        matched(policy, "app.launch_blocked", "", "ANYDESK.exe"),
		"a messenger that is not listed":     !matched(policy, "app.launched", "viber", "Viber.exe"),
		"a file name is not an identifier":   !matched(policy, "app.launched", "anydesk.exe", "other.exe"),
		"a transfer under a closing rule":    !matched(policy, "app.file_transfer", "telegram", "Telegram.exe"),
		"a transfer under a watching rule":   matched(watching, "app.file_transfer", "telegram", "Telegram.exe"),
		"an event of another channel":        !matched(policy, "file.created", "telegram", "Telegram.exe"),
		"the agent confirms it as «program»": AgentReceipt(&policy) == "program" && AgentReceipt(&watching) == "",
	} {
		if !ok {
			t.Errorf("wrong: %s", name)
		}
	}
	if Evaluate(&policy, "app.launch_blocked", M{"application": "telegram"}, false)["enforcement_status"] != "program" {
		t.Error("the check of a rule must say that the agent closes the program")
	}
	var tooMany []string
	for i := 0; i < 21; i++ {
		tooMany = append(tooMany, "app"+strconv.Itoa(i)+".exe")
	}
	for _, wrong := range []func(*PolicyConfig){
		func(p *PolicyConfig) { p.Value = "icq" },
		func(p *PolicyConfig) { p.Value = "my app.exe" },
		func(p *PolicyConfig) { p.Value = "" },
		func(p *PolicyConfig) { p.Value = strings.Join(tooMany, ",") },
		func(p *PolicyConfig) { p.Condition = "any" },
		func(p *PolicyConfig) { p.Channel = "file" },
		func(p *PolicyConfig) { p.Location = "removable" },
	} {
		config := policy
		wrong(&config)
		if config.Validate() == nil {
			t.Errorf("accepted: %+v", config)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	if CompareVersions("0.2.9", "0.3.0") >= 0 || CompareVersions("0.10.0", "0.9.9") <= 0 || CompareVersions("1.0", "1.0") != 0 {
		t.Fatal("version order is wrong")
	}
}

func TestReadyMadePolicies(t *testing.T) {
	// What the Windows agent recognises by itself: a ready-made rule on another classifier would never match there.
	agentKnows := map[string]bool{"kz_iin": true, "iban_kz": true, "credentials": true, "student_records": true, "confidential_marker": true, "eds_key": true, "payment_card": true, "kz_id_document": true,
		"personal_data_marker": true, "kz_phone": true, "medical_data": true}
	templates := PolicyTemplates()
	seen := map[string]bool{}
	for i := range templates {
		item := templates[i]
		if seen[item.Key] || item.Key == "" || item.Why == "" {
			t.Errorf("%q: the key must be unique and the purpose stated", item.Key)
		}
		seen[item.Key] = true
		config := item.Config
		if err := config.Validate(); err != nil {
			t.Errorf("%s is not a valid policy: %v", item.Key, err)
		}
		if reason, err := BlockPublishError(nil, &config); err != nil || reason != "" {
			t.Errorf("%s cannot be published: %s %v", item.Key, reason, err)
		}
		if config.Condition == "classifier" && !agentKnows[config.Value] {
			t.Errorf("%s uses the classifier %s the agent does not know", item.Key, config.Value)
		}
		if config.Department != "" || config.Group != "" || len(config.EndpointIDs) != 0 {
			t.Errorf("%s must apply to every device", item.Key)
		}
		for j := range templates[:i] {
			if config.SameRule(&templates[j].Config) {
				t.Errorf("%s repeats the rule of %s", item.Key, templates[j].Key)
			}
		}
	}
	if !seen["removable_iin_block"] || !templates[0].Config.BlocksOnRemovable() {
		t.Error("the set must block files with an IIN on removable media")
	}
	inBrowser := 0
	for i := range templates {
		if templates[i].Config.BlocksInBrowser() {
			inBrowser++
		}
	}
	if !seen["web_iin_block"] || !seen["web_eds_key_block"] || !seen["web_card_block"] || inBrowser < 6 {
		t.Error("the set must block files with personal data, cards and keys sent through a browser")
	}
	// AI services: the launches of their desktop applications are registered from the first day; the stricter rules
	// and the ban on the applications are offered as drafts, each limited to the sites of the AI services.
	for i := range templates {
		item := templates[i]
		switch {
		case item.Key == "app_ai_audit":
			if item.Optional || item.Config.Mode != "audit" || item.Config.CreateIncident || item.Config.Value != strings.Join(AIApplications, ",") {
				t.Errorf("app_ai_audit must register every AI application without an incident: %+v", item.Config)
			}
		case item.Key == "app_ai_block":
			if !item.Optional || !item.Config.BlocksPrograms() || len(strings.Split(item.Config.Value, ",")) != len(AIApplications) {
				t.Errorf("app_ai_block must be an optional ban on every AI application: %+v", item.Config)
			}
		case strings.HasPrefix(item.Key, "ai_"):
			if !item.Optional || !item.Config.BlocksInBrowser() || len(item.Config.Sites) != 1 || item.Config.Sites[0] != "category:ai" || !item.Config.InspectContent {
				t.Errorf("%s must be an optional block for the AI services only: %+v", item.Key, item.Config)
			}
		}
	}
	if !seen["app_ai_audit"] || !seen["app_ai_block"] || !seen["ai_personal_data_block"] || !seen["ai_invoices_block"] || !seen["ai_university_block"] {
		t.Error("the set must cover the AI services")
	}
}

// What the agent took off the clipboard before the desktop application of an AI service could receive it is decided
// by the rules of the channel «web» for the site of the service, like text pasted on that site.
func TestClipboardOfAIApplications(t *testing.T) {
	policy := DefaultPolicy()
	policy.Name, policy.Channel, policy.Condition, policy.Value, policy.Mode, policy.InspectContent = "ИИН в ИИ-сервисах", "web", "classifier", "kz_iin", "block", true
	policy.Sites = []string{"category:ai"}
	if err := policy.Validate(); err != nil {
		t.Fatal(err)
	}
	found := []any{M{"id": "kz_iin", "count": float64(1)}}
	pasted := func(domain string) M {
		return M{"subject": "", "domain": domain, "how": "clipboard", "application": "chatgpt", "recipients": []any{}, "classifications": found,
			"inspection_status": "inspected", "enforcement_status": "blocked", "enforcement_mechanism": ClipboardMechanism}
	}
	for name, ok := range map[string]bool{
		"text for the application of an AI service":    Evaluate(&policy, LetterEvent, pasted("chatgpt.com"), false)["matched"] == true,
		"a file copied for it":                         Evaluate(&policy, "web.upload", pasted("claude.ai"), false)["matched"] == true,
		"a program whose site is no AI service":        Evaluate(&policy, LetterEvent, pasted("cursor.example"), false)["matched"] != true,
		"the agent confirms the rule as for a browser": AgentReceipt(&policy) == "browser" && EnforcementMechanism(&policy) == BrowserMechanism,
	} {
		if !ok {
			t.Errorf("wrong: %s", name)
		}
	}
	// An AI application is named in a rule for programs like a messenger.
	programs := DefaultPolicy()
	programs.Name, programs.Channel, programs.Condition, programs.Value, programs.Mode = "ИИ-приложения", "app", "application", "ChatGPT, claude,copilot.exe", "audit"
	if err := programs.Validate(); err != nil || programs.Value != "chatgpt,claude,copilot.exe" {
		t.Fatalf("%v, normalised to %q", err, programs.Value)
	}
	if Evaluate(&programs, "app.launched", M{"application": "claude", "program": "claude.exe"}, false)["matched"] != true {
		t.Error("the launch of an AI application must match the rule that names it")
	}
}

func TestKeyContainers(t *testing.T) {
	// PFX headers as the tools write them: OpenSSL and Windows (definite lengths), BouncyCastle — the keys of
	// НУЦ РК — (indefinite lengths), and a short container.
	definite := []byte{0x30, 0x82, 0x0a, 0x10, 0x02, 0x01, 0x03, 0x30, 0x82, 0x09, 0xd6, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x82, 0x09, 0xc7}
	indefinite := []byte{0x30, 0x80, 0x02, 0x01, 0x03, 0x30, 0x80, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x80, 0x24, 0x80, 0x04, 0x82, 0x03, 0xe8}
	short := []byte{0x30, 0x7e, 0x02, 0x01, 0x03, 0x30, 0x48, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x3b, 0x04, 0x39, 0x30, 0x37, 0x30, 0x35}
	for name, data := range map[string][]byte{"definite": definite, "indefinite": indefinite, "short": short} {
		if kinds := KeyContainers(data); len(kinds) != 1 || kinds[0] != "pkcs12" {
			t.Errorf("%s PFX: %v", name, kinds)
		}
	}
	for name, data := range map[string][]byte{
		"a certificate (X.509, not a key)": {0x30, 0x82, 0x03, 0x4a, 0x30, 0x82, 0x02, 0x32, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x08, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x30, 0x0d, 0x06},
		"a PKCS#7 signature":               {0x30, 0x82, 0x05, 0x00, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02, 0xa0, 0x82, 0x04, 0xf1, 0x30, 0x82, 0x04, 0xed, 0x02, 0x01, 0x01},
		"version 3 of something else":      {0x30, 0x82, 0x0a, 0x10, 0x02, 0x01, 0x03, 0x30, 0x82, 0x09, 0xd6, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0xa0, 0x82, 0x09, 0xc7},
		"a PDF":                            []byte("%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj"),
		"a public key":                     []byte("-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----\n"),
		"a truncated file":                 {0x30, 0x82},
		"nothing":                          {},
	} {
		if kinds := KeyContainers(data); len(kinds) != 0 {
			t.Errorf("%s was taken for %v", name, kinds)
		}
	}
	for want, data := range map[string][]byte{
		"jks":               {0xfe, 0xed, 0xfe, 0xed, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01},
		"jceks":             {0xce, 0xce, 0xce, 0xce, 0x00, 0x00, 0x00, 0x02},
		"pem_private_key":   []byte("Bag Attributes\n-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFHDBO\n-----END ENCRYPTED PRIVATE KEY-----\n"),
		"putty_private_key": []byte("PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: aes256-cbc\n"),
	} {
		if kinds := KeyContainers(data); len(kinds) != 1 || kinds[0] != want {
			t.Errorf("%s: %v", want, kinds)
		}
	}
	// The rule on the classifier matches on the kind of the file, with no text at all.
	rule := DefaultPolicy()
	rule.Channel, rule.Condition, rule.Value, rule.InspectContent = "file", "classifier", EDSKeyClassifier, true
	if matched, _ := matches(&rule, "file.inspected", M{"text": "", "key_containers": []any{"pkcs12"}}, false); !matched {
		t.Error("a key container in a checked document did not match the rule")
	}
	if matched, _ := matches(&rule, "file.inspected", M{"classifications": []any{M{"id": EDSKeyClassifier, "count": float64(1)}}}, false); !matched {
		t.Error("a key container reported by an agent did not match the rule")
	}
	if matched, _ := matches(&rule, "file.inspected", M{"text": "обычный текст", "key_containers": []any{}}, false); matched {
		t.Error("an ordinary document matched the rule on key containers")
	}
}
