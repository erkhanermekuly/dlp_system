package oversight

import (
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"universitydlp/internal/core"
)

// PV-05: the quarterly report on privileged roles for the auditor. The report lists the actual role assignments,
// including those preserved during upgrade, with sign-in method, MFA, emergency status and changes in the sealed
// audit log, the register of privileged accounts of the protected servers (PV-01) and how often the emergency
// account and direct access to the database were used. When a quarter ends the server keeps the report as it was
// then (report_snapshots, sealed with the audit key) and mails the auditor; a later request for that quarter returns
// the kept copy, so a change made afterwards cannot rewrite what the auditor was given.

const reportKind = "privileged_roles"

var quarterShape = regexp.MustCompile(`^(\d{4})-Q([1-4])$`)

// quarter is [from, to) of a period «2026-Q4».
type quarter struct {
	Name     string
	From, To time.Time
}

func parseQuarter(text string) (quarter, error) {
	m := quarterShape.FindStringSubmatch(text)
	if m == nil {
		return quarter{}, core.Invalid("period", "Квартал указывается как 2026-Q4")
	}
	year, _ := strconv.Atoi(m[1])
	number, _ := strconv.Atoi(m[2])
	from := time.Date(year, time.Month(3*(number-1)+1), 1, 0, 0, 0, 0, time.UTC)
	return quarter{Name: text, From: from, To: from.AddDate(0, 3, 0)}, nil
}

func quarterOf(moment time.Time) quarter {
	moment = moment.UTC()
	number := (int(moment.Month())-1)/3 + 1
	q, _ := parseQuarter(fmt.Sprintf("%d-Q%d", moment.Year(), number))
	return q
}

func (q quarter) title() string {
	roman := []string{"I", "II", "III", "IV"}[(int(q.From.Month())-1)/3]
	return roman + " квартал " + strconv.Itoa(q.From.Year())
}

// accountActions are the records about accounts and rights the report lists.
var accountActions = []string{"user.created", "user.enabled", "user.disabled", "user.access_changed", "user.password_reset", "user.emergency_changed",
	"user.emergency_assigned", "rbac.single_role", "auth.break_glass", "auth.mfa_enabled", "auth.password_changed", "auth.recovery_codes_regenerated",
	"auth.directory_user_created", "auth.sso_user_created", "auth.session_revoked", "oversight.security_head_changed", "watch.account_added", "watch.account_removed",
	"privileged.account_added", "privileged.account_removed", "directory.settings_updated", "sso.settings_updated"}

var actionTitle = map[string]string{
	"user.created": "Создана учётная запись", "user.enabled": "Учётная запись включена", "user.disabled": "Учётная запись отключена",
	"user.access_changed": "Изменены права", "user.password_reset": "Сброшен пароль", "user.emergency_changed": "Изменён признак аварийной учётной записи",
	"user.emergency_assigned": "Назначена аварийной", "rbac.single_role": "Роли сведены к одной", "auth.break_glass": "Аварийное восстановление с сервера",
	"auth.mfa_enabled": "Включена MFA", "auth.password_changed": "Сменён пароль", "auth.recovery_codes_regenerated": "Новые резервные коды",
	"auth.directory_user_created": "Создана из каталога AD", "auth.sso_user_created": "Создана при входе через Keycloak",
	"auth.session_revoked": "Отозван сеанс", "oversight.security_head_changed": "Изменены получатели оповещений ИБ",
	"privileged.account_added": "Добавлена в перечень привилегированных", "privileged.account_removed": "Исключена из перечня привилегированных",
	"watch.account_added": "Добавлена в перечень привилегированных (серверы)", "watch.account_removed": "Исключена из перечня привилегированных (серверы)",
	"directory.settings_updated": "Изменены настройки каталога AD", "sso.settings_updated": "Изменены настройки Keycloak",
}

// buildReport reads the report of a quarter from the database as it is now.
func buildReport(t *core.Tx, q quarter) (core.M, error) {
	users, err := core.Select[core.User](t, "SELECT * FROM users ORDER BY username")
	if err != nil {
		return nil, err
	}
	type role struct {
		ID   string `db:"id"`
		Name string `db:"name"`
	}
	catalogue, err := core.Select[role](t, "SELECT id, name FROM roles")
	if err != nil {
		return nil, err
	}
	roleName := map[string]string{}
	for _, r := range catalogue {
		roleName[r.ID] = r.Name
	}
	accounts := []core.M{}
	for i := range users {
		user := &users[i]
		held, _, err := core.Effective(t, user)
		if err != nil {
			return nil, err
		}
		roles := []string{}
		privileged := user.Emergency
		for _, id := range core.Keys(held) {
			privileged = privileged || core.Privileged[id]
			if name := roleName[id]; name != "" {
				roles = append(roles, name)
			} else {
				roles = append(roles, id)
			}
		}
		lastLogin, err := core.Scalar[string](t, "SELECT max(created_at) FROM audit_log WHERE actor=? AND action='auth.login'", user.Username)
		if err != nil {
			return nil, err
		}
		source := user.Source
		if source == "" {
			source = "local"
		}
		accounts = append(accounts, core.M{"username": user.Username, "name": user.Name, "roles": roles, "source": source,
			"enabled": user.Enabled, "privileged": privileged, "mfa": user.MFAEnabled, "emergency": user.Emergency, "last_login": lastLogin})
	}
	from, to := core.Stamp(q.From), core.Stamp(q.To)
	list, args := core.In(accountActions)
	records, err := core.Select[core.Audit](t, "SELECT * FROM audit_log WHERE created_at>=? AND created_at<? AND action IN ("+list+") ORDER BY created_at",
		append([]any{from, to}, args...)...)
	if err != nil {
		return nil, err
	}
	changes := []core.M{}
	for _, record := range records {
		changes = append(changes, core.M{"at": record.CreatedAt, "actor": record.Actor, "action": record.Action, "title": actionTitle[record.Action],
			"target": record.Target, "details": record.Details.Map(), "record": record.ID})
	}
	type privileged struct {
		Account string `db:"account"`
		Name    string `db:"name"`
		AddedBy string `db:"added_by"`
		AddedAt string `db:"added_at"`
	}
	servers, err := core.Select[privileged](t, "SELECT account, name, added_by, added_at FROM privileged_accounts ORDER BY account")
	if err != nil {
		return nil, err
	}
	serverAccounts := []core.M{}
	for _, row := range servers {
		serverAccounts = append(serverAccounts, core.M{"account": row.Account, "name": row.Name, "added_by": row.AddedBy, "added_at": row.AddedAt})
	}
	count := func(where string, args ...any) (int64, error) {
		return core.Scalar[int64](t, "SELECT count(*) FROM audit_log WHERE created_at>=? AND created_at<? AND "+where, append([]any{from, to}, args...)...)
	}
	emergency, err := count("CAST(details AS TEXT) LIKE ?", `%"emergency_account":true%`)
	if err != nil {
		return nil, err
	}
	breakGlass, err := count("action='auth.break_glass'")
	if err != nil {
		return nil, err
	}
	direct, err := count("action='db.direct_access'")
	if err != nil {
		return nil, err
	}
	return core.M{
		"period": q.Name, "title": q.title(), "from": from, "to": to, "accounts_as_of": core.Now(),
		"accounts": accounts, "changes": changes, "server_accounts": serverAccounts,
		"usage": core.M{"emergency_actions": emergency, "break_glass": breakGlass, "direct_database_access": direct},
		"note":  "Показаны действующие назначения ролей и аварийные учётные записи. При обновлении сохраняются прежние назначения.",
	}, nil
}

// SnapshotQuarter keeps the report of the quarter that ended before now, once, and mails the auditor.
func SnapshotQuarter(t *core.Tx, now time.Time) (bool, error) {
	ended := quarterOf(quarterOf(now).From.AddDate(0, 0, -1))
	exists, err := core.Scalar[int](t, "SELECT count(*) FROM report_snapshots WHERE kind=? AND period=?", reportKind, ended.Name)
	if err != nil || exists > 0 {
		return false, err
	}
	payload, err := buildReport(t, ended)
	if err != nil {
		return false, err
	}
	seal, err := core.AuditHMAC(payload)
	if err != nil {
		return false, err
	}
	stored := core.Now()
	changed, err := t.Exec("INSERT INTO report_snapshots (id, kind, period, created_at, payload, seal) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (kind, period) DO NOTHING",
		core.UID(), reportKind, ended.Name, stored, core.ToJSON(payload), seal)
	if err != nil || changed == 0 {
		return false, err
	}
	if err := core.SignedAudit(t, "system", "report.privileged_roles_kept", ended.Name, core.M{"seal": seal}); err != nil {
		return false, err
	}
	head, err := core.GetSecurityHead(t)
	if err != nil {
		return false, err
	}
	title := ended.title()
	t.OnCommit(func() {
		core.MailNotice(head.AuditorRecipients(), "[DLP] Отчёт о привилегированных ролях: "+title, []string{
			"Отчёт о выданных привилегированных ролях и изменениях в них за " + title + " сформирован и сохранён.",
			"Откройте консоль DLP: «Аудит» → «Привилегированные роли», квартал " + ended.Name + ".",
			"Контрольное значение отчёта: " + seal,
		})
	})
	return true, nil
}

// report returns the kept report of a quarter that ended, or builds the one of the current quarter.
func report(t *core.Tx, q quarter) (core.M, error) {
	type snapshot struct {
		Payload   core.JSON `db:"payload"`
		Seal      string    `db:"seal"`
		CreatedAt string    `db:"created_at"`
	}
	kept, err := core.Get[snapshot](t, "SELECT payload, seal, created_at FROM report_snapshots WHERE kind=? AND period=?", reportKind, q.Name)
	if err != nil {
		return nil, err
	}
	if kept != nil {
		payload := kept.Payload.Map()
		if payload == nil {
			payload = core.M{}
		}
		check, err := core.AuditHMAC(payload)
		if err != nil {
			return nil, err
		}
		payload["kept_at"], payload["seal"], payload["seal_valid"] = kept.CreatedAt, kept.Seal, core.SameText(check, kept.Seal)
		return payload, nil
	}
	payload, err := buildReport(t, q)
	if err != nil {
		return nil, err
	}
	payload["kept_at"] = ""
	payload["snapshot_missing"] = !q.To.After(time.Now())
	return payload, nil
}

func privilegedReport(c *core.Ctx) (any, error) {
	q := quarterOf(time.Now())
	if period := strings.TrimSpace(c.Query("period")); period != "" {
		var err error
		if q, err = parseQuarter(period); err != nil {
			return nil, err
		}
	}
	if q.From.After(time.Now()) {
		return nil, core.Invalid("period", "Отчёт за будущий квартал недоступен")
	}
	payload, err := report(c.Tx, q)
	if err != nil {
		return nil, err
	}
	format := c.Query("format")
	if format == "" || format == "json" {
		return payload, nil
	}
	if format != "csv" && format != "pdf" {
		return nil, core.Invalid("format", "Формат: json, csv или pdf")
	}
	if valid, kept := payload["seal_valid"].(bool); kept && !valid {
		return nil, core.Fail(http.StatusConflict, "Контрольное значение сохранённого отчёта не совпадает")
	}
	accounts, _ := payload["accounts"].([]any)
	changes, _ := payload["changes"].([]any)
	servers, _ := payload["server_accounts"].([]any)
	if accounts == nil { // built now rather than read back from JSON
		accounts, changes, servers = anyList(payload["accounts"]), anyList(payload["changes"]), anyList(payload["server_accounts"])
	}
	accountRows := [][]string{}
	for _, item := range accounts {
		a := asMap(item)
		accountRows = append(accountRows, []string{text(a["username"]), text(a["name"]), joined(a["roles"]), sourceLabel(text(a["source"])),
			yes(a["enabled"]), yes(a["mfa"]), yes(a["emergency"]), text(a["last_login"])})
	}
	changeRows := [][]string{}
	for _, item := range changes {
		ch := asMap(item)
		title := text(ch["title"])
		if title == "" {
			title = text(ch["action"])
		}
		changeRows = append(changeRows, []string{text(ch["at"]), text(ch["actor"]), title, text(ch["target"])})
	}
	serverRows := [][]string{}
	for _, item := range servers {
		s := asMap(item)
		serverRows = append(serverRows, []string{text(s["account"]), text(s["name"]), text(s["added_by"]), text(s["added_at"])})
	}
	name := "privileged-roles-" + q.Name
	if format == "csv" {
		if err := c.Audit(c.User.Username, "report.exported", name+".csv", core.M{"period": q.Name}); err != nil {
			return nil, err
		}
		rows := [][]string{}
		for _, r := range accountRows {
			rows = append(rows, append([]string{"Учётная запись"}, r...))
		}
		for _, r := range changeRows {
			rows = append(rows, append([]string{"Изменение"}, r...))
		}
		for _, r := range serverRows {
			rows = append(rows, append([]string{"В перечне привилегированных"}, r...))
		}
		return core.CSV(name+".csv", []string{"Раздел", "Поле 1", "Поле 2", "Поле 3", "Поле 4", "Поле 5", "Поле 6", "Поле 7", "Поле 8"}, rows), nil
	}
	usage := asMap(payload["usage"])
	issue := core.Issue{Series: core.SeriesReport, Kind: "report.privileged", Title: "Отчёт о привилегированных ролях: " + text(payload["title"]),
		File: "Отчёт о привилегированных ролях", Action: "report.exported", Target: name + ".pdf", Details: core.M{"period": q.Name}}
	return core.IssueDocument(c, issue, func(p core.Paper) ([]byte, error) {
		// The moments of the rows are written in the time of the organisation.
		at := func(rows [][]string, column int) [][]string {
			out := make([][]string, len(rows))
			for i, row := range rows {
				out[i] = append([]string{}, row...)
				out[i][column] = p.Moment(row[column])
			}
			return out
		}
		doc := p.Open(p.Registered("ОТЧЁТ"), "о привилегированных ролях и учётных записях", "Отчёт о привилегированных ролях",
			[]string{"за " + text(payload["title"])}, true)
		kept := "отчёт текущего квартала, сформирован по запросу"
		if stamp := text(payload["kept_at"]); stamp != "" {
			kept = "сохранён по окончании квартала " + p.Moment(stamp) + ", контрольное значение " + text(payload["seal"])
		} else if payload["snapshot_missing"] == true {
			kept = "архивная копия за квартал отсутствует. Назначения учётных записей показаны на текущий момент."
		}
		doc.Heading("1. Общие сведения")
		doc.Fields([][2]string{{"Период", "с " + p.Day(text(payload["from"])) + " до " + p.Day(text(payload["to"])) + " (конец не включён)"}, {"Состояние отчёта", kept},
			{"Учётные записи — по состоянию на", p.Moment(text(payload["accounts_as_of"]))}, {"Примечание", text(payload["note"])}})
		doc.Heading("2. Учётные записи консоли и их роли")
		doc.Table([]string{"Учётная запись", "Имя", "Роли", "Способ входа", "Включена", "MFA", "Аварийная", "Последний вход"}, []float64{1.3, 1.7, 1.3, 1.1, 0.8, 0.6, 0.9, 1.1}, at(accountRows, 7))
		doc.Heading("3. Изменения учётных записей и прав за квартал")
		doc.Table([]string{"Дата и время", "Кто изменил", "Изменение", "Учётная запись или объект"}, []float64{1.1, 1.2, 2.8, 2}, at(changeRows, 0))
		doc.Heading("4. Перечень привилегированных учётных записей защищаемых серверов")
		doc.Table([]string{"Учётная запись", "Владелец", "Кто внёс", "Дата и время"}, []float64{1.5, 2, 1.3, 1.1}, at(serverRows, 3))
		doc.Heading("5. Использование за квартал")
		doc.Fields([][2]string{{"Действия аварийной учётной записи", text(usage["emergency_actions"])}, {"Аварийные восстановления с сервера", text(usage["break_glass"])},
			{"Прямые обращения к базе данных", text(usage["direct_database_access"])}})
		p.Close(doc, [2]string{"Специалист по ИБ", p.Specialist}, [2]string{"Директор ЦИТ", p.Head})
		return doc.Bytes()
	})
}

func anyList(value any) []any {
	switch v := value.(type) {
	case []any:
		return v
	case []core.M:
		out := make([]any, len(v))
		for i := range v {
			out[i] = v[i]
		}
		return out
	}
	return nil
}

func asMap(value any) core.M {
	if m, ok := value.(core.M); ok {
		return m
	}
	return core.M{}
}

func text(value any) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	default:
		return fmt.Sprint(v)
	}
}

func yes(value any) string {
	if b, _ := value.(bool); b {
		return "да"
	}
	return "нет"
}

func joined(value any) string {
	var parts []string
	for _, item := range anyList(value) {
		parts = append(parts, text(item))
	}
	if list, ok := value.([]string); ok {
		parts = list
	}
	return strings.Join(parts, ", ")
}

func sourceLabel(source string) string {
	switch source {
	case "directory":
		return "каталог AD"
	case "sso":
		return "Keycloak"
	}
	return "локальная"
}
