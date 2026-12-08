package assistant

import (
	"fmt"
	"sort"
	"strings"
)

type localCopy struct {
	summary, priority, severities, noIncidents, urgent, assign, stable   string
	periodSummary, noIncidentsInPeriod                                   string
	project, coverageGap, monitorOff, noPolicies, trend, earlier         string
	incident, created, eventChannels, reviewOpen, reviewClosed, noEvents string
	severity, status, channels                                           map[string]string
}

var localText = map[string]localCopy{
	"ru": {
		summary:             "В сводке %d доступных инцидентов за всё время. Открыто %d, без ответственного %d.",
		periodSummary:       "За последние %d дн. зарегистрировано %d доступных инцидентов. Открыто %d, без ответственного %d.",
		noIncidentsInPeriod: "За последние %d дн. доступных инцидентов нет.",
		priority:            "Среди открытых инцидентов %d критических и %d высокой важности.",
		severities:          "Распределение по важности — %s.", noIncidents: "В журнале пока нет доступных инцидентов.",
		urgent:      "Откройте карточки приоритетных инцидентов ниже. Они отсортированы по важности и сроку ожидания.",
		assign:      "Назначьте ответственных за открытые инциденты, которые ещё никто не взял в работу.",
		stable:      "Среди инцидентов в сводке нет открытых случаев высокой или критической важности.",
		project:     "В проекте %d компьютеров и %d политик, из которых активно %d. Сервер DLP %s, подключено модулей %d.",
		coverageGap: "У %d зарегистрированных компьютеров нет свежего сигнала от агента. Проверьте их состояние в разделе «Компьютеры».",
		monitorOff:  "Мониторинг системы выключен.", noPolicies: "Активных политик нет. Проверьте покрытие в разделе «Политики».",
		trend: "Новые инциденты по месяцам (UTC) — %s. Текущий месяц учтён по состоянию на сегодня.", earlier: "До этого периода — %d.",
		incident: "Инцидент %s. Важность — %s, статус — %s. Связанных событий — %d.", created: "Дата регистрации (UTC) — %s.",
		eventChannels: "Каналы событий — %s.", reviewOpen: "Сверьте время, сработавшую политику и результат проверки по событиям в карточке. Затем зафиксируйте вывод и ответственного.",
		reviewClosed: "Проверьте итог расследования и обоснование решения в карточке.", noEvents: "События пока не привязаны. Проверьте источник записи в карточке.",
		severity: map[string]string{"critical": "критическая", "high": "высокая", "medium": "средняя", "low": "низкая", "other": "прочая"},
		status:   map[string]string{"new": "новый", "assigned": "назначен", "investigating": "расследуется", "waiting": "ожидание", "confirmed": "подтверждён", "closed": "закрыт", "false_positive": "ложное срабатывание", "other": "прочий"},
		channels: map[string]string{"usb": "USB", "file": "файлы", "cloud": "облачные хранилища", "web": "веб", "email": "почта", "print": "печать", "app": "приложения", "screen": "экран", "clipboard": "буфер обмена", "agent": "агент", "bulk": "массовые операции", "device": "устройства", "command": "команды", "watch": "особый контроль", "other": "прочие"},
	},
	"en": {
		summary:             "The summary covers %d incidents across all available history. %d are open and %d have no assignee.",
		periodSummary:       "The past %d days include %d visible incidents. %d are open and %d have no assignee.",
		noIncidentsInPeriod: "There are no visible incidents in the past %d days.",
		priority:            "%d open incidents are critical and %d are high severity.",
		severities:          "Incidents by severity — %s.", noIncidents: "The incident register contains no visible incidents yet.",
		urgent: "Review the priority cases linked below. They are ordered by severity and time open.",
		assign: "Assign an owner to any open cases that are still unassigned.", stable: "There are no open critical or high-severity incidents in this summary.",
		project:     "The project has %d computers and %d policies, with %d policies active. DLP server %s has %d modules.",
		coverageGap: "%d registered computers have no recent agent heartbeat. Check their status in Computers.",
		monitorOff:  "System monitoring is turned off.", noPolicies: "There are no active policies. Check coverage in Policies.",
		trend: "New incidents by month (UTC) — %s. The current month is counted to date.", earlier: "Before this period — %d.",
		incident: "Incident %s. Severity — %s. Status — %s. Linked events — %d.", created: "Recorded on %s (UTC).",
		eventChannels: "Event channels — %s.", reviewOpen: "Check the event times, the triggered policy, and the outcomes in the incident record. Record the finding and assign an owner.",
		reviewClosed: "Check the investigation outcome and the reason for the decision in the incident record.", noEvents: "There are no linked events yet. Check the source of the incident in its record.",
		severity: map[string]string{"critical": "critical", "high": "high", "medium": "medium", "low": "low", "other": "other"},
		status:   map[string]string{"new": "new", "assigned": "assigned", "investigating": "under investigation", "waiting": "waiting", "confirmed": "confirmed", "closed": "closed", "false_positive": "false positive", "other": "other"},
		channels: map[string]string{"usb": "USB", "file": "files", "cloud": "cloud storage", "web": "web", "email": "email", "print": "printing", "app": "applications", "screen": "screen", "clipboard": "clipboard", "agent": "agent", "bulk": "bulk operations", "device": "devices", "command": "commands", "watch": "special monitoring", "other": "other"},
	},
	"kk": {
		summary:             "Жиынтық барлық кезеңдегі қолжетімді %d инцидентті қамтиды. %d инцидент ашық, %d инцидентке жауапты адам тағайындалмаған.",
		periodSummary:       "Соңғы %d күнде %d қолжетімді инцидент тіркелді. %d инцидент ашық, %d инцидентке жауапты адам тағайындалмаған.",
		noIncidentsInPeriod: "Соңғы %d күнде қолжетімді инциденттер болған жоқ.",
		priority:            "Ашық инциденттердің %d-і аса маңызды, %d-інің маңыздылығы жоғары.",
		severities:          "Маңыздылық бойынша бөлінісі — %s.", noIncidents: "Журналда әзірге қолжетімді инциденттер жоқ.",
		urgent: "Төмендегі сілтемелер арқылы басым инциденттерді тексеріңіз. Олар маңыздылығы мен ашылған уақыты бойынша сұрыпталған.",
		assign: "Жауапты адамы әлі тағайындалмаған ашық инциденттерді бөліп беріңіз.", stable: "Жиынтықта аса маңызды немесе маңыздылығы жоғары ашық инциденттер жоқ.",
		project:     "Жобада %d компьютер және %d саясат бар, оның %d-і белсенді. DLP серверінің нұсқасы %s, модульдер саны %d.",
		coverageGap: "Тіркелген %d компьютердің агентінен соңғы уақытта сигнал түспеген. Олардың күйін «Компьютерлер» бөлімінен тексеріңіз.",
		monitorOff:  "Жүйелік мониторинг өшірілген.", noPolicies: "Белсенді саясаттар жоқ. Қамтуды «Саясаттар» бөлімінен тексеріңіз.",
		trend: "Айлар бойынша жаңа инциденттер (UTC) — %s. Ағымдағы ай үшін осы күнге дейінгі дерек көрсетілген.", earlier: "Осы кезеңге дейін — %d.",
		incident: "%s инциденті. Маңыздылығы — %s, күйі — %s. Байланысты оқиғалар саны — %d.", created: "Тіркелген күні (UTC) — %s.",
		eventChannels: "Оқиға арналары — %s.", reviewOpen: "Карточкадан оқиға уақытын, іске қосылған саясатты және тексеру нәтижесін қараңыз. Қорытындыны тіркеп, жауапты адамды тағайындаңыз.",
		reviewClosed: "Карточкадан тергеу нәтижесін және шешімнің негіздемесін тексеріңіз.", noEvents: "Байланысты оқиғалар әзірге жоқ. Карточкадан инциденттің дереккөзін тексеріңіз.",
		severity: map[string]string{"critical": "аса маңызды", "high": "жоғары", "medium": "орташа", "low": "төмен", "other": "басқа"},
		status:   map[string]string{"new": "жаңа", "assigned": "тағайындалған", "investigating": "тергелуде", "waiting": "күтуде", "confirmed": "расталған", "closed": "жабылған", "false_positive": "жалған дабыл", "other": "басқа"},
		channels: map[string]string{"usb": "USB", "file": "файлдар", "cloud": "бұлттық қойма", "web": "веб", "email": "пошта", "print": "басып шығару", "app": "қолданбалар", "screen": "экран", "clipboard": "алмасу буфері", "agent": "агент", "bulk": "жаппай әрекеттер", "device": "құрылғылар", "command": "пәрмендер", "watch": "арнайы бақылау", "other": "басқа"},
	},
}

func localAnalysis(snapshot Snapshot, language, focus string) string {
	copy := localText[language]
	if incident := snapshot.Incident; incident != nil {
		return localIncident(copy, *incident)
	}
	project, cases := snapshot.Project, snapshot.Incidents
	var paragraphs []string
	if focus != "priority" && focus != "trends" {
		paragraphs = append(paragraphs, fmt.Sprintf(copy.project, total(project.Endpoints), total(project.Policies),
			project.Policies["active"], project.Version, len(project.Modules)))
	}
	if cases.Total == 0 {
		noIncidents := copy.noIncidents
		if cases.PeriodDays > 0 {
			noIncidents = fmt.Sprintf(copy.noIncidentsInPeriod, cases.PeriodDays)
		}
		paragraphs = append(paragraphs, noIncidents)
	} else {
		status := fmt.Sprintf(copy.summary, cases.Total, cases.Open, cases.Unassigned)
		if cases.PeriodDays > 0 {
			status = fmt.Sprintf(copy.periodSummary, cases.PeriodDays, cases.Total, cases.Open, cases.Unassigned)
		}
		if focus == "trends" {
			paragraphs = append(paragraphs, status, localTrends(copy, cases.Monthly))
		} else {
			paragraphs = append(paragraphs, status+" "+fmt.Sprintf(copy.severities, categoryCounts(cases.BySeverity, copy.severity)))
			if cases.OpenBySeverity["critical"]+cases.OpenBySeverity["high"] == 0 {
				paragraphs = append(paragraphs, copy.stable)
			} else {
				paragraphs = append(paragraphs, fmt.Sprintf(copy.priority, cases.OpenBySeverity["critical"], cases.OpenBySeverity["high"])+" "+copy.urgent)
			}
			if cases.Unassigned > 0 {
				paragraphs = append(paragraphs, copy.assign)
			}
		}
	}
	if focus != "priority" && focus != "trends" {
		if silent := project.Endpoints["silent"]; silent > 0 {
			paragraphs = append(paragraphs, fmt.Sprintf(copy.coverageGap, silent))
		}
		if project.Policies["active"] == 0 {
			paragraphs = append(paragraphs, copy.noPolicies)
		}
		if !project.MonitorEnabled {
			paragraphs = append(paragraphs, copy.monitorOff)
		}
	}
	return strings.Join(paragraphs, "\n\n")
}

func localTrends(copy localCopy, counts map[string]int64) string {
	months := make([]string, 0, len(counts))
	for month := range counts {
		if month != "earlier" && month != "other" {
			months = append(months, month)
		}
	}
	sort.Strings(months)
	rows := make([]string, 0, len(months))
	for _, month := range months {
		rows = append(rows, fmt.Sprintf("%s — %d", month, counts[month]))
	}
	result := fmt.Sprintf(copy.trend, strings.Join(rows, ", "))
	if counts["earlier"] > 0 {
		result += " " + fmt.Sprintf(copy.earlier, counts["earlier"])
	}
	return result
}

func localIncident(copy localCopy, incident IncidentContext) string {
	label := incident.Number
	if label == "" {
		label = incident.ID
	}
	paragraphs := []string{fmt.Sprintf(copy.incident, label, copy.severity[incident.Severity], copy.status[incident.Status], incident.EventCount)}
	if incident.CreatedAt != "" {
		date, _, _ := strings.Cut(incident.CreatedAt, "T")
		paragraphs[0] += " " + fmt.Sprintf(copy.created, date)
	}
	if len(incident.Channels) > 0 {
		paragraphs = append(paragraphs, fmt.Sprintf(copy.eventChannels, categoryCounts(incident.Channels, copy.channels)))
	}
	if incident.Status == "closed" || incident.Status == "false_positive" {
		paragraphs = append(paragraphs, copy.reviewClosed)
	} else if incident.EventCount == 0 {
		paragraphs = append(paragraphs, copy.noEvents)
	} else {
		paragraphs = append(paragraphs, copy.reviewOpen)
	}
	return strings.Join(paragraphs, "\n\n")
}

func categoryCounts(counts map[string]int64, labels map[string]string) string {
	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if counts[keys[i]] == counts[keys[j]] {
			return keys[i] < keys[j]
		}
		return counts[keys[i]] > counts[keys[j]]
	})
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, fmt.Sprintf("%s %d", labels[key], counts[key]))
	}
	return strings.Join(parts, ", ")
}
