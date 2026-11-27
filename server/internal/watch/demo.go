package watch

import (
	"fmt"
	"time"

	"universitydlp/internal/core"
)

// Synthetic data of special control for the demo fixture ("dlp-server seed-demo"): the approved procedure,
// two information security officers, three orders in different states and a short screen recording made of
// drawn pictures. Nothing here comes from a real computer.

type scene struct {
	process, title string
}

var demoScenes = []scene{
	{"winword.exe", "ДЕМО Отчёт кафедры.docx — Word"},
	{"excel.exe", "ДЕМО Ведомость.xlsx — Excel"},
	{"msedge.exe", "ДЕМО Облачный диск — Microsoft Edge"},
}

func seedDemo(t *core.Tx, app *core.App) error {
	if seeded, err := core.Scalar[string](t, "SELECT id FROM watch_orders WHERE number='OK-DEMO0001'"); err != nil || seeded != "" {
		return err
	}
	password, generated := app.Cfg.AdminPassword, false
	if len([]rune(password)) < 12 {
		password, generated = core.Token(12), true
	}
	officers := []struct{ login, name string }{{"ib.aigerim", "Айгерим С. (демо, ИБ)"}, {"ib.daniyar", "Данияр А. (демо, ИБ)"}}
	for _, officer := range officers {
		if taken, err := core.Scalar[string](t, "SELECT id FROM users WHERE username=?", officer.login); err != nil {
			return err
		} else if taken != "" {
			continue
		}
		user := core.User{ID: core.UID(), Username: officer.login, Name: officer.name, Password: core.HashPassword(password), Role: core.AdminRole, Enabled: true, Source: "local"}
		if err := core.Insert(t, "users", &user); err != nil {
			return err
		}
		if _, err := core.SetRoles(t, &user, nil); err != nil {
			return err
		}
	}
	first, second := officers[0].login, officers[1].login
	now := time.Now()
	rules := core.WatchRules{ShowIndicator: true, IntervalSeconds: 15, Exclusions: core.WatchExclusions{Processes: []string{"keepass.exe"}, Titles: []string{"интернет-банк"}},
		RecordedBy: second, RecordedAt: core.Stamp(now.AddDate(0, -1, 0))}
	if err := core.PutSetting(t, "watch_procedure", &rules); err != nil {
		return err
	}
	device := func(hostname string) (*core.Endpoint, error) {
		endpoint, err := core.Get[core.Endpoint](t, "SELECT * FROM endpoints WHERE hostname=?", hostname)
		if err == nil && endpoint == nil {
			err = fmt.Errorf("demo: device %s is missing", hostname)
		}
		if err != nil {
			return nil, err
		}
		_, err = t.Exec("UPDATE endpoints SET capabilities=? WHERE id=?", core.ToJSON([]string{"usb.audit", "file.audit", "watch.screen", "live.screen"}), endpoint.ID)
		return endpoint, err
	}
	history := func(entries ...core.M) core.JSON { return core.ToJSON(entries) }
	entry := func(at time.Time, actor, action, comment string) core.M {
		return core.M{"at": core.Stamp(at), "actor": actor, "action": action, "comment": comment}
	}

	// An order in force with a recording.
	watched, err := device("DEMO-PC-003")
	if err != nil {
		return err
	}
	started := now.Add(-50 * time.Hour)
	reason := "ДЕМО: служебная проверка по обращению руководителя подразделения о копировании рабочих документов на личные носители"
	active := core.WatchOrder{ID: core.UID(), Number: "OK-DEMO0001", Username: watched.Username, EndpointID: &watched.ID, Basis: "internal_review", Reason: reason,
		Days: 14, IntervalSeconds: 15, Status: "active", RequestedBy: first, RequestedAt: core.Stamp(started.Add(-2 * time.Hour)), Approver: second,
		DecidedAt: core.Stamp(started), DecisionComment: "Основание проверено, срок соразмерен", StartsAt: core.Stamp(started),
		ExpiresAt: core.Stamp(started.Add(14 * 24 * time.Hour)),
		History:   history(entry(started.Add(-2*time.Hour), first, "requested", reason), entry(started, second, "approved", "Основание проверено, срок соразмерен"))}
	if err := core.Insert(t, "watch_orders", &active); err != nil {
		return err
	}
	const frames, step = 96, 20 * time.Second
	begin := now.Add(-8*time.Minute - frames*step)
	activity := func(at time.Time, kind, process, title string) error {
		_, err := t.Exec("INSERT INTO watch_activity (id, order_id, endpoint_id, username, at, kind, process, title) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
			core.UID(), active.ID, watched.ID, core.AccountName(watched.Username), core.Stamp(at), kind, process, title)
		return err
	}
	if err := activity(begin, "started", "", ""); err != nil {
		return err
	}
	for i := 0; i < frames; i++ {
		at, part := begin.Add(time.Duration(i)*step), i*len(demoScenes)/frames
		trigger := "interval"
		if i*len(demoScenes)%frames < len(demoScenes) { // the first picture of a scene: the active window changed
			trigger = "window"
			if err := activity(at, "app", demoScenes[part].process, demoScenes[part].title); err != nil {
				return err
			}
		}
		if i == 40 {
			trigger = "media"
		}
		if err := storeFrame(t, picture{ID: core.UID(), OrderID: active.ID, EndpointID: watched.ID, Username: watched.Username, Moment: core.Stamp(at), Trigger: trigger,
			Process: demoScenes[part].process, Title: demoScenes[part].title, Width: demoWidth, Height: demoHeight}, demoPicture(part, i)); err != nil {
			return err
		}
	}
	// A password manager is on the list of exclusions: while it is in front, nothing is recorded.
	if err := activity(begin.Add(70*step+5*time.Second), "paused", "keepass.exe", ""); err != nil {
		return err
	}
	if err := activity(begin.Add(70*step+15*time.Second), "resumed", "", ""); err != nil {
		return err
	}
	// What the rules saw meanwhile: a flash drive, and a file written to it. For a watched user it is an incident at once.
	policy, err := core.Get[core.Policy](t, "SELECT * FROM policies WHERE name=?", "Контроль внешних накопителей")
	if err != nil {
		return err
	}
	if policy != nil {
		matches := core.ToJSON([]core.M{{"id": policy.ID, "name": policy.Name, "version": 1, "mode": "alert"}})
		plugged, copied := begin.Add(40*step), begin.Add(52*step)
		events := []core.Event{
			{ID: core.UID(), EndpointID: watched.ID, EventType: "usb.volume_connected", OccurredAt: core.Stamp(plugged), ReceivedAt: core.Stamp(plugged), Username: watched.Username,
				Severity: "high", Outcome: "audit", Matches: matches,
				Details: core.ToJSON(core.M{"synthetic": true, "serial": "DEMO-USB-0042", "model": "DEMO Flash 32GB", "trusted": false, "special_control": active.Number})},
			{ID: core.UID(), EndpointID: watched.ID, EventType: "usb.demo_observation", OccurredAt: core.Stamp(copied), ReceivedAt: core.Stamp(copied), Username: watched.Username,
				Severity: "high", Outcome: "audit", Matches: matches,
				Details: core.ToJSON(core.M{"synthetic": true, "filename": "ДЕМО Ведомость.xlsx", "serial": "DEMO-USB-0042", "special_control": active.Number})},
		}
		ids := []string{}
		for i := range events {
			if err := core.Events().Add(t, &events[i]); err != nil {
				return err
			}
			ids = append(ids, events[i].ID)
		}
		comment := "Совпадение с правилом у пользователя под особым контролем (" + active.Number + "); требует проверки"
		incident := core.Incident{ID: core.UID(), Number: "DEMO-OK000001", Title: policy.Name, EndpointID: watched.ID, PolicyID: policy.ID, Severity: "high", Status: "new",
			CreatedAt: core.Stamp(plugged), UpdatedAt: core.Stamp(copied), Username: core.AccountName(watched.Username), EventIDs: core.ToJSON(ids),
			History: core.ToJSON([]core.M{{"at": core.Stamp(plugged), "actor": "system", "status": "new", "comment": comment}})}
		if err := core.Insert(t, "incidents", &incident); err != nil {
			return err
		}
		for _, id := range ids {
			if err := core.HoldEvent(t, id); err != nil {
				return err
			}
			if _, err := t.Exec("INSERT INTO incident_events (incident_id, event_id) VALUES (?, ?)", incident.ID, id); err != nil {
				return err
			}
		}
		if err := core.Insert(t, "incident_actions", &core.IncidentAction{ID: core.UID(), IncidentID: incident.ID, At: core.Stamp(plugged), Actor: "system", Status: "new", Comment: comment}); err != nil {
			return err
		}
	}
	if _, err := t.Exec("INSERT INTO recording_access_log (id, order_id, viewer, reason, opened_at, frames_viewed) VALUES (?, ?, ?, ?, ?, ?)",
		core.UID(), active.ID, second, "ДЕМО: проверка обстоятельств подключения носителя", core.Stamp(now.Add(-3*time.Minute)), 12); err != nil {
		return err
	}

	// An order that waits for the second officer.
	candidate, err := device("DEMO-PC-007")
	if err != nil {
		return err
	}
	waitingReason := "ДЕМО: работник подал заявление об увольнении; проверка передачи дел и рабочих материалов"
	waiting := core.WatchOrder{ID: core.UID(), Number: "OK-DEMO0002", Username: candidate.Username, EndpointID: &candidate.ID, Basis: "dismissal", Reason: waitingReason,
		Days: 10, IntervalSeconds: 15, Status: "pending", RequestedBy: second, RequestedAt: core.Stamp(now.Add(-time.Hour)),
		History: history(entry(now.Add(-time.Hour), second, "requested", waitingReason))}
	if err := core.Insert(t, "watch_orders", &waiting); err != nil {
		return err
	}

	// An order whose term is over: the register keeps it, the recordings are gone.
	former, err := device("DEMO-PC-012")
	if err != nil {
		return err
	}
	began, ended := now.Add(-47*24*time.Hour), now.Add(-40*24*time.Hour)
	pastReason := "ДЕМО: проверка по инциденту о пересылке документов на внешнюю почту"
	past := core.WatchOrder{ID: core.UID(), Number: "OK-DEMO0003", Username: former.Username, EndpointID: &former.ID, Basis: "internal_review", Reason: pastReason,
		Days: 7, IntervalSeconds: 30, Status: "expired", RequestedBy: first, RequestedAt: core.Stamp(began.Add(-time.Hour)), Approver: second, DecidedAt: core.Stamp(began),
		DecisionComment: "Согласовано на неделю", StartsAt: core.Stamp(began), ExpiresAt: core.Stamp(ended), EndedAt: core.Stamp(ended), EndedBy: "system",
		Outcome: "Срок особого контроля истёк", RemindedAt: core.Stamp(ended.Add(-72 * time.Hour)), PurgedAt: core.Stamp(ended.Add(30 * 24 * time.Hour)),
		History: history(entry(began.Add(-time.Hour), first, "requested", pastReason), entry(began, second, "approved", "Согласовано на неделю"),
			entry(ended, "system", "expired", "Срок особого контроля истёк"), entry(ended.Add(30*24*time.Hour), "system", "recordings_purged", "Записи удалены по сроку хранения"))}
	if err := core.Insert(t, "watch_orders", &past); err != nil {
		return err
	}
	for _, record := range []struct {
		actor, action, target string
		details               core.M
	}{
		{second, "watch.procedure_updated", "", core.M{"show_indicator": rules.ShowIndicator, "interval_seconds": rules.IntervalSeconds, "synthetic": true}},
		{first, "watch.requested", active.ID, core.M{"number": active.Number, "username": active.Username, "basis": active.Basis, "days": active.Days, "synthetic": true}},
		{second, "watch.approved", active.ID, core.M{"number": active.Number, "comment": active.DecisionComment, "expires_at": active.ExpiresAt, "synthetic": true}},
		{second, "watch.recordings_opened", active.ID, core.M{"number": active.Number, "reason": "ДЕМО: проверка обстоятельств подключения носителя", "synthetic": true}},
		{second, "watch.requested", waiting.ID, core.M{"number": waiting.Number, "username": waiting.Username, "basis": waiting.Basis, "days": waiting.Days, "synthetic": true}},
	} {
		if err := core.SignedAudit(t, record.actor, record.action, record.target, record.details); err != nil {
			return err
		}
	}
	fmt.Printf("Demo special control: officers %s and %s", first, second)
	if generated {
		fmt.Printf(" (password %s)", password)
	} else {
		fmt.Print(" (the administrator's password)")
	}
	fmt.Println(", 3 orders, a recording of", frames, "pictures")
	return nil
}

// ---- drawn pictures (core/demo_picture.go) ----

const demoWidth, demoHeight = core.DemoWidth, core.DemoHeight

func demoPicture(part, step int) []byte { return core.DemoPicture(part, step) }
