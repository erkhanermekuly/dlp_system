package watch

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"universitydlp/internal/core"
)

// Synthetic sessions on servers for the demo fixture: two made-up servers (Windows and Linux), the rules with a
// document marked DEMO, a list of privileged accounts, an RDP session with drawn pictures, an SSH session with
// made-up terminal output and an interrupted recording. Nothing here comes from a real server.

func seedSessionsDemo(t *core.Tx, _ *core.App) error {
	if seeded, err := core.Scalar[string](t, "SELECT id FROM admin_sessions WHERE number='SES-DEMO0001'"); err != nil || seeded != "" {
		return err
	}
	now := time.Now()
	officer := "ib.daniyar"
	settings := core.SessionSettings{Enabled: true, Document: "ДЕМО: приказ № 01-Д «О записи сеансов администрирования серверов»",
		ApprovedOn: now.AddDate(0, -1, 0).Format("2006-01-02"), Scope: "all", IntervalSeconds: 5, RetentionDays: 90, ShowIndicator: true,
		NotifyEmail: true, RecordedBy: officer, RecordedAt: core.Stamp(now.AddDate(0, -1, 0))}
	if err := core.PutSetting(t, "session_recording", &settings); err != nil {
		return err
	}
	servers := []struct {
		hostname, os, capability, comment string
	}{
		{"DEMO-SRV-AD01", "Windows Server 2022 (DEMO)", "session.screen", "ДЕМО: контроллер домена"},
		{"DEMO-SRV-DB01", "Ubuntu 24.04 LTS (DEMO)", "session.terminal", "ДЕМО: сервер базы данных приёмной комиссии"},
	}
	ids := map[string]string{}
	for _, server := range servers {
		endpoint := core.Endpoint{ID: core.UID(), Hostname: server.hostname, Username: "", IP: "192.0.2.200", OS: server.os, AgentVersion: core.AgentTargetDefault,
			Department: "Центр информационных технологий", Group: "Серверы (ДЕМО)", EnrolledAt: core.Stamp(now.AddDate(0, -2, 0)),
			LastSeen: core.Stamp(now.Add(-40 * time.Second)), Enabled: true, TokenHash: core.Digest(core.Token(32)), PolicyState: core.ToJSON(core.M{}),
			Capabilities: core.ToJSON([]string{"usb.audit", server.capability}), Registered: true}
		if err := core.Insert(t, "endpoints", &endpoint); err != nil {
			return err
		}
		if _, err := core.EnsureDepartment(t, endpoint.Department); err != nil {
			return err
		}
		if _, err := t.Exec("INSERT INTO session_servers (endpoint_id, comment, added_by, added_at) VALUES (?, ?, ?, ?)",
			endpoint.ID, server.comment, officer, core.Stamp(now.AddDate(0, -1, 0))); err != nil {
			return err
		}
		ids[server.hostname] = endpoint.ID
	}
	for _, account := range []struct{ account, name string }{
		{"administrator", "Встроенная учётная запись администратора (ДЕМО)"},
		{"a.serikov", "Сериков А. (ДЕМО), системный администратор"},
		{"dbadmin", "Администратор баз данных (ДЕМО)"},
	} {
		row := accountRow{ID: core.UID(), Account: account.account, Name: account.name, Comment: "ДЕМО", AddedBy: officer, AddedAt: core.Stamp(now.AddDate(0, -1, 0))}
		if err := core.Insert(t, "privileged_accounts", &row); err != nil {
			return err
		}
	}
	session := func(number, server, username, protocol, address, name string, started, ended time.Time, status, reason string) *adminSession {
		return &adminSession{ID: core.UID(), Number: number, EndpointID: ids[server], Username: username, Account: core.AccountName(username), Privileged: true,
			Protocol: protocol, ClientAddress: address, ClientName: name, StartedAt: core.Stamp(started), EndedAt: core.Stamp(ended), EndReason: reason,
			LastSeen: core.Stamp(ended), Status: status}
	}

	// An RDP session on the domain controller: the server manager, the users of the domain, PowerShell.
	rdpStart := now.Add(-3 * time.Hour)
	rdp := session("SES-DEMO0001", "DEMO-SRV-AD01", `KAZUTB\a.serikov`, "rdp", "10.10.4.27", "IT-PC-07", rdpStart, rdpStart.Add(25*time.Minute), "closed", "logoff")
	if err := core.Insert(t, "admin_sessions", rdp); err != nil {
		return err
	}
	scenes := []scene{
		{"servermanager.exe", "ДЕМО Диспетчер серверов"},
		{"mmc.exe", "ДЕМО Active Directory — пользователи и компьютеры"},
		{"powershell.exe", "ДЕМО Администратор: Windows PowerShell"},
	}
	const pictures = 60
	for i := 0; i < pictures; i++ {
		at, part := rdpStart.Add(time.Duration(i)*25*time.Second), i*len(scenes)/pictures
		drawing := []int{0, 1, 3}[part]
		trigger := "interval"
		if i*len(scenes)%pictures < len(scenes) {
			trigger = "window"
			if _, err := t.Exec("INSERT INTO admin_session_activity (id, session_id, at, kind, process, title) VALUES (?, ?, ?, ?, ?, ?)",
				core.UID(), rdp.ID, core.Stamp(at), "app", scenes[part].process, scenes[part].title); err != nil {
				return err
			}
		}
		if err := storeSessionPicture(t, rdp, at, trigger, scenes[part], demoPicture(drawing, i)); err != nil {
			return err
		}
	}

	// An SSH session on the database server.
	sshStart := now.Add(-26 * time.Hour)
	ssh := session("SES-DEMO0002", "DEMO-SRV-DB01", "dbadmin", "ssh", "10.10.4.30", "", sshStart, sshStart.Add(4*time.Minute), "closed", "logoff")
	ssh.TerminalWidth, ssh.TerminalHeight = 120, 32
	if err := core.Insert(t, "admin_sessions", ssh); err != nil {
		return err
	}
	prompt := "\x1b[1;32mdbadmin@demo-srv-db1\x1b[0m:\x1b[1;34m~\x1b[0m$ "
	parts := [][][]any{
		{
			{0.0, "o", "ДЕМО: синтетическая запись сеанса SSH\r\nWelcome to Ubuntu 24.04 LTS (DEMO)\r\n\r\n"},
			{0.6, "o", prompt},
			{2.4, "o", "uptime\r\n"},
			{2.5, "o", " 09:14:02 up 41 days,  3:12,  1 user,  load average: 0.31, 0.27, 0.22\r\n" + prompt},
			{6.1, "o", "sudo systemctl status postgresql --no-pager\r\n"},
			{6.9, "o", "\x1b[1;32m●\x1b[0m postgresql.service - PostgreSQL RDBMS (DEMO)\r\n     Loaded: loaded (/lib/systemd/system/postgresql.service; enabled)\r\n     Active: \x1b[1;32mactive (exited)\x1b[0m since Mon 2026-10-01 06:02:11 UTC\r\n" + prompt},
		},
		{
			{0.0, "o", "df -h /var/lib/postgresql\r\n"},
			{0.3, "o", "Filesystem      Size  Used Avail Use% Mounted on\r\n/dev/sdb1       500G  312G  188G  63% /var/lib/postgresql\r\n" + prompt},
			{4.2, "o", "sudo -u postgres pg_dump admissions_demo > /tmp/admissions.sql\r\n"},
			{9.8, "o", prompt},
			{12.0, "o", "ls -lh /tmp/admissions.sql\r\n"},
			{12.2, "o", "-rw-rw-r-- 1 dbadmin dbadmin 1.2G Nov 10 09:15 /tmp/admissions.sql\r\n" + prompt},
			{15.5, "o", "exit\r\nlogout\r\n"},
		},
	}
	for seq, events := range parts {
		started := sshStart.Add(time.Duration(seq) * 20 * time.Second)
		if err := storeTerminalPart(t, ssh, seq, started, 120, 32, events); err != nil {
			return err
		}
	}

	// A console session on the domain controller whose recording stopped: the server went silent.
	lostStart := now.Add(-74 * time.Hour)
	lost := session("SES-DEMO0003", "DEMO-SRV-AD01", "administrator", "console", "", "", lostStart, lostStart.Add(6*time.Minute), "lost", "no_contact")
	if err := core.Insert(t, "admin_sessions", lost); err != nil {
		return err
	}
	for i := 0; i < 8; i++ {
		if err := storeSessionPicture(t, lost, lostStart.Add(time.Duration(i)*40*time.Second), "interval", scenes[2], demoPicture(3, 30+i)); err != nil {
			return err
		}
	}

	// An SSH login that PAM reported and the recorder never saw: nothing of it is recorded.
	pastStart := now.Add(-5 * time.Hour)
	past := session("SES-DEMO0004", "DEMO-SRV-DB01", "n.akhmetov", "ssh", "10.10.4.41", "", pastStart, pastStart.Add(9*time.Minute), "closed", "logoff")
	past.Unrecorded = "no_recorder"
	if err := core.Insert(t, "admin_sessions", past); err != nil {
		return err
	}

	for _, record := range []struct {
		actor, action, target string
		details               core.M
	}{
		{officer, "watch.sessions_settings_updated", "", core.M{"enabled": true, "document": settings.Document, "synthetic": true}},
		{officer, "watch.server_added", ids["DEMO-SRV-AD01"], core.M{"hostname": "DEMO-SRV-AD01", "synthetic": true}},
		{officer, "watch.server_added", ids["DEMO-SRV-DB01"], core.M{"hostname": "DEMO-SRV-DB01", "synthetic": true}},
		{"agent:" + ids["DEMO-SRV-AD01"], "watch.session_started", rdp.ID, core.M{"number": rdp.Number, "account": rdp.Account, "protocol": "rdp", "synthetic": true}},
		{"agent:" + ids["DEMO-SRV-DB01"], "watch.session_started", ssh.ID, core.M{"number": ssh.Number, "account": ssh.Account, "protocol": "ssh", "synthetic": true}},
		{"agent:" + ids["DEMO-SRV-AD01"], "watch.session_started", lost.ID, core.M{"number": lost.Number, "account": lost.Account, "protocol": "console", "synthetic": true}},
		{"system", "watch.session_lost", lost.ID, core.M{"number": lost.Number, "synthetic": true}},
		{"agent:" + ids["DEMO-SRV-DB01"], "watch.session_unrecorded", past.ID, core.M{"number": past.Number, "account": past.Account, "reason": "no_recorder", "synthetic": true}},
	} {
		if err := core.SignedAudit(t, record.actor, record.action, record.target, record.details); err != nil {
			return err
		}
	}
	fmt.Println("Demo sessions on servers: 2 servers, 4 sessions (RDP pictures, SSH terminal, an interrupted recording, a login past the recorder)")
	return nil
}

func storeSessionPicture(t *core.Tx, session *adminSession, at time.Time, trigger string, where scene, image []byte) error {
	id, moment := core.UID(), core.Stamp(at)
	key := "sessions/" + session.ID + "/" + moment[:10] + "/" + id + ".bin"
	if err := putRecording(key, image); err != nil {
		return err
	}
	if _, err := t.Exec("INSERT INTO admin_session_frames (id, session_id, captured_at, trigger_kind, monitor, process, window_title, width, height, size, sha256, storage_key) VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?)",
		id, session.ID, moment, trigger, where.process, where.title, demoWidth, demoHeight, len(image), digest(image), key); err != nil {
		return err
	}
	_, err := t.Exec("UPDATE admin_sessions SET frames=frames+1, bytes=bytes+? WHERE id=?", len(image), session.ID)
	return err
}

func storeTerminalPart(t *core.Tx, session *adminSession, seq int, started time.Time, width, height int, events [][]any) error {
	part := terminalPart{StartedAt: core.Stamp(started), Width: width, Height: height, Events: events}
	sealed, err := json.Marshal(part)
	if err != nil {
		return err
	}
	key := fmt.Sprintf("sessions/%s/terminal/%08d.bin", session.ID, seq)
	if err := putRecording(key, sealed); err != nil {
		return err
	}
	last, _ := events[len(events)-1][0].(float64)
	if _, err := t.Exec("INSERT INTO admin_session_terminal (session_id, seq, started_at, duration_ms, width, height, events, size, sha256, storage_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		session.ID, seq, part.StartedAt, int(last*1000), width, height, len(events), len(sealed), digest(sealed), key); err != nil {
		return err
	}
	_, err = t.Exec("UPDATE admin_sessions SET terminal_parts=terminal_parts+1, bytes=bytes+? WHERE id=?", len(sealed), session.ID)
	return err
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
