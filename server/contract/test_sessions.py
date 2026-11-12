"""0.8.0: recording of administrators' sessions on protected servers (specification 7.17, PV-01, PV-02, PV-09).

A logon to a server marked in the console — RDP or console on Windows, SSH on Linux — is reported at once,
recorded, shown to information security and replayed only with a stated reason. The system administrator,
whose sessions these are, sees none of it."""

import email
import email.policy
import json
import os
import socketserver
import threading
from datetime import datetime, timezone, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import text

import harness
from test_system import client, make_agent, make_policy  # noqa: F401
from test_watch import staff, jpeg, moment, audited  # noqa: F401
from app import notifier
from app.database import Session, now

RULES = {
    "enabled": True,
    "document": "Приказ ректора № 120-ОД «О записи сеансов администрирования серверов»",
    "approved_on": "2026-10-15",
    "scope": "all",
    "interval_seconds": 5,
    "retention_days": 90,
    "show_indicator": True,
    "notify_email": True,
}


@pytest.fixture
def recording(staff):
    r = staff["second"].put("/api/v1/server-sessions/settings", json=RULES)
    assert r.status_code == 200, r.text
    return staff


def server(c, capability="session.screen", os_name="Windows Server 2022"):
    identity, headers, _ = make_agent(c, "Servers-" + uuid4().hex[:6])
    r = c.post("/api/v1/agents/heartbeat", headers=headers, json={"username": "", "capabilities": [capability, "usb.audit"]})
    assert r.status_code == 200, r.text
    return identity, headers


def protect(officer, identity, comment="Контроллер домена, вход только для администраторов"):
    r = officer.post("/api/v1/server-sessions/servers", json={"endpoint_id": identity["endpoint_id"], "comment": comment})
    assert r.status_code == 201, r.text
    return r.json()


def logon(c, headers, username, protocol="rdp", **fields):
    item = {
        "id": str(uuid4()),
        "username": username,
        "protocol": protocol,
        "client_address": "10.10.4.27" if protocol != "console" else "",
        "client_name": "IT-PC-07" if protocol == "rdp" else "",
        "started_at": now(),
        "ended_at": "",
        "end_reason": "",
    } | fields
    r = c.post("/api/v1/agents/sessions", headers=headers, json={"sessions": [item]})
    assert r.status_code == 200, r.text
    return item, r.json()


def frame(c, headers, session_id, image=None, **fields):
    data = {
        "session_id": session_id,
        "frame_id": str(uuid4()),
        "captured_at": now(),
        "trigger": "interval",
        "monitor": "0",
        "monitors": "1",
        "username": "admin",
        "process": "mmc.exe",
        "window_title": "Active Directory — пользователи и компьютеры",
        "width": "1920",
        "height": "1080",
    } | fields
    r = c.post("/api/v1/agents/session-frames", headers=headers, data=data, files={"frame": ("frame.jpg", image or jpeg(), "image/jpeg")})
    return data["frame_id"], r


def terminal(c, headers, session_id, seq, events, started=None, **fields):
    body = {"session_id": session_id, "seq": seq, "started_at": started or now(), "width": 120, "height": 40, "events": events} | fields
    return c.post("/api/v1/agents/session-terminal", headers=headers, json=body)


def open_recording(officer, session_id, reason="Проверка действий администратора по обращению руководителя"):
    r = officer.post("/api/v1/server-sessions/" + session_id + "/access", json={"reason": reason})
    assert r.status_code == 200, r.text
    return r.json()["access_id"]


def session_row(session_id):
    with Session() as db:
        return db.execute(text("SELECT status, ended_at, end_reason, frames, terminal_parts, purged_at FROM admin_sessions WHERE id=:i"), {"i": session_id}).one()


# ---------- rules and the precondition ----------


def test_nothing_is_recorded_until_the_document_is_entered(client, staff):
    with Session() as db:
        db.execute(text("DELETE FROM settings WHERE \"key\"='session_recording'"))
        db.commit()
    identity, headers = server(client)
    settings = staff["first"].get("/api/v1/server-sessions/settings").json()
    assert settings["enabled"] is False and settings["active"] is False and settings["retention_days"] == 90
    protect(staff["first"], identity)
    assert client.get("/api/v1/agents/policy", headers=headers).json()["sessions"] is None
    item, answer = logon(client, headers, "KAZUTB\\a.ivanov")
    assert answer == {"accepted": 0, "refused": [item["id"]]}
    # Switching it on needs the requisites of the document that provides for the recording.
    assert staff["first"].put("/api/v1/server-sessions/settings", json=RULES | {"document": ""}).status_code == 422
    assert staff["first"].put("/api/v1/server-sessions/settings", json=RULES | {"approved_on": ""}).status_code == 422
    assert staff["first"].put("/api/v1/server-sessions/settings", json=RULES | {"retention_days": 3}).status_code == 422
    assert staff["first"].put("/api/v1/server-sessions/settings", json=RULES | {"scope": "everyone"}).status_code == 422
    # The system administrator, whose sessions these are, can neither read nor change the rules.
    assert client.get("/api/v1/server-sessions/settings").status_code == 403
    assert client.put("/api/v1/server-sessions/settings", json=RULES).status_code == 403
    assert client.get("/api/v1/server-sessions").status_code == 403
    assert client.get("/api/v1/server-sessions/servers").status_code == 403
    assert client.post("/api/v1/server-sessions/servers", json={"endpoint_id": identity["endpoint_id"], "comment": "Попытка"}).status_code == 403
    assert client.get("/api/v1/server-sessions/attention").json() == {"open": 0, "lost": 0, "unrecorded": 0}
    r = staff["first"].put("/api/v1/server-sessions/settings", json=RULES)
    assert r.status_code == 200 and r.json()["active"] is True, r.text
    block = client.get("/api/v1/agents/policy", headers=headers).json()["sessions"]
    assert block["scope"] == "all" and block["accounts"] == [] and block["interval_seconds"] == 5 and block["show_indicator"] is True
    assert set(block["exclusions"]) == {"processes", "titles"}
    assert audited("watch.sessions_settings_updated", "") >= 1


def test_only_protected_servers_that_can_record_get_the_rules(client, recording):
    identity, headers = server(client)
    assert client.get("/api/v1/agents/policy", headers=headers).json()["sessions"] is None
    protect(recording["first"], identity)
    assert client.get("/api/v1/agents/policy", headers=headers).json()["sessions"]["scope"] == "all"
    again = recording["first"].post("/api/v1/server-sessions/servers", json={"endpoint_id": identity["endpoint_id"], "comment": "Повторно"})
    assert again.status_code == 409
    # A workstation agent without the capability gets nothing even if marked by mistake.
    plain, plain_headers, _ = make_agent(client, "Servers-" + uuid4().hex[:6])
    protect(recording["first"], plain)
    assert client.get("/api/v1/agents/policy", headers=plain_headers).json()["sessions"] is None
    listed = {x["endpoint_id"]: x for x in recording["auditor"].get("/api/v1/server-sessions/servers").json()}
    assert listed[identity["endpoint_id"]]["recorder"] == "session.screen" and listed[plain["endpoint_id"]]["recorder"] == ""
    linux, linux_headers = server(client, capability="session.terminal")
    protect(recording["second"], linux, comment="Сервер баз данных, вход по SSH")
    assert client.get("/api/v1/agents/policy", headers=linux_headers).json()["sessions"]["interval_seconds"] == 5


# ---------- a logon on Windows: RDP ----------


def test_rdp_logon_is_reported_recorded_and_replayed_with_a_reason(client, recording):
    first, second, auditor = recording["first"], recording["second"], recording["auditor"]
    identity, headers = server(client)
    protect(first, identity)
    item, answer = logon(client, headers, "KAZUTB\\A.Ivanov")
    assert answer == {"accepted": 1, "refused": []}
    listed = second.get("/api/v1/server-sessions", params={"endpoint_id": identity["endpoint_id"]}).json()
    assert len(listed) == 1
    session = listed[0]
    assert session["id"] == item["id"] and session["account"] == "a.ivanov" and session["protocol"] == "rdp"
    assert session["status"] == "open" and session["client_address"] == "10.10.4.27" and session["client_name"] == "IT-PC-07"
    assert session["number"].startswith("SES-") and session["kind"] == "screen"
    assert second.get("/api/v1/server-sessions/attention").json()["open"] >= 1
    assert audited("watch.session_started", item["id"]) == 1
    # The system administrator does not learn about it from the audit log either.
    assert not any(x["target"] == item["id"] for x in client.get("/api/v1/audit-log").json())
    assert any(x["target"] == item["id"] for x in auditor.get("/api/v1/audit-log", params={"q": "watch.session"}).json())

    image = jpeg()
    picture, r = frame(client, headers, item["id"], image)
    assert r.status_code == 200 and r.json() == {"stored": True}, r.text
    _, r = frame(client, headers, item["id"], image, frame_id=picture)
    assert r.json() == {"duplicate": True}
    second_picture, r = frame(client, headers, item["id"], trigger="window", monitor="1", monitors="2")
    assert r.status_code == 200, r.text
    _, r = frame(client, headers, item["id"], captured_at=moment(hours=-1))  # before the logon
    assert r.status_code == 409
    _, r = frame(client, headers, str(uuid4()))
    assert r.status_code == 409
    _, stranger = server(client)
    _, r = frame(client, stranger, item["id"])  # another computer
    assert r.status_code == 409
    journal = [{"id": str(uuid4()), "at": now(), "kind": "app", "process": "mmc.exe", "title": "Active Directory — пользователи и компьютеры"}]
    r = client.post("/api/v1/agents/session-activity", headers=headers, json={"session_id": item["id"], "items": journal})
    assert r.status_code == 200 and r.json() == {"accepted": 1}, r.text

    timeline = "/api/v1/server-sessions/" + item["id"] + "/timeline"
    image_url = "/api/v1/server-session-frames/" + picture
    assert second.get(timeline).status_code == 403
    assert second.get(image_url).status_code == 403
    assert second.post("/api/v1/server-sessions/" + item["id"] + "/access", json={"reason": "надо"}).status_code == 422
    access = open_recording(second, item["id"])
    shown = second.get(timeline, params={"access": access})
    assert shown.status_code == 200, shown.text
    shown = shown.json()
    assert shown["total"] == 2 and [x["id"] for x in shown["frames"]] == [picture, second_picture]
    assert shown["frames"][0]["hostname"] and shown["activity"][0]["process"] == "mmc.exe"
    r = second.get(image_url, params={"access": access})
    assert r.status_code == 200 and r.headers["content-type"] == "image/jpeg" and r.content == image
    assert first.get(image_url, params={"access": access}).status_code == 403  # a reason is personal
    assert auditor.post("/api/v1/server-sessions/" + item["id"] + "/access", json={"reason": "Плановая проверка журнала"}).status_code == 403
    assert client.get(image_url, params={"access": access}).status_code == 403
    log = auditor.get("/api/v1/server-sessions/" + item["id"] + "/access-log").json()
    assert [(x["viewer"], x["frames_viewed"]) for x in log] == [(second.username, 1)]
    assert audited("watch.session_recording_opened", item["id"]) == 1

    # The logoff closes the session; pictures taken before it still arrive, later ones do not.
    during = now()
    logon(client, headers, item["username"], id=item["id"], started_at=item["started_at"], ended_at=now(), end_reason="logoff")
    state = session_row(item["id"])
    assert state.status == "closed" and state.end_reason == "logoff"
    _, r = frame(client, headers, item["id"], captured_at=during)
    assert r.status_code == 200, r.text
    _, r = frame(client, headers, item["id"], captured_at=moment(minutes=20))
    assert r.status_code == 409


def test_privileged_scope_and_own_account(client, recording):
    first, second = recording["first"], recording["second"]
    r = second.put("/api/v1/server-sessions/settings", json=RULES | {"scope": "privileged"})
    assert r.status_code == 200, r.text
    try:
        identity, headers = server(client)
        protect(first, identity)
        name = "adm-" + uuid4().hex[:6]
        r = first.post("/api/v1/server-sessions/accounts", json={"account": "KAZUTB\\" + name.upper(), "name": "Администратор серверов", "comment": "Группа Domain Admins"})
        assert r.status_code == 201 and r.json()["account"] == name, r.text
        assert first.post("/api/v1/server-sessions/accounts", json={"account": name}).status_code == 409
        assert first.post("/api/v1/server-sessions/accounts", json={"account": "bad*name"}).status_code == 422
        assert first.post("/api/v1/server-sessions/accounts", json={"account": "KAZUTB\\"}).status_code == 422
        block = client.get("/api/v1/agents/policy", headers=headers).json()["sessions"]
        assert block["scope"] == "privileged" and name in block["accounts"]
        _, answer = logon(client, headers, name + "@kaztbu.edu.kz", protocol="console")
        assert answer["accepted"] == 1
        outsider, answer = logon(client, headers, "KAZUTB\\student")
        assert answer == {"accepted": 0, "refused": [outsider["id"]]}
        listed = second.get("/api/v1/server-sessions", params={"q": name}).json()
        assert listed[0]["privileged"] is True and listed[0]["protocol"] == "console"
        # PV-02: an officer cannot take their own account out of control; a colleague can.
        own = first.post("/api/v1/server-sessions/accounts", json={"account": first.username, "name": "Сотрудник ИБ"}).json()
        r = first.post("/api/v1/server-sessions/accounts/" + own["id"] + "/remove", json={"reason": "Больше не администратор"})
        assert r.status_code == 403 and "собственную" in r.json()["detail"]
        assert second.post("/api/v1/server-sessions/accounts/" + own["id"] + "/remove", json={"reason": "Больше не администратор"}).status_code == 200
        assert audited("watch.account_removed", own["id"]) == 1
    finally:
        second.put("/api/v1/server-sessions/settings", json=RULES)


# ---------- a logon on Linux: SSH ----------


def test_ssh_terminal_is_replayed_without_keyboard_input(client, recording):
    first, second = recording["first"], recording["second"]
    identity, headers = server(client, capability="session.terminal")
    protect(first, identity, comment="Сервер баз данных, вход по SSH")
    item, answer = logon(client, headers, "dbadmin", protocol="ssh", client_address="10.10.4.30", client_name="")
    assert answer["accepted"] == 1
    start = datetime.now(timezone.utc)
    part0 = [[0.0, "o", "Last login: Tue Nov 11 09:00:00 2026\r\n"], [0.4, "o", "dbadmin@srv-db1:~$ "], [2.0, "o", "sudo systemctl status postgresql\r\n"]]
    part1 = [[0.0, "r", "160x48"], [0.5, "o", "● postgresql.service - PostgreSQL\r\n"], [1.25, "o", "Привет, мир ✓\r\n"]]
    r = terminal(client, headers, item["id"], 0, part0, started=start.isoformat())
    assert r.status_code == 200 and r.json() == {"stored": True}, r.text
    assert terminal(client, headers, item["id"], 0, part0, started=start.isoformat()).json() == {"duplicate": True}
    r = terminal(client, headers, item["id"], 1, part1, started=(start + timedelta(seconds=10)).isoformat())
    assert r.status_code == 200, r.text
    # Keyboard input is never taken, nor anything that is not output or a size.
    refused = terminal(client, headers, item["id"], 2, [[0.1, "i", "secret-password\r"]])
    assert refused.status_code == 422 and "клавиатуры" in refused.text
    assert terminal(client, headers, item["id"], 2, [[0.1, "x", "?"]]).status_code == 422
    assert terminal(client, headers, item["id"], 2, [[0.1, "r", "wide"]]).status_code == 422
    assert terminal(client, headers, item["id"], 2, [[-1, "o", "?"]]).status_code == 422
    assert terminal(client, headers, item["id"], 2, [[0.1, "o", "x" * (1 << 20)]]).status_code == 413
    assert terminal(client, headers, item["id"], 2, [[0.1, "o", "?"]], started=moment(hours=-2)).status_code == 409
    assert terminal(client, headers, str(uuid4()), 0, [[0.1, "o", "?"]]).status_code == 409

    replay = "/api/v1/server-sessions/" + item["id"] + "/terminal"
    assert second.get(replay).status_code == 403
    access = open_recording(second, item["id"])
    shown = second.get(replay, params={"access": access})
    assert shown.status_code == 200, shown.text
    shown = shown.json()
    assert shown["width"] == 120 and shown["height"] == 40 and shown["parts"] == 2 and shown["missing"] == 0
    assert [event[1] for event in shown["events"]] == ["o", "o", "o", "r", "o", "o"]
    offsets = [event[0] for event in shown["events"]]
    assert offsets == sorted(offsets) and offsets[3] == pytest.approx(10.0, abs=0.01) and offsets[-1] == pytest.approx(11.25, abs=0.01)
    assert shown["events"][-1][2] == "Привет, мир ✓\r\n"
    row = second.get("/api/v1/server-sessions/" + item["id"]).json()
    assert row["kind"] == "terminal" and row["terminal_parts"] == 2
    # On disk the parts are sealed: the output is not readable from the storage folder.
    with Session() as db:
        key = db.execute(text("SELECT storage_key FROM admin_session_terminal WHERE session_id=:s AND seq=0"), {"s": item["id"]}).scalar()
    sealed = (harness.WORK / "data" / "recordings" / key).read_bytes()
    assert b"systemctl" not in sealed and b"dbadmin" not in sealed


# ---------- silence, removal of a server, retention ----------


@pytest.fixture
def mailbox(monkeypatch):
    """A fake SMTP server the DLP server sends its letters to; yields the list of messages it received."""

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            self.wfile.write(b"220 fake ESMTP\r\n")
            body = None
            for line in self.rfile:
                if body is not None:
                    if line == b".\r\n":
                        self.server.messages.append(b"".join(body))
                        body = None
                        self.wfile.write(b"250 stored\r\n")
                    else:
                        body.append(line)
                elif line[:4].upper() == b"DATA":
                    body = []
                    self.wfile.write(b"354 go ahead\r\n")
                elif line[:4].upper() == b"QUIT":
                    self.wfile.write(b"221 bye\r\n")
                    break
                else:
                    self.wfile.write(b"250 ok\r\n")

    smtp = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    smtp.messages = []
    smtp.daemon_threads = True
    threading.Thread(target=smtp.serve_forever, daemon=True).start()
    try:
        for key, value in {
            "DLP_SMTP_HOST": "127.0.0.1",
            "DLP_SMTP_PORT": str(smtp.server_address[1]),
            "DLP_SMTP_FROM": "dlp@university.example",
            "DLP_SMTP_TO": "soc@university.example",
            "DLP_SMTP_STARTTLS": "false",
            "DLP_SMTP_MIN_SEVERITY": "critical",  # the threshold of incident letters does not hold logon letters back
        }.items():
            monkeypatch.setenv(key, value)
        yield smtp.messages
    finally:
        smtp.shutdown()
        smtp.server_close()


def letters(messages):
    assert notifier.wait_idle()
    return [email.message_from_bytes(m, policy=email.policy.default) for m in messages]


def test_silent_session_is_marked_lost_and_mailed_then_resumes(client, recording, mailbox):
    smtp_messages = mailbox
    identity, headers = server(client)
    protect(recording["first"], identity)
    item, _ = logon(client, headers, "KAZUTB\\b.petrov", client_address="192.0.2.15", client_name="HOME-LAPTOP")
    hostname = recording["second"].get("/api/v1/server-sessions/" + item["id"]).json()["hostname"]
    logon_letter = next(m for m in letters(smtp_messages) if "Вход на сервер" in m["Subject"])
    body = logon_letter.get_content()
    assert hostname in logon_letter["Subject"] and "b.petrov" in body and "RDP" in body and "HOME-LAPTOP 192.0.2.15" in body
    sent = len(smtp_messages)

    # Eleven minutes without a word from the server: the recording is interrupted.
    result = harness.hook("watch-run", {"clock": moment(minutes=11)})
    assert result["sessions_lost"] >= 1
    state = session_row(item["id"])
    assert state.status == "lost" and state.end_reason == "no_contact" and state.ended_at
    assert audited("watch.session_lost", item["id"]) == 1
    assert notifier.wait_idle()
    assert any("Запись сеанса прервана" in m["Subject"] for m in letters(smtp_messages[sent:]))
    # The device comes back and the session is still on: recording goes on.
    logon(client, headers, item["username"], id=item["id"], started_at=item["started_at"])
    assert session_row(item["id"]).status == "open"
    assert audited("watch.session_resumed", item["id"]) == 1
    _, r = frame(client, headers, item["id"])
    assert r.status_code == 200, r.text


def test_ssh_login_past_the_recorder_is_audited_and_always_mailed(client, recording, mailbox):
    """PAM on a Linux server reported a login that the recorder never saw start (deployment/linux/README.md)."""
    first, second = recording["first"], recording["second"]
    r = second.put("/api/v1/server-sessions/settings", json=RULES | {"notify_email": False})
    assert r.status_code == 200, r.text
    identity, headers = server(client, capability="session.terminal")
    protect(first, identity, comment="Сервер баз данных, вход по SSH")
    item, answer = logon(client, headers, "dbadmin", protocol="ssh", client_address="10.10.4.31", client_name="", unrecorded="no_recorder")
    assert answer == {"accepted": 1, "refused": []}
    row = second.get("/api/v1/server-sessions/" + item["id"]).json()
    assert row["unrecorded"] == "no_recorder" and row["status"] == "open" and row["terminal_parts"] == 0
    assert audited("watch.session_unrecorded", item["id"]) == 1 and audited("watch.session_started", item["id"]) == 0
    assert second.get("/api/v1/server-sessions/attention").json()["unrecorded"] >= 1
    # Ordinary logon letters are off; this one goes all the same.
    mailed = [m for m in letters(mailbox) if "мимо записи" in m["Subject"]]
    assert len(mailed) == 1 and "dbadmin" in mailed[0].get_content() and "регистратор сеанса не запустился" in mailed[0].get_content()
    ordinary, _ = logon(client, headers, "dbadmin", protocol="ssh", client_address="10.10.4.31", client_name="")
    assert second.get("/api/v1/server-sessions/" + ordinary["id"]).json()["unrecorded"] == ""
    assert not [m for m in letters(mailbox) if "Вход на сервер" in m["Subject"] and "мимо" not in m["Subject"]]
    # Reported again while it lasts and closed at the end, like any session.
    logon(client, headers, "dbadmin", protocol="ssh", id=item["id"], started_at=item["started_at"], unrecorded="no_recorder", ended_at=now())
    assert session_row(item["id"]).status == "closed"
    assert audited("watch.session_unrecorded", item["id"]) == 1
    # Only SSH logins and only the known value.
    for bad in ({"protocol": "rdp", "unrecorded": "no_recorder"}, {"protocol": "ssh", "unrecorded": "maybe"}):
        body = {"id": str(uuid4()), "username": "dbadmin", "client_address": "", "client_name": "", "started_at": now(), "ended_at": "", "end_reason": ""} | bad
        r = client.post("/api/v1/agents/sessions", headers=headers, json={"sessions": [body]})
        assert r.status_code == 422, r.text


def test_ssh_logins_by_design_without_recorder_and_without_terminal(client, recording, mailbox):
    """An account with sshd's own ForceCommand or without a shell is noted calmly; a login without a terminal keeps
    its command and is recorded as text."""
    first, second = recording["first"], recording["second"]
    identity, headers = server(client, capability="session.terminal")
    protect(first, identity, comment="Файловый сервер, вход по SSH")
    alarms_before = second.get("/api/v1/server-sessions/attention").json()["unrecorded"]
    upload, _ = logon(client, headers, "upload", protocol="ssh", client_name="", unrecorded="own_command", detail="internal-sftp -d /upload")
    backup, _ = logon(client, headers, "backup", protocol="ssh", client_name="", unrecorded="no_shell", detail="/usr/sbin/nologin")
    plain, _ = logon(client, headers, "dbadmin", protocol="ssh", client_name="", command="sudo journalctl -u postgresql -n 50", terminal=False)
    rows = {r["id"]: r for r in second.get("/api/v1/server-sessions").json()}
    assert rows[upload["id"]]["unrecorded"] == "own_command" and rows[upload["id"]]["detail"] == "internal-sftp -d /upload"
    assert rows[backup["id"]]["unrecorded"] == "no_shell" and rows[backup["id"]]["detail"] == "/usr/sbin/nologin"
    assert rows[plain["id"]]["command"] == "sudo journalctl -u postgresql -n 50" and rows[plain["id"]]["terminal"] is False
    assert rows[plain["id"]]["unrecorded"] == ""
    # These are expected, not alarms: an ordinary logon entry, no alarm letter, not counted as gone past the recorder.
    for item in (upload, backup):
        assert audited("watch.session_started", item["id"]) == 1 and audited("watch.session_unrecorded", item["id"]) == 0
    assert not [m for m in letters(mailbox) if "мимо записи" in m["Subject"]]
    assert second.get("/api/v1/server-sessions/attention").json()["unrecorded"] == alarms_before
    letter = next(m for m in letters(mailbox) if "Вход на сервер" in m["Subject"] and "internal-sftp" in m.get_content())
    assert "свою команду" in letter.get_content()
    # A login without a terminal is recorded as text like a terminal.
    r = terminal(client, headers, plain["id"], 0, [[0.0, "o", "$ sudo journalctl -u postgresql -n 50\r\n"], [0.2, "o", "-- No entries --\r\n"]])
    assert r.status_code == 200, r.text
    # An RDP logon says nothing of a terminal and is not taken for a login without one.
    rdp, _ = logon(client, headers, "KAZUTB\\a.ivanov")
    assert second.get("/api/v1/server-sessions/" + rdp["id"]).json()["terminal"] is True
    assert client.post("/api/v1/agents/sessions", headers=headers, json={"sessions": [{
        "id": str(uuid4()), "username": "x", "protocol": "ssh", "client_address": "", "client_name": "", "started_at": now(),
        "ended_at": "", "end_reason": "", "command": "x" * 1001}]}).status_code == 422


def test_removed_server_stops_recording(client, recording):
    identity, headers = server(client)
    protect(recording["first"], identity)
    item, _ = logon(client, headers, "KAZUTB\\c.sidorov")
    assert recording["first"].post("/api/v1/server-sessions/servers/" + identity["endpoint_id"] + "/remove", json={"reason": "x"}).status_code == 422
    r = recording["first"].post("/api/v1/server-sessions/servers/" + identity["endpoint_id"] + "/remove", json={"reason": "Сервер выведен из эксплуатации"})
    assert r.status_code == 200, r.text
    assert session_row(item["id"]).status == "closed" and session_row(item["id"]).end_reason == "policy_off"
    _, answer = logon(client, headers, item["username"], id=item["id"], started_at=item["started_at"])
    assert answer["refused"] == [item["id"]]
    assert client.get("/api/v1/agents/policy", headers=headers).json()["sessions"] is None
    assert audited("watch.server_removed", identity["endpoint_id"]) == 1


def test_recordings_are_deleted_after_retention_unless_the_incident_is_confirmed(client, recording):
    identity, headers = server(client)
    protect(recording["first"], identity)
    gone, _ = logon(client, headers, "KAZUTB\\d.old")
    kept, _ = logon(client, headers, "KAZUTB\\e.kept")
    for item in (gone, kept):
        _, r = frame(client, headers, item["id"])
        assert r.status_code == 200, r.text
        logon(client, headers, item["username"], id=item["id"], started_at=item["started_at"], ended_at=now(), end_reason="logoff")
    folder = harness.WORK / "data" / "recordings" / "sessions"
    assert (folder / gone["id"]).exists() and (folder / kept["id"]).exists()
    # The second session is tied to a confirmed incident and stays.
    policy = make_policy(client, channel="usb", condition="any", department=client.get("/api/v1/endpoints/" + identity["endpoint_id"]).json()["department"])
    assert client.post("/api/v1/policies/" + policy["id"] + "/status", json={"status": "active"}).status_code == 200
    event = {"event_id": str(uuid4()), "event_type": "usb.volume_connected", "occurred_at": now(), "details": {"serial": "S-" + uuid4().hex}}
    assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [event]}).status_code == 200
    incident = next(x for x in client.get("/api/v1/incidents").json() if x["policy_id"] == policy["id"])
    actions = "/api/v1/incidents/" + incident["id"] + "/actions"
    assert client.post(actions, json={"status": "assigned", "comment": "assign", "assignee": "Иванов"}).status_code == 200
    assert client.post(actions, json={"status": "confirmed", "comment": "confirmed", "resolution": "Подтверждено"}).status_code == 200
    r = recording["first"].post("/api/v1/server-sessions/" + kept["id"] + "/incident", json={"incident_id": incident["id"]})
    assert r.status_code == 200 and r.json()["incident_number"] == incident["number"], r.text

    harness.hook("watch-run", {"clock": moment(days=89)})
    assert session_row(gone["id"]).purged_at == ""
    result = harness.hook("watch-run", {"clock": moment(days=91)})
    assert result["sessions_purged"] >= 1
    assert session_row(gone["id"]).purged_at and session_row(gone["id"]).frames == 1  # the register keeps the figures
    assert not (folder / gone["id"]).exists() and (folder / kept["id"]).exists()
    assert session_row(kept["id"]).purged_at == ""
    assert audited("watch.session_recording_purged", gone["id"]) == 1
    _, answer = logon(client, headers, gone["username"], id=gone["id"], started_at=gone["started_at"])
    assert answer["refused"] == [gone["id"]]
