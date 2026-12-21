"""The DLP of the mail server (ТЗ 2.1: EM-01 … EM-03, PL-04): the mail server asks the DLP server about every letter
its users send and does what it is told — the letter goes, is refused, or is held until the security officer lets it
go or refuses it. A held letter that is let go is sent on by the DLP server through the relay of the mail server.

The tests stand where the rspamd plugin stands (deploy/mail/rspamd/dlp.lua): they post the letter as the mail server
has it, with its envelope in the headers. A small SMTP server stands in for the relay."""

import base64
import socketserver
import threading
import time
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import text

import harness
from app.database import Session
from test_system import audited, client, make_agent, make_policy  # noqa: F401

IIN = "900515300018"  # the made-up IIN of the tests


class Relay(socketserver.StreamRequestHandler):
    """Just enough of SMTP to take a letter: what came, from whom, to whom, and who logged in."""

    def handle(self):
        def say(line):
            self.wfile.write((line + "\r\n").encode())

        say("220 relay.test ESMTP")
        sender, recipients = None, []
        while True:
            line = self.rfile.readline()
            if not line:
                return
            command = line.decode("utf-8", "replace").strip()
            upper = command.upper()
            if upper.startswith("EHLO") or upper.startswith("HELO"):
                say("250-relay.test")
                say("250-AUTH PLAIN")
                say("250 8BITMIME")
            elif upper.startswith("AUTH PLAIN"):
                _, user, password = base64.b64decode(command.split()[2]).decode().split("\0")
                self.server.logins.append((user, password))
                expected = getattr(self.server, "password", None)
                say("235 2.7.0 accepted" if expected in (None, password) else "535 5.7.8 authentication failed")
            elif upper.startswith("MAIL FROM:"):
                sender = command[10:].split()[0].strip("<>")
                say("250 ok")
            elif upper.startswith("RCPT TO:"):
                recipients.append(command[8:].strip().strip("<>"))
                say("250 ok")
            elif upper == "DATA":
                say("354 go on")
                lines = []
                while True:
                    part = self.rfile.readline()
                    if part in (b".\r\n", b".\n", b""):
                        break
                    lines.append(part[1:] if part.startswith(b"..") else part)
                self.server.letters.append({"from": sender, "to": recipients, "data": b"".join(lines)})
                sender, recipients = None, []
                say("250 queued")
            elif upper == "QUIT":
                say("221 bye")
                return
            else:
                say("250 ok")


def relay_server():
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Relay)
    server.daemon_threads, server.letters, server.logins = True, [], []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def relay(monkeypatch):
    server = relay_server()
    monkeypatch.setenv("DLP_MAIL_RELAY_HOST", "127.0.0.1")
    monkeypatch.setenv("DLP_MAIL_RELAY_PORT", str(server.server_address[1]))
    monkeypatch.setenv("DLP_MAIL_RELAY_TLS", "none")
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def gateway(client):
    r = client.post("/api/v1/mail-gateways", json={"name": "mail-" + uuid4().hex[:6] + ".kaztbu.edu.kz", "enforce": True})
    assert r.status_code == 201, r.text
    item = r.json()
    assert item["token"].startswith("dlpmail_") and item["enforce"] is True
    policies = []
    item["policies"] = policies
    yield item
    # The rules of a test end with it: a letter of another test is not decided by them.
    for policy in policies:
        client.post("/api/v1/policies/" + policy["id"] + "/status", json={"status": "archived"})
    client.patch("/api/v1/mail-gateways/" + item["id"], json={"enabled": False})


def mail_policy(c, gateway, **changes):
    p = make_policy(c, **({"name": "Почта " + uuid4().hex[:6], "channel": "email", "condition": "classifier", "value": "kz_iin", "mode": "block",
                           "inspect_content": True, "severity": "high", "department": "", "exceptions": ["never-" + uuid4().hex]} | changes))
    r = c.post("/api/v1/policies/" + p["id"] + "/review", json={"version": p["version"], "comment": "Условие и область действия проверены"})
    assert r.status_code in (200, 201), r.text
    r = c.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"})
    assert r.status_code == 200, r.text
    gateway["policies"].append(p)
    return p


def letter(subject="Список", text="Добрый день.", attachment=None, to="someone@gmail.com", sender="aigerim@kaztbu.edu.kz"):
    head = f"From: Айгерим <{sender}>\r\nTo: {to}\r\nSubject: =?utf-8?B?{base64.b64encode(subject.encode()).decode()}?=\r\nMessage-ID: <{uuid4().hex}@kaztbu.edu.kz>\r\nMIME-Version: 1.0\r\n"
    if attachment is None:
        return (head + "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + text + "\r\n").encode()
    name, content = attachment
    return (head + 'Content-Type: multipart/mixed; boundary="b1"\r\n\r\n--b1\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n' + text + "\r\n"
            + f'--b1\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename="{name}"\r\nContent-Transfer-Encoding: base64\r\n\r\n'
            + base64.encodebytes(content).decode().replace("\n", "\r\n") + "--b1--\r\n").encode()


def check(gateway, raw, to=("someone@gmail.com",), user="aigerim@kaztbu.edu.kz", enforce=True, token=None, sender=None):
    headers = {"Authorization": "Bearer " + (token or gateway["token"]), "Content-Type": "message/rfc822", "X-DLP-Mail-From": sender or user,
               "X-DLP-Mail-User": user, "X-DLP-Mail-Rcpt": ",".join(to), "X-DLP-Gateway-Version": "contract-test", "X-DLP-Mail-Enforce": "1" if enforce else "0"}
    return httpx.post(harness.start() + "/api/v1/mail-gateway/check", content=raw, headers=headers, timeout=120)


def events_of(c, gateway):
    return c.get("/api/v1/events?endpoint_id=" + gateway["endpoint_id"] + "&limit=200").json()["items"]


def test_a_letter_with_an_iin_in_its_attachment_is_refused(client, gateway):
    policy = mail_policy(client, gateway)
    raw = letter(subject="Список группы", attachment=("список.csv", f"ФИО;ИИН\r\nСейткали Алия;{IIN}\r\n".encode()))
    r = check(gateway, raw)
    assert r.status_code == 200, r.text
    answer = r.json()
    assert answer["action"] == "reject" and policy["name"] in answer["message"] and "kz_iin:1" in answer["findings"], answer
    events = events_of(client, gateway)
    mine = {e["event_type"]: e for e in events if e["details"].get("message_id") and e["details"].get("subject") == "Список группы"}
    assert set(mine) == {"email.message", "email.attachment"}, events
    attachment = mine["email.attachment"]
    assert attachment["outcome"] == "blocked" and attachment["details"]["filename"] == "список.csv" and attachment["details"]["enforcement_mechanism"] == "mail.gateway"
    assert mine["email.message"]["details"]["letter_decision"] == "reject" and mine["email.message"]["details"]["recipients"] == ["someone@gmail.com"]
    # The content of the letter is in no event.
    assert all("text" not in e["details"] and IIN not in str(e["details"]) for e in mine.values())
    incidents = client.get("/api/v1/incidents?view=open&limit=50").json()["items"]
    assert any(i["title"] == policy["name"] and i["username"] == "aigerim" for i in incidents)
    # An IIN with its last digit changed hides nothing (decision of the owner of 16.11.2026): it is refused by its shape.
    shaped = check(gateway, letter(subject="Повторно", text="ИИН 0606-1355-5222")).json()
    assert shaped["action"] == "reject" and "kz_iin:1" in shaped["findings"], shaped
    # A clean letter goes.
    r = check(gateway, letter(subject="Встреча", text="Встречаемся в 15:00."))
    assert r.json()["action"] == "accept" and r.json()["findings"] == []
    listed = next(g for g in client.get("/api/v1/mail-gateways").json() if g["id"] == gateway["id"])
    assert listed["checked"] >= 2 and listed["refused"] >= 1 and listed["last_version"] == "contract-test" and "token" not in listed


def test_a_gateway_in_audit_mode_lets_every_letter_go_and_says_what_it_would_do(client, gateway):
    mail_policy(client, gateway)
    r = client.patch("/api/v1/mail-gateways/" + gateway["id"], json={"enforce": False})
    assert r.status_code == 200 and r.json()["enforce"] is False, r.text
    raw = letter(subject="Пилот", text=f"ИИН {IIN}")
    answer = check(gateway, raw).json()
    assert answer["action"] == "accept" and answer["would"] == "reject", answer
    event = next(e for e in events_of(client, gateway) if e["details"].get("subject") == "Пилот")
    assert event["outcome"] == "audit" and event["details"]["would"] == "reject"
    # A plugin set to audit is believed too: what it does not carry out is not recorded as blocked.
    client.patch("/api/v1/mail-gateways/" + gateway["id"], json={"enforce": True})
    after_pilot = check(gateway, raw).json()
    assert after_pilot["action"] == "reject" and not after_pilot.get("repeat"), after_pilot
    assert check(gateway, raw).json()["repeat"] is True
    answer = check(gateway, letter(subject="Пилот модуля", text=f"ИИН {IIN}"), enforce=False).json()
    assert answer["action"] == "accept" and answer["would"] == "reject", answer


def test_a_held_letter_is_let_go_through_the_relay_and_passes_the_check_once_sent(client, gateway, relay):
    word = "проект-" + uuid4().hex[:6]
    policy = mail_policy(client, gateway, condition="keyword", value=word, mode="approval", severity="medium", exceptions=["@kaztbu.edu.kz"])
    raw = letter(subject="Смета " + word, text="Смета проекта во вложении.", to="partner@gmail.com, dean@kaztbu.edu.kz")
    r = check(gateway, raw, to=("partner@gmail.com", "dean@kaztbu.edu.kz"))
    answer = r.json()
    assert answer["action"] == "hold" and answer["held"].startswith("MAIL-") and answer["held"] in answer["message"], answer
    # The same letter scanned again (the web mail checks it, the delivery checks it again): the same answer, no event.
    count = len(events_of(client, gateway))
    again = check(gateway, raw, to=("partner@gmail.com", "dean@kaztbu.edu.kz")).json()
    assert again["repeat"] is True and again["held"] == answer["held"] and len(events_of(client, gateway)) == count
    held = next(h for h in client.get("/api/v1/mail/held?status=held").json() if h["number"] == answer["held"])
    assert held["sender"] == "aigerim@kaztbu.edu.kz" and held["recipients_count"] == 2 and held["policies"] == [policy["name"]] and held["content_kept"]
    event = next(e for e in events_of(client, gateway) if e["id"] == held["event_id"])
    assert event["outcome"] == "held"
    # The officer opens it with a reason, and the opening is audited.
    assert client.get("/api/v1/mail/held/" + held["id"]).status_code == 422
    opened = client.get("/api/v1/mail/held/" + held["id"], params={"reason": "Решение по задержанному письму"})
    assert opened.status_code == 200, opened.text
    assert "Смета проекта во вложении." in opened.json()["text"] and opened.json()["all_recipients"] == ["partner@gmail.com", "dean@kaztbu.edu.kz"]
    assert audited("mail.held_viewed", held["id"]) == 1
    # Let go: the DLP server sends it through the relay with the mark of the release, from the sender to every recipient.
    r = client.post("/api/v1/mail/held/" + held["id"] + "/decision", json={"decision": "release", "reason": "Смета согласована с проректором"})
    assert r.status_code == 200 and r.json()["status"] == "released", r.text
    harness.hook("mail-run")
    # The decision starts a pass of its own, and the pass that took the letter is the one that sends it: the pass
    # asked for here may find the letter taken and end while the other is still talking to the relay.
    for _ in range(100):
        if any(h["id"] == held["id"] and h["delivery"] in ("sent", "passed") for h in client.get("/api/v1/mail/held?status=released").json()):
            break
        time.sleep(0.05)
    assert len(relay.letters) == 1, relay.letters
    sent = relay.letters[0]
    assert sent["from"] == "aigerim@kaztbu.edu.kz" and sent["to"] == ["partner@gmail.com", "dean@kaztbu.edu.kz"]
    assert sent["data"].startswith(b"X-University-DLP-Release: " + held["id"].encode() + b".") and raw.replace(b"\r\n", b"\n") in sent["data"].replace(b"\r\n", b"\n")
    # The relay passes it through the check of the mail server again: it goes, and nothing is held a second time.
    traced = b"Received: from relay.local\r\n\tby delivery.local\r\n" + sent["data"]
    passed = check(gateway, traced, to=sent["to"], sender=sent["from"], user="dlp-relay@kaztbu.edu.kz").json()
    assert passed["action"] == "accept" and passed["released"] == held["number"], passed
    duplicate = check(gateway, sent["data"], to=sent["to"], sender=sent["from"], user="dlp-relay@kaztbu.edu.kz").json()
    assert duplicate["action"] == "hold" and "released" not in duplicate
    decided = next(h for h in client.get("/api/v1/mail/held?status=released").json() if h["id"] == held["id"])
    assert decided["delivery"] in ("sent", "passed") and decided["decided_by"] == "admin" and decided["decision_reason"] == "Смета согласована с проректором"
    harness.hook("mail-run")
    assert len(relay.letters) == 1, "a letter let go was sent twice"
    assert audited("mail.released", held["id"]) == 1 and audited("mail.delivered", held["id"]) == 1
    # No second decision.
    assert client.post("/api/v1/mail/held/" + held["id"] + "/decision", json={"decision": "refuse", "reason": "поздно"}).status_code == 409
    # A letter only to the university is spared by the exception of the rule.
    inside = check(gateway, letter(subject="Смета " + word, text="Для деканата.", to="dean@kaztbu.edu.kz"), to=("dean@kaztbu.edu.kz",)).json()
    assert inside["action"] == "accept", inside
    # A forged mark is no mark.
    forged = b"X-University-DLP-Release: " + held["id"].encode() + b".0000\r\n" + letter(subject="Смета " + word, text="ещё раз")
    assert check(gateway, forged).json()["action"] == "hold"


def test_a_refused_held_letter_is_never_sent(client, gateway, relay):
    word = "отчёт-" + uuid4().hex[:6]
    mail_policy(client, gateway, condition="keyword", value=word, mode="approval", severity="medium")
    held_number = check(gateway, letter(subject=word, text="Отчёт.")).json()["held"]
    held = next(h for h in client.get("/api/v1/mail/held").json() if h["number"] == held_number)
    r = client.post("/api/v1/mail/held/" + held["id"] + "/decision", json={"decision": "refuse", "reason": "Внешняя передача отчёта не согласована"})
    assert r.status_code == 200 and r.json()["status"] == "refused", r.text
    harness.hook("mail-run")
    assert relay.letters == [] and audited("mail.refused", held["id"]) == 1


def test_a_letter_nobody_decided_about_in_time_is_refused_for_good(client, gateway, relay):
    word = "ведомость-" + uuid4().hex[:6]
    mail_policy(client, gateway, condition="keyword", value=word, mode="approval", severity="medium")
    held_number = check(gateway, letter(subject=word, text="...")).json()["held"]
    with Session() as db:
        db.execute(text("UPDATE mail_held SET expires_at='2000-01-01T00:00:00+00:00' WHERE number=:n"), {"n": held_number})
        db.commit()
    assert harness.hook("mail-run")["expired"] >= 1
    held = next(h for h in client.get("/api/v1/mail/held").json() if h["number"] == held_number)
    assert held["status"] == "expired" and relay.letters == []


def test_the_gateway_is_its_own_and_no_computer(client, gateway):
    # Another token, a disabled gateway: nothing is answered.
    assert check(gateway, letter(), token="dlpmail_" + "x" * 43).status_code == 401
    assert check(gateway, letter(), token="dlpapi_" + "x" * 43).status_code == 401
    renewed = client.post("/api/v1/mail-gateways/" + gateway["id"] + "/token").json()["token"]
    assert check(gateway, letter()).status_code == 401 and check(gateway, letter(), token=renewed).status_code == 200
    gateway["token"] = renewed
    # The record it speaks for is no computer: not in the device list, no agent can sign in with it.
    assert all(e["id"] != gateway["endpoint_id"] for e in client.get("/api/v1/endpoints").json())
    # An agent that names the mechanism of the mail server is not believed.
    mail_policy(client, gateway)
    identity, headers, _ = make_agent(client)
    event_id = str(uuid4())
    forged = {"event_id": event_id, "event_type": "email.message", "occurred_at": "2026-11-24T08:00:00+00:00",
              "details": {"text": f"ИИН {IIN}", "enforcement_status": "blocked", "enforcement_mechanism": "mail.gateway"}}
    r = client.post("/api/v1/agents/events:batch", json={"events": [forged]}, headers=headers)
    assert r.status_code == 200, r.text
    # Events on other computers can push this fixed historical date off the first page.
    events = client.get("/api/v1/events", params={"endpoint_id": identity["endpoint_id"]}).json()["items"]
    stored = next(e for e in events if e["id"] == event_id)
    assert stored["outcome"] == "unverified"
    client.patch("/api/v1/mail-gateways/" + gateway["id"], json={"enabled": False})
    assert check(gateway, letter()).status_code == 401


def test_email_rules_may_block_and_hold_but_other_channels_do_not_hold(client):
    p = make_policy(client, name="Approval USB " + uuid4().hex[:6], channel="usb", condition="untrusted", mode="approval", department="")
    r = client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"})
    assert r.status_code == 422 and "почтовом сервере" in r.text, r.text
    p = make_policy(client, name="Почта без проверки содержимого " + uuid4().hex[:6], channel="email", condition="classifier", value="kz_iin",
                    mode="block", inspect_content=True, department="")
    r = client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"})
    assert r.status_code == 422 and "Подтвердить" in r.text  # the review is asked for, the rule itself may be published
    templates = {t["key"]: t for t in client.get("/api/v1/policy-templates").json()}
    assert templates["mail_iin_block"]["optional"] is True and templates["mail_student_records_hold"]["policy"]["mode"] == "approval"


def test_the_relay_is_set_in_the_console_and_a_letter_that_waited_leaves_through_it(client, gateway, monkeypatch):
    """Without DLP_MAIL_RELAY_* the relay is the one the officer names in «Почтовые сервисы»: a letter let go before
    waits for it and leaves once it is set; the password is kept sealed and never given back."""
    server = relay_server()
    server.password = "Relay-Secret-1"
    empty = {"host": "", "port": 587, "security": "starttls", "username": "", "password_set": False, "environment": False}
    try:
        assert client.get("/api/v1/settings/mail-relay").json() == empty
        word = "договор-" + uuid4().hex[:6]
        mail_policy(client, gateway, condition="keyword", value=word, mode="approval", severity="medium")
        raw = letter(subject=word, text="Договор во вложении.")
        number = check(gateway, raw).json()["held"]
        held = next(h for h in client.get("/api/v1/mail/held").json() if h["number"] == number)
        r = client.post("/api/v1/mail/held/" + held["id"] + "/decision", json={"decision": "release", "reason": "Согласовано с юристом"})
        assert r.status_code == 200 and r.json()["delivery"] == "no_relay", r.text
        status = client.get("/api/v1/mail/status").json()
        assert status["relay"] is False and status["undelivered"] >= 1
        # Nothing to check yet, and wrong values are refused.
        assert client.post("/api/v1/settings/mail-relay/check").status_code == 422
        for wrong in ({"host": "mail server!"}, {"host": "mail.kaztbu.edu.kz", "port": 0}, {"host": "mail.kaztbu.edu.kz", "security": "ssl"}):
            assert client.put("/api/v1/settings/mail-relay", json={"port": 587, "security": "starttls"} | wrong).status_code == 422, wrong
        # The officer names the relay: the letter that waited leaves through it, under the account of the relay.
        named = {"host": "127.0.0.1", "port": server.server_address[1], "security": "none", "username": "dlp-relay@kaztbu.edu.kz"}
        r = client.put("/api/v1/settings/mail-relay", json=named | {"password": "Relay-Secret-1"})
        assert r.status_code == 200 and r.json() == named | {"password_set": True, "environment": False}, r.text
        assert audited("settings.mail_relay_changed", "") >= 1
        with Session() as db:
            stored = db.execute(text("SELECT value FROM settings WHERE key='mail_relay'")).scalar()
        assert "Relay-Secret-1" not in str(stored)
        deadline = time.monotonic() + 20
        while not server.letters and time.monotonic() < deadline:
            harness.hook("mail-run")
            time.sleep(0.2)
        assert len(server.letters) == 1, server.letters
        sent = server.letters[0]
        assert sent["from"] == "aigerim@kaztbu.edu.kz" and sent["to"] == ["someone@gmail.com"] and server.logins == [("dlp-relay@kaztbu.edu.kz", "Relay-Secret-1")]
        assert sent["data"].startswith(b"X-University-DLP-Release: " + held["id"].encode() + b".")
        status = client.get("/api/v1/mail/status").json()
        assert status["relay"] is True and status["relay_host"] == "127.0.0.1" and status["relay_port"] == server.server_address[1]
        # The check opens the connection and logs in; no letter is sent by it.
        assert client.post("/api/v1/settings/mail-relay/check").json() == {"ok": True}
        assert len(server.letters) == 1
        # The password stays when it is not given again; a wrong one is told in words, without the words of the server.
        assert client.put("/api/v1/settings/mail-relay", json=named).json()["password_set"] is True
        assert client.post("/api/v1/settings/mail-relay/check").json() == {"ok": True}
        client.put("/api/v1/settings/mail-relay", json=named | {"password": "another"})
        failed = client.post("/api/v1/settings/mail-relay/check").json()
        assert failed["ok"] is False and "не принял учётную запись" in failed["error"] and "535 5.7.8" in failed["error"], failed
        # Without a login no password is kept.
        assert client.put("/api/v1/settings/mail-relay", json=named | {"username": ""}).json()["password_set"] is False
        # What the deployment names wins, and the console shows it.
        monkeypatch.setenv("DLP_MAIL_RELAY_HOST", "relay.kaztbu.edu.kz")
        monkeypatch.setenv("DLP_MAIL_RELAY_TLS", "tls")
        shown = client.get("/api/v1/settings/mail-relay").json()
        assert shown["environment"] is True and (shown["host"], shown["port"], shown["security"]) == ("relay.kaztbu.edu.kz", 465, "tls")
    finally:
        monkeypatch.delenv("DLP_MAIL_RELAY_HOST", raising=False)
        monkeypatch.delenv("DLP_MAIL_RELAY_TLS", raising=False)
        assert client.put("/api/v1/settings/mail-relay", json={"host": ""}).json()["host"] == ""
        server.shutdown()
        server.server_close()
