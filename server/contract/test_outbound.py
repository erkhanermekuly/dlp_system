"""Recipients outside the platform (ТЗ 2.1: IG-04 web hooks, IN-07 Telegram, IG-02 SIEM over syslog).

Real listeners stand in for the outside systems: an HTTP server takes the web hook and plays the Telegram Bot API,
and two syslog collectors listen on UDP and TCP."""

import hashlib
import hmac
import json
import socket
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from uuid import uuid4

import pytest
from sqlalchemy import text

import harness
from test_system import client  # noqa: F401
from test_enterprise import incident
from test_system import audited
from app.database import Session

TOKEN = "123456789:AAH" + "x" * 33


class Receiver(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        record = {"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body}
        self.server.calls.append(record)
        code = self.server.status
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"ok": code == 200, "description": "stub"}).encode())

    def log_message(self, *args):
        pass


class UDPCollector(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.lines.append(self.request[0].decode("utf-8"))


class TCPCollector(socketserver.StreamRequestHandler):
    def handle(self):
        data = self.rfile.read()
        # RFC 6587 octet counting: "LEN SP MSG", repeated
        while data:
            space = data.index(b" ")
            length = int(data[:space])
            self.server.lines.append(data[space + 1 : space + 1 + length].decode("utf-8"))
            data = data[space + 1 + length :]


@pytest.fixture
def outside(monkeypatch):
    http = ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
    http.calls, http.status = [], 200
    udp = socketserver.ThreadingUDPServer(("127.0.0.1", 0), UDPCollector)
    udp.lines = []
    tcp = socketserver.ThreadingTCPServer(("127.0.0.1", 0), TCPCollector)
    tcp.lines = []
    servers = [http, udp, tcp]
    for server in servers:
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{http.server_address[1]}"
    monkeypatch.setenv("DLP_TELEGRAM_API", base + "/telegram")
    monkeypatch.setenv("DLP_PUBLIC_URL", "https://dlp.example")
    yield {"http": http, "udp": udp, "tcp": tcp, "base": base}
    for server in servers:
        server.shutdown()
        server.server_close()
    with Session() as db:  # a failed test must not leave recipients behind for the next one
        db.execute(text("DELETE FROM outbound_targets"))
        db.commit()


def run():
    return harness.hook("outbound-run", {"settle_seconds": 0})["delivered"]


def create(client, **body):
    return client.post("/api/v1/outbound", json={"min_severity": "low"} | body)


def test_recipients_validate_their_settings(client):
    bad = [
        {"name": "Hook", "kind": "webhook", "settings": {"url": "http://example.com/hook"}, "streams": ["incidents"]},
        {"name": "Hook", "kind": "webhook", "settings": {"url": "https://user:pw@example.com/"}, "streams": ["incidents"]},
        {"name": "Bot", "kind": "telegram", "settings": {"chat_id": "-100123"}, "streams": ["incidents"]},
        {"name": "Bot", "kind": "telegram", "settings": {"chat_id": "-100123"}, "secret": TOKEN, "streams": ["audit"]},
        {"name": "Bot", "kind": "telegram", "settings": {"chat_id": "somebody"}, "secret": TOKEN, "streams": ["incidents"]},
        {"name": "SIEM", "kind": "syslog", "settings": {"address": "siem", "protocol": "udp", "format": "cef"}, "streams": ["audit"]},
        {"name": "SIEM", "kind": "syslog", "settings": {"address": "siem:514", "protocol": "smoke", "format": "cef"}, "streams": ["audit"]},
        {"name": "SIEM", "kind": "syslog", "settings": {"address": "siem:514", "protocol": "udp", "format": "cef"}, "streams": []},
        {"name": "X", "kind": "pigeon", "settings": {}, "streams": ["audit"]},
    ]
    for body in bad:
        r = create(client, **body)
        assert r.status_code == 422, (body, r.text)


def test_incident_reaches_every_recipient_once_and_survives_an_outage(client, outside):
    http, base = outside["http"], outside["base"]
    hook = create(client, name="ServiceDesk " + uuid4().hex[:4], kind="webhook", settings={"url": base + "/hook"},
                  streams=["incidents", "alarms", "audit", "events"])
    assert hook.status_code == 201, hook.text
    hook = hook.json()
    key = hook.pop("signing_key")  # shown once
    assert len(key) >= 32 and hook["has_secret"] is True
    bot = create(client, name="ИБ в Telegram", kind="telegram", settings={"chat_id": "-1001234567890"}, secret=TOKEN, streams=["incidents", "alarms"])
    assert bot.status_code == 201, bot.text
    udp = create(client, name="SIEM UDP", kind="syslog", settings={"address": f"127.0.0.1:{outside['udp'].server_address[1]}", "protocol": "udp",
                                                                   "format": "cef"}, streams=["incidents", "audit"])
    tcp = create(client, name="SIEM TCP", kind="syslog", settings={"address": f"127.0.0.1:{outside['tcp'].server_address[1]}", "protocol": "tcp",
                                                                   "format": "json"}, streams=["incidents", "events"])
    assert udp.status_code == 201 and tcp.status_code == 201, (udp.text, tcp.text)
    listed = {x["id"]: x for x in client.get("/api/v1/outbound").json()}
    assert "signing_key" not in listed[hook["id"]] and listed[bot.json()["id"]]["has_secret"] is True
    # Neither the bot token nor the signing key is in the audit log.
    log = json.dumps(client.get("/api/v1/audit-log", params={"q": "outbound"}).json())
    assert TOKEN not in log and key not in log

    found = incident(client)
    assert run() > 0
    deliveries = [c for c in http.calls if c["path"] == "/hook"]
    assert deliveries
    items = [item for c in deliveries for item in json.loads(c["body"])["items"]]
    opened = [x for x in items if x["type"] == "incident.opened"]
    # Policies of earlier tests that match any event open incidents for the same event: each arrives once.
    numbers = [x["number"] for x in opened]
    assert found["number"] in numbers and len(numbers) == len(set(numbers)), numbers
    mine = next(x for x in opened if x["number"] == found["number"])
    assert mine["url"] == "https://dlp.example/#/incidents?open=" + found["id"] and mine["source"] == "University DLP"
    assert any(x["stream"] == "events" for x in items) and any(x["stream"] == "audit" for x in items)
    for c in deliveries:
        timestamp = c["headers"]["x-dlp-timestamp"]
        expected = "sha256=" + hmac.new(key.encode(), (timestamp + ".").encode() + c["body"], hashlib.sha256).hexdigest()
        assert hmac.compare_digest(c["headers"]["x-dlp-signature"], expected)
    telegram = [json.loads(c["body"]) for c in http.calls if c["path"] == f"/telegram/bot{TOKEN}/sendMessage"]
    assert any(m["chat_id"] == "-1001234567890" and "Инцидент " + found["number"] in m["text"] for m in telegram), telegram
    # A datagram is read by the listener's own thread: give it a moment after the round of delivery.
    cef = lambda: any("incident.opened" in line and line.startswith("<") and "CEF:0|KazUTB|University DLP|" in line for line in outside["udp"].lines)
    deadline = time.monotonic() + 5
    while not cef() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert cef(), outside["udp"].lines
    tcp_items = [json.loads(line[line.index("﻿") + 1 :]) for line in outside["tcp"].lines]
    assert any(x["type"] == "incident.opened" and x["number"] == found["number"] for x in tcp_items)

    # A second pass sends nothing that was sent already.
    before = len(http.calls)
    run()
    again = [item for c in http.calls[before:] if c["path"] == "/hook" for item in json.loads(c["body"])["items"]]
    assert not [x for x in again if x["type"] == "incident.opened"]

    # The web hook is down: the failure is counted, nothing is lost, and it all arrives when it is back.
    http.status = 503
    second = incident(client)
    run()
    state = next(x for x in client.get("/api/v1/outbound").json() if x["id"] == hook["id"])
    assert state["failed"] >= 1 and "503" in state["last_error"]
    http.status = 200
    before = len(http.calls)
    run()
    arrived = [item for c in http.calls[before:] if c["path"] == "/hook" for item in json.loads(c["body"])["items"]]
    numbers = [x["number"] for x in arrived if x["type"] == "incident.opened"]
    # The policy of the first incident matches any event, so the second event may open one for it too; what matters
    # is that the incident of the outage arrives and the first one does not come again.
    assert second["number"] in numbers and found["number"] not in numbers and len(numbers) == len(set(numbers))
    state = next(x for x in client.get("/api/v1/outbound").json() if x["id"] == hook["id"])
    assert state["last_error"] == "" and state["sent"] > 0

    for target in (hook["id"], bot.json()["id"], udp.json()["id"], tcp.json()["id"]):
        assert client.delete("/api/v1/outbound/" + target).status_code == 200


def test_test_message_switch_and_audit(client, outside):
    base = outside["base"]
    hook = create(client, name="Проверка", kind="webhook", settings={"url": base + "/hook"}, streams=["alarms"]).json()
    r = client.post("/api/v1/outbound/" + hook["id"] + "/test")
    assert r.status_code == 200 and r.json() == {"ok": True}, r.text
    sent = json.loads(outside["http"].calls[-1]["body"])["items"][0]
    assert sent["type"] == "test" and sent["title"] == "Проверка связи с University DLP"
    # A recipient that cannot be reached says so, without hanging the console.
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        closed = probe.getsockname()[1]
    dead = create(client, name="Недоступный SIEM", kind="syslog", settings={"address": f"127.0.0.1:{closed}", "protocol": "tcp", "format": "cef"},
                  streams=["audit"]).json()
    r = client.post("/api/v1/outbound/" + dead["id"] + "/test")
    assert r.status_code == 200 and r.json()["ok"] is False and r.json()["error"], r.text
    # Switched off, it receives nothing; switched on again, it does not get what happened in between.
    r = client.patch("/api/v1/outbound/" + hook["id"], json={"enabled": False})
    assert r.status_code == 200 and r.json()["enabled"] is False
    before = len(outside["http"].calls)
    incident(client)
    run()
    assert len(outside["http"].calls) == before
    assert client.patch("/api/v1/outbound/" + hook["id"], json={"enabled": True}).status_code == 200
    run()
    assert not [c for c in outside["http"].calls[before:] if "incident.opened" in c["body"].decode()]
    assert client.patch("/api/v1/outbound/" + hook["id"], json={"streams": ["passwords"]}).status_code == 422
    for target in (hook["id"], dead["id"]):
        assert client.delete("/api/v1/outbound/" + target).status_code == 200
        assert audited("outbound.deleted", target) == 1
    assert audited("outbound.created", hook["id"]) == 1 and audited("outbound.tested", hook["id"]) == 1
    assert client.delete("/api/v1/outbound/" + hook["id"]).status_code == 404
    client.post("/api/v1/auth/logout")
    assert client.get("/api/v1/outbound").status_code == 401
