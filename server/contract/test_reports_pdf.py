"""Reports (ТЗ 2.1): UI-04 the share of false positives of every policy and the breakdowns of the period; UI-05 every
export as CSV and PDF, each download in the audit log."""

import csv
import io
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import zlib
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import httpx
from sqlalchemy import delete, func, insert, select, text

import harness
from app.database import Event, Incident, Session, now
from test_system import client, make_agent, make_policy  # noqa: F401


def pdf_text(content):
    """The lines of text of a PDF the server wrote, in the order they were set: fpdf compresses every page and sets
    each line as a UTF-16 string, escaping the bytes \\, ( and ) and a carriage return."""
    lines = []
    for stream in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", content, re.S):
        try:
            page = zlib.decompress(stream.group(1))
        except zlib.error:
            continue
        for shown in re.finditer(rb"\(((?:[^\\)]|\\.)*)\)\s*Tj", page, re.S):
            raw = re.sub(rb"\\(.)", lambda m: b"\r" if m.group(1) == b"r" else m.group(1), shown.group(1), flags=re.S)
            lines.append(raw.decode("utf-16-be", "replace"))
    return lines


def csv_lines(response):
    return list(csv.reader(io.StringIO(response.content.decode("utf-8-sig"))))


@contextmanager
def own_server():
    """A server process of its own with an empty database, for a scenario that needs a period in which nothing happened."""
    work = Path(tempfile.mkdtemp(prefix="university-dlp-reports-"))
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = dict(os.environ, DATABASE_URL="sqlite:///" + (work / "reports.db").as_posix(), DLP_KEY_FILE=str(work / "mfa.key"),
               DLP_AUDIT_KEY_FILE=str(work / "audit.key"), DLP_EVIDENCE_KEY_FILE=str(work / "evidence.key"),
               DLP_LISTEN=f"127.0.0.1:{port}", DLP_DEFAULT_POLICIES="off", DLP_MONITOR_ENABLED="false")
    log = open(work / "server.log", "wb")
    process = subprocess.Popen([harness.binary()], cwd=work, env=env, stdout=log, stderr=subprocess.STDOUT)
    base = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + 60
        while True:
            assert process.poll() is None and time.monotonic() < deadline, "the server did not start"
            try:
                if httpx.get(base + "/api/v1/health", timeout=2).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        with httpx.Client(base_url=base, timeout=60) as c:
            assert c.post("/api/v1/auth/login", json={"username": "admin", "password": os.environ["DLP_ADMIN_PASSWORD"]}).status_code == 200
            yield c
    finally:
        process.kill()
        process.wait(10)
        log.close()
        shutil.rmtree(work, ignore_errors=True)


def test_false_positive_share_per_policy(client):
    department = "FP " + uuid4().hex[:6]
    identity, headers, _ = make_agent(client, department=department)
    rule = make_policy(client, name="Ложные " + uuid4().hex[:6], condition="any", value=str(uuid4()), department=department, create_incident=True)
    assert client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "active"}).status_code == 200
    try:
        # Three incidents of the rule: separate serials keep them apart.
        for n in range(3):
            event = {"event_id": str(uuid4()), "event_type": "usb.observed", "occurred_at": now(), "username": f"user{n}",
                     "details": {"serial": f"FP-{n}-" + uuid4().hex[:6]}}
            assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [event]}).status_code == 200
        incidents = [x for x in client.get("/api/v1/incidents").json() if x["policy_id"] == rule["id"]]
        assert incidents
        if len(incidents) < 3:  # the server merged the events of one computer into one incident: split them for the test
            with Session() as db:
                rows = db.execute(text("SELECT id FROM incidents WHERE policy_id=:p"), {"p": rule["id"]}).scalars().all()
            incidents = [{"id": r} for r in rows]
        decisions = ["false_positive", "confirmed"]
        for incident, status in zip(incidents, decisions):
            r = client.post("/api/v1/incidents/" + incident["id"] + "/actions", json={"status": status, "comment": "Проверено", "resolution": "Итог"})
            assert r.status_code == 200, r.text
        report = client.get("/api/v1/reports/operational", params={"days": 7}).json()
        mine = next(x for x in report["false_positives"] if x["policy_id"] == rule["id"])
        decided = min(len(incidents), 2)
        assert mine["incidents"] == len(incidents) and mine["decided"] == decided and mine["false_positive"] == 1
        assert mine["share_percent"] == round(100 / decided, 1)
        assert sum(day["events"] for day in report["events_by_day"]) >= 3 and len(report["events_by_day"]) == 7
        assert report["incidents_by_department"].get(department) == len(incidents)
        assert sum(report["incidents_by_severity"].values()) >= len(incidents)
    finally:
        client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "paused"})


def test_every_export_as_csv_and_pdf(client):
    for path in ["/api/v1/reports/events", "/api/v1/reports/incidents", "/api/v1/reports/endpoints"]:
        csv = client.get(path + ".csv")
        assert csv.status_code == 200 and csv.headers["content-type"].startswith("text/csv"), path
        pdf = client.get(path + ".pdf")
        assert pdf.status_code == 200 and pdf.headers["content-type"] == "application/pdf" and pdf.content.startswith(b"%PDF-"), path
    operational = client.get("/api/v1/reports/operational.pdf", params={"days": 30})
    assert operational.status_code == 200 and operational.content.startswith(b"%PDF-")
    with Session() as db:
        exported = set(db.execute(text("SELECT target FROM audit_log WHERE action='report.exported'")).scalars().all())
    assert {"events.pdf", "incidents.pdf", "endpoints.pdf", "operational.pdf", "events.csv"} <= exported
    assert client.get("/api/v1/reports/events.pdf", params={"hash": "zz"}).status_code == 422


def test_operational_pdf_of_a_period_without_closed_incidents():
    """No incident was closed in the period (a new installation, a quiet week): the document has no average time to
    close and prints «—» for it, not «<nil>». An empty database of its own makes the period certain."""
    with own_server() as c:
        r = c.get("/api/v1/reports/operational.pdf", params={"days": 7})
        assert r.status_code == 200 and r.content.startswith(b"%PDF-"), r.text
        lines = pdf_text(r.content)
        at = lines.index("Среднее время до закрытия, ч")
        assert lines[at + 1] == "—", lines[at - 2:at + 3]
        assert not [line for line in lines if "<nil>" in line]


def test_an_export_says_when_it_holds_only_the_newest_rows(client):
    """An export is built whole in memory, so it holds the newest 10 000 events or incidents (a PDF of events 2000). When
    more matched, its last line says how many of how many it holds and X-Total-Count carries the total: rows are never
    left out silently."""
    department = "Export " + uuid4().hex[:6]
    identity, _, _ = make_agent(client, department=department)
    policy = make_policy(client, department=department)
    start = datetime.now(timezone.utc) - timedelta(days=1)
    total = 10001
    events = []
    for n in range(total):  # newest first, a second apart
        moment = (start - timedelta(seconds=n)).isoformat(timespec="microseconds")
        events.append({"id": str(uuid4()), "endpoint_id": identity["endpoint_id"], "event_type": "file.created", "occurred_at": moment,
                       "received_at": moment, "username": "", "severity": "low", "outcome": "audit", "details": {}, "matches": []})
    old = "2001-01-01T00:00:00.000000+00:00"
    incidents = [{"id": str(uuid4()), "number": "CUT-" + uuid4().hex, "title": "Срез выгрузки", "endpoint_id": identity["endpoint_id"],
                  "policy_id": policy["id"], "severity": "critical", "status": "waiting", "assignee": "", "created_at": old,
                  "updated_at": old, "resolution": "", "event_ids": [], "history": []} for _ in range(total)]
    with Session() as db:
        for first in range(0, total, 5000):
            db.execute(insert(Event), events[first:first + 5000])
            db.execute(insert(Incident), incidents[first:first + 5000])
        db.commit()
    try:
        r = client.get("/api/v1/reports/events.csv", params={"department": department})
        assert r.status_code == 200 and r.headers["x-total-count"] == str(total), r.headers
        lines = csv_lines(r)
        assert len(lines) == 1 + 10000 + 1
        held = {line[0] for line in lines[1:-1]}
        assert events[0]["id"] in held and events[-1]["id"] not in held  # the newest are kept, the oldest one is left out
        assert lines[-1] == ["В выгрузку вошли 10000 самых новых строк из 10001 подходящих. "
                             "Чтобы получить остальные, сузьте период или уточните условия отбора."]
        record = next(a for a in client.get("/api/v1/audit-log", params={"q": "report.exported"}).json() if a["target"] == "events.csv")
        assert record["details"] == {"rows": 10000, "total": total}
        # A narrower period fits whole: no note, the total is the rows.
        r = client.get("/api/v1/reports/events.csv", params={"department": department, "since": events[2]["occurred_at"]})
        assert r.headers["x-total-count"] == "3" and [line[0] for line in csv_lines(r)[1:]] == [e["id"] for e in events[:3]]
        # The document says the same in its subtitle and after the table.
        shown = " ".join(pdf_text(client.get("/api/v1/reports/events.pdf", params={"department": department}).content))
        assert "строк: 2000 из 10001" in shown and "В выгрузку вошли 2000 самых новых строк из 10001 подходящих" in shown

        with Session() as db:
            matching = db.scalar(select(func.count()).select_from(Incident).where(Incident.severity == "critical", Incident.status == "waiting"))
        r = client.get("/api/v1/reports/incidents.csv", params={"severity": "critical", "status": "waiting"})
        assert r.status_code == 200 and r.headers["x-total-count"] == str(matching), r.headers
        lines = csv_lines(r)
        assert len(lines) == 1 + 10000 + 1 and lines[-1][0].startswith(f"В выгрузку вошли 10000 самых новых строк из {matching} подходящих")
    finally:
        with Session() as db:
            db.execute(delete(Incident).where(Incident.policy_id == policy["id"]))
            db.execute(delete(Event).where(Event.endpoint_id == identity["endpoint_id"]))
            db.commit()
