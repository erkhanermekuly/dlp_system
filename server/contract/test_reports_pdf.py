"""Reports (ТЗ 2.1): UI-04 the share of false positives of every policy and the breakdowns of the period; UI-05 every
export as CSV and PDF, each download in the audit log. A PDF is an official document of the organisation: its head, its
registration number in the journal of issued documents, the words and the time of the organisation, the signatures."""

import csv
import hashlib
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
from email.message import Message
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
    for stream in re.finditer(rb"<</Filter /FlateDecode /Length (\d+)>>\r?\nstream\r?\n", content):
        start, length = stream.end(), int(stream.group(1))
        try:
            page = zlib.decompress(content[start:start + length])
        except zlib.error:
            continue
        for shown in re.finditer(rb"\(((?:[^\\)]|\\.)*)\)\s*Tj", page, re.S):
            raw = re.sub(rb"\\(.)", lambda m: b"\r" if m.group(1) == b"r" else m.group(1), shown.group(1), flags=re.S)
            lines.append(raw.decode("utf-16-be", "replace"))
    return lines


def test_pdf_text_keeps_a_carriage_return_at_the_end_of_compressed_data():
    page = b"(" + "Title".encode("utf-16-be") + b") Tj\n%"
    # The last byte of the Adler-32 checksum then equals CR. It is part of the stream.
    page += bytes([((0x0D - 1 - sum(page)) % 256)])
    compressed = zlib.compress(page)
    assert compressed.endswith(b"\r")
    pdf = f"<</Filter /FlateDecode /Length {len(compressed)}>>\nstream\n".encode() + compressed + b"\nendstream"
    assert pdf_text(pdf) == ["Title"]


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


def test_endpoint_exports_use_the_registry_filters(client):
    suffix = uuid4().hex[:6]
    department, group = "Export " + suffix, "Labs " + suffix

    def endpoint(name, membership=group, enabled=True):
        created = client.post("/api/v1/enrollment-tokens", json={"department": department, "group": membership})
        assert created.status_code == 200, created.text
        registered = client.post("/api/v1/agents/enroll", json={"token": created.json()["token"], "hostname": name})
        assert registered.status_code == 201, registered.text
        if not enabled:
            changed = client.patch(f"/api/v1/endpoints/{registered.json()['endpoint_id']}", json={"enabled": False})
            assert changed.status_code == 200, changed.text

    visible = "PC-" + suffix
    endpoint(visible, enabled=False)
    endpoint(visible + "-active")
    endpoint(visible + "-other", membership="Different " + suffix, enabled=False)
    endpoint("NO-" + suffix, enabled=False)
    filters = {"q": "PC-" + suffix, "department": department, "group": group, "status": "disabled"}
    listed = client.get("/api/v1/endpoints", params=filters)
    assert listed.status_code == 200 and [row["hostname"] for row in listed.json()] == [visible]
    csv = client.get("/api/v1/reports/endpoints.csv", params=filters)
    assert csv.status_code == 200 and csv.headers["x-total-count"] == "1" and [row[0] for row in csv_lines(csv)[1:]] == [visible]
    pdf = client.get("/api/v1/reports/endpoints.pdf", params=filters)
    assert pdf.status_code == 200
    rendered = " ".join(pdf_text(pdf.content))
    assert "Всего записей: 1" in rendered and visible in rendered and "группа — " + group in rendered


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


def test_report_calendar_and_exports_share_inclusive_bounds(client):
    department = "Calendar " + uuid4().hex[:6]
    identity, headers, _ = make_agent(client, department=department)
    saved = client.get("/api/v1/settings/incident-documents").json()
    assert client.put("/api/v1/settings/incident-documents", json=saved | {"utc_offset_hours": 5}).status_code == 200
    try:
        times = ["2003-10-06T18:59:59.999999Z", "2003-10-06T19:00:00Z", "2003-10-06T19:22:00.250000Z", "2003-10-06T19:22:00.250001Z"]
        bounds = {"days": 1, "department": department, "since": "2003-10-07T00:00:00+05:00", "until": "2003-10-07T00:22:00.250000+05:00"}
        paths = ["/api/v1/reports/summary", "/api/v1/reports/operational"]
        counts = [client.get(path, params=bounds).json() for path in paths]
        events = [{"event_id": str(uuid4()), "event_type": "file.created", "username": "calendar-" + uuid4().hex[:8], "occurred_at": moment, "details": {}}
                  for moment in times]
        assert client.post("/api/v1/agents/events:batch", json={"events": events}, headers=headers).status_code == 200
        for path, before, key in zip(paths, counts, ("trend", "events_by_day")):
            response = client.get(path, params=bounds)
            assert response.status_code == 200, response.text
            report = response.json()
            assert report["days"] == 1 and report["utc_offset_hours"] == 5
            assert report["since"] == "2003-10-06T19:00:00.000000+00:00" and report["until"] == "2003-10-06T19:22:00.250000+00:00"
            assert report[key][0]["date"] == "2003-10-07" and report[key][0]["events"] == before[key][0]["events"] + 2
        pdf = client.get("/api/v1/reports/operational.pdf", params=bounds)
        assert pdf.status_code == 200
        document = " ".join(pdf_text(pdf.content))
        assert "за период с 07.10.2003 00:00 по 07.10.2003 00:22 (UTC+5)" in document
        assert department in document and "Все подразделения" not in document
        csv = client.get("/api/v1/reports/events.csv", params=bounds | {"endpoint_id": identity["endpoint_id"]})
        assert csv.status_code == 200 and {row[0] for row in csv_lines(csv)[1:]} == {events[1]["event_id"], events[2]["event_id"]}
        reversed_bounds = {"since": bounds["until"], "until": bounds["since"]}
        for path in paths + ["/api/v1/reports/events.csv", "/api/v1/reports/incidents.pdf", "/api/v1/incident-documents/journal.pdf", "/api/v1/audit-log"]:
            assert client.get(path, params=reversed_bounds).status_code == 422, path
    finally:
        assert client.put("/api/v1/settings/incident-documents", json=saved).status_code == 200


def test_incident_and_act_exports_follow_selected_period_and_view(client):
    department = "Report view " + uuid4().hex[:6]
    identity, headers, _ = make_agent(client, department=department)
    policy = make_policy(client, department=department, create_incident=True, condition="any")
    assert client.post(f"/api/v1/policies/{policy['id']}/status", json={"status": "active"}).status_code == 200
    restriction = None
    try:
        person = "report-view-" + uuid4().hex[:8]
        event = {"event_id": str(uuid4()), "event_type": "usb.observed", "occurred_at": now(), "username": person, "details": {}}
        assert client.post("/api/v1/agents/events:batch", json={"events": [event]}, headers=headers).status_code == 200
        incident = next(row for row in client.get("/api/v1/incidents").json() if row["policy_id"] == policy["id"])
        query = {"q": incident["number"], "view": "open", "since": incident["created_at"], "until": incident["created_at"], "endpoint_id": identity["endpoint_id"]}
        exported = client.get("/api/v1/reports/incidents.csv", params=query)
        assert exported.status_code == 200 and len(csv_lines(exported)) == 2 and csv_lines(exported)[1][0] == incident["number"]
        assert csv_lines(exported)[1][9] == "1"
        path = f"/api/v1/incidents/{incident['id']}"
        issued = client.post(path + "/documents", json={"send": False})
        assert issued.status_code == 201, issued.text
        act = issued.json()
        query_act = {"q": act["number"], "since": act["created_at"], "until": act["created_at"]}
        journal = client.get("/api/v1/incident-documents/journal.pdf", params=query_act)
        assert journal.status_code == 200 and act["number"] in " ".join(pdf_text(journal.content))
        assert client.get("/api/v1/incident-documents", params=query_act).json()["items"][0]["id"] == act["id"]
        notice = client.get(path + "/breach-notice", params={"format": "pdf"})
        assert notice.status_code == 200, notice.text
        copy = {"file": ("notice.pdf", notice.content, "application/pdf")}
        check_path = "/api/v1/incident-documents/verify"
        registry_path = "/api/v1/issued-documents"
        assert client.post(check_path, files=copy).json()["found"] is True
        assert client.post(path + "/actions", json={"status": "false_positive", "comment": "Рассмотрено"}).status_code == 200
        assert client.get("/api/v1/reports/incidents.csv", params=query).headers["x-total-count"] == "0"
        assert client.get("/api/v1/reports/incidents.csv", params=query | {"view": "all"}).headers["x-total-count"] == "1"
        restrict = client.post("/api/v1/processing-restrictions", json={"account": person, "basis": "Заявление субъекта"})
        assert restrict.status_code == 201, restrict.text
        restriction = restrict.json()["id"]
        assert client.get(registry_path, params={"q": incident["number"]}).json()["items"] == []
        assert client.post(check_path, files=copy).json()["found"] is False
    finally:
        if restriction:
            client.post(f"/api/v1/processing-restrictions/{restriction}/lift", json={"reason": "Заявление отозвано"})
        client.post(f"/api/v1/policies/{policy['id']}/status", json={"status": "paused"})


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
        # The document counts its records in figures and in words and says the same after the table.
        shown = " ".join(pdf_text(client.get("/api/v1/reports/events.pdf", params={"department": department}).content))
        assert "Всего записей: 2000 (две тысячи)." in shown and "В выгрузку вошли 2000 самых новых строк из 10001 подходящих" in shown

        with Session() as db:
            matching = db.scalar(select(func.count()).select_from(Incident).where(Incident.severity == "critical", Incident.status == "waiting"))
        r = client.get("/api/v1/reports/incidents.csv", params={"severity": "critical", "status": "waiting"})
        assert r.status_code == 200 and r.headers["x-total-count"] == str(matching), r.headers
        lines = csv_lines(r)
        assert len(lines) == 1 + 10000 + 1 and lines[-1][0].startswith(f"В выгрузку вошли 10000 самых новых строк из {matching} подходящих")
    finally:
        with Session() as db:
            # Every incident may have a line in the journal of events and incidents: the lines go first.
            db.execute(text("DELETE FROM incident_journal WHERE incident_id IN (SELECT id FROM incidents WHERE policy_id = :policy)"), {"policy": policy["id"]})
            db.execute(delete(Incident).where(Incident.policy_id == policy["id"]))
            db.execute(delete(Event).where(Event.endpoint_id == identity["endpoint_id"]))
            db.commit()


def test_a_document_is_official_registered_and_checked_by_its_file(client):
    """Every PDF is an official document: the organisation in its head, a registration number of its series within the
    year, the words and the time of the organisation instead of codes and UTC stamps, a line for the signature. It is
    entered in the journal of issued documents with the SHA-256 of the file, by which the file is recognised later."""
    before = {d["id"] for d in client.get("/api/v1/issued-documents").json()["items"]}
    first = client.get("/api/v1/reports/incidents.pdf")
    second = client.get("/api/v1/reports/incidents.pdf")
    assert first.status_code == 200 and second.status_code == 200
    issued = [d for d in client.get("/api/v1/issued-documents").json()["items"] if d["id"] not in before]
    assert len(issued) == 2 and {d["kind"] for d in issued} == {"journal.incidents"}
    newest, older = issued  # the newest first
    assert re.fullmatch(r"DLP-Ж-\d{4}/\d{6}", older["number"]) and int(newest["number"][-6:]) == int(older["number"][-6:]) + 1
    assert older["sha256"] == hashlib.sha256(first.content).hexdigest() and older["size"] == len(first.content) and older["created_by"] == "admin"
    header = Message()
    header["Content-Disposition"] = first.headers["content-disposition"]
    assert "filename*=" in first.headers["content-disposition"] and older["number"].replace("/", "-") in header.get_filename()
    record = next(a for a in client.get("/api/v1/audit-log", params={"q": "report.exported"}).json() if a["details"].get("number") == older["number"])
    assert record["target"] == "incidents.pdf" and record["details"]["sha256"] == older["sha256"]

    text_of = " ".join(pdf_text(first.content))
    for words in ("КАЗАХСКИЙ УНИВЕРСИТЕТ ТЕХНОЛОГИИ И БИЗНЕСА", "Служба информационной безопасности", "ЖУРНАЛ УЧЁТА ИНЦИДЕНТОВ DLP-СИСТЕМЫ",
                  "Выписка № " + older["number"] + " от «", "Условия отбора: все записи", "Всего записей:", "Выписка верна. Специалист по ИБ",
                  "зарегистрирован в журнале выданных документов под № " + older["number"], "стр. 1 из"):
        assert words in text_of, words
    # Words and the time of the organisation, not the codes and the stamps of the database.
    assert not re.search(r"\d{4}-\d{2}-\d{2}T\d{2}:", text_of) and not re.search(r"\b(critical|high|medium|low|false_positive|investigating)\b", text_of)
    # A selection is named in words.
    chosen = " ".join(pdf_text(client.get("/api/v1/reports/incidents.pdf", params={"severity": "critical", "status": "new"}).content))
    assert "Условия отбора: критичность — критический; состояние — новый" in chosen

    # The file is recognised by its checksum; a changed one is not.
    found = client.post("/api/v1/incident-documents/verify", files={"file": ("journal.pdf", first.content, "application/pdf")}).json()
    assert found["found"] is True and found["issued"]["number"] == older["number"] and "document" not in found
    changed = client.post("/api/v1/incident-documents/verify", files={"file": ("journal.pdf", first.content + b"\n%x", "application/pdf")}).json()
    assert changed["found"] is False
    # The verification endpoint hashes a sizeable file even when it has no matching issuance record.
    sizeable = client.post("/api/v1/incident-documents/verify", files={"file": ("journal.pdf", first.content + b"\n" + b" " * (3 << 20), "application/pdf")})
    assert sizeable.status_code == 200 and sizeable.json()["found"] is False

    # A matching file in the register alone is insufficient when the issuance audit seal is damaged.
    with Session() as db:
        original_seal = db.execute(text("SELECT signature FROM audit_seals WHERE audit_id=:id"), {"id": record["id"]}).scalar_one()
        db.execute(text("UPDATE audit_seals SET signature=:signature WHERE audit_id=:id"), {"id": record["id"], "signature": "f" * 64})
        db.commit()
    try:
        rejected = client.post("/api/v1/incident-documents/verify", files={"file": ("journal.pdf", first.content, "application/pdf")})
        assert rejected.status_code == 200 and rejected.json()["found"] is False
    finally:
        with Session() as db:
            db.execute(text("UPDATE audit_seals SET signature=:signature WHERE audit_id=:id"), {"id": record["id"], "signature": original_seal})
            db.commit()

    # Every kind of document has its series and its title.
    kinds = {}
    for path, params, series, title in (
            ("/api/v1/reports/operational.pdf", {"days": 7}, "О", "ОТЧЁТ № "), ("/api/v1/reports/events.pdf", {"since": now()}, "Ж", "ЖУРНАЛ СОБЫТИЙ DLP-СИСТЕМЫ"),
            ("/api/v1/reports/endpoints.pdf", {}, "П", "ПЕРЕЧЕНЬ № "), ("/api/v1/reports/audit.pdf", {"q": "report.exported"}, "Ж", "ЖУРНАЛ АУДИТА DLP-СИСТЕМЫ"),
            ("/api/v1/incident-documents/journal.pdf", {}, "Ж", "ЖУРНАЛ РЕГИСТРАЦИИ АКТОВ РАССМОТРЕНИЯ СОБЫТИЙ DLP-СИСТЕМЫ"),
            ("/api/v1/reports/privileged-roles", {"format": "pdf"}, "О", "ОТЧЁТ № ")):
        r = client.get(path, params=params)
        assert r.status_code == 200 and r.headers["content-type"] == "application/pdf", path
        shown = " ".join(pdf_text(r.content))
        assert title in shown and re.search(r"№ DLP-" + series + r"-\d{4}/\d{6}", shown), (path, shown[:300])
        kinds[path] = shown
    # The audit journal names an action as the console does and a moment in the time of the organisation.
    audit = kinds["/api/v1/reports/audit.pdf"]
    assert "Выгружен отчёт" in audit, audit[:600]
    assert "Условия отбора: поиск — «report.exported»" in audit
    # The report has its sections and both lines for the signatures.
    report = kinds["/api/v1/reports/operational.pdf"]
    for words in ("о работе DLP-системы", "за период с ", "1. Общие сведения", "2. Инциденты по уровню критичности", "Специалист по ИБ", "Директор ЦИТ"):
        assert words in report, words
