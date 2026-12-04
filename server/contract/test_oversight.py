"""Oversight of those who administer the system and the records of incidents (ТЗ 2.1):

UI-03 search of events by user, policy and file hash; AR-04/SC-07 the event store and the cryptographic module in the
diagnostics; IN-08 the information for notifying the authorised body of a breach of personal data; PV-06 the emergency
account; PV-05 the quarterly report on privileged roles; PV-03 direct access to the database past the server.
"""

import json
import os
from uuid import uuid4

import pytest
from sqlalchemy import text

import harness
from app.database import Session, now
from app.main import app
from harness import TestClient
from test_enterprise import login, user
from test_outbound import create, outside, run  # noqa: F401
from test_system import client, make_agent, make_policy  # noqa: F401

POSTGRES = bool(os.getenv("DLP_TEST_DATABASE_URL"))
HASH = "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"


def file_event(username="KAZTBU\\ivanov", **details):
    return {"event_id": str(uuid4()), "event_type": "file.inspected", "occurred_at": now(), "username": username,
            "details": {"path": "D:\\Ведомость.xlsx", "inspection_status": "inspected", "sha256": HASH,
                        "classifications": [{"id": "kz_iin", "count": 7}, {"id": "kz_phone", "count": 2}, {"id": "credentials", "count": 1}],
                        "local_rule_matches": [], "rule_errors": [], "enforcement_status": "audit"} | details}


def iin_policy(client, department):
    rule = make_policy(client, name="ИИН в файлах " + uuid4().hex[:6], channel="file", condition="classifier", value="kz_iin", mode="alert",
                       inspect_content=True, location="any", department=department, create_incident=True, severity="high")
    assert client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "active"}).status_code == 200
    return rule


def audit_rows(action, target=None):
    with Session() as db:
        query = "SELECT actor, target, details FROM audit_log WHERE action=:a" + (" AND target=:t" if target else "") + " ORDER BY created_at"
        rows = db.execute(text(query), {"a": action, "t": target}).all()
    parse = lambda value: value if isinstance(value, dict) else (json.loads(value) if value else None) or {}
    return [(actor, target, parse(details)) for actor, target, details in rows]


def test_event_search_by_user_policy_and_hash(client):
    department = "Search " + uuid4().hex[:6]
    identity, headers, _ = make_agent(client, department=department)
    rule = iin_policy(client, department)
    try:
        mine = file_event()
        other = file_event(username="petrov", sha256="0" * 64, classifications=[])
        assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [mine, other]}).status_code == 200
        found = lambda **query: {x["id"] for x in client.get("/api/v1/events", params={"department": department} | query).json()["items"]}
        assert found(policy_id=rule["id"]) == {mine["event_id"]}
        assert found(hash=HASH[:16].upper()) == {mine["event_id"]}
        assert found(username="IVANOV") == {mine["event_id"]}
        assert found(username="ivanov@kaztbu.edu.kz") == {mine["event_id"]}
        assert found() == {mine["event_id"], other["event_id"]}
        assert client.get("/api/v1/events", params={"hash": "xyz"}).status_code == 422
        exported = client.get("/api/v1/reports/events.csv", params={"department": department, "policy_id": rule["id"]})
        assert exported.status_code == 200 and mine["event_id"] in exported.text and other["event_id"] not in exported.text
    finally:
        client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "paused"})


def test_diagnostics_name_the_event_store_and_the_crypto_module(client):
    status = client.get("/api/v1/operations/status").json()
    assert status["event_store"] == "sql"
    assert status["crypto"]["provider"] == "builtin" and "AES-256-GCM" in status["crypto"]["algorithms"]["encryption"]


def test_breach_notice(client):
    from io import BytesIO

    from pypdf import PdfReader

    department = "Breach " + uuid4().hex[:6]
    identity, headers, _ = make_agent(client, department=department)
    rule = iin_policy(client, department)
    try:
        first, second = file_event(), file_event(path="D:\\Список студентов.docx", enforcement_status="blocked")
        assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [first, second]}).status_code == 200
        incident = next(x for x in client.get("/api/v1/incidents").json() if x["policy_id"] == rule["id"])
        url = "/api/v1/incidents/" + incident["id"] + "/breach-notice"
        info = client.get(url).json()
        kinds = {x["id"]: x["count"] for x in info["what"]["personal_data"]}
        # Personal data only: the detector of credentials is not personal data.
        assert kinds == {"kz_iin": 14, "kz_phone": 4}, info["what"]
        assert {x["id"] for x in info["what"]["other_data"]} == {"credentials"}
        assert info["volume"]["events"] == 2 and info["volume"]["files"] == 2 and info["volume"]["personal_data_values"] == 18
        assert info["when"]["first_event"] <= info["when"]["last_event"] and info["when"]["detected"] == incident["created_at"]
        assert info["what"]["users"] == ["KAZTBU\\ivanov"] and info["personal_data_found"] is True
        assert all("передача" not in outcome for outcome in info["measures"]["outcomes"])
        assert client.get(url, params={"format": "xlsx"}).status_code == 422
        description = "Ведомость с ИИН скопирована на флешку\n" + "Место хранения установлено.\n" * 130 + "Конец описания."
        saved = client.put(url, json={"description": description, "measures": "Флешка изъята, доступ отозван",
                                      "contact": "Специалист ИБ, ib@kaztbu.edu.kz", "subjects": "Студенты 2 курса"})
        assert saved.status_code == 200, saved.text
        assert saved.json()["officer"]["measures"] == "Флешка изъята, доступ отозван" and saved.json()["updated"]["by"] == "admin"
        pdf = client.get(url, params={"format": "pdf"})
        assert pdf.status_code == 200 and pdf.headers["content-type"] == "application/pdf" and pdf.content.startswith(b"%PDF-")
        text = "\n".join(page.extract_text() for page in PdfReader(BytesIO(pdf.content)).pages)
        assert text.count("Место хранения установлено.") == 130
        assert "Конец описания." in text and "Флешка изъята, доступ отозван" in text
        assert audit_rows("incident.breach_notice_exported", incident["id"])
        assert client.put(url, json={"measures": "x" * 5001}).status_code == 422
        assert client.get("/api/v1/incidents/" + str(uuid4()) + "/breach-notice").status_code == 404
    finally:
        client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "paused"})


def test_emergency_account_is_told_to_the_head_of_security(client, outside):
    assert client.put("/api/v1/oversight/security-head", json={"name": "Руководитель ИБ", "email": "not an address"}).status_code == 422
    head = client.put("/api/v1/oversight/security-head", json={"name": "Руководитель ИБ", "email": "ib-head@kaztbu.edu.kz",
                                                                "auditor_email": "auditor@kaztbu.edu.kz"})
    assert head.status_code == 200, head.text
    hook = create(client, name="Тревоги " + uuid4().hex[:4], kind="webhook", settings={"url": outside["base"] + "/hook"}, streams=["alarms"])
    assert hook.status_code == 201, hook.text
    run()  # what happened before this test is not this test's business
    outside["http"].calls.clear()

    name, password, user_id = user(client)
    assert client.put("/api/v1/users/" + user_id + "/emergency", json={"emergency": True}).status_code == 422  # a reason is required
    marked = client.put("/api/v1/users/" + user_id + "/emergency", json={"emergency": True, "reason": "Вход при недоступном Keycloak"})
    assert marked.status_code == 200 and marked.json()["emergency"] is True
    assert name in client.get("/api/v1/oversight/security-head").json()["emergency_accounts"]

    with TestClient(app) as other:
        login(other, name, password)
        other.get("/api/v1/events")  # a request that changes nothing is recorded too
    logins = [d for actor, _, d in audit_rows("auth.login") if actor == name]
    assert logins and logins[-1]["emergency_account"] is True
    requests = [(t, d) for actor, t, d in audit_rows("emergency.request") if actor == name]
    assert any(t == "/api/v1/events" and d["method"] == "GET" for t, d in requests), requests

    run()
    alarms = [item for c in outside["http"].calls for item in json.loads(c["body"])["items"]]
    emergency = [x for x in alarms if x["type"] == "emergency.action"]
    assert emergency and all(x["severity"] == "critical" for x in emergency), alarms
    assert any(x["type"] == "user.emergency_changed" for x in alarms)

    assert client.put("/api/v1/users/" + user_id + "/emergency", json={"emergency": False, "reason": "Keycloak восстановлен"}).status_code == 200
    before = len(audit_rows("emergency.request"))
    with TestClient(app) as other:
        login(other, name, password)
        other.get("/api/v1/events")
    assert len(audit_rows("emergency.request")) == before  # no longer an emergency account


def test_quarterly_report_on_privileged_roles(client):
    name, _, user_id = user(client)
    report = client.get("/api/v1/reports/privileged-roles")
    assert report.status_code == 200, report.text
    body = report.json()
    assert body["kept_at"] == "" and any(a["username"] == "admin" and "Администратор" in a["roles"] for a in body["accounts"])
    assert any(ch["action"] == "user.created" and ch["target"] == name for ch in body["changes"]), body["changes"][-5:]
    assert set(body["usage"]) == {"emergency_actions", "break_glass", "direct_database_access"}
    assert client.get("/api/v1/reports/privileged-roles", params={"period": "2026-Q5"}).status_code == 422
    assert client.get("/api/v1/reports/privileged-roles", params={"period": "9999-Q1"}).status_code == 422
    csv = client.get("/api/v1/reports/privileged-roles", params={"format": "csv"})
    assert csv.status_code == 200 and name in csv.text
    pdf = client.get("/api/v1/reports/privileged-roles", params={"format": "pdf"})
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF-")
    # The quarter that ended is kept once, sealed; a change of the kept copy is seen.
    harness.hook("oversight-pass")
    with Session() as db:
        period = db.execute(text("SELECT period FROM report_snapshots WHERE kind='privileged_roles'")).scalar()
    assert period
    kept = client.get("/api/v1/reports/privileged-roles", params={"period": period}).json()
    assert kept["kept_at"] and kept["seal_valid"] is True
    assert audit_rows("report.privileged_roles_kept", period)
    again = harness.hook("oversight-pass")
    assert again["snapshot"] is False
    with Session() as db:
        db.execute(text("UPDATE report_snapshots SET payload=:p WHERE period=:q"), {"p": json.dumps(kept | {"accounts": []}), "q": period})
        db.commit()
    assert client.get("/api/v1/reports/privileged-roles", params={"period": period}).json()["seal_valid"] is False
    for format in ("csv", "pdf"):
        assert client.get("/api/v1/reports/privileged-roles", params={"period": period, "format": format}).status_code == 409


@pytest.mark.skipif(not POSTGRES, reason="direct access is watched on PostgreSQL; the local SQLite database is a file of the server's account")
def test_direct_database_access_is_audited(client):
    identity, headers, _ = make_agent(client)
    event = file_event()
    assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [event]}).status_code == 200
    # A person changes an event past the server, and reads the audit log in a session that stays open.
    with Session() as db:
        db.execute(text("UPDATE dlp_events SET severity='low' WHERE id=:i"), {"i": event["event_id"]})
        db.commit()
    with Session() as reader:
        reader.execute(text("SELECT count(*) FROM audit_log WHERE action LIKE 'evidence%'")).scalar()
        harness.hook("oversight-pass")
    writes = [d for _, target, d in audit_rows("db.direct_access", "dlp_events") if d["kind"] == "write" and d["operation"] == "UPDATE"]
    assert writes and "UPDATE dlp_events" in writes[-1]["query"], writes
    reads = [d for _, _, d in audit_rows("db.direct_access") if d["kind"] == "session" and "FROM audit_log" in d["query"]]
    assert reads, "a session reading the audit log must be recorded"
    listed = client.get("/api/v1/oversight/db-access").json()
    assert listed["watch"]["tables"] == {"dlp_events": True, "evidence": True, "audit_log": True, "audit_seals": True}
    assert any(x["kind"] == "write" and x["object"] == "dlp_events" for x in listed["items"])
    # Switching a trigger off is recorded too.
    with Session() as db:
        db.execute(text("ALTER TABLE evidence DISABLE TRIGGER dlp_direct_rows"))
        db.commit()
    try:
        harness.hook("oversight-pass")
        assert audit_rows("db.audit_disabled", "evidence")
        assert client.get("/api/v1/oversight/db-access").json()["watch"]["tables"]["evidence"] is False
    finally:
        with Session() as db:
            db.execute(text("ALTER TABLE evidence ENABLE TRIGGER dlp_direct_rows"))
            db.commit()


@pytest.mark.skipif(POSTGRES, reason="the SQLite answer")
def test_direct_access_on_sqlite_says_why_nothing_is_watched(client):
    listed = client.get("/api/v1/oversight/db-access").json()
    assert listed["database"] == "sqlite" and listed["items"] == [] and "SQLite" in listed["note"]
