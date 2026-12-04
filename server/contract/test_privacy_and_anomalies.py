"""ТЗ 2.1: DT-05 (restriction of processing at the person's request), IN-06 (a false positive offers an exception in the
rule), IN-09 (an unusual volume of files of one person opens an alert)."""

from uuid import uuid4

from sqlalchemy import select

from app.database import OperationalAlert, Session, now
from test_operations import run_monitor
from test_system import audited, client, make_agent, make_policy  # noqa: F401


def send(client, headers, username, event_type="usb.observed", details=None, count=1):
    events = [{"event_id": str(uuid4()), "event_type": event_type, "occurred_at": now(), "username": username,
               "details": details or {"serial": "DT-" + uuid4().hex[:6]}} for _ in range(count)]
    for start in range(0, len(events), 100):
        assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": events[start:start + 100]}).status_code == 200
    return [e["event_id"] for e in events]


def events_of(client, account):
    found = client.get("/api/v1/events", params={"q": account}).json()
    return {e["id"] for e in (found["items"] if isinstance(found, dict) else found)}


def investigated(client, department):
    """The closed incidents the operational report lists, and how many incidents of the department it counts."""
    report = client.get("/api/v1/reports/operational", params={"days": 1}).json()
    return {r["number"] for r in report["investigations"]["results"]}, report["incidents_by_department"].get(department, 0)


def test_restriction_hides_events_and_closed_incidents_but_not_open_ones(client):
    department = "DT05 " + uuid4().hex[:6]
    _, headers, _ = make_agent(client, department=department)
    rule = make_policy(client, name="Ограничение " + uuid4().hex[:6], condition="any", value=str(uuid4()), department=department, create_incident=True)
    assert client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "active"}).status_code == 200
    person, other = "dt.person-" + uuid4().hex[:6], "dt.other-" + uuid4().hex[:6]
    try:
        first = send(client, headers, "KAZTBU\\" + person)[0]
        incidents = {i["username"]: i for i in client.get("/api/v1/incidents").json() if i["policy_id"] == rule["id"]}
        closed = incidents[person]
        incident_url = f"/api/v1/incidents/{closed['id']}"
        evidence = {"file": ("evidence.txt", b"synthetic evidence")}
        added = client.post(incident_url + "/evidence", files=evidence)
        assert added.status_code == 201, added.text
        evidence_url = f"/api/v1/evidence/{added.json()['id']}"
        reason = {"reason": "Проверка доказательства"}
        issue = client.post(incident_url + "/documents", json={"send": False})
        assert issue.status_code == 201, issue.text
        act_url = f"/api/v1/incident-documents/{issue.json()['id']}/file"
        act = client.get(act_url)
        assert act.status_code == 200
        act_file = {"file": ("act.pdf", act.content, "application/pdf")}
        assert client.post(incident_url + "/actions", json={"status": "false_positive", "comment": "Проверено, не утечка"}).status_code == 200
        # A later event of the same person opens a new incident that stays open (a closed one is never joined).
        second = send(client, headers, person + "@kaztbu.edu.kz")[0]
        third = send(client, headers, other)[0]
        assert {first, second} <= events_of(client, person) and third in events_of(client, other)

        assert client.post("/api/v1/processing-restrictions", json={"account": person, "basis": "x"}).status_code == 422
        r = client.post("/api/v1/processing-restrictions", json={"account": "KAZTBU\\" + person.upper(), "basis": "Заявление № 15 от 19.11.2026"})
        assert r.status_code == 201, r.text
        restriction = r.json()
        assert restriction["account"] == person and restriction["active"] is True
        assert audited("privacy.restricted", restriction["id"]) == 1
        assert client.post("/api/v1/processing-restrictions", json={"account": person, "basis": "Повторное заявление"}).status_code == 409

        seen = events_of(client, person)
        open_incident = [i for i in client.get("/api/v1/incidents").json() if i["policy_id"] == rule["id"] and i["username"] == person]
        # The events of the open incident stay; the event of the closed one leaves the search and the export.
        assert second in seen or any(second in client.get("/api/v1/incidents/" + i["id"]).json()["event_ids"] for i in open_incident)
        assert first not in seen, seen
        assert first not in client.get("/api/v1/reports/events.csv", params={"q": person}).text
        assert third in events_of(client, other)
        assert closed["id"] not in {i["id"] for i in client.get("/api/v1/incidents").json()}
        assert all(i["status"] not in ("closed", "false_positive") for i in open_incident)
        assert len(open_incident) == 1
        open_url = f"/api/v1/incidents/{open_incident[0]['id']}"
        assert client.get(open_url).status_code == 200
        assert client.get(open_url + "/breach-notice").status_code == 200
        assert client.post(open_url + "/evidence", files=evidence).status_code == 201
        assert client.get(incident_url).status_code == 404
        breach_url = incident_url + "/breach-notice"
        assert client.get(breach_url).status_code == 404
        assert client.get(breach_url, params={"format": "pdf"}).status_code == 404
        assert client.put(breach_url, json={"description": "Недоступный инцидент"}).status_code == 404
        assert client.get(incident_url + "/evidence").status_code == 404
        assert client.post(incident_url + "/evidence", files=evidence).status_code == 404
        assert client.get(evidence_url + "/download", params=reason).status_code == 404
        assert client.patch(evidence_url + "/hold", json=reason | {"legal_hold": True}).status_code == 404
        assert client.post(incident_url + "/actions", json={"status": "new", "comment": "Повторное рассмотрение"}).status_code == 404
        assert client.get(incident_url + "/journal").status_code == 404
        assert client.get(act_url).status_code == 404
        assert client.post("/api/v1/incident-documents/verify", files=act_file).json()["found"] is False
        assert client.get("/api/v1/incident-documents", params={"incident_id": closed["id"]}).json()["items"] == []
        # The operational report leaves the closed incident out as the list does: its row of results and its count.
        results, counted = investigated(client, department)
        assert closed["number"] not in results

        assert client.post(f"/api/v1/processing-restrictions/{restriction['id']}/lift", json={"reason": "x"}).status_code == 422
        r = client.post(f"/api/v1/processing-restrictions/{restriction['id']}/lift", json={"reason": "Заявление отозвано"})
        assert r.status_code == 200 and r.json()["active"] is False, r.text
        assert audited("privacy.lifted", restriction["id"]) == 1
        assert first in events_of(client, person)
        assert closed["id"] in {i["id"] for i in client.get("/api/v1/incidents").json()}
        assert client.get(incident_url).status_code == 200
        assert client.get(breach_url).json()["officer"]["description"] == ""
        assert len(client.get(incident_url + "/evidence").json()) == 1
        assert client.get(evidence_url + "/download", params=reason).content == b"synthetic evidence"
        assert client.get(act_url).content == act.content
        results, lifted = investigated(client, department)
        assert closed["number"] in results and lifted == counted + 1
        listed = client.get("/api/v1/processing-restrictions").json()
        assert any(r["id"] == restriction["id"] and r["lift_reason"] == "Заявление отозвано" for r in listed)
    finally:
        client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "paused"})


def test_a_false_positive_offers_an_exception_as_a_draft_of_the_rule(client):
    department = "IN06 " + uuid4().hex[:6]
    _, headers, _ = make_agent(client, department=department)
    rule = make_policy(client, name="Ложные " + uuid4().hex[:6], condition="any", value=str(uuid4()), department=department, create_incident=True)
    assert client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "active"}).status_code == 200
    try:
        send(client, headers, "in06.user", details={"serial": "IN06-SERIAL", "filename": "report.docx"})
        incident = next(i for i in client.get("/api/v1/incidents").json() if i["policy_id"] == rule["id"])
        assert client.post(f"/api/v1/incidents/{incident['id']}/exception", json={"exception": "report.docx"}).status_code == 409  # not yet false
        assert client.post(f"/api/v1/incidents/{incident['id']}/actions", json={"status": "false_positive", "comment": "Служебный отчёт"}).status_code == 200
        assert client.post(f"/api/v1/incidents/{incident['id']}/exception", json={"exception": "x"}).status_code == 422
        r = client.post(f"/api/v1/incidents/{incident['id']}/exception", json={"exception": "IN06-SERIAL"})
        assert r.status_code == 200, r.text
        made = r.json()
        assert made["policy_id"] == rule["id"] and made["version"] == 2
        policy = next(x for x in client.get("/api/v1/policies").json() if x["id"] == rule["id"])
        assert policy["status"] == "draft" and "IN06-SERIAL" in policy["exceptions"], policy
        history = client.get("/api/v1/incidents/" + incident["id"]).json()["history"]
        assert "IN06-SERIAL" in history[-1]["comment"] and "черновик v2" in history[-1]["comment"]
        assert audited("policy.exception_proposed", rule["id"]) == 1
        assert client.post(f"/api/v1/incidents/{incident['id']}/exception", json={"exception": "in06-serial"}).status_code == 409  # already there
    finally:
        client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "paused"})


def test_an_unusual_volume_of_files_opens_an_alert(client):
    _, headers, _ = make_agent(client, department="IN09 " + uuid4().hex[:6])
    busy, calm = "in09.busy-" + uuid4().hex[:6], "in09.calm-" + uuid4().hex[:6]
    send(client, headers, busy, event_type="file.removable_write", details={"filename": "a.txt"}, count=60)
    send(client, headers, calm, event_type="file.removable_write", details={"filename": "b.txt"}, count=10)
    run_monitor()
    with Session() as db:
        alerts = {a.key: a for a in db.scalars(select(OperationalAlert).where(OperationalAlert.kind == "volume_anomaly"))}
    assert "volume:" + busy in alerts and alerts["volume:" + busy].status == "open", list(alerts)
    assert "volume:" + calm not in alerts
    assert "60 файлов за сутки" in alerts["volume:" + busy].title
    # The rule can be switched off.
    config = client.get("/api/v1/operations/monitor-config").json()
    assert config["volume_anomaly_factor"] == 3 and config["volume_anomaly_min_files"] == 50
    assert client.put("/api/v1/operations/monitor-config", json=config | {"volume_anomaly_factor": 1}).status_code == 422
    try:
        assert client.put("/api/v1/operations/monitor-config", json=config | {"volume_anomaly_min_files": 0}).status_code == 200
        run_monitor()
        with Session() as db:
            assert db.scalars(select(OperationalAlert).where(OperationalAlert.key == "volume:" + busy)).one().status == "resolved"
    finally:
        client.put("/api/v1/operations/monitor-config", json=config)
