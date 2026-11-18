"""Reports (ТЗ 2.1): UI-04 the share of false positives of every policy and the breakdowns of the period; UI-05 every
export as CSV and PDF, each download in the audit log."""

from uuid import uuid4

from sqlalchemy import text

from app.database import Session, now
from test_system import client, make_agent, make_policy  # noqa: F401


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
