"""ТЗ 2.1, PV-01: the list of privileged accounts is kept by hand (and from the groups of the directory); an incident of
an account on the list is of high severity at least. Section 8.2: the retention periods of the pilot by default."""

from uuid import uuid4

from sqlalchemy import text

from app.database import Session, now
from test_system import audited, client, make_agent, make_policy  # noqa: F401


def send(client, headers, username):
    event = {"event_id": str(uuid4()), "event_type": "usb.observed", "occurred_at": now(), "username": username, "details": {"serial": "PV-" + uuid4().hex[:6]}}
    assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [event]}).status_code == 200
    return event["event_id"]


def test_the_list_is_kept_by_hand_and_a_privileged_incident_is_high(client):
    account = "pv.admin-" + uuid4().hex[:6]
    r = client.post("/api/v1/privileged-accounts", json={"account": "KAZTBU\\" + account.upper(), "name": "Администратор БД", "comment": "СУБД"})
    assert r.status_code == 201, r.text
    added = r.json()
    assert added["account"] == account and added["source"] == "" and added["added_by"] == "admin"
    assert audited("privileged.account_added", added["id"]) == 1
    assert client.post("/api/v1/privileged-accounts", json={"account": account + "@kaztbu.edu.kz"}).status_code == 409
    assert client.post("/api/v1/privileged-accounts", json={"account": "  "}).status_code == 422
    assert account in [a["account"] for a in client.get("/api/v1/privileged-accounts").json()]

    # A medium rule: an ordinary user gets a medium incident, the privileged one a high one, written in any form.
    department = "PV " + uuid4().hex[:6]
    _, headers, _ = make_agent(client, department=department)
    rule = make_policy(client, name="Привилегированные " + uuid4().hex[:6], condition="any", value=str(uuid4()), department=department,
                       create_incident=True, severity="medium")
    assert client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "active"}).status_code == 200
    try:
        ordinary = send(client, headers, "student.one")
        privileged = send(client, headers, account + "@kaztbu.edu.kz")
        mine = {}
        for incident in client.get("/api/v1/incidents").json():
            if incident["policy_id"] == rule["id"]:
                detail = client.get("/api/v1/incidents/" + incident["id"]).json()
                mine[detail["username"]] = detail
        assert mine["student.one"]["severity"] == "medium", mine["student.one"]
        assert mine[account]["severity"] == "high", mine[account]
        assert "привилегированной учётной записи" in mine[account]["history"][0]["comment"]
        found = client.get("/api/v1/events", params={"q": account}).json()
        events = {e["id"]: e for e in (found["items"] if isinstance(found, dict) else found)}
        assert events[privileged]["severity"] == "high" and events[privileged]["details"].get("privileged_account") is True, events.get(privileged)
        assert ordinary not in events
    finally:
        client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "paused"})

    # Removal needs a reason and is audited; one's own account and an account of a directory group stay.
    assert client.post(f"/api/v1/privileged-accounts/{added['id']}/remove", json={"reason": "x"}).status_code == 422
    r = client.post(f"/api/v1/privileged-accounts/{added['id']}/remove", json={"reason": "Перевод в другой отдел"})
    assert r.status_code == 200, r.text
    assert audited("privileged.account_removed", added["id"]) == 1
    assert account not in [a["account"] for a in client.get("/api/v1/privileged-accounts").json()]
    own = client.post("/api/v1/privileged-accounts", json={"account": "admin"}).json()
    from_group = "pv.group-" + uuid4().hex[:6]
    group_id = str(uuid4())
    with Session() as db:
        db.execute(text("INSERT INTO privileged_accounts (id, account, name, comment, added_by, added_at, source) VALUES (:id, :account, '', '', 'directory', :at, 'Domain Admins')"),
                   {"id": group_id, "account": from_group, "at": now()})
        db.commit()
    try:
        r = client.post(f"/api/v1/privileged-accounts/{own['id']}/remove", json={"reason": "Снимаю с себя контроль"})
        assert r.status_code == 409, r.text
        r = client.post(f"/api/v1/privileged-accounts/{group_id}/remove", json={"reason": "Не из той группы"})
        assert r.status_code == 409 and "Domain Admins" in r.json()["detail"], r.text
    finally:
        with Session() as db:
            db.execute(text("DELETE FROM privileged_accounts WHERE id IN (:a, :b)"), {"a": own["id"], "b": group_id})
            db.commit()


def test_retention_periods_of_the_pilot_by_default_and_a_field_left_out_keeps_its_period(client):
    before = client.get("/api/v1/settings/retention").json()
    with Session() as db:
        db.execute(text("DELETE FROM settings WHERE key='retention'"))
        db.commit()
    try:
        periods = client.get("/api/v1/settings/retention").json()
        assert (periods["events_days"], periods["evidence_days"], periods["notifications_days"]) == (365, 90, 90), periods
        assert client.put("/api/v1/settings/retention", json={"notifications_days": 60}).status_code == 200
        periods = client.get("/api/v1/settings/retention").json()
        assert (periods["events_days"], periods["evidence_days"], periods["notifications_days"]) == (365, 90, 60), periods
    finally:
        keys = ("events_days", "evidence_days", "notifications_days")
        assert client.put("/api/v1/settings/retention", json={k: before[k] for k in keys}).status_code == 200


def test_agents_learn_whose_commands_to_register_and_send_commands_and_devices(client):
    """PV-07 and US-08: the agent receives the privileged accounts with its policies and sends their commands; phones,
    Bluetooth devices and disc drives that come and go are events too."""
    account = "pv.cmd-" + uuid4().hex[:6]
    added = client.post("/api/v1/privileged-accounts", json={"account": account}).json()
    identity, headers, _ = make_agent(client)
    try:
        answer = client.get("/api/v1/agents/policy", headers=headers).json()
        assert account in answer["commands"]["accounts"], answer.get("commands")
        assert client.post("/api/v1/agents/heartbeat", headers=headers, json={"capabilities": ["usb.audit", "device.audit", "command.audit"]}).status_code == 200
        assert {"device.audit", "command.audit"} <= set(client.get("/api/v1/endpoints/" + identity["endpoint_id"]).json()["capabilities"])
        events = [
            {"event_id": str(uuid4()), "event_type": "command.executed", "occurred_at": now(), "username": "KAZTBU\\" + account,
             "details": {"shell": "powershell", "command": "Get-ADUser -Filter *", "account": "KAZTBU\\" + account}},
            {"event_id": str(uuid4()), "event_type": "device.connected", "occurred_at": now(), "username": "",
             "details": {"device_kind": "phone", "device_name": "Galaxy S26", "device_id": "SWD\\WPDBUSENUM\\X"}},
        ]
        r = client.post("/api/v1/agents/events:batch", headers=headers, json={"events": events})
        assert r.status_code == 200 and len(r.json()["accepted"]) == 2, r.text
        found = client.get("/api/v1/events", params={"endpoint_id": identity["endpoint_id"]}).json()
        types = {e["event_type"] for e in (found["items"] if isinstance(found, dict) else found)}
        assert {"command.executed", "device.connected"} <= types, types
    finally:
        client.post(f"/api/v1/privileged-accounts/{added['id']}/remove", json={"reason": "Конец проверки"})
