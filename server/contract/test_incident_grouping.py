"""IN-02: the events of one user under one policy within the grouping period are one incident, from any computer;
events that name no user are gathered per computer."""

from uuid import uuid4

from app.database import now
from test_system import client, make_agent, make_policy  # noqa: F401


def batch(client, headers, username, serial):
    event = {"event_id": str(uuid4()), "event_type": "usb.observed", "occurred_at": now(), "username": username, "details": {"serial": serial}}
    assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [event]}).status_code == 200
    return event["event_id"]


def test_events_of_one_user_make_one_incident(client):
    department = "Grouping " + uuid4().hex[:6]
    _, first, _ = make_agent(client, department=department)
    _, second, _ = make_agent(client, department=department)
    rule = make_policy(client, name="Группировка " + uuid4().hex[:6], condition="any", value=str(uuid4()), department=department, create_incident=True)
    assert client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "active"}).status_code == 200
    config = client.get("/api/v1/operations/monitor-config").json()
    try:
        assert client.put("/api/v1/operations/monitor-config", json=config | {"incident_group_minutes": 1}).status_code == 422
        assert client.put("/api/v1/operations/monitor-config", json=config | {"incident_group_minutes": 240}).status_code == 200
        # The same person on two computers, written two ways: one incident.
        a = batch(client, first, r"KAZTBU\Sidorov", "G-1")
        b = batch(client, second, "sidorov@kaztbu.edu.kz", "G-2")
        # Another person on the first computer: an incident of their own.
        c = batch(client, first, "petrova", "G-3")
        # No user named: gathered per computer.
        d = batch(client, first, "", "G-4")
        e = batch(client, second, "", "G-5")
        mine = [x for x in client.get("/api/v1/incidents").json() if x["policy_id"] == rule["id"]]
        by_user = {}
        for incident in mine:
            detail = client.get("/api/v1/incidents/" + incident["id"]).json()
            by_user.setdefault(detail["username"], []).append(set(detail["event_ids"]))
        assert by_user["sidorov"] == [{a, b}], by_user
        assert by_user["petrova"] == [{c}]
        assert sorted(by_user[""], key=len) == [{d}, {e}] or sorted(by_user[""], key=len) == [{e}, {d}]
    finally:
        client.put("/api/v1/operations/monitor-config", json=config)
        client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "paused"})
