"""Personal transfer baselines and multi-day observations on an isolated database."""
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from app.main import app
from harness import TestClient
from test_defender_events import enroll
from test_operations import run_monitor
from test_system import client  # noqa: F401


def submit(client, headers, name, groups):
    today = datetime.now(timezone(timedelta(hours=5))).replace(minute=0, second=0, microsecond=0)
    events = [
        {"event_id": str(uuid4()), "event_type": kind, "username": name, "details": details,
         "occurred_at": (today.replace(hour=hour) - timedelta(days=days)).isoformat()}
        for days, hour, kind, count, details in groups for _ in range(count)
    ]
    sent = client.post("/api/v1/agents/events:batch", headers=headers, json={"events": events})
    assert sent.status_code == 200, sent.text


def profiles(client, account, view="all"):
    response = client.get("/api/v1/operations/behavior", params={"q": account, "view": view})
    assert response.status_code == 200, response.text
    return response.json()["items"]


def alerts(client, account):
    found = {}
    for kind in ["behavior_anomaly", "gradual_export"]:
        data = client.get("/api/v1/operations/alerts", params={"kind": kind}).json()
        for item in data["items"]:
            if item["details"]["username"] == account:
                assert kind not in found
                found[kind] = item
    return found


def test_behavior_correlates_across_days_and_machines_and_honors_restrictions(client):
    user = "ueba-" + uuid4().hex[:9]
    _, a = enroll(client)
    _, b = enroll(client)
    submit(client, a, "DOMAIN\\" + user.upper(), [(day, 11, "file.removable_write", 2, {}) for day in [7, 9, 12, 14, 34]])
    submit(client, a, user, [(6, 11, "file.removable_write", 4, {}), (4, 12, "file.cloud_write", 4, {})])
    submit(client, b, user + "@example.test", [
        (1, 1, "web.upload", 4, {}), (2, 11, "app.file_transfer", 4, {"basis": "opened"}),
        (1, 1, "web.upload", 2, {"enforcement_mechanism": "agent.clipboard"}),
        (2, 12, "file.inspected", 11, {}), (35, 11, "email.attachment", 4, {}), (-1, 11, "web.upload", 10, {}),
    ])
    row, = profiles(client, user, "gradual")
    assert row["account"] == user and row["ready"] and row["anomaly"] and row["gradual"]
    assert row["history"]["attempts"] == 10 and row["capped"] == 12
    assert row["recent"]["channels"] == {"usb": 4, "cloud": 4, "web": 4}
    assert row["new_channels"] == ["cloud", "web"] and row["unusual_night"] and row["peak"] == 4
    assert row["recent"]["night"] == 4 and row["recent"]["blocked"] == 0
    run_monitor()
    run_monitor()
    found = alerts(client, user)
    assert set(found) == {"behavior_anomaly", "gradual_export"}
    assert all(item["episodes"] == 1 for item in found.values())
    restriction = client.post("/api/v1/processing-restrictions", json={"account": user, "basis": "Synthetic privacy test"}).json()
    try:
        assert profiles(client, user) == [] and alerts(client, user) == {}
        for item in found.values():
            ack = client.post("/api/v1/operations/alerts/" + item["id"] + "/acknowledge", json={"comment": "Hidden profile"})
            assert ack.status_code == 404
    finally:
        assert client.post("/api/v1/processing-restrictions/" + restriction["id"] + "/lift",
                           json={"reason": "End of synthetic test"}).status_code == 200
    assert len(profiles(client, user)) == 1
    run_monitor(datetime.now(timezone.utc) + timedelta(days=10))
    assert all(item["status"] == "resolved" for item in alerts(client, user).values())


def test_behavior_requires_history_for_personal_anomalies_and_spread_for_gradual_export(client):
    user = "ueba-" + uuid4().hex[:9]
    _, headers = enroll(client)
    submit(client, headers, user, [(1, 10, "email.attachment", 30, {}), (2, 11, "web.upload", 1, {}), (3, 11, "web.upload", 1, {})])
    row, = profiles(client, user, "learning")
    assert not row["anomaly"] and not row["gradual"] and row["capped"] == 7
    submit(client, headers, user, [(day, 12, "email.attachment", 2, {}) for day in range(8, 14)])
    row, = profiles(client, user, "anomaly")
    assert row["peak"] == 30 and row["peak_limit"] == 8 and not row["new_channels"] and not row["gradual"]
    regular = user + "-regular"
    submit(client, headers, regular, [(day, 23, "email.attachment", 4, {}) for day in (1, 2, 3, 8, 9, 10, 11, 12)])
    row, = profiles(client, regular)
    assert row["ready"] and not row["anomaly"] and not row["gradual"]


def test_behavior_access_and_filters(client):
    with TestClient(app) as anonymous:
        assert anonymous.get("/api/v1/operations/behavior").status_code == 401
    assert client.get("/api/v1/operations/behavior", params={"view": "invalid"}).status_code == 422
    assert client.get("/api/v1/operations/behavior", params={"limit": "invalid"}).status_code == 422
