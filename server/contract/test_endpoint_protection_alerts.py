"""Operational protection alerts follow current, previously confirmed endpoint health."""

from datetime import datetime, timedelta, timezone

from app.database import Endpoint, Session
from app.watchdog import evaluate
from test_defender_events import enroll
from test_system import client  # noqa: F401


MONITOR_CONFIG = "/api/v1/operations/monitor-config"
CHECKS = ("defender.realtime", "defender.events_live", "ransomware.behavior_live")
CHECK_NAMES = {"defender_realtime", "defender_journal", "ransomware_watch"}


def report(client, headers, capabilities):
    answer = client.post("/api/v1/agents/heartbeat", headers=headers, json={"agent_version": "0.9.19", "capabilities": capabilities})
    assert answer.status_code == 200, answer.text


def check(client, endpoint, elapsed=0):
    evaluate(clock=datetime.now(timezone.utc) + timedelta(seconds=elapsed))
    response = client.get("/api/v1/operations/alerts", params={"kind": "endpoint_protection_degraded"})
    assert response.status_code == 200, response.text
    return {
        row["details"]["protection_check"]: row
        for row in response.json()["items"]
        if row["endpoint_id"] == endpoint
    }


def set_offline(endpoint):
    with Session() as db:
        db.get(Endpoint, endpoint).last_seen = "2001-01-01T00:00:00+00:00"
        db.commit()


def test_confirmed_protection_loss_recovers_and_reopens_one_alert_per_check(client):
    config = client.get(MONITOR_CONFIG).json()
    assert client.put(MONITOR_CONFIG, json=config | {"offline_seconds": 600, "delivery_grace_seconds": 60}).status_code == 200
    try:
        endpoint, headers = enroll(client, version="0.9.19", capabilities=CHECKS)
        assert check(client, endpoint) == {}

        report(client, headers, [])
        assert check(client, endpoint, elapsed=70) == {}  # A single omitted sample does not open an alert.
        report(client, headers, [])
        assert check(client, endpoint) == {}  # Two samples still need the grace period.

        alerts = check(client, endpoint, elapsed=70)
        assert alerts.keys() == CHECK_NAMES
        assert {name: alert["severity"] for name, alert in alerts.items()} == {
            "defender_realtime": "high", "defender_journal": "medium", "ransomware_watch": "medium",
        }
        for name, alert in alerts.items():
            assert alert["status"] == "open" and alert["episodes"] == 1
            assert alert["details"]["hostname"] in alert["title"]
            assert alert["details"]["protection_check"] == name
            assert alert["details"]["last_confirmed_at"] <= alert["details"]["missing_since"]

        set_offline(endpoint)
        stale = check(client, endpoint, elapsed=80)
        assert stale == alerts  # A stale heartbeat cannot establish recovery or refresh the evidence.

        report(client, headers, ["defender.realtime"])
        partially_restored = check(client, endpoint, elapsed=85)
        assert partially_restored["defender_realtime"]["status"] == "resolved"
        assert partially_restored["defender_journal"]["status"] == "open"
        assert partially_restored["ransomware_watch"]["status"] == "open"

        report(client, headers, [])
        report(client, headers, [])
        reopened = check(client, endpoint, elapsed=90)
        assert reopened["defender_realtime"]["status"] == "open"
        assert reopened["defender_realtime"]["episodes"] == 2
        assert {name: alert["id"] for name, alert in reopened.items()} == {name: alert["id"] for name, alert in alerts.items()}
        assert reopened["ransomware_watch"]["episodes"] == 1

        removal = client.post(f"/api/v1/endpoints/{endpoint}/unregister", json={"reason": "Synthetic endpoint test completed"})
        assert removal.status_code == 200, removal.text
        assert all(row["status"] == "resolved" for row in check(client, endpoint, elapsed=95).values())
    finally:
        assert client.put(MONITOR_CONFIG, json=config).status_code == 200


def test_missing_baseline_or_offline_heartbeat_does_not_open_new_protection_alerts(client):
    config = client.get(MONITOR_CONFIG).json()
    assert client.put(MONITOR_CONFIG, json=config | {"offline_seconds": 600, "delivery_grace_seconds": 60}).status_code == 200
    try:
        never_confirmed, headers = enroll(client, version="0.9.19", capabilities=())
        report(client, headers, [])
        report(client, headers, [])
        assert check(client, never_confirmed, elapsed=70) == {}

        endpoint, headers = enroll(client, version="0.9.19", capabilities=["defender.realtime"])
        report(client, headers, [])
        report(client, headers, [])
        set_offline(endpoint)
        assert check(client, endpoint, elapsed=70) == {}
        report(client, headers, [])
        resumed = check(client, endpoint, elapsed=75)
        assert resumed.keys() == {"defender_realtime"} and resumed["defender_realtime"]["status"] == "open"
    finally:
        assert client.put(MONITOR_CONFIG, json=config).status_code == 200
