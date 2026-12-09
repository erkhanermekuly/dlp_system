"""Endpoint quarantine capacity is monitored from fresh measurements without reporting files."""

from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from app.database import Session
from app.watchdog import evaluate
from test_defender_events import enroll
from test_system import client  # noqa: F401


MIB = 1024 * 1024
GIB = 1024 * MIB
VERSION = "0.9.21"
MONITOR_CONFIG = "/api/v1/operations/monitor-config"
HEALTHY = {"used_bytes": GIB, "quota_bytes": 4 * GIB, "disk_free_bytes": 8 * GIB, "disk_reserve_bytes": 64 * MIB}


def report(client, headers, **body):
    response = client.post("/api/v1/agents/heartbeat", headers=headers, json={"agent_version": VERSION} | body)
    assert response.status_code == 200, response.text


def alert_for(client, endpoint, elapsed=0):
    evaluate(clock=datetime.now(timezone.utc) + timedelta(seconds=elapsed))
    response = client.get("/api/v1/operations/alerts", params={"kind": "quarantine_storage_low"})
    assert response.status_code == 200, response.text
    alerts = [item for item in response.json()["items"] if item["endpoint_id"] == endpoint]
    assert len(alerts) <= 1, alerts
    return next(iter(alerts), None)


def retire(client, endpoint):
    response = client.post(f"/api/v1/endpoints/{endpoint}/unregister", json={"reason": "Synthetic quarantine storage test completed"})
    assert response.status_code == 200, response.text


def test_quarantine_warning_updates_and_recovers_from_measured_capacity(client):
    previous = client.get(MONITOR_CONFIG).json()
    assert client.put(MONITOR_CONFIG, json=previous | {"offline_seconds": 900}).status_code == 200
    endpoint, headers = enroll(client, version=VERSION, capabilities=())
    try:
        report(client, headers, quarantine_storage=HEALTHY)
        assert alert_for(client, endpoint) is None

        report(client, headers, quarantine_storage=HEALTHY | {"used_bytes": 3 * GIB, "path": "private-file.txt"})
        warning = alert_for(client, endpoint)
        assert warning["status"] == "open" and warning["severity"] == "medium"
        assert warning["details"]["available_bytes"] == GIB
        assert warning["details"]["limiting_resource"] == "quota"
        assert "private-file.txt" not in str(warning)

        report(client, headers, quarantine_storage=HEALTHY | {"disk_free_bytes": 576 * MIB})
        urgent = alert_for(client, endpoint)
        assert urgent["id"] == warning["id"] and urgent["episodes"] == 1
        assert urgent["severity"] == "high" and urgent["status"] == "open"
        assert urgent["details"]["available_bytes"] == 512 * MIB
        assert urgent["details"]["limiting_resource"] == "disk"

        report(client, headers)
        report(client, headers, quarantine_storage=HEALTHY | {"used_bytes": -1})
        report(client, headers, quarantine_storage={"used_bytes": 0})
        bad_samples = alert_for(client, endpoint)
        assert bad_samples["details"] == urgent["details"] and bad_samples["status"] == "open"
        stale = alert_for(client, endpoint, elapsed=601)
        assert stale["details"] == bad_samples["details"] and stale["status"] == "open"

        report(client, headers, quarantine_storage=HEALTHY)
        assert alert_for(client, endpoint)["status"] == "resolved"
        report(client, headers, quarantine_storage=HEALTHY | {"disk_free_bytes": 32 * MIB})
        reopened = alert_for(client, endpoint)
        assert reopened["id"] == warning["id"] and reopened["episodes"] == 2 and reopened["status"] == "open"
        assert reopened["details"]["available_bytes"] == 0
    finally:
        retire(client, endpoint)
        assert client.put(MONITOR_CONFIG, json=previous).status_code == 200
    assert alert_for(client, endpoint)["status"] == "resolved"


def test_stale_and_non_windows_samples_do_not_open_a_quarantine_alert(client):
    previous = client.get(MONITOR_CONFIG).json()
    assert client.put(MONITOR_CONFIG, json=previous | {"offline_seconds": 900}).status_code == 200
    windows, windows_headers = enroll(client, version=VERSION, capabilities=())
    linux, linux_headers = enroll(client, version=VERSION, operating_system="Ubuntu 24.04", capabilities=())
    try:
        nearly_full = HEALTHY | {"used_bytes": 4 * GIB}
        report(client, windows_headers, quarantine_storage=HEALTHY)
        # The background monitor never sees a fresh, low measurement in this case.
        past = (datetime.now(timezone.utc) - timedelta(minutes=11)).isoformat()
        with Session() as db:
            db.execute(text("UPDATE endpoint_quarantine_storage SET used_bytes=:used, reported_at=:past WHERE endpoint_id=:endpoint"),
                       {"endpoint": windows, "used": nearly_full["used_bytes"], "past": past})
            db.commit()
        assert alert_for(client, windows) is None

        report(client, linux_headers, quarantine_storage=nearly_full)
        assert alert_for(client, linux) is None
    finally:
        retire(client, windows)
        retire(client, linux)
        assert client.put(MONITOR_CONFIG, json=previous).status_code == 200
