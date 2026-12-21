"""Per-browser evidence belongs to one Windows heartbeat and never survives a downgrade."""
from test_defender_events import enroll
from test_system import client  # noqa: F401


def test_browser_snapshot_distinguishes_absence_from_unknown(client):
    endpoint, headers = enroll(client, version="0.9.23", capabilities=["web.upload"])

    def send(**values):
        response = client.post("/api/v1/agents/heartbeat", headers=headers,
                               json={"agent_version": "0.9.23", "capabilities": ["web.upload"], **values})
        assert response.status_code == 200, response.text
        return client.get("/api/v1/endpoints/" + endpoint).json()["browser_extensions"]

    active = {"browser": "chrome.exe", "status": "active", "version": "0.5.8", "last_seen_at": "2026-12-21T01:10:02.123456+00:00"}
    missing = {"browser": "msedge.exe", "status": "missing"}
    assert send(browser_extensions=[{**active, "url": "private"}, missing]) == [active, missing]
    assert send(agent_version="0.9.22") is None
    assert send(browser_extensions=[]) == []
    assert send(browser_extensions=[active, active]) is None
    assert send(browser_extensions=[{"browser": "chrome.exe", "status": "rejected"}]) is None
    assert send(browser_extensions=[{"browser": "unknown.exe", "status": "active"}]) is None
    assert send(browser_extensions={"browser": "chrome.exe"}) is None
    assert send(browser_extensions=[{**missing, "version": "private"}]) == [missing]
