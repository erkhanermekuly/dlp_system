"""The same computer must have the rule, the receipt and the observer."""

from datetime import datetime, timezone
from uuid import uuid4

import httpx

import harness
from app.database import Endpoint, Session
from test_system import client, make_policy  # noqa: F401


MAP = "/api/v1/operations/coverage-map"


def test_map_computers_and_browsers(client):
    department = "Карта " + uuid4().hex[:8]
    token = client.post("/api/v1/enrollment-tokens", json={"department": department, "max_uses": 2}).json()["token"]
    agents = {}
    policies = []
    active = {"browser": "chrome.exe", "status": "active", "version": "0.5.8",
              "last_seen_at": datetime.now(timezone.utc).isoformat()}
    missing = {"browser": "msedge.exe", "status": "missing"}

    def coverage(**params):
        result = client.get(MAP, params={"q": department.upper()} | params)
        assert result.status_code == 200, result.text
        return result.json()

    def first():
        return coverage(q="Alpha-" + department[-8:])["items"][0]

    def heartbeat(**kwargs):
        result = client.post("/api/v1/agents/heartbeat", headers=agents["Alpha"][1],
                             json={"agent_version": "0.9.23", "capabilities": ["web.upload", "usb.audit"],
                                   "policy_state": receipts} | kwargs)
        assert result.status_code == 200, result.text

    try:
        for name in ("Alpha", "Beta"):
            created = client.post("/api/v1/agents/enroll", json={
                "token": token, "hostname": name + "-" + department[-8:], "os": "Windows 11", "agent_version": "0.9.23",
            })
            assert created.status_code == 201, created.text
            agent = created.json()
            agents[name] = agent["endpoint_id"], {"Authorization": "Bearer " + agent["agent_token"]}

        receipts = {}
        for channel in ("web", "usb"):
            policy = make_policy(client, department=department, channel=channel, condition="any", mode="audit",
                                 endpoint_ids=[agents["Alpha"][0]], value=uuid4().hex)
            path = f"/api/v1/policies/{policy['id']}/status"
            policies.append(path)
            published = client.post(path, json={"status": "active"})
            assert published.status_code == 200, published.text
            receipts[policy["id"]] = {"status": "audit", "version": policy["version"]}

        heartbeat(browser_extensions=[active, missing])
        report = coverage(limit=1)
        assert report["total"] == 2 and len(report["items"]) == 1
        row = report["items"][0]
        assert row["id"] == agents["Alpha"][0] and row["reachable"]
        assert "policy_state" not in row and "token_hash" not in row
        assert row["channels"]["usb"] == {"state": "confirmed", "assigned": 1, "acknowledged": 1}
        assert row["channels"]["web"]["state"] == "partial"
        assert "browser_incomplete" in row["channels"]["web"]["reasons"]
        assert [browser["status"] for browser in row["browser_extensions"]] == ["active", "missing"]
        assert coverage(limit=1, offset=1)["items"][0]["channels"]["web"]["state"] == "unassigned"
        assert coverage(state="partial", channel="web")["total"] == 1
        assert coverage(state="partial", channel="usb")["total"] == 0
        assert coverage(state="partial")["total"] == 1

        heartbeat(browser_extensions=[active])
        assert first()["channels"]["web"]["state"] == "confirmed"
        heartbeat(browser_extensions=[missing], capabilities=[])
        assert first()["channels"]["web"]["state"] == "missing"
        assert first()["channels"]["usb"]["state"] == "missing"
        heartbeat(browser_extensions=[])
        assert first()["channels"]["web"]["state"] == "idle"
        heartbeat()
        assert first()["browser_extensions"] is None
        assert first()["channels"]["web"]["state"] == "partial"
        heartbeat(browser_extensions=[active], policy_state={key: {"status": "audit", "version": 999} for key in receipts})
        assert "version_mismatch" in first()["channels"]["web"]["reasons"]
        assert first()["channels"]["usb"]["state"] == "partial"
        with Session() as db:
            db.get(Endpoint, agents["Alpha"][0]).last_seen = "2001-01-01T00:00:00+00:00"
            db.commit()
        stale = first()
        assert not stale["reachable"] and stale["channels"]["web"]["state"] == "offline"
        disabled = client.patch("/api/v1/endpoints/" + agents["Alpha"][0], json={"enabled": False})
        assert disabled.status_code == 200, disabled.text
        assert first()["channels"]["web"]["state"] == "disabled"
    finally:
        for path in policies:
            client.post(path, json={"status": "archived"})
        for endpoint, _ in agents.values():
            client.post("/api/v1/endpoints/" + endpoint + "/unregister", json={"reason": "End of coverage test"})
    assert coverage()["total"] == 0


def test_map_permissions_and_filters(client):
    for key in ("state", "channel"):
        assert client.get(MAP, params={key: "invalid"}).status_code == 422
    base = harness.start()
    assert httpx.get(base + MAP).status_code == 401
    for rights in (["audit"], ["read"], ["read", "audit"]):
        created = client.post("/api/v1/api-tokens", json={"name": "Map " + uuid4().hex[:8], "permissions": rights})
        assert created.status_code == 201, created.text
        token = created.json()
        try:
            result = httpx.get(base + MAP, headers={"Authorization": "Bearer " + token["token"]})
            assert result.status_code == (200 if len(rights) == 2 else 403)
        finally:
            client.delete("/api/v1/api-tokens/" + token["id"])
