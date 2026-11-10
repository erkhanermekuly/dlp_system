import os
import tempfile
from pathlib import Path
from datetime import datetime, timezone
from uuid import uuid4

folder = Path(tempfile.mkdtemp(prefix="university-dlp-tests-"))
os.environ["DATABASE_URL"] = os.getenv("DLP_TEST_DATABASE_URL", "sqlite:///" + str(folder / "test.db"))
os.environ["DLP_ADMIN_PASSWORD"] = "Test-Password-Only-123!"
os.environ["DLP_KEY_FILE"] = str(folder / "mfa.key")
os.environ["REQUIRE_MFA"] = "false"
os.environ["DLP_AUDIT_KEY_FILE"] = str(folder / "audit.key")
os.environ["DLP_EVIDENCE_KEY_FILE"] = str(folder / "evidence.key")

import pytest
from fastapi.testclient import TestClient
from app.main import app, rate_windows


@pytest.fixture()
def client():
    rate_windows.clear()
    with TestClient(app) as c:
        assert (
            c.post(
                "/api/v1/auth/login", json={"username": "admin", "password": os.environ["DLP_ADMIN_PASSWORD"]}
            ).status_code
            == 200
        )
        yield c


def make_agent(c, department="Бухгалтерия"):
    t = c.post("/api/v1/enrollment-tokens", json={"department": department}).json()["token"]
    response = c.post("/api/v1/agents/enroll", json={"token": t, "hostname": "TEST-" + str(uuid4())[:6]})
    assert response.status_code == 201, response.text
    identity = response.json()
    return identity, {"Authorization": "Bearer " + identity["agent_token"]}, t


def make_policy(c, **kwargs):
    p = {
        "name": "Test policy " + str(uuid4())[:6],
        "channel": "usb",
        "condition": "untrusted",
        "mode": "alert",
        "department": "Бухгалтерия",
    } | kwargs
    r = c.post("/api/v1/policies", json=p)
    assert r.status_code == 201, r.text
    return r.json()


def test_auth_required():
    with TestClient(app) as c:
        assert c.get("/api/v1/endpoints").status_code == 401
        assert c.post("/api/v1/policies", json={}).status_code == 401


def test_one_time_enrollment_and_revocation(client):
    i, h, t = make_agent(client)
    assert client.post("/api/v1/agents/enroll", json={"token": t, "hostname": "REPLAY"}).status_code == 401
    assert client.post("/api/v1/agents/heartbeat", headers=h, json={"username": "test"}).status_code == 200
    assert client.patch("/api/v1/endpoints/" + i["endpoint_id"], json={"enabled": False}).status_code == 200
    assert client.get("/api/v1/agents/policy", headers=h).status_code == 401


def test_full_cycle_deduplication_and_closure(client):
    i, h, _ = make_agent(client)
    p = make_policy(client)
    assert client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"}).status_code == 200
    assert any(x["id"] == p["id"] for x in client.get("/api/v1/agents/policy", headers=h).json()["policies"])
    event = {
        "event_id": str(uuid4()),
        "event_type": "usb.device_connected",
        "occurred_at": datetime.now(timezone.utc).isoformat(),
        "details": {
            "serial": "TEST-UNTRUSTED-" + str(uuid4()),
            "trusted": False,
            "enforcement_status": "blocked",
            "text": "must-not-persist",
        },
    }
    a = client.post("/api/v1/agents/events:batch", headers=h, json={"events": [event]})
    assert a.status_code == 200, a.text
    assert a.json()["accepted"] == [event["event_id"]]
    assert client.post("/api/v1/agents/events:batch", headers=h, json={"events": [event]}).json()["duplicates"] == [
        event["event_id"]
    ]
    events = client.get("/api/v1/events?endpoint_id=" + i["endpoint_id"]).json()["items"]
    assert len(events) == 1
    assert events[0]["outcome"] == "unverified"
    assert "text" not in events[0]["details"]
    inc = next(x for x in client.get("/api/v1/incidents").json() if x["policy_id"] == p["id"])
    assert inc["event_ids"] == [event["event_id"]]
    url = "/api/v1/incidents/" + inc["id"] + "/actions"
    assert client.post(url, json={"status": "closed", "comment": "Checked"}).status_code == 422
    assert (
        client.post(url, json={"status": "closed", "comment": "Checked", "resolution": "Test fixture"}).status_code
        == 200
    )
    assert client.get("/api/v1/incidents/" + inc["id"]).json()["history"][-1]["status"] == "closed"


def test_policy_scope_and_versions(client):
    _, h, _ = make_agent(client, "Другое подразделение")
    p = make_policy(client)
    client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"})
    assert p["id"] not in [x["id"] for x in client.get("/api/v1/agents/policy", headers=h).json()["policies"]]
    edited = client.put("/api/v1/policies/" + p["id"] + "?expected_version=1", json=p | {"name": "Changed name"})
    assert edited.status_code == 200, edited.text
    assert edited.json()["version"] == 2
    assert edited.json()["status"] == "draft"
    assert client.put("/api/v1/policies/" + p["id"] + "?expected_version=1", json=p).status_code == 409
    rollback = client.post("/api/v1/policies/" + p["id"] + "/rollback/1")
    assert rollback.json()["version"] == 3
    assert rollback.json()["name"] == p["name"]


def test_unsupported_enforcement_cannot_publish(client):
    for mode in ("block", "approval"):
        p = make_policy(client, mode=mode)
        assert client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"}).status_code == 422


def test_auditor_cannot_modify_or_export(client):
    username = "auditor-" + str(uuid4())[:8]
    assert (
        client.post(
            "/api/v1/users",
            json={"username": username, "name": "Test Auditor", "password": "Auditor-Password-123!", "role": "auditor"},
        ).status_code
        == 201
    )
    client.post("/api/v1/auth/logout")
    assert (
        client.post("/api/v1/auth/login", json={"username": username, "password": "Auditor-Password-123!"}).status_code
        == 200
    )
    assert client.get("/api/v1/audit-log").status_code == 200
    assert client.get("/api/v1/reports/events.csv").status_code == 403
    assert client.post("/api/v1/policies", json={"name": "forbidden"}).status_code == 403
    assert client.post("/api/v1/enrollment-tokens", json={"department": "X"}).status_code == 403


def test_manager_scoped_and_no_raw_access(client):
    username = "manager-" + str(uuid4())[:8]
    client.post(
        "/api/v1/users",
        json={
            "username": username,
            "name": "Test Manager",
            "password": "Manager-Password-123!",
            "role": "manager",
            "department": "Empty-" + str(uuid4()),
        },
    )
    client.post("/api/v1/auth/logout")
    client.post("/api/v1/auth/login", json={"username": username, "password": "Manager-Password-123!"})
    assert client.get("/api/v1/reports/summary").json()["endpoints"] == 0
    assert client.get("/api/v1/incidents").status_code == 403
    assert client.get("/api/v1/endpoints").status_code == 403


def test_rule_test_and_redos_limit(client):
    r = client.post(
        "/api/v1/policies/test",
        json={
            "policy": {"name": "Regex test", "channel": "file", "condition": "regex", "value": "(a+)+$"},
            "event_type": "file.created",
            "details": {"text": "a" * 50000 + "!"},
        },
    )
    assert r.status_code == 200
    assert not r.json()["matched"]
    assert (
        client.post("/api/v1/policies", json={"name": "Invalid regex", "condition": "regex", "value": "["}).status_code
        == 422
    )


def test_body_limit_and_csrf(client):
    assert (
        client.post(
            "/api/v1/enrollment-tokens", json={"department": "x"}, headers={"Origin": "https://evil.example"}
        ).status_code
        == 403
    )
    assert client.post("/api/v1/agents/events:batch", content=b"x" * (2 * 1024 * 1024 + 1)).status_code == 413


def test_inspection_never_claims_unsupported_safe(client):
    r = client.post("/api/v1/inspection", files={"file": ("secret.zip", b"unsupported")})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "not_inspected"
    r = client.post("/api/v1/inspection", files={"file": ("test.txt", "ИИН 123456789012".encode())})
    assert r.json()["status"] == "inspected"
    assert "text" not in r.json()


def test_logout_revokes_session(client):
    client.post("/api/v1/auth/logout")
    assert client.get("/api/v1/auth/me").status_code == 401


def test_rate_limit():
    rate_windows.clear()
    with TestClient(app) as c:
        for _ in range(20):
            c.post("/api/v1/agents/enroll", json={"token": "invalid", "hostname": "test"})
        assert c.post("/api/v1/agents/enroll", json={"token": "invalid", "hostname": "test"}).status_code == 429


def test_mfa_enrollment_and_replay_prevention(client):
    import pyotp

    username = "mfa-" + str(uuid4())[:8]
    client.post(
        "/api/v1/users",
        json={"username": username, "name": "MFA test", "password": "Mfa-Test-Password-123!", "role": "analyst"},
    )
    client.post("/api/v1/auth/logout")
    client.post("/api/v1/auth/login", json={"username": username, "password": "Mfa-Test-Password-123!"})
    secret = client.post("/api/v1/auth/mfa/setup").json()["secret"]
    assert client.post("/api/v1/auth/mfa/confirm", json={"otp": "invalid"}).status_code == 400
    otp = pyotp.TOTP(secret).now()
    assert client.post("/api/v1/auth/mfa/confirm", json={"otp": otp}).status_code == 200
    client.post("/api/v1/auth/logout")
    assert (
        client.post("/api/v1/auth/login", json={"username": username, "password": "Mfa-Test-Password-123!"}).status_code
        == 401
    )
    assert (
        client.post(
            "/api/v1/auth/login", json={"username": username, "password": "Mfa-Test-Password-123!", "otp": otp}
        ).status_code
        == 401
    )


def test_privileged_mfa_gate(client, monkeypatch):
    monkeypatch.setattr("app.main.MFA_REQUIRED", True)
    assert client.get("/api/v1/auth/me").status_code == 200
    assert client.get("/api/v1/endpoints").status_code == 403
    assert client.post("/api/v1/auth/mfa/setup").status_code == 200
