import base64
import hashlib
import os
from datetime import datetime, timezone
from uuid import uuid4

import pytest
from app.main import app, rate_windows
from harness import TestClient

from test_system import make_agent


@pytest.fixture()
def client():
    rate_windows.clear()
    with TestClient(app) as c:
        assert (
            c.post("/api/v1/auth/login", json={"username": "admin", "password": os.environ["DLP_ADMIN_PASSWORD"]}).status_code
            == 200
        )
        yield c


def test_uninstall_password_is_set_and_sent_to_the_agent_as_a_hash(client):
    """SP-01: the DLP administrator sets the uninstall password; the agent gets only the salt, the work factor and the
    hash, computed as PBKDF2-HMAC-SHA-256, so it checks the password on the computer without the server."""
    state = client.get("/api/v1/settings/agent-protection")
    assert state.status_code == 200, state.text
    assert state.json()["has_password"] is False
    # Too short is refused.
    assert client.put("/api/v1/settings/agent-protection", json={"password": "short"}).status_code == 422
    password = "Пароль-Удаления-Агента-2026"
    assert client.put("/api/v1/settings/agent-protection", json={"password": password}).status_code == 200
    assert client.get("/api/v1/settings/agent-protection").json()["has_password"] is True

    _, headers, _ = make_agent(client)
    protection = client.get("/api/v1/agents/policy", headers=headers).json()["protection"]
    secret = protection["password"]
    computed = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), base64.b64decode(secret["salt"]), secret["iterations"], 32
    )
    assert base64.b64decode(secret["hash"]) == computed
    # A wrong password does not produce the stored hash.
    wrong = hashlib.pbkdf2_hmac("sha256", "не тот".encode(), base64.b64decode(secret["salt"]), secret["iterations"], 32)
    assert base64.b64decode(secret["hash"]) != wrong


def test_console_may_allow_uninstall_for_one_computer(client):
    """AG-08: the officer allows the agent on one computer to be removed without the password for some minutes; the
    agent learns it with its policies, and the permission is cleared again with minutes=0."""
    identity, headers, _ = make_agent(client)
    endpoint = identity["endpoint_id"]
    assert client.get("/api/v1/agents/policy", headers=headers).json()["protection"]["uninstall_allowed_until"] == ""

    allowed = client.post("/api/v1/endpoints/" + endpoint + "/allow-uninstall", json={"minutes": 60})
    assert allowed.status_code == 200, allowed.text
    until = allowed.json()["uninstall_allowed_until"]
    assert until
    assert client.get("/api/v1/agents/policy", headers=headers).json()["protection"]["uninstall_allowed_until"] == until
    assert client.get("/api/v1/endpoints/" + endpoint).json()["uninstall_allowed_until"] == until
    # Out of range is refused.
    assert client.post("/api/v1/endpoints/" + endpoint + "/allow-uninstall", json={"minutes": 5000}).status_code == 422
    # minutes=0 withdraws it.
    assert client.post("/api/v1/endpoints/" + endpoint + "/allow-uninstall", json={"minutes": 0}).json()[
        "uninstall_allowed_until"
    ] == ""
    assert client.get("/api/v1/agents/policy", headers=headers).json()["protection"]["uninstall_allowed_until"] == ""


def test_tamper_event_is_high_severity_and_opens_an_incident(client):
    """SP-04: whatever the policies say, an attempt to stop, change or remove the agent is of high severity and opens
    a system incident for the officer; a second attempt of the same kind joins the open incident."""
    identity, headers, _ = make_agent(client)

    def tamper(event_type):
        event = {
            "event_id": str(uuid4()),
            "event_type": event_type,
            "occurred_at": datetime.now(timezone.utc).isoformat(),
            "details": {"reason": "wrong_password"},
        }
        response = client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [event]})
        assert response.status_code == 200, response.text
        return event["event_id"]

    first = tamper("agent.tamper.stopped")
    events = client.get("/api/v1/events?endpoint_id=" + identity["endpoint_id"]).json()["items"]
    stored = next(e for e in events if e["id"] == first)
    assert stored["severity"] == "high"

    incidents = [i for i in client.get("/api/v1/incidents").json() if i["endpoint_id"] == identity["endpoint_id"]]
    opened = [i for i in incidents if i["title"] == "Самозащита агента: попытка остановить службу агента"]
    assert len(opened) == 1, [i["title"] for i in incidents]
    assert opened[0]["severity"] == "high"
    assert first in opened[0]["event_ids"]

    # A second stop joins the same incident rather than opening another.
    second = tamper("agent.tamper.stopped")
    again = [
        i
        for i in client.get("/api/v1/incidents").json()
        if i["endpoint_id"] == identity["endpoint_id"]
        and i["title"] == "Самозащита агента: попытка остановить службу агента"
    ]
    assert len(again) == 1
    assert second in again[0]["event_ids"]

    # A different kind of tamper opens its own incident with its own title.
    tamper("agent.tamper.firewall")
    firewall = [
        i
        for i in client.get("/api/v1/incidents").json()
        if i["endpoint_id"] == identity["endpoint_id"] and i["title"] == "Самозащита агента: брандмауэр блокирует связь агента"
    ]
    assert len(firewall) == 1
