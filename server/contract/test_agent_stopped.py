"""Registry status «Агент удалён или остановлен» (ТЗ 2.1, DR-02).

A registered, enabled computer that is not on line is «agent_stopped», not merely «offline», when the last that is
known of its agent is a stop or a removal: the latest event of the agent is an authorised stop
(agent.stop_authorized) or the service stopped, killed or removed against self-protection, and no heartbeat came
after it — or an incident of self-protection of the computer is still open.
"""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import text

from app.database import Endpoint, Session, write_session
from test_system import client, make_agent  # noqa: F401

LONG_AGO = "2001-01-01T00:00:00+00:00"


def event(event_type, moment=None, **details):
    return {"event_id": str(uuid4()), "event_type": event_type, "occurred_at": (moment or datetime.now(timezone.utc)).isoformat(), "details": details}


def send(c, headers, *events):
    r = c.post("/api/v1/agents/events:batch", headers=headers, json={"events": list(events)})
    assert r.status_code == 200, r.text


def silent(endpoint_id, **columns):
    """The computer stopped answering long ago; other columns of its row may be set as well."""
    with Session() as db:
        row = db.get(Endpoint, endpoint_id)
        row.last_seen = LONG_AGO
        for name, value in columns.items():
            setattr(row, name, value)
        db.commit()


def status(c, endpoint_id):
    return c.get("/api/v1/endpoints/" + endpoint_id).json()["status"]


def test_an_authorised_stop_is_told_from_a_computer_that_is_off(client):
    department = "Остановка " + uuid4().hex[:6]
    identity, headers, _ = make_agent(client, department)
    endpoint = identity["endpoint_id"]
    off, _, _ = make_agent(client, department)
    stop = event("agent.stop_authorized", purpose="uninstall", by="password")
    send(client, headers, stop)
    stored = next(e for e in client.get("/api/v1/events?endpoint_id=" + endpoint).json()["items"] if e["id"] == stop["event_id"])
    assert stored["severity"] == "low" and stored["outcome"] == "audit" and stored["details"] == {"purpose": "uninstall", "by": "password"}
    assert not [i for i in client.get("/api/v1/incidents").json() if i["endpoint_id"] == endpoint]  # an authorised stop is no incident
    assert status(client, endpoint) == "active"  # still on line: the agent was heard from a moment ago

    before = client.get("/api/v1/reports/summary").json()
    silent(endpoint)
    silent(off["endpoint_id"])
    assert status(client, endpoint) == "agent_stopped" and status(client, off["endpoint_id"]) == "offline"
    # The list of devices filters by the status, and the overview counts it apart from the computers that are off.
    listed = lambda wanted: {e["id"]: e["status"] for e in client.get("/api/v1/endpoints?department=" + department + "&status=" + wanted).json()}  # noqa: E731
    assert listed("agent_stopped") == {endpoint: "agent_stopped"} and listed("offline") == {off["endpoint_id"]: "offline"}
    assert client.get("/api/v1/reports/summary").json()["agent_stopped"] >= before["agent_stopped"] + 1

    # The agent was started again: a heartbeat after the stop. When the computer is later switched off, it is just off.
    assert client.post("/api/v1/agents/heartbeat", headers=headers, json={"username": "user"}).status_code == 200
    assert status(client, endpoint) == "active"
    silent(endpoint, last_event_received="2000-01-01T00:00:00+00:00")
    assert status(client, endpoint) == "offline"
    # A computer the administrator switched off, or whose registration was revoked, keeps its own status.
    silent(endpoint, last_event_received="2002-01-01T00:00:00+00:00")
    assert status(client, endpoint) == "agent_stopped"
    assert client.patch("/api/v1/endpoints/" + endpoint, json={"enabled": False}).json()["status"] == "disabled"


def test_the_latest_event_of_the_agent_decides_by_its_own_time(client):
    identity, headers, _ = make_agent(client, "Порядок " + uuid4().hex[:6])
    endpoint = identity["endpoint_id"]
    now = datetime.now(timezone.utc)
    # Urgent events are delivered out of turn: the stop comes first, an older file event after it, in one batch and in the next.
    send(client, headers, event("agent.stop_authorized", now, purpose="stop", by="console_permission"), event("file.created", now - timedelta(minutes=10), path="C:\\a.txt"))
    send(client, headers, event("file.created", now - timedelta(minutes=5), path="C:\\b.txt"))
    silent(endpoint)
    assert status(client, endpoint) == "agent_stopped"

    # What a collector of logs reports about the computer says nothing of its agent.
    r = client.post("/api/v1/integrations", json={"name": "Synthetic proxy " + uuid4().hex[:6], "channel": "web", "endpoint_ids": [endpoint]})
    assert r.status_code == 201, r.text
    seen = event("web.request_observed", now + timedelta(minutes=1), domain="example.invalid")
    r = client.post("/api/v1/integrations/" + r.json()["id"] + "/events/" + endpoint, headers={"Authorization": "Bearer " + r.json()["token"]}, json={"events": [seen]})
    assert r.status_code == 200, r.text
    assert status(client, endpoint) == "agent_stopped"

    # An event of the agent that happened after the stop: the agent worked again, so the computer is just off.
    send(client, headers, event("file.created", now + timedelta(minutes=2), path="C:\\c.txt"))
    silent(endpoint)
    assert status(client, endpoint) == "offline"


def test_a_service_stopped_against_self_protection_and_an_open_incident(client):
    department = "Вмешательство " + uuid4().hex[:6]
    quiet, _, _ = make_agent(client, department)
    blocked, blocked_headers, _ = make_agent(client, department)

    def close(endpoint_id):
        for incident in client.get("/api/v1/incidents").json():
            if incident["endpoint_id"] == endpoint_id and incident["status"] == "new":
                r = client.post("/api/v1/incidents/" + incident["id"] + "/actions", json={"status": "closed", "comment": "Checked", "resolution": "Synthetic fixture"})
                assert r.status_code == 200, r.text

    for stopping in ("agent.tamper.stopped", "agent.tamper.killed", "agent.tamper.uninstall_denied"):
        identity, headers, _ = make_agent(client, department)
        send(client, headers, event(stopping, reason="synthetic"))
        silent(identity["endpoint_id"])
        close(identity["endpoint_id"])  # the incident is dealt with; the agent is still known to be stopped
        assert status(client, identity["endpoint_id"]) == "agent_stopped", stopping

    # Another kind of interference does not stop the agent by itself, but its incident is open while the computer is silent.
    send(client, blocked_headers, event("agent.tamper.firewall", program="dlp-agent.exe"))
    assert status(client, blocked["endpoint_id"]) == "active"
    silent(blocked["endpoint_id"])
    assert status(client, blocked["endpoint_id"]) == "agent_stopped"
    assert [e["status"] for e in client.get("/api/v1/endpoints?department=" + department).json() if e["id"] == blocked["endpoint_id"]] == ["agent_stopped"]
    close(blocked["endpoint_id"])
    assert status(client, blocked["endpoint_id"]) == "offline"
    # A computer that merely fell silent, with nothing known of its agent, is off.
    silent(quiet["endpoint_id"])
    assert status(client, quiet["endpoint_id"]) == "offline"


def test_agent_contact_is_reported_separately_from_registration(client):
    department = "Agent contact " + uuid4().hex
    identity, headers, _ = make_agent(client, department)
    endpoint = identity["endpoint_id"]
    url = f"/api/v1/endpoints/{endpoint}"
    enrolled = client.get(url).json()
    assert enrolled["registered"] and enrolled["agent_contact_state"] == "unknown" and enrolled["agent_last_contact_at"] is None
    timeout = client.get("/api/v1/operations/monitor-config").json()["offline_seconds"]
    assert enrolled["agent_diagnostics"] == {
        "heartbeat_state": "missing", "last_heartbeat_at": None, "last_rejected_at": None, "timeout_seconds": timeout,
    }
    with write_session() as db:
        db.get(Endpoint, endpoint).last_seen = LONG_AGO
        db.commit()

    def check(management, contact, heartbeat_state="stale"):
        detail = client.get(url).json()
        row = client.get("/api/v1/endpoints", params={"department": department}).json()[0]
        for record in (detail, row):
            assert record["status"] == management and record["agent_contact_state"] == contact
            assert record["agent_last_contact_at"] == detail["agent_last_contact_at"]
        assert "agent_diagnostics" not in row
        diagnostics = detail["agent_diagnostics"]
        assert diagnostics["heartbeat_state"] == heartbeat_state and diagnostics["timeout_seconds"] == timeout
        return detail

    initial = check("offline", "offline")
    assert initial["agent_last_contact_at"].startswith("2001-01-01")
    assert initial["agent_diagnostics"]["last_heartbeat_at"] == initial["agent_last_contact_at"]
    assert client.get("/api/v1/agents/policy", headers=headers).status_code == 200
    answer = check("offline", "online")
    assert answer["agent_last_contact_at"] > initial["agent_last_contact_at"]
    assert answer["last_seen"] == initial["last_seen"] and not answer["agent_reachable"]
    assert answer["agent_diagnostics"] == initial["agent_diagnostics"]
    send(client, headers, event("file.created", datetime.now(timezone.utc) - timedelta(days=2), path="C:\\late-fixture.txt"))
    late = check("offline", "online")
    assert late["agent_last_contact_at"] > answer["agent_last_contact_at"] and late["last_seen"] == initial["last_seen"]

    send(client, headers, event("agent.stop_authorized"))
    check("agent_stopped", "stopped")
    assert client.post("/api/v1/agents/heartbeat", headers=headers, json={"agent_version": "0.9.15"}).status_code == 200
    heartbeat = check("active", "online", "fresh")
    assert heartbeat["agent_diagnostics"]["last_heartbeat_at"] == heartbeat["agent_last_contact_at"]
    assert client.patch(url, json={"enabled": False}).status_code == 200
    check("disabled", "online", "fresh")
    disabled = client.get("/api/v1/agents/policy", headers=headers)
    assert disabled.status_code == 401 and disabled.json()["agent"] == "disabled"
    rejected = check("disabled", "rejected", "fresh")
    assert rejected["agent_diagnostics"]["last_rejected_at"] == rejected["agent_last_contact_at"]

    assert client.post(url + "/unregister", json={"reason": "Revoke the synthetic agent"}).status_code == 200
    with write_session() as db:
        # Age the prior refusal so the revoked-token case must record a new contact.
        db.execute(text("UPDATE endpoints SET last_agent_rejected_at=:at WHERE id=:id"), {"at": LONG_AGO, "id": endpoint})
        db.commit()
    before = check("unregistered", "online", "fresh")
    unknown = client.post("/api/v1/agents/heartbeat", headers={"Authorization": "Bearer unrelated-fixture"},
                          json={"hostname": before["hostname"], "agent_version": "7.7.7"})
    assert unknown.status_code == 401 and unknown.json()["agent"] == "unknown"
    assert check("unregistered", "online", "fresh")["agent_last_contact_at"] == before["agent_last_contact_at"]

    revoked = client.post("/api/v1/agents/heartbeat", headers=headers, json={"agent_version": "7.7.7", "capabilities": ["clipboard.copy"]})
    assert revoked.status_code == 401 and revoked.json() == unknown.json()
    final = check("unregistered", "rejected", "fresh")
    assert not final["registered"] and not final["agent_reachable"]
    assert final["last_seen"] == heartbeat["last_seen"] and final["agent_version"] == heartbeat["agent_version"]
    assert final["capabilities"] == heartbeat["capabilities"] and final["policy_state"] == heartbeat["policy_state"]
    assert final["agent_diagnostics"]["last_heartbeat_at"] == heartbeat["agent_diagnostics"]["last_heartbeat_at"]
    assert final["agent_diagnostics"]["last_rejected_at"] == final["agent_last_contact_at"]
