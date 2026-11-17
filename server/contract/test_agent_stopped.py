"""Registry status «Агент удалён или остановлен» (ТЗ 2.1, DR-02).

A registered, enabled computer that is not on line is «agent_stopped», not merely «offline», when the last that is
known of its agent is a stop or a removal: the latest event of the agent is an authorised stop
(agent.stop_authorized) or the service stopped, killed or removed against self-protection, and no heartbeat came
after it — or an incident of self-protection of the computer is still open.
"""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from app.database import Endpoint, Session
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
