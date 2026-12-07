"""Defender reports are correlated by detection, without claiming a DLP policy block."""

from uuid import uuid4

from app.database import now
from test_system import client  # noqa: F401


SYSTEM_POLICY = "00000000-0000-4000-8000-00000000d1a2"


def enroll(c, *, version="0.9.18", operating_system="Microsoft Windows NT 10.0.26300.0", capabilities=("defender.events",)):
    department = "Defender " + uuid4().hex[:8]
    request = c.post("/api/v1/enrollment-tokens", json={"department": department})
    assert request.status_code == 200, request.text
    response = c.post("/api/v1/agents/enroll", json={
        "token": request.json()["token"], "hostname": "TEST-" + uuid4().hex[:8],
        "agent_version": version, "os": operating_system,
    })
    assert response.status_code == 201, response.text
    identity = response.json()
    headers = {"Authorization": "Bearer " + identity["agent_token"]}
    beat = c.post("/api/v1/agents/heartbeat", headers=headers, json={"agent_version": version, "capabilities": capabilities})
    assert beat.status_code == 200, beat.text
    return identity["endpoint_id"], headers


def threat_event(detection, windows_event_id=1116, **details):
    return {
        "event_id": str(uuid4()), "event_type": "defender.threat", "occurred_at": now(),
        "details": {
            "windows_event_id": windows_event_id, "detection_id": detection, "threat_id": "982501",
            "threat_name": "Ransom:Win32/SyntheticFixture", "category": "Ransom",
            "path": r"C:\private\Example.txt", "text": "Example private contents", "enforcement_status": "blocked",
            "defender_state": "removed",
        } | details,
    }


def send(c, headers, *events):
    response = c.post("/api/v1/agents/events:batch", headers=headers, json={"events": events})
    assert response.status_code == 200, response.text
    return response.json()


def test_defender_native_states_keep_later_actions_in_one_incident(client):
    endpoint, headers = enroll(client)
    detection = str(uuid4())
    first = threat_event("{" + detection.upper() + "}", category_id=50, severity_id=4)
    quarantined = threat_event(detection, 1117, action_id=2, error_code="0x00000000")
    removed = threat_event(detection, 1117, action_id=3, error_code="0")
    failed = threat_event(detection, 1118, action_id=3, error_code="0x80508017")
    allowed = threat_event(detection, 1117, action_id=6, error_code="0")
    unresolved = threat_event(detection, 1117, action_id=3, error_code="0x80508021")
    incomplete = threat_event(detection, 1117, action_id=3)
    observed = threat_event(detection, 1117, action_id=9, error_code="0")
    second_detection = threat_event(str(uuid4()))
    sent = [first, quarantined, removed, failed, allowed, unresolved, incomplete, observed, second_detection]
    assert send(client, headers, *sent)["accepted"] == [event["event_id"] for event in sent]
    assert send(client, headers, first)["duplicates"] == [first["event_id"]]

    response = client.get("/api/v1/events", params={"endpoint_id": endpoint, "channel": "defender"})
    assert response.status_code == 200, response.text
    events = {event["id"]: event for event in response.json()["items"]}
    assert len(events) == len(sent)
    for original, state in zip(sent, ["detected", "quarantined", "removed", "failed", "allowed", "failed", "action_taken", "detected", "detected"]):
        event = events[original["event_id"]]
        assert event["details"]["defender_state"] == state
        assert event["outcome"] == event["enforcement_status"] == ("failed" if state == "failed" else "audit")
        assert event["matches"] == [] and event["severity"] == "critical"
        assert "path" not in event["details"] and "text" not in event["details"]
        assert "enforcement_status" not in event["details"]
    evidence = events[first["event_id"]]["details"]
    assert evidence["detection_id"] == detection and evidence["category_id"] == 50 and evidence["severity_id"] == 4

    incidents = client.get("/api/v1/incidents", params={"endpoint_id": endpoint}).json()
    assert len(incidents) == 2
    for incident in incidents:
        assert incident["policy_id"] == SYSTEM_POLICY and incident["severity"] == "critical"
    assert {frozenset(incident["event_ids"]) for incident in incidents} == {
        frozenset(event["event_id"] for event in sent[:-1]), frozenset([second_detection["event_id"]]),
    }
    notifications = client.get("/api/v1/notifications").json()
    assert sum(notice["incident_id"] in {incident["id"] for incident in incidents} for notice in notifications) == 2
    assert SYSTEM_POLICY not in [policy["id"] for policy in client.get("/api/v1/policies").json()]
    assert client.post(f"/api/v1/policies/{SYSTEM_POLICY}/status", json={"status": "active"}).status_code == 404


def test_untrusted_or_incomplete_defender_reports_are_not_incidents(client):
    for settings in ({"version": "0.9.17"}, {"operating_system": "linux"}, {"capabilities": ()}, {}):
        endpoint, headers = enroll(client, **settings)
        # The supported agent's malformed native event code must also be unverified.
        event = threat_event(str(uuid4()), 1117 if settings else 5001, action_id=2)
        assert send(client, headers, event)["accepted"] == [event["event_id"]]
        stored, = client.get("/api/v1/events", params={"endpoint_id": endpoint, "channel": "defender"}).json()["items"]
        assert stored["outcome"] == stored["enforcement_status"] == "unverified"
        assert "defender_state" not in stored["details"] and stored["matches"] == []
        assert client.get("/api/v1/incidents", params={"endpoint_id": endpoint}).json() == []
