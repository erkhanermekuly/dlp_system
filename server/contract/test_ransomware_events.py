"""Behavioral suspicion and folder protection remain distinct from a confirmed threat."""

from uuid import uuid4

from app.database import now
from test_defender_events import enroll, send
from test_system import client  # noqa: F401


SYSTEM_POLICY = "00000000-0000-4000-8000-00000000d1a3"


def behavior(episode, **details):
    return {
        "event_id": str(uuid4()), "event_type": "ransomware.suspected", "occurred_at": now(),
        "details": {
            "episode_id": episode, "process": "synthetic.exe", "affected_files": 14, "affected_folders": 4,
            "renamed_files": 10, "rewritten_files": 4, "observation_seconds": 6,
            "path": r"C:\private\income.xlsx", "text": "synthetic sensitive content",
            "enforcement_status": "blocked", "threat_name": "Unsupported claim", "ransomware_state": "confirmed",
        } | details,
    }


def test_behavioral_observations_open_one_incident_per_device_and_episode(client):
    endpoint, headers = enroll(client, version="0.9.19", capabilities=("ransomware.behavior", "ransomware.behavior_live"))
    episode = str(uuid4())
    first = behavior(episode)
    later = behavior(episode, affected_files=16, renamed_files=12)
    separate = behavior(str(uuid4()))
    accepted = send(client, headers, first, later, separate)
    assert accepted["accepted"] == [first["event_id"], later["event_id"], separate["event_id"]]
    assert send(client, headers, first)["duplicates"] == [first["event_id"]]

    response = client.get("/api/v1/events", params={"endpoint_id": endpoint, "channel": "ransomware"})
    assert response.status_code == 200, response.text
    events = response.json()["items"]
    assert len(events) == 3
    for stored in events:
        assert stored["outcome"] == stored["enforcement_status"] == "audit"
        assert stored["severity"] == "high" and stored["matches"] == []
        assert stored["details"]["ransomware_state"] == "suspected"
        assert stored["details"]["process"] == "synthetic.exe"
        assert not ({"path", "text", "enforcement_status", "threat_name"} & stored["details"].keys())

    incidents = client.get("/api/v1/incidents", params={"endpoint_id": endpoint}).json()
    assert len(incidents) == 2
    assert all(incident["policy_id"] == SYSTEM_POLICY and incident["severity"] == "high" for incident in incidents)
    assert {frozenset(incident["event_ids"]) for incident in incidents} == {
        frozenset([first["event_id"], later["event_id"]]), frozenset([separate["event_id"]]),
    }
    notifications = client.get("/api/v1/notifications").json()
    assert sum(notice["incident_id"] in {incident["id"] for incident in incidents} for notice in notifications) == 2

    another_endpoint, another_headers = enroll(client, version="0.9.19", capabilities=("ransomware.behavior",))
    reused = behavior(episode)
    assert send(client, another_headers, reused)["accepted"] == [reused["event_id"]]
    another_incident, = client.get("/api/v1/incidents", params={"endpoint_id": another_endpoint}).json()
    assert another_incident["id"] not in {incident["id"] for incident in incidents}
    assert SYSTEM_POLICY not in [policy["id"] for policy in client.get("/api/v1/policies").json()]
    assert client.post(f"/api/v1/policies/{SYSTEM_POLICY}/status", json={"status": "active"}).status_code == 404


def test_suspicion_requires_valid_evidence_from_a_supported_windows_agent(client):
    for options, changes in (
        ({"version": "0.9.18"}, {}),
        ({"capabilities": ()}, {}),
        ({"operating_system": "linux"}, {}),
        ({}, {"renamed_files": 90001}),
        ({}, {"affected_files": 65, "renamed_files": 61}),
        ({}, {"observation_seconds": 0}),
        ({}, {"process": r"C:\private\synthetic.exe"}),
    ):
        endpoint, headers = enroll(client, **({"version": "0.9.19", "capabilities": ("ransomware.behavior",)} | options))
        evidence = behavior(str(uuid4()), **changes)
        assert send(client, headers, evidence)["accepted"] == [evidence["event_id"]]
        stored, = client.get("/api/v1/events", params={"endpoint_id": endpoint, "channel": "ransomware"}).json()["items"]
        assert stored["outcome"] == stored["enforcement_status"] == "unverified"
        assert "ransomware_state" not in stored["details"] and not stored["matches"]
        if "process" in changes:
            assert "process" not in stored["details"]
        assert client.get("/api/v1/incidents", params={"endpoint_id": endpoint}).json() == []


def test_suspicion_in_one_folder_requires_a_larger_consistent_burst(client):
    endpoint, headers = enroll(client, version="0.9.19", capabilities=("ransomware.behavior",))
    signal = behavior(str(uuid4()), affected_folders=1, affected_files=16, renamed_files=12)
    weak = behavior(str(uuid4()), affected_folders=1, affected_files=15, renamed_files=11)
    several_folders = behavior(str(uuid4()), affected_folders=2, affected_files=8, renamed_files=4)
    assert send(client, headers, signal, weak, several_folders)["accepted"]
    incidents = client.get("/api/v1/incidents", params={"endpoint_id": endpoint}).json()
    assert {incident["event_ids"][0] for incident in incidents} == {signal["event_id"], several_folders["event_id"]}
    stored = client.get("/api/v1/events", params={"endpoint_id": endpoint, "channel": "ransomware"}).json()["items"]
    assert next(item for item in stored if item["id"] == weak["event_id"])["outcome"] == "unverified"


def test_folder_access_keeps_native_action_without_claiming_a_threat(client):
    endpoint, headers = enroll(client, version="0.9.19", capabilities=("defender.events", "defender.cfa_block"))
    event_ids = {
        1123: "folder_write_blocked", 1124: "folder_write_audited", 1127: "sector_write_blocked", 1128: "sector_write_audited",
    }

    def folder_access(event_id):
        return {
            "event_id": str(uuid4()), "event_type": "defender.folder_access", "occurred_at": now(),
            "details": {"windows_event_id": event_id, "process": "synthetic.exe", "defender_state": "removed",
                        "path": r"C:\private\folder", "enforcement_status": "blocked", "threat_name": "Unsupported claim"},
        }

    sent = [folder_access(event_id) for event_id in [*event_ids, 1116]]
    assert send(client, headers, *sent)["accepted"] == [item["event_id"] for item in sent]
    events = {item["id"]: item for item in client.get("/api/v1/events", params={"endpoint_id": endpoint, "channel": "defender"}).json()["items"]}
    for input_event in sent:
        stored = events[input_event["event_id"]]
        event_id = input_event["details"]["windows_event_id"]
        if event_id in event_ids:
            assert stored["outcome"] == stored["enforcement_status"] == "audit"
            assert stored["details"] == {"windows_event_id": event_id, "process": "synthetic.exe", "defender_state": event_ids[event_id]}
        else:
            assert stored["outcome"] == stored["enforcement_status"] == "unverified"
            assert stored["details"] == {}
    assert client.get("/api/v1/incidents", params={"endpoint_id": endpoint}).json() == []

    older_endpoint, older_headers = enroll(client, version="0.9.18")
    assert send(client, older_headers, folder_access(1123))["accepted"]
    stored, = client.get("/api/v1/events", params={"endpoint_id": older_endpoint, "channel": "defender"}).json()["items"]
    assert stored["outcome"] == "unverified" and "defender_state" not in stored["details"]
